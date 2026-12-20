//! `aegis setup nginx-blocklist`: make Aegis blocks reach visitors that
//! come through a proxy or tunnel, by having nginx refuse them.
//!
//! 1. `[response.nginx_blocklist] enabled = true` in aegis.toml, and an
//!    initial empty geo map so `nginx -t` passes before the daemon writes
//!    the real one.
//! 2. The map is loaded in `http {}` through
//!    `conf.d/00-aegis-blocklist.conf`, but only when nginx.conf includes
//!    `conf.d/*.conf` there; otherwise the line to add is printed and the
//!    command stops before enforcement.
//! 3. Enforcement: the snippet that brings `real_ip_header` into most sites
//!    (typically `snippets/cloudflare-origin-allow.conf`) gets
//!    `if ($aegis_blocked) { return 444; }` after its last `if` /
//!    `real_ip_header` line. Only a snippet included exclusively inside
//!    `server {}` blocks is edited (`if` is invalid in `http {}`). Sites the
//!    snippet does not reach are listed with the line to add: vhost files
//!    are never edited automatically.
//! 4. `nginx -t`; on failure every file is restored. On success nginx is
//!    reloaded, Aegis restarted, and the audit re-run.
//!
//! The nginx config is read with the `nginx_audit` parser, so setup and the
//! audit agree on which sites serve content and which are protected.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};

use super::{check_edited, load_text, parse_doc, set_value, table_at, Env, FileChange, Txn};
use crate::config::schema::AegisConfig;
use crate::modules::nginx_audit::{
    self,
    parser::{self, flatten, glob_match, Directive},
    AuditSettings, IssueKind,
};
use crate::response::nginx_blocklist::{
    blocklist_path_allowed, reload_command_allowed, render_geo_map,
};

/// Default nginx root config.
pub const DEFAULT_NGINX_CONF: &str = "/etc/nginx/nginx.conf";
/// The line added to the shared snippet (same text as the hand-written
/// script used on the reference host).
pub const GUARD_LINE: &str = "if ($aegis_blocked) { return 444; }   # Aegis blocklist";
/// The check to add to a server block by hand.
pub const GUARD_DIRECTIVE: &str = "if ($aegis_blocked) { return 444; }";
/// File (relative to the nginx config dir) that loads the map in http {}.
pub const INCLUDE_FILE: &str = "conf.d/00-aegis-blocklist.conf";

/// Options of `aegis setup nginx-blocklist`.
#[derive(Debug, Clone)]
pub struct NginxOpts {
    pub config_path: PathBuf,
    pub nginx_conf: PathBuf,
    pub dry_run: bool,
}

/// A site that needs the check added by hand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uncovered {
    pub label: String,
    pub file: PathBuf,
    pub line: usize,
}

/// What setup found and would change.
#[derive(Debug, Clone, Default)]
pub struct Plan {
    pub changes: Vec<FileChange>,
    pub toml_changed: bool,
    /// A change nginx must validate and reload (include, snippet, or a
    /// map file that is already included).
    pub nginx_changed: bool,
    /// The geo map path from aegis.toml.
    pub map_path: PathBuf,
    /// Set when the map cannot be loaded automatically: the line to add
    /// inside `http {}` by hand. Enforcement is not planned then.
    pub manual_http_include: Option<String>,
    /// The snippet that carries (or will carry) the check.
    pub snippet: Option<PathBuf>,
    /// Content-serving sites.
    pub sites_total: usize,
    pub already_enforced: Vec<String>,
    pub via_snippet: Vec<String>,
    pub uncovered: Vec<Uncovered>,
    /// Parser warnings worth showing.
    pub warnings: Vec<String>,
}

/// Run the whole command.
pub fn setup_nginx_blocklist(env: &Env, opts: &NginxOpts, out: &mut dyn Write) -> Result<()> {
    env.require_root(opts.dry_run)?;
    if !opts.nginx_conf.is_file() {
        bail!(
            "nginx config {} not found: is nginx installed? (--nginx-conf <path> for another location)",
            opts.nginx_conf.display()
        );
    }
    writeln!(out, "Config: {}", opts.config_path.display())?;
    writeln!(out, "nginx:  {}", opts.nginx_conf.display())?;

    let plan = plan(opts, env.strict_paths)?;
    print_plan(&plan, out)?;

    if opts.dry_run {
        if plan.changes.is_empty() {
            writeln!(out, "\nNothing to change.")?;
        } else {
            writeln!(out, "\nPlanned changes:")?;
            for c in &plan.changes {
                write!(out, "{}", c.diff())?;
            }
        }
        print_manual_steps(&plan, out)?;
        writeln!(out, "\nDry run: nothing written.")?;
        return Ok(());
    }

    if plan.changes.is_empty() {
        writeln!(out, "\nNothing to change: already set up.")?;
        print_manual_steps(&plan, out)?;
        print_audit(opts, &plan, out)?;
        return finish(&plan);
    }

    if plan.nginx_changed {
        // Informational: tells a pre-existing problem apart from ours.
        if let Ok(o) = nginx_test(env, &opts.nginx_conf) {
            if !o.success {
                writeln!(
                    out,
                    "\nnote: `nginx -t` already fails before any change:\n{}",
                    indent(o.stderr.trim())
                )?;
            }
        }
    }

    writeln!(out, "\nApplying:")?;
    let mut txn = Txn::default();
    for c in &plan.changes {
        if let Err(e) = txn.apply(c) {
            let problems = txn.rollback();
            report_rollback(&problems, out)?;
            return Err(e.context("setup aborted, every file was restored"));
        }
        let verb = if c.old.is_some() {
            "updated"
        } else {
            "created"
        };
        writeln!(out, "  {verb} {}", c.path.display())?;
    }

    if plan.nginx_changed {
        let res = nginx_test(env, &opts.nginx_conf);
        let failure = match &res {
            Ok(o) if o.success => None,
            Ok(o) => Some(format!("{}{}", o.stdout, o.stderr).trim().to_string()),
            Err(e) => Some(format!("{e:#}")),
        };
        if let Some(msg) = failure {
            writeln!(out, "\n`nginx -t` failed:\n{}", indent(&msg))?;
            let problems = txn.rollback();
            report_rollback(&problems, out)?;
            bail!("nginx rejected the change; every file was restored and nothing was reloaded");
        }
        writeln!(out, "  nginx -t: OK")?;
    }

    let mut service_ok = true;
    if plan.nginx_changed {
        service_ok &= env.systemctl("reload", "nginx", out)?;
    }
    if plan.toml_changed {
        service_ok &= env.systemctl("restart", "aegis", out)?;
    }
    for b in &txn.backups {
        writeln!(out, "  backup: {}", b.display())?;
    }
    print_manual_steps(&plan, out)?;
    print_audit(opts, &plan, out)?;
    if !service_ok {
        bail!("the files are in place, but a service command failed (see above)");
    }
    finish(&plan)
}

/// Exit status: a manual step still pending is an error for scripts.
fn finish(plan: &Plan) -> Result<()> {
    if plan.manual_http_include.is_some() {
        bail!("one manual step is left (see above); run `sudo aegis setup nginx-blocklist` again afterwards");
    }
    Ok(())
}

fn nginx_test(env: &Env, conf: &Path) -> Result<crate::response::runner::CmdOutput> {
    if conf == Path::new(DEFAULT_NGINX_CONF) {
        env.run("nginx", &["-t"])
    } else {
        let c = conf.to_string_lossy();
        env.run("nginx", &["-t", "-c", &c])
    }
}

fn indent(s: &str) -> String {
    s.lines()
        .map(|l| format!("    {l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn report_rollback(problems: &[String], out: &mut dyn Write) -> Result<()> {
    if problems.is_empty() {
        writeln!(out, "  rolled back: every file restored")?;
    } else {
        for p in problems {
            writeln!(out, "  ROLLBACK PROBLEM: {p}")?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------

/// Read aegis.toml and the nginx config and work out every change.
/// Reads only; writes nothing.
pub fn plan(opts: &NginxOpts, strict_paths: bool) -> Result<Plan> {
    let text = std::fs::read_to_string(&opts.config_path)
        .with_context(|| format!("cannot read {}", opts.config_path.display()))?;
    let config = load_text(&text, &opts.config_path)?;
    let nb = &config.response.nginx_blocklist;
    if strict_paths && !blocklist_path_allowed(&nb.path) {
        bail!(
            "[response.nginx_blocklist] path '{}' is not allowed: it must be a .conf file under \
             /etc/aegis/ or /etc/nginx/ (keep the default /etc/aegis/nginx-blocklist.conf)",
            nb.path
        );
    }
    if !reload_command_allowed(&nb.reload_command) {
        bail!(
            "[response.nginx_blocklist] reload_command {:?} is not allowed; use \
             [\"systemctl\", \"reload\", \"nginx\"]",
            nb.reload_command
        );
    }
    let map_path = PathBuf::from(&nb.path);
    let mut plan = Plan {
        map_path: map_path.clone(),
        ..Default::default()
    };

    // 1. aegis.toml
    let mut doc = parse_doc(&text, &opts.config_path)?;
    let t = table_at(&mut doc, &["response", "nginx_blocklist"])?;
    if set_value(t, "enabled", true) {
        let new_text = doc.to_string();
        // Off the host (tests), the map lives in a temp dir that the
        // path allowlist would reject; validate as if it were the default.
        let adjust = |c: &mut AegisConfig| {
            if !strict_paths {
                c.response.nginx_blocklist.path = "/etc/aegis/nginx-blocklist.conf".into();
            }
        };
        check_edited(&config, &new_text, &opts.config_path, &adjust)?;
        plan.toml_changed = true;
        plan.changes.push(FileChange {
            path: opts.config_path.clone(),
            old: Some(text.clone()),
            new: new_text,
            mode: 0o600,
            backup: true,
        });
    }

    // 2. nginx: where the map gets loaded.
    let parsed = parser::parse_config(&opts.nginx_conf);
    if parsed.files.is_empty() {
        bail!("cannot read {}", opts.nginx_conf.display());
    }
    plan.warnings = parsed.warnings.clone();
    let root_flat = flatten(&parsed.root);
    let http = root_flat
        .iter()
        .find(|d| d.is("http"))
        .with_context(|| format!("no http {{}} block in {}", opts.nginx_conf.display()))?;
    let http_body = nginx_audit::body_of(http);
    let http_flat = flatten(http_body);
    let prefix = parsed.prefix.clone();

    let map_defined = http_flat.iter().any(|d| {
        (d.is("geo") || d.is("map")) && d.args.last().is_some_and(|v| v == "$aegis_blocked")
    });
    let mut http_includes = Vec::new();
    collect_includes(http_body, &mut http_includes);
    let map_included = http_includes.iter().any(|d| {
        d.args
            .first()
            .is_some_and(|a| same_file(&resolve(a, &prefix), &map_path))
    });
    let map_loaded = map_defined || map_included;
    let map_missing = !map_path.exists();
    if map_missing {
        plan.changes.push(FileChange {
            path: map_path.clone(),
            old: None,
            new: render_geo_map(&BTreeSet::new()),
            mode: 0o644,
            backup: false,
        });
        plan.nginx_changed |= map_included;
    }

    if !map_loaded {
        let conf_dir = opts.nginx_conf.parent().unwrap_or(Path::new("/"));
        let inc_file = conf_dir.join(INCLUDE_FILE);
        let glob_ok = inc_file.parent().is_some_and(Path::is_dir)
            && http_includes.iter().any(|d| {
                d.args
                    .first()
                    .is_some_and(|a| pattern_matches(&resolve(a, &prefix), &inc_file))
            });
        let line = format!("include {};", map_path.display());
        if !glob_ok || inc_file.exists() {
            // No conf.d glob in http {} (or a file of that name that is not
            // ours): the user adds the include where it belongs.
            plan.manual_http_include = Some(line);
            return Ok(plan);
        }
        plan.changes.push(FileChange {
            path: inc_file,
            old: None,
            new: format!(
                "# Added by `aegis setup nginx-blocklist`: loads the Aegis blocklist map\n\
                 # ($aegis_blocked) in http {{}}. The daemon rewrites the map itself.\n\
                 {line}\n"
            ),
            mode: 0o644,
            backup: false,
        });
        plan.nginx_changed = true;
    }

    // 3. Enforcement, per content-serving site.
    let servers: Vec<&Directive> = http_flat
        .iter()
        .copied()
        .filter(|d| d.is("server") && nginx_audit::serves_content(d))
        .collect();
    plan.sites_total = servers.len();
    let mut contexts: BTreeMap<PathBuf, BTreeSet<String>> = BTreeMap::new();
    file_contexts(&parsed.root, "main", &mut contexts);

    struct Site {
        label: String,
        file: PathBuf,
        line: usize,
        enforced: bool,
        real_ip_files: BTreeSet<PathBuf>,
    }
    let sites: Vec<Site> = servers
        .iter()
        .map(|s| {
            let names = nginx_audit::server_names(s);
            let mut real_ip_files = BTreeSet::new();
            server_level_real_ip_files(nginx_audit::body_of(s), &mut real_ip_files);
            Site {
                label: if names.is_empty() {
                    format!("server at {}:{}", s.source_file.display(), s.line)
                } else {
                    names.join(" ")
                },
                file: s.source_file.clone(),
                line: s.line,
                enforced: nginx_audit::enforces_blocklist(nginx_audit::body_of(s)),
                real_ip_files,
            }
        })
        .collect();

    // The snippet used by the most sites, among those only ever included
    // inside server {} (an `if` there is valid; in http {} it is not).
    let mut counts: BTreeMap<&PathBuf, usize> = BTreeMap::new();
    for s in &sites {
        for f in &s.real_ip_files {
            *counts.entry(f).or_default() += 1;
        }
    }
    let snippet = counts
        .into_iter()
        .filter(|(f, _)| {
            contexts
                .get(*f)
                .is_some_and(|c| c.iter().all(|x| x == "server"))
        })
        .max_by(|a, b| a.1.cmp(&b.1).then(b.0.cmp(a.0)))
        .map(|(f, _)| f.clone());

    for s in &sites {
        if s.enforced {
            plan.already_enforced.push(s.label.clone());
        } else if snippet
            .as_ref()
            .is_some_and(|f| s.real_ip_files.contains(f))
        {
            plan.via_snippet.push(s.label.clone());
        } else {
            plan.uncovered.push(Uncovered {
                label: s.label.clone(),
                file: s.file.clone(),
                line: s.line,
            });
        }
    }

    if let Some(snip) = snippet {
        if !plan.via_snippet.is_empty() {
            let top = top_level_of(&parsed.root, &snip);
            let text = std::fs::read_to_string(&snip)
                .with_context(|| format!("cannot read {}", snip.display()))?;
            let new = insert_guard(&text, &top);
            plan.changes.push(FileChange {
                path: snip.clone(),
                old: Some(text),
                new,
                mode: 0o644,
                backup: true,
            });
            plan.nginx_changed = true;
        }
        plan.snippet = Some(snip);
    }
    Ok(plan)
}

/// Relative include paths resolve against the nginx config dir.
fn resolve(arg: &str, prefix: &Path) -> PathBuf {
    let p = Path::new(arg);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        prefix.join(p)
    }
}

fn same_file(a: &Path, b: &Path) -> bool {
    a == b
        || matches!(
            (std::fs::canonicalize(a), std::fs::canonicalize(b)),
            (Ok(x), Ok(y)) if x == y
        )
}

/// Whether include pattern `pattern` (absolute, may hold glob characters)
/// would match `file`.
fn pattern_matches(pattern: &Path, file: &Path) -> bool {
    let p: Vec<Component> = pattern.components().collect();
    let f: Vec<Component> = file.components().collect();
    p.len() == f.len()
        && p.iter().zip(&f).all(|(a, b)| {
            glob_match(
                &a.as_os_str().to_string_lossy(),
                &b.as_os_str().to_string_lossy(),
            )
        })
}

/// `include` directives at this level (following includes, not entering
/// blocks such as `server {}`).
fn collect_includes<'a>(dirs: &'a [Directive], out: &mut Vec<&'a Directive>) {
    for d in dirs.iter().filter(|d| d.is("include")) {
        out.push(d);
        collect_includes(&d.included, out);
    }
}

/// For every included file, the block contexts it is included in
/// (`main`, `http`, `server`, `location`, ...).
fn file_contexts(dirs: &[Directive], ctx: &str, out: &mut BTreeMap<PathBuf, BTreeSet<String>>) {
    for d in dirs {
        if d.is("include") {
            for x in &d.included {
                out.entry(x.source_file.clone())
                    .or_default()
                    .insert(ctx.to_string());
            }
            file_contexts(&d.included, ctx, out);
        } else if let Some(children) = &d.children {
            file_contexts(children, &d.name, out);
        }
    }
}

/// Files, included at server level, that hold a `real_ip_header`.
fn server_level_real_ip_files(body: &[Directive], out: &mut BTreeSet<PathBuf>) {
    for d in body.iter().filter(|d| d.is("include")) {
        for x in d.included.iter().filter(|x| nginx_audit::is_real_ip(x)) {
            out.insert(x.source_file.clone());
        }
        server_level_real_ip_files(&d.included, out);
    }
}

/// Top-level directives of `file`, as parsed where it is included.
fn top_level_of<'a>(dirs: &'a [Directive], file: &Path) -> Vec<&'a Directive> {
    for d in dirs {
        if d.is("include") {
            let mine: Vec<&Directive> = d
                .included
                .iter()
                .filter(|x| x.source_file == file)
                .collect();
            if !mine.is_empty() {
                return mine;
            }
            let found = top_level_of(&d.included, file);
            if !found.is_empty() {
                return found;
            }
        } else if let Some(children) = &d.children {
            let found = top_level_of(children, file);
            if !found.is_empty() {
                return found;
            }
        }
    }
    Vec::new()
}

/// `text` with [`GUARD_LINE`] after the last top-level `if` /
/// `real_ip_header` directive (or at the end), with that line's indent.
/// Unchanged when the snippet already checks `$aegis_blocked`.
fn insert_guard(text: &str, top: &[&Directive]) -> String {
    let owned: Vec<Directive> = top.iter().map(|d| (*d).clone()).collect();
    if nginx_audit::enforces_blocklist(&owned) {
        return text.to_string();
    }
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let anchor = top
        .iter()
        .rev()
        .find(|d| d.is("if") || d.is("real_ip_header"));
    let (mut after, indent) = match anchor {
        Some(a) => {
            let line = lines.get(a.line.saturating_sub(1)).copied().unwrap_or("");
            let indent: String = line
                .chars()
                .take_while(|c| *c == ' ' || *c == '\t')
                .collect();
            (a.end_line, indent)
        }
        None => (lines.len(), String::new()),
    };
    // Never land inside another directive that spans that line boundary.
    while let Some(d) = top.iter().find(|d| d.line <= after && after < d.end_line) {
        after = d.end_line;
    }
    let after = after.min(lines.len());
    let mut s = String::with_capacity(text.len() + GUARD_LINE.len() + 8);
    for l in &lines[..after] {
        s.push_str(l);
    }
    if !s.is_empty() && !s.ends_with('\n') {
        s.push('\n');
    }
    s.push_str(&indent);
    s.push_str(GUARD_LINE);
    s.push('\n');
    for l in &lines[after..] {
        s.push_str(l);
    }
    s
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

fn print_plan(plan: &Plan, out: &mut dyn Write) -> Result<()> {
    writeln!(out, "Blocklist map: {}", plan.map_path.display())?;
    for w in plan.warnings.iter().take(5) {
        writeln!(out, "note: {w}")?;
    }
    if plan.manual_http_include.is_some() {
        return Ok(());
    }
    writeln!(out, "Sites serving content: {}", plan.sites_total)?;
    if !plan.already_enforced.is_empty() {
        writeln!(
            out,
            "  already refuse blocked IPs: {}",
            plan.already_enforced.join(", ")
        )?;
    }
    if let (Some(snip), false) = (&plan.snippet, plan.via_snippet.is_empty()) {
        writeln!(
            out,
            "  get the check from {}: {}",
            snip.display(),
            plan.via_snippet.join(", ")
        )?;
    }
    if !plan.uncovered.is_empty() {
        let names: Vec<&str> = plan.uncovered.iter().map(|u| u.label.as_str()).collect();
        writeln!(out, "  need a manual edit: {}", names.join(", "))?;
    }
    Ok(())
}

fn print_manual_steps(plan: &Plan, out: &mut dyn Write) -> Result<()> {
    if let Some(line) = &plan.manual_http_include {
        writeln!(
            out,
            "\nMANUAL STEP: nginx.conf does not include conf.d/*.conf inside http {{}}, so Aegis \
             cannot load the blocklist map by itself. Add this line inside http {{}}:\n\n    {line}\n\n\
             then run `sudo nginx -t && sudo systemctl reload nginx` and this command again. \
             No site was changed to refuse blocked IPs yet."
        )?;
        return Ok(());
    }
    if plan.uncovered.is_empty() {
        return Ok(());
    }
    writeln!(
        out,
        "\nNot changed automatically (vhost files are never edited). Add this line inside the \
         server {{}} block of each site below, then `sudo nginx -t && sudo systemctl reload nginx`:\n\n    {GUARD_DIRECTIVE}\n"
    )?;
    for u in &plan.uncovered {
        writeln!(out, "  - {} ({}:{})", u.label, u.file.display(), u.line)?;
    }
    if let Some(snip) = &plan.snippet {
        writeln!(
            out,
            "\nThe other sites get this check (and the real visitor IP) from {}. If one of the \
             sites above is behind the same proxy, include that snippet there instead.",
            snip.display()
        )?;
    }
    Ok(())
}

/// Re-run the audit as the daemon will see it and print the result.
fn print_audit(opts: &NginxOpts, plan: &Plan, out: &mut dyn Write) -> Result<()> {
    let settings = AuditSettings {
        blocklist_enabled: true,
        blocklist_path: plan.map_path.clone(),
        ..Default::default()
    };
    let report = nginx_audit::audit(&opts.nginx_conf, &settings);
    let open: Vec<_> = report
        .issues
        .iter()
        .filter(|i| i.kind == IssueKind::BlocklistNotEnforced)
        .collect();
    let map_issue = open.iter().any(|i| i.subject == "geo");
    let missing = open.iter().filter(|i| i.subject != "geo").count();
    writeln!(out, "\nnginx audit:")?;
    if map_issue {
        writeln!(out, "  the blocklist map is not loaded in http {{}} yet")?;
    }
    writeln!(
        out,
        "  blocklist enforced on {} of {} sites",
        report.servers_checked.saturating_sub(missing),
        report.servers_checked
    )?;
    for i in open.iter().filter(|i| i.subject != "geo") {
        let who = if i.server_names.is_empty() {
            format!("server at {}:{}", i.file.display(), i.line)
        } else {
            i.server_names.join(", ")
        };
        writeln!(out, "  not enforced: {who}")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
