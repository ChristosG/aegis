//! `nginx_audit`: find nginx sites that Aegis cannot protect.
//!
//! Behind a proxy or tunnel (Cloudflare -> nginx on loopback), a vhost
//! that forgets the shared real-IP include is invisible: nginx logs the
//! proxy (127.0.0.1, whitelisted) for every visitor, and the Aegis
//! blocklist (`if ($aegis_blocked)`) is not enforced there. A vhost with its
//! own `access_log` file is never read by the web module. Nobody re-checks
//! this by hand, so the daemon audits the parsed config at startup, every
//! `interval_secs`, and within ~60 s of an edit to any parsed file, and
//! raises one summarizing [`ThreatType::NginxConfigIssue`] event when the
//! set of issues changes (plus a reminder while unresolved, and one
//! Info-level "resolved" event). `aegis check` prints the same report.
//!
//! Checks, per server block that serves content (`proxy_pass`, `root`,
//! `try_files`, ...; catch-all deny servers and redirect-only blocks are
//! skipped):
//! * `real_ip_missing`: another server (or http{}) uses `real_ip_header`,
//!   this one does not.
//! * `blocklist_not_enforced`: `[response.nginx_blocklist]` is enabled and
//!   the server has no `if` on `$aegis_blocked` (or, globally, no
//!   `geo ... $aegis_blocked` map is loaded in http{}).
//! * `log_not_monitored`: the effective `access_log` is `off`, or a file
//!   not in `[web] access_log_paths`.
//! * `log_format_unparseable`: a monitored log written with a custom
//!   `log_format` that the web module cannot parse.

pub mod parser;
mod policy;

pub use policy::EmitPolicy;

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::Result;
use async_trait::async_trait;
use tracing::{debug, info};

use crate::config::schema::{AegisConfig, NginxAuditConfig};
use crate::core::threat::{ThreatEvent, ThreatSeverity};
use crate::modules::ScanModule;
use parser::{flatten, Directive};

/// Directives that make a server answer requests itself or via a backend.
const CONTENT_DIRECTIVES: &[&str] = &[
    "proxy_pass",
    "fastcgi_pass",
    "uwsgi_pass",
    "scgi_pass",
    "grpc_pass",
    "root",
    "alias",
    "try_files",
];

/// Delay before the first audit after daemon start.
const STARTUP_DELAY: Duration = Duration::from_secs(30);
/// How often parsed files are stat()ed for changes between full audits.
const CHANGE_POLL: Duration = Duration::from_secs(60);
/// Lines of a log tail checked by the format test.
const TAIL_LINES: usize = 50;
/// Bytes read from the end of a log for the format test.
const TAIL_BYTES: u64 = 64 * 1024;

/// What kind of problem an [`Issue`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IssueKind {
    RealIpMissing,
    BlocklistNotEnforced,
    LogNotMonitored,
    LogFormatUnparseable,
}

impl IssueKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            IssueKind::RealIpMissing => "real_ip_missing",
            IssueKind::BlocklistNotEnforced => "blocklist_not_enforced",
            IssueKind::LogNotMonitored => "log_not_monitored",
            IssueKind::LogFormatUnparseable => "log_format_unparseable",
        }
    }
}

/// One finding, located at the directive (or server block) it is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    pub kind: IssueKind,
    pub severity: ThreatSeverity,
    /// `server_name`s of the affected server (empty for a global issue).
    pub server_names: Vec<String>,
    pub file: PathBuf,
    pub line: usize,
    pub message: String,
    pub fix: String,
    /// Extra identity (log path, format name) so two issues of one kind on
    /// one server stay distinct. Line numbers are deliberately not part of
    /// the identity: an unrelated edit that shifts lines must not re-alert.
    pub subject: String,
}

impl Issue {
    /// Stable identity used to decide whether an issue is new.
    pub fn key(&self) -> String {
        format!(
            "{}|{}|{}|{}",
            self.kind.as_str(),
            self.server_names.join(","),
            self.file.display(),
            self.subject
        )
    }

    /// One line: `[kind] names (file:line): message Fix: fix`.
    pub fn summary_line(&self) -> String {
        let who = if self.server_names.is_empty() {
            "(global)".to_string()
        } else {
            self.server_names.join(", ")
        };
        format!(
            "[{}] {} ({}:{}): {} Fix: {}",
            self.kind.as_str(),
            who,
            self.file.display(),
            self.line,
            self.message,
            self.fix
        )
    }
}

/// Aegis-side facts the audit compares nginx against.
#[derive(Debug, Clone, Default)]
pub struct AuditSettings {
    /// `[web] access_log_paths`.
    pub monitored_logs: Vec<PathBuf>,
    /// Whether log checks apply (the web module is active).
    pub check_logs: bool,
    /// `[response.nginx_blocklist] enabled`.
    pub blocklist_enabled: bool,
    /// `[response.nginx_blocklist] path` (rewritten by Aegis itself, so it
    /// is excluded from change detection).
    pub blocklist_path: PathBuf,
}

impl AuditSettings {
    pub fn from_config(config: &AegisConfig) -> Self {
        Self {
            monitored_logs: config
                .web
                .access_log_paths
                .iter()
                .map(PathBuf::from)
                .collect(),
            check_logs: config.web.enabled && config.general.modules.iter().any(|m| m == "web"),
            blocklist_enabled: config.response.nginx_blocklist.enabled,
            blocklist_path: PathBuf::from(&config.response.nginx_blocklist.path),
        }
    }
}

/// Result of one audit.
#[derive(Debug, Clone, Default)]
pub struct AuditReport {
    pub config_path: PathBuf,
    /// Content-serving server blocks that were checked.
    pub servers_checked: usize,
    /// Whether the real-IP check applied (some site uses `real_ip_header`).
    pub real_ip_checked: bool,
    pub blocklist_checked: bool,
    pub logs_checked: bool,
    pub issues: Vec<Issue>,
    /// Parser warnings (unreadable file, include cycle, syntax error).
    pub warnings: Vec<String>,
    /// Files and glob directories whose mtime triggers a re-audit.
    pub watched: Vec<PathBuf>,
}

/// Audit the nginx config rooted at `config_path`.
pub fn audit(config_path: &Path, settings: &AuditSettings) -> AuditReport {
    let parsed = parser::parse_config(config_path);
    let mut report = AuditReport {
        config_path: config_path.to_path_buf(),
        warnings: parsed.warnings.clone(),
        ..Default::default()
    };
    let blocklist_canon = std::fs::canonicalize(&settings.blocklist_path).ok();
    report.watched = parsed
        .files
        .iter()
        .chain(parsed.glob_dirs.iter())
        .filter(|p| {
            *p != &settings.blocklist_path
                && (blocklist_canon.is_none() || std::fs::canonicalize(p).ok() != blocklist_canon)
        })
        .cloned()
        .collect();
    if parsed.files.is_empty() {
        return report;
    }

    // nginx allows one http{} block; tolerate more by checking each.
    for http in flatten(&parsed.root).into_iter().filter(|d| d.is("http")) {
        let body = http.children.as_deref().unwrap_or(&[]);
        audit_http(http, body, &parsed.prefix, settings, &mut report);
    }
    // Global issues first, then by file/line.
    report.issues.sort_by(|a, b| {
        (!a.server_names.is_empty(), &a.file, a.line, a.kind).cmp(&(
            !b.server_names.is_empty(),
            &b.file,
            b.line,
            b.kind,
        ))
    });
    report
}

/// Facts about one `server {}` block.
struct Server<'a> {
    dir: &'a Directive,
    names: Vec<String>,
    has_real_ip: bool,
    /// Include args (server level) that brought the `$aegis_blocked` check in.
    blocklist_includes: Vec<String>,
    enforces_blocklist: bool,
    /// Server-level `access_log` directives (location-level are ignored).
    access_logs: Vec<&'a Directive>,
}

impl Server<'_> {
    fn label(&self) -> String {
        if self.names.is_empty() {
            format!(
                "server at {}:{}",
                self.dir.source_file.display(),
                self.dir.line
            )
        } else {
            self.names.join(", ")
        }
    }
}

fn audit_http(
    http: &Directive,
    body: &[Directive],
    prefix: &Path,
    settings: &AuditSettings,
    report: &mut AuditReport,
) {
    let http_flat = flatten(body);
    let http_real_ip = http_flat.iter().any(|d| d.is("real_ip_header"));
    let http_logs: Vec<&Directive> = http_flat
        .iter()
        .copied()
        .filter(|d| d.is("access_log"))
        .collect();
    let log_formats: HashMap<&str, String> = http_flat
        .iter()
        .filter(|d| d.is("log_format") && !d.args.is_empty())
        .map(|d| {
            let fmt: Vec<&str> = d.args[1..]
                .iter()
                .map(String::as_str)
                .filter(|a| !a.starts_with("escape="))
                .collect();
            (d.args[0].as_str(), fmt.concat())
        })
        .collect();
    let has_blocklist_map = http_flat.iter().any(|d| {
        (d.is("geo") || d.is("map")) && d.args.last().is_some_and(|v| v == "$aegis_blocked")
    });

    let all_servers: Vec<&Directive> = http_flat
        .iter()
        .copied()
        .filter(|d| d.is("server"))
        .collect();
    let servers: Vec<Server> = all_servers
        .iter()
        .filter_map(|d| analyze_server(d))
        .collect();
    report.servers_checked += servers.len();

    // -- Real IP ---------------------------------------------------------
    // Any server using real_ip_header means the sites sit behind a proxy.
    let behind_proxy = http_real_ip
        || all_servers
            .iter()
            .any(|d| subtree_any(body_of(d), &is_real_ip));
    if behind_proxy && !http_real_ip {
        report.real_ip_checked = true;
        let providers: Vec<String> = all_servers
            .iter()
            .flat_map(|d| includes_providing(body_of(d), &is_real_ip))
            .collect();
        let suggestion = most_common(providers.iter());
        for s in servers.iter().filter(|s| !s.has_real_ip) {
            let fix = match &suggestion {
                Some(inc) => {
                    format!("add `include {inc};` inside this server block, like the other sites")
                }
                None => "add the same `set_real_ip_from` / `real_ip_header` directives the \
                         other sites use"
                    .to_string(),
            };
            let example = suggestion
                .as_ref()
                .map(|inc| format!(" (e.g. `include {inc};`)"))
                .unwrap_or_default();
            report.issues.push(Issue {
                kind: IssueKind::RealIpMissing,
                severity: ThreatSeverity::Medium,
                server_names: s.names.clone(),
                file: s.dir.source_file.clone(),
                line: s.dir.line,
                message: format!(
                    "Aegis sees every visitor of {} as the proxy/127.0.0.1 and cannot detect \
                     or block attackers there; add the same include as the other sites{example}.",
                    s.label()
                ),
                fix,
                subject: String::new(),
            });
        }
    } else if http_real_ip {
        report.real_ip_checked = true;
    }

    // -- Blocklist -------------------------------------------------------
    if settings.blocklist_enabled {
        report.blocklist_checked = true;
        if !has_blocklist_map {
            report.issues.push(Issue {
                kind: IssueKind::BlocklistNotEnforced,
                severity: ThreatSeverity::Medium,
                server_names: Vec::new(),
                file: http.source_file.clone(),
                line: http.line,
                message: "the Aegis blocklist map is not loaded: no `geo ... $aegis_blocked` \
                          is defined in http {}, so nginx does not refuse blocked IPs."
                    .to_string(),
                fix: format!(
                    "add `include {};` inside http {{}} (e.g. as conf.d/00-aegis-blocklist.conf)",
                    settings.blocklist_path.display()
                ),
                subject: "geo".to_string(),
            });
        }
        let suggestion = most_common(servers.iter().flat_map(|s| s.blocklist_includes.iter()));
        for s in servers.iter().filter(|s| !s.enforces_blocklist) {
            let fix = match &suggestion {
                Some(inc) => {
                    format!("add `include {inc};` inside this server block, like the other sites")
                }
                None => {
                    "add `if ($aegis_blocked) { return 444; }` inside this server block".to_string()
                }
            };
            report.issues.push(Issue {
                kind: IssueKind::BlocklistNotEnforced,
                severity: ThreatSeverity::Medium,
                server_names: s.names.clone(),
                file: s.dir.source_file.clone(),
                line: s.dir.line,
                message: format!(
                    "{} does not check $aegis_blocked, so IPs Aegis blocked can still reach it \
                     through the proxy.",
                    s.label()
                ),
                fix,
                subject: String::new(),
            });
        }
    }

    // -- Logs ------------------------------------------------------------
    if !settings.check_logs {
        return;
    }
    report.logs_checked = true;
    // (monitored path, format name) -> servers writing it, for the format test.
    let mut custom_formats: BTreeMap<(PathBuf, String), Vec<&Server>> = BTreeMap::new();
    for s in &servers {
        // Server-level access_log replaces every http-level one.
        let effective = if s.access_logs.is_empty() {
            &http_logs
        } else {
            &s.access_logs
        };
        if effective.is_empty() {
            // nginx would use logs/access.log under its compile-time prefix;
            // unknown here, so not flagged.
            continue;
        }
        if let Some(off) = effective
            .iter()
            .find(|d| d.args.first().is_some_and(|a| a == "off"))
        {
            report.issues.push(Issue {
                kind: IssueKind::LogNotMonitored,
                severity: ThreatSeverity::Low,
                server_names: s.names.clone(),
                file: off.source_file.clone(),
                line: off.line,
                message: format!(
                    "access logging is off for {}; Aegis cannot see attacks there.",
                    s.label()
                ),
                fix: "remove `access_log off;` or log to a file Aegis reads \
                      ([web] access_log_paths)"
                    .to_string(),
                subject: "off".to_string(),
            });
            continue;
        }
        let entries: Vec<(PathBuf, String, &Directive)> = effective
            .iter()
            .filter_map(|d| {
                let path = d.args.first()?;
                let fmt = d
                    .args
                    .get(1)
                    .filter(|a| !a.contains('='))
                    .cloned()
                    .unwrap_or_else(|| "combined".to_string());
                Some((resolve_log_path(path, prefix), fmt, *d))
            })
            .collect();
        let monitored: Vec<&(PathBuf, String, &Directive)> = entries
            .iter()
            .filter(|(p, _, _)| is_monitored(p, &settings.monitored_logs))
            .collect();
        if monitored.is_empty() {
            let Some((path, fmt, d)) = entries.first() else {
                continue;
            };
            let format_note = match log_formats.get(fmt.as_str()) {
                Some(text) if fmt != "combined" && !format_text_parseable(text) => format!(
                    ", and change log_format '{fmt}' to the combined field order ({})",
                    COMBINED_HINT
                ),
                _ => String::new(),
            };
            report.issues.push(Issue {
                kind: IssueKind::LogNotMonitored,
                severity: ThreatSeverity::Medium,
                server_names: s.names.clone(),
                file: d.source_file.clone(),
                line: d.line,
                message: format!(
                    "{} log to {}, which Aegis does not read: add it to [web] \
                     access_log_paths or log to the shared file.",
                    s.label(),
                    path.display()
                ),
                fix: format!(
                    "add \"{}\" to [web] access_log_paths in aegis.toml{format_note}, or log to \
                     a file Aegis already reads",
                    path.display()
                ),
                subject: path.display().to_string(),
            });
            continue;
        }
        for (path, fmt, _) in monitored {
            if fmt != "combined" {
                custom_formats
                    .entry((path.clone(), fmt.clone()))
                    .or_default()
                    .push(s);
            }
        }
    }

    for ((path, fmt), users) in custom_formats {
        let Some(fmt_text) = log_formats.get(fmt.as_str()) else {
            continue; // undefined format: nginx -t would already fail
        };
        let names: Vec<String> = users.iter().flat_map(|s| s.names.clone()).collect();
        let label = users
            .iter()
            .map(|s| s.label())
            .collect::<Vec<_>>()
            .join(", ");
        // The format definition decides: lines already in the file may
        // predate a fix and only age out at the next rotation. The real tail
        // is consulted only when the definition looks wrong, so an
        // imperfect sample rendering can't cause a false alarm.
        if format_text_parseable(fmt_text) {
            continue;
        }
        let evidence = match tail_parse_ratio(&path) {
            Some((ok, total)) if ok * 2 < total => {
                format!("{ok}/{total} recent lines of {} parsed", path.display())
            }
            Some(_) => continue,
            None => "a sample line rendered from the format does not parse".to_string(),
        };
        let first = users[0].dir;
        report.issues.push(Issue {
            kind: IssueKind::LogFormatUnparseable,
            severity: ThreatSeverity::Medium,
            server_names: names,
            file: first.source_file.clone(),
            line: first.line,
            message: format!(
                "Aegis cannot parse the log format '{fmt}' used by {label} ({evidence})."
            ),
            fix: format!("change log_format '{fmt}' to the combined field order ({COMBINED_HINT})"),
            subject: format!("{}|{fmt}", path.display()),
        });
    }
}

/// Field order the web module parses (the request field may be built from
/// `$request_method $uri $server_protocol` to keep query strings out).
const COMBINED_HINT: &str = "`[$host ]$remote_addr - $remote_user [$time_local] \"$request\" \
     $status $body_bytes_sent \"$http_referer\" \"$http_user_agent\"`";

/// Collect the facts of one server block, or `None` when it serves no
/// content (catch-all deny server, certbot redirect-only block).
fn analyze_server(dir: &Directive) -> Option<Server<'_>> {
    let body = dir.children.as_deref().unwrap_or(&[]);
    let flat = flatten(body);
    let names: Vec<String> = flat
        .iter()
        .filter(|d| d.is("server_name"))
        .flat_map(|d| d.args.iter().cloned())
        .filter(|n| !n.is_empty())
        .collect();
    // A server-level `return` runs before location matching, so any content
    // directive below it is unreachable (certbot: `return 301/404`; the
    // default-deny catch-all: `listen ... default_server; return 444`).
    let server_return = flat.iter().any(|d| d.is("return"));
    let serves_content =
        !server_return && subtree_any(body, &|d| CONTENT_DIRECTIVES.contains(&d.name.as_str()));
    if !serves_content {
        debug!(server = %names.join(","), file = %dir.source_file.display(), line = dir.line,
            "nginx_audit: server serves no content, skipped");
        return None;
    }
    Some(Server {
        dir,
        names,
        has_real_ip: subtree_any(body, &is_real_ip),
        enforces_blocklist: subtree_any(body, &is_blocklist_if),
        blocklist_includes: includes_providing(body, &is_blocklist_if),
        access_logs: flat.into_iter().filter(|d| d.is("access_log")).collect(),
    })
}

/// Whether a `server {}` directive serves content (the audit skips
/// catch-all deny servers and redirect-only blocks). Used by
/// `aegis setup nginx-blocklist` to pick the same sites the audit checks.
pub fn serves_content(server: &Directive) -> bool {
    analyze_server(server).is_some()
}

/// `server_name`s of a `server {}` directive (includes followed).
pub fn server_names(server: &Directive) -> Vec<String> {
    flatten(body_of(server))
        .iter()
        .filter(|d| d.is("server_name"))
        .flat_map(|d| d.args.iter().cloned())
        .filter(|n| !n.is_empty())
        .collect()
}

/// Whether `dirs` (blocks and includes followed) check `$aegis_blocked`.
pub fn enforces_blocklist(dirs: &[Directive]) -> bool {
    subtree_any(dirs, &is_blocklist_if)
}

/// `real_ip_header ...;` (the directive that makes nginx use the proxy's
/// visitor IP).
pub fn is_real_ip(d: &Directive) -> bool {
    d.is("real_ip_header")
}

/// `if ($aegis_blocked) { ... }` (any condition on the variable).
fn is_blocklist_if(d: &Directive) -> bool {
    d.is("if")
        && d.args
            .iter()
            .any(|a| a.contains("$aegis_blocked") || a.contains("${aegis_blocked}"))
}

/// Body of a block directive (empty for a simple one).
pub fn body_of(d: &Directive) -> &[Directive] {
    d.children.as_deref().unwrap_or(&[])
}

/// Whether any directive in `dirs` (recursing into blocks and includes)
/// matches `pred`.
fn subtree_any(dirs: &[Directive], pred: &dyn Fn(&Directive) -> bool) -> bool {
    dirs.iter().any(|d| {
        pred(d)
            || subtree_any(&d.included, pred)
            || d.children.as_deref().is_some_and(|c| subtree_any(c, pred))
    })
}

/// Args of the `include` directives directly in `body` whose expansion
/// contains a directive matching `pred`.
fn includes_providing(body: &[Directive], pred: &dyn Fn(&Directive) -> bool) -> Vec<String> {
    body.iter()
        .filter(|d| d.is("include") && subtree_any(&d.included, pred))
        .filter_map(|d| d.args.first().cloned())
        .collect()
}

/// Most frequent value (ties: lexically first, for stable output).
fn most_common<'a>(items: impl Iterator<Item = &'a String>) -> Option<String> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for i in items {
        *counts.entry(i.as_str()).or_default() += 1;
    }
    counts
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then(b.0.cmp(a.0)))
        .map(|(k, _)| k.to_string())
}

/// Absolute log path (relative ones are taken against the config dir).
fn resolve_log_path(raw: &str, prefix: &Path) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() || raw.contains(':') {
        p.to_path_buf()
    } else {
        prefix.join(p)
    }
}

/// Whether `path` is one of the logs the web module reads (exact path or
/// the same file through a symlink).
fn is_monitored(path: &Path, monitored: &[PathBuf]) -> bool {
    if monitored.iter().any(|m| m == path) {
        return true;
    }
    let Ok(canon) = std::fs::canonicalize(path) else {
        return false;
    };
    monitored
        .iter()
        .any(|m| std::fs::canonicalize(m).is_ok_and(|c| c == canon))
}

/// `(parsed, total)` over the last [`TAIL_LINES`] non-empty lines of a log,
/// reading at most [`TAIL_BYTES`]. `None` when unreadable or empty.
fn tail_parse_ratio(path: &Path) -> Option<(usize, usize)> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    let start = len.saturating_sub(TAIL_BYTES);
    f.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::with_capacity((len - start) as usize);
    f.take(TAIL_BYTES).read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<&str> = text.lines().collect();
    if start > 0 && !lines.is_empty() {
        lines.remove(0); // partial first line
    }
    let lines: Vec<&str> = lines
        .into_iter()
        .rev()
        .filter(|l| !l.trim().is_empty())
        .take(TAIL_LINES)
        .collect();
    if lines.is_empty() {
        return None;
    }
    let ok = lines
        .iter()
        .filter(|l| crate::modules::web::is_parseable_access_line(l))
        .count();
    Some((ok, lines.len()))
}

/// Render a sample line from a `log_format` string (variables replaced by
/// typical values) and test it with the web module's parser. Used when no
/// log data is readable.
pub fn format_text_parseable(fmt: &str) -> bool {
    let sample = |var: &str| -> &'static str {
        match var {
            "remote_addr" | "realip_remote_addr" | "binary_remote_addr" => "203.0.113.7",
            "remote_user" | "http_referer" => "-",
            "time_local" => "20/Dec/2026:10:00:00 +0000",
            "request" => "GET /index.html HTTP/1.1",
            "request_method" => "GET",
            "uri" | "request_uri" | "document_uri" => "/index.html",
            "server_protocol" => "HTTP/1.1",
            "status" => "200",
            "body_bytes_sent" | "bytes_sent" => "512",
            "http_user_agent" => "Mozilla/5.0",
            "host" | "server_name" | "http_host" => "example.com",
            _ => "x",
        }
    };
    let mut out = String::new();
    let chars: Vec<char> = fmt.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '$' {
            let braced = chars.get(i + 1) == Some(&'{');
            let start = if braced { i + 2 } else { i + 1 };
            let mut j = start;
            while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                j += 1;
            }
            if j > start {
                let name: String = chars[start..j].iter().collect();
                out.push_str(sample(&name));
                i = if braced && chars.get(j) == Some(&'}') {
                    j + 1
                } else {
                    j
                };
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    crate::modules::web::is_parseable_access_line(&out)
}

/// mtimes of the watched paths, for the cheap change check.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Snapshot(Vec<(PathBuf, Option<SystemTime>)>);

impl Snapshot {
    fn take(paths: &[PathBuf]) -> Self {
        Snapshot(
            paths
                .iter()
                .map(|p| {
                    (
                        p.clone(),
                        std::fs::metadata(p).and_then(|m| m.modified()).ok(),
                    )
                })
                .collect(),
        )
    }

    fn changed(&self) -> bool {
        self.0
            .iter()
            .any(|(p, t)| std::fs::metadata(p).and_then(|m| m.modified()).ok() != *t)
    }
}

/// The `nginx_audit` daemon module.
pub struct NginxAuditModule {
    cfg: NginxAuditConfig,
    settings: AuditSettings,
}

impl NginxAuditModule {
    /// The module, when `[nginx_audit] enabled` and the nginx config exists.
    pub fn from_config(config: &AegisConfig) -> Option<Self> {
        let cfg = &config.nginx_audit;
        if !cfg.enabled || !Path::new(&cfg.config_path).is_file() {
            return None;
        }
        Some(Self {
            cfg: cfg.clone(),
            settings: AuditSettings::from_config(config),
        })
    }

    async fn run_audit(&self) -> AuditReport {
        let path = PathBuf::from(&self.cfg.config_path);
        let settings = self.settings.clone();
        match tokio::task::spawn_blocking(move || audit(&path, &settings)).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "nginx audit task failed");
                AuditReport::default()
            }
        }
    }
}

/// Sleep for `d`; true when cancelled first.
async fn sleep_or_cancel(d: Duration, cancel: &tokio_util::sync::CancellationToken) -> bool {
    tokio::select! {
        _ = cancel.cancelled() => true,
        _ = tokio::time::sleep(d) => false,
    }
}

#[async_trait]
impl ScanModule for NginxAuditModule {
    fn name(&self) -> &str {
        "nginx_audit"
    }

    /// One-shot (`aegis scan`): a summary event when issues exist.
    async fn scan(&self) -> Result<Vec<ThreatEvent>> {
        let report = self.run_audit().await;
        let events: Vec<ThreatEvent> =
            policy::summary_event(&report, report.issues.len(), "scan", chrono::Utc::now())
                .into_iter()
                .collect();
        super::log_scan_complete("nginx_audit", events.len());
        Ok(events)
    }

    async fn watch(
        &self,
        tx: tokio::sync::mpsc::Sender<ThreatEvent>,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Result<()> {
        if sleep_or_cancel(STARTUP_DELAY, &cancel).await {
            return Ok(());
        }
        let interval = Duration::from_secs(self.cfg.interval_secs.max(60));
        let mut policy = EmitPolicy::new(self.cfg.remind_after_hours);
        loop {
            let report = self.run_audit().await;
            debug!(
                servers = report.servers_checked,
                issues = report.issues.len(),
                files = report.watched.len(),
                "nginx audit complete"
            );
            let snapshot = Snapshot::take(&report.watched);
            let now = chrono::Utc::now();
            if let Some(event) = policy.observe(&report, now) {
                if tx.send(event).await.is_err() {
                    return Ok(());
                }
            }
            // Pending issues are confirmed (or dropped) by an earlier audit.
            let until_confirm = policy
                .confirm_at()
                .and_then(|t| (t - now).to_std().ok())
                .map(|d| d + Duration::from_secs(1));
            let next_full =
                tokio::time::Instant::now() + until_confirm.map_or(interval, |d| d.min(interval));
            loop {
                let left = next_full.saturating_duration_since(tokio::time::Instant::now());
                if sleep_or_cancel(left.min(CHANGE_POLL), &cancel).await {
                    return Ok(());
                }
                if tokio::time::Instant::now() >= next_full {
                    break;
                }
                let snap = snapshot.clone();
                let changed = tokio::task::spawn_blocking(move || snap.changed())
                    .await
                    .unwrap_or(false);
                if changed {
                    info!("nginx config changed on disk, re-auditing");
                    break;
                }
            }
        }
    }

    fn supports_watch(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests;
