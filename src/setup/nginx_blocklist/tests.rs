//! `aegis setup nginx-blocklist` on temp-dir copies of the reference host
//! layout: Debian nginx tree (conf.d, sites-available + sites-enabled
//! symlinks, snippets), a Cloudflare-tunnel real-IP snippet shared by three
//! vhosts, a default-deny server, and one vhost without the snippet.

use super::*;
use crate::response::runner::{CmdOutput, CommandRunner, MockRunner};
use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;

const SHIPPED_TOML: &str = include_str!("../../../aegis.toml");

const SNIPPET: &str = "\
# Restore real visitor IP from Cloudflare, then allow only Cloudflare edge.
set_real_ip_from 127.0.0.1;   # cloudflared tunnel
set_real_ip_from ::1;
real_ip_header CF-Connecting-IP;
if ($cf_origin_ok = 0) { return 403; }
";

struct Fx {
    tmp: tempfile::TempDir,
}

impl Fx {
    /// The reference layout. `conf_d_glob`: whether nginx.conf includes
    /// conf.d/*.conf in http {}.
    fn new(conf_d_glob: bool) -> Self {
        let fx = Fx {
            tmp: tempfile::tempdir().unwrap(),
        };
        for d in [
            "nginx/conf.d",
            "nginx/sites-available",
            "nginx/sites-enabled",
            "nginx/snippets",
            "aegis",
            "www",
            "tmp",
            "data",
        ] {
            fs::create_dir_all(fx.root().join(d)).unwrap();
        }
        let conf_d = if conf_d_glob {
            "    include {ROOT}/nginx/conf.d/*.conf;\n".to_string()
        } else {
            // Without conf.d, the origin geo lives in nginx.conf itself.
            "    geo $realip_remote_addr $cf_origin_ok { default 0; 127.0.0.1 1; ::1 1; }\n"
                .to_string()
        };
        fx.write(
            "nginx/nginx.conf",
            &format!(
                "worker_processes 1;\n\
                 pid {{ROOT}}/nginx.pid;\n\
                 error_log {{ROOT}}/error.log;\n\
                 events {{\n    worker_connections 64;\n}}\n\
                 http {{\n\
                 \x20   access_log {{ROOT}}/access.log;\n\
                 \x20   client_body_temp_path {{ROOT}}/tmp/body;\n\
                 \x20   proxy_temp_path {{ROOT}}/tmp/proxy;\n\
                 \x20   fastcgi_temp_path {{ROOT}}/tmp/fastcgi;\n\
                 \x20   uwsgi_temp_path {{ROOT}}/tmp/uwsgi;\n\
                 \x20   scgi_temp_path {{ROOT}}/tmp/scgi;\n\
                 {conf_d}\
                 \x20   include {{ROOT}}/nginx/sites-enabled/*;\n\
                 }}\n"
            ),
        );
        if conf_d_glob {
            fx.write(
                "nginx/conf.d/cloudflare-origin.conf",
                "geo $realip_remote_addr $cf_origin_ok {\n    default 0;\n    127.0.0.1 1;\n    ::1 1;\n}\n",
            );
        }
        fx.write("nginx/snippets/cloudflare-origin-allow.conf", SNIPPET);
        fx.site(
            "00-default",
            "server {\n    listen 127.0.0.1:18080 default_server;\n    server_name _;\n    return 444;\n}\n",
        );
        for (i, name) in ["app.example.com", "blog.example.com", "shop.example.com"]
            .iter()
            .enumerate()
        {
            fx.site(
                &format!("{name}.conf"),
                &format!(
                    "server {{\n    listen 127.0.0.1:{};\n    server_name {name};\n    \
                     include snippets/cloudflare-origin-allow.conf;\n\n    location / {{\n        \
                     proxy_pass http://127.0.0.1:{};\n    }}\n}}\n",
                    18081 + i,
                    3001 + i
                ),
            );
        }
        fx.site(
            "legacy.example.org.conf",
            "server {\n    listen 127.0.0.1:18089;\n    server_name legacy.example.org;\n    root {ROOT}/www;\n}\n",
        );
        let toml = SHIPPED_TOML
            .replace(
                "data_dir = \"~/.aegis\"",
                &format!("data_dir = \"{}/data\"", fx.root().display()),
            )
            .replace(
                "path = \"/etc/aegis/nginx-blocklist.conf\"",
                &format!("path = \"{}\"", fx.map().display()),
            );
        assert!(toml.contains(&fx.map().display().to_string()));
        fs::write(fx.toml(), toml).unwrap();
        fx
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }
    fn toml(&self) -> PathBuf {
        self.root().join("aegis/aegis.toml")
    }
    fn map(&self) -> PathBuf {
        self.root().join("aegis/nginx-blocklist.conf")
    }
    fn nginx_conf(&self) -> PathBuf {
        self.root().join("nginx/nginx.conf")
    }
    fn snippet(&self) -> PathBuf {
        self.root()
            .join("nginx/snippets/cloudflare-origin-allow.conf")
    }
    fn include_file(&self) -> PathBuf {
        self.root().join("nginx").join(INCLUDE_FILE)
    }
    fn write(&self, rel: &str, content: &str) {
        let text = content.replace("{ROOT}", &self.root().display().to_string());
        fs::write(self.root().join(rel), text).unwrap();
    }
    fn site(&self, name: &str, content: &str) {
        self.write(&format!("nginx/sites-available/{name}"), content);
        std::os::unix::fs::symlink(
            self.root().join("nginx/sites-available").join(name),
            self.root().join("nginx/sites-enabled").join(name),
        )
        .unwrap();
    }
    fn opts(&self, dry_run: bool) -> NginxOpts {
        NginxOpts {
            config_path: self.toml(),
            nginx_conf: self.nginx_conf(),
            dry_run,
        }
    }
    /// Every regular file under the root (symlinks not followed) -> bytes.
    fn snapshot(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        fn walk(dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
            for e in fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                let m = fs::symlink_metadata(&p).unwrap();
                if m.is_dir() {
                    walk(&p, out);
                } else if m.is_file() {
                    out.insert(p.clone(), fs::read(&p).unwrap());
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(self.root(), &mut out);
        out
    }
}

fn env(runner: Arc<dyn CommandRunner>) -> Env {
    Env {
        runner,
        is_root: true,
        strict_paths: false,
        file_owner: None,
    }
}

fn run(fx: &Fx, runner: Arc<dyn CommandRunner>, dry_run: bool) -> (Result<()>, String) {
    let mut out = Vec::new();
    let r = setup_nginx_blocklist(&env(runner), &fx.opts(dry_run), &mut out);
    (r, String::from_utf8(out).unwrap())
}

#[test]
fn full_setup_edits_snippet_once_and_leaves_vhosts_alone() {
    let fx = Fx::new(true);
    let legacy = fx
        .root()
        .join("nginx/sites-available/legacy.example.org.conf");
    let legacy_before = fs::read(&legacy).unwrap();
    let toml_before = fs::read_to_string(fx.toml()).unwrap();
    let runner = MockRunner::all_ok();

    let (r, out) = run(&fx, runner.clone(), false);
    r.unwrap_or_else(|e| panic!("{e:#}\n{out}"));

    // Snippet: the guard right after the origin check, exactly once.
    let snip = fs::read_to_string(fx.snippet()).unwrap();
    assert_eq!(snip, format!("{SNIPPET}{GUARD_LINE}\n"));
    assert_eq!(snip.matches("$aegis_blocked").count(), 1);
    // The uncovered vhost is reported, never edited.
    assert_eq!(fs::read(&legacy).unwrap(), legacy_before);
    assert!(
        out.contains("need a manual edit: legacy.example.org"),
        "{out}"
    );
    assert!(out.contains(GUARD_DIRECTIVE), "{out}");
    assert!(out.contains("legacy.example.org.conf:1"), "{out}");
    // http {} include and the initial map.
    assert_eq!(
        fs::read_to_string(fx.include_file())
            .unwrap()
            .lines()
            .last()
            .unwrap(),
        format!("include {};", fx.map().display())
    );
    assert_eq!(
        fs::read_to_string(fx.map()).unwrap(),
        render_geo_map(&BTreeSet::new())
    );
    // aegis.toml: one value changed, every comment kept.
    let toml_after = fs::read_to_string(fx.toml()).unwrap();
    let diff = crate::setup::unified_diff(Some(&toml_before), &toml_after, "t");
    let changed: Vec<&str> = diff
        .lines()
        .filter(|l| {
            (l.starts_with('+') || l.starts_with('-'))
                && !l.starts_with("+++")
                && !l.starts_with("---")
        })
        .collect();
    assert_eq!(
        changed,
        vec!["-enabled = false", "+enabled = true"],
        "{diff}"
    );
    let comments = |s: &str| {
        s.lines()
            .filter(|l| l.trim_start().starts_with('#'))
            .count()
    };
    assert_eq!(comments(&toml_before), comments(&toml_after));
    let cfg: AegisConfigForTest = toml::from_str(&toml_after).unwrap();
    assert!(cfg.response.nginx_blocklist.enabled);
    // Backups of the edited files, with the original content.
    let bak: Vec<PathBuf> = fs::read_dir(fx.root().join("aegis"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.to_string_lossy().contains("aegis.toml.bak-"))
        .collect();
    assert_eq!(bak.len(), 1);
    assert_eq!(fs::read_to_string(&bak[0]).unwrap(), toml_before);
    // Commands: pre-flight test, test, reload, restart.
    let conf = fx.nginx_conf().display().to_string();
    assert_eq!(
        runner.cmdlines(),
        vec![
            format!("nginx -t -c {conf}"),
            format!("nginx -t -c {conf}"),
            "systemctl reload nginx".to_string(),
            "systemctl restart aegis".to_string(),
        ]
    );
    // Re-audit: the three proxied sites, not the legacy one.
    assert!(out.contains("blocklist enforced on 3 of 4 sites"), "{out}");
    assert!(out.contains("not enforced: legacy.example.org"), "{out}");

    // Second run: nothing to change, nothing run, snippet still has one line.
    let before = fx.snapshot();
    let runner2 = MockRunner::all_ok();
    let (r, out2) = run(&fx, runner2.clone(), false);
    r.unwrap();
    assert!(out2.contains("Nothing to change"), "{out2}");
    assert!(
        out2.contains("already refuse blocked IPs: app.example.com"),
        "{out2}"
    );
    assert!(runner2.cmdlines().is_empty());
    assert_eq!(fx.snapshot(), before);
}

/// Deserialize target for assertions (the real schema).
type AegisConfigForTest = crate::config::schema::AegisConfig;

#[test]
fn nginx_t_failure_restores_every_file_byte_for_byte() {
    let fx = Fx::new(true);
    let before = fx.snapshot();
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let runner = MockRunner::new(move |prog, _, _| {
        if prog == "nginx" {
            // Pre-flight passes, the check after the edit fails.
            if calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                return Ok(CmdOutput::ok(""));
            }
            return Ok(CmdOutput::fail(
                "nginx: [emerg] unknown \"aegis_blocked\" variable\nnginx: configuration file test failed",
            ));
        }
        Ok(CmdOutput::ok(""))
    });
    let (r, out) = run(&fx, runner.clone(), false);
    assert!(r.is_err(), "{out}");
    assert!(out.contains("unknown \"aegis_blocked\" variable"), "{out}");
    assert!(out.contains("rolled back"), "{out}");
    assert_eq!(
        fx.snapshot(),
        before,
        "every file restored, nothing left over"
    );
    assert!(
        !runner.cmdlines().iter().any(|c| c.starts_with("systemctl")),
        "{:?}",
        runner.cmdlines()
    );
}

#[test]
fn dry_run_writes_nothing_and_shows_the_diff() {
    let fx = Fx::new(true);
    let before = fx.snapshot();
    let runner = MockRunner::all_ok();
    // Dry run needs no root.
    let e = Env {
        runner: runner.clone(),
        is_root: false,
        strict_paths: false,
        file_owner: None,
    };
    let mut out = Vec::new();
    setup_nginx_blocklist(&e, &fx.opts(true), &mut out).unwrap();
    let out = String::from_utf8(out).unwrap();
    assert_eq!(fx.snapshot(), before);
    assert!(!fx.include_file().exists());
    assert!(runner.cmdlines().is_empty());
    assert!(out.contains(&format!("+{GUARD_LINE}")), "{out}");
    assert!(
        out.contains(" if ($cf_origin_ok = 0) { return 403; }"),
        "{out}"
    );
    assert!(
        out.contains(&format!("+++ {} (new file)", fx.include_file().display())),
        "{out}"
    );
    assert!(out.contains("+enabled = true"), "{out}");
    assert!(out.contains("Dry run: nothing written."), "{out}");

    // Without --dry-run a non-root user is refused before anything happens.
    let mut out = Vec::new();
    assert!(setup_nginx_blocklist(&e, &fx.opts(false), &mut out).is_err());
    assert_eq!(fx.snapshot(), before);
}

#[test]
fn without_conf_d_glob_prints_the_include_and_stops_before_enforcement() {
    let fx = Fx::new(false);
    let snippet_before = fs::read(fx.snippet()).unwrap();
    let runner = MockRunner::all_ok();
    let (r, out) = run(&fx, runner.clone(), false);
    assert!(
        r.is_err(),
        "manual step pending is an error for scripts: {out}"
    );
    assert!(out.contains("MANUAL STEP"), "{out}");
    assert!(
        out.contains(&format!("include {};", fx.map().display())),
        "{out}"
    );
    // Writer enabled and the map present, but no nginx file touched.
    assert!(fs::read_to_string(fx.toml())
        .unwrap()
        .contains("[response.nginx_blocklist]\nenabled = true"));
    assert!(fx.map().exists());
    assert!(!fx.include_file().exists());
    assert_eq!(fs::read(fx.snippet()).unwrap(), snippet_before);
    assert_eq!(
        runner.cmdlines(),
        vec!["systemctl restart aegis".to_string()]
    );
}

#[test]
fn snippet_included_in_http_is_never_edited() {
    let fx = Fx::new(true);
    // Move the real-IP snippet to http {} (valid for realip, not for `if`)
    // and drop it from the vhosts.
    let conf = fs::read_to_string(fx.nginx_conf()).unwrap().replace(
        "    include {ROOT}/nginx/sites-enabled/*;"
            .replace("{ROOT}", &fx.root().display().to_string())
            .as_str(),
        &format!(
            "    set_real_ip_from 127.0.0.1;\n    real_ip_header CF-Connecting-IP;\n    include {}/nginx/sites-enabled/*;",
            fx.root().display()
        ),
    );
    fs::write(fx.nginx_conf(), conf).unwrap();
    for name in ["app.example.com", "blog.example.com", "shop.example.com"] {
        let p = fx.root().join(format!("nginx/sites-available/{name}.conf"));
        let t = fs::read_to_string(&p)
            .unwrap()
            .replace("include snippets/cloudflare-origin-allow.conf;", "");
        fs::write(p, t).unwrap();
    }
    let snippet_before = fs::read(fx.snippet()).unwrap();
    let (r, out) = run(&fx, MockRunner::all_ok(), true);
    r.unwrap();
    assert_eq!(fs::read(fx.snippet()).unwrap(), snippet_before);
    assert!(
        out.contains("need a manual edit: app.example.com, blog.example.com, legacy.example.org, shop.example.com"),
        "{out}"
    );
    assert!(!out.contains(&format!("+{GUARD_LINE}")), "{out}");
}

#[test]
fn snippet_also_included_at_http_level_is_skipped() {
    let fx = Fx::new(true);
    fx.write(
        "nginx/conf.d/zz-shared.conf",
        "include {ROOT}/nginx/snippets/cloudflare-origin-allow.conf;\n",
    );
    let p = plan(&fx.opts(true), false).unwrap();
    assert!(p.snippet.is_none(), "{:?}", p.snippet);
    assert_eq!(p.uncovered.len(), 4);
    assert!(!p.changes.iter().any(|c| c.path == fx.snippet()));
}

fn parse_file(text: &str) -> (tempfile::TempDir, Vec<Directive>) {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("snippet.conf");
    fs::write(&p, text).unwrap();
    let parsed = parser::parse_config(&p);
    (dir, parsed.root)
}

#[test]
fn guard_goes_after_a_multiline_if_with_its_indent() {
    let text = concat!(
        "  real_ip_header CF-Connecting-IP;\n",
        "  if ($cf_origin_ok = 0) {\n",
        "      return 403;\n",
        "  }\n",
        "  add_header X-Frame-Options DENY;\n",
    );
    let (_d, dirs) = parse_file(text);
    let top: Vec<&Directive> = dirs.iter().collect();
    let new = insert_guard(text, &top);
    assert_eq!(
        new,
        format!(
            "  real_ip_header CF-Connecting-IP;\n  if ($cf_origin_ok = 0) {{\n      return 403;\n  }}\n  {GUARD_LINE}\n  add_header X-Frame-Options DENY;\n"
        )
    );
    // Idempotent.
    let (_d2, dirs2) = parse_file(&new);
    let top2: Vec<&Directive> = dirs2.iter().collect();
    assert_eq!(insert_guard(&new, &top2), new);
}

#[test]
fn guard_after_real_ip_header_without_trailing_newline() {
    let text = "set_real_ip_from 127.0.0.1;\nreal_ip_header X-Forwarded-For;";
    let (_d, dirs) = parse_file(text);
    let top: Vec<&Directive> = dirs.iter().collect();
    assert_eq!(
        insert_guard(text, &top),
        format!("set_real_ip_from 127.0.0.1;\nreal_ip_header X-Forwarded-For;\n{GUARD_LINE}\n")
    );
}

#[test]
fn already_enforcing_site_is_not_counted_as_uncovered() {
    let fx = Fx::new(true);
    let p = fx
        .root()
        .join("nginx/sites-available/legacy.example.org.conf");
    let t = fs::read_to_string(&p).unwrap().replace(
        "    root",
        "    if ($aegis_blocked) { return 444; }\n    root",
    );
    fs::write(&p, t).unwrap();
    let plan = plan(&fx.opts(true), false).unwrap();
    assert!(plan.uncovered.is_empty(), "{:?}", plan.uncovered);
    assert_eq!(
        plan.already_enforced,
        vec!["legacy.example.org".to_string()]
    );
    assert_eq!(plan.via_snippet.len(), 3);
    assert_eq!(plan.sites_total, 4);
}

#[test]
fn strict_paths_refuse_a_map_outside_the_allowlist() {
    let fx = Fx::new(true);
    let err = plan(&fx.opts(true), true).unwrap_err();
    assert!(format!("{err:#}").contains("is not allowed"), "{err:#}");
}

/// Runs the real nginx binary against the fixture after setup has edited
/// it: proves the produced config is valid nginx, and (negative control)
/// that the same guard in http {} is rejected. Needs /usr/sbin/nginx:
/// `cargo test real_nginx -- --ignored`.
#[test]
#[ignore]
fn real_nginx_accepts_the_produced_config() {
    use crate::response::runner::SystemRunner;
    let nginx = Path::new("/usr/sbin/nginx");
    assert!(nginx.exists(), "needs /usr/sbin/nginx");
    let fx = Fx::new(true);
    let prefix = format!("{}/nginx/", fx.root().display());
    let elog = format!("{}/error.log", fx.root().display());
    let real_test = {
        let prefix = prefix.clone();
        let elog = elog.clone();
        let conf = fx.nginx_conf().display().to_string();
        move || {
            SystemRunner
                .run(
                    "/usr/sbin/nginx",
                    &["-t", "-q", "-p", &prefix, "-e", &elog, "-c", &conf],
                    None,
                )
                .unwrap()
        }
    };
    let before = real_test();
    assert!(
        before.success,
        "fixture must be valid before setup: {}",
        before.stderr
    );

    // The setup flow itself, with `nginx -t` forwarded to the real binary.
    let rt = real_test.clone();
    let runner = MockRunner::new(move |prog, _, _| {
        if prog == "nginx" {
            Ok(rt())
        } else {
            Ok(CmdOutput::ok(""))
        }
    });
    let (r, out) = run(&fx, runner, false);
    r.unwrap_or_else(|e| panic!("{e:#}\n{out}"));
    assert!(out.contains("nginx -t: OK"), "{out}");
    let after = real_test();
    assert!(after.success, "{}", after.stderr);

    // With a non-empty map too (what the daemon writes).
    let ips: BTreeSet<std::net::IpAddr> = ["203.0.113.7", "2001:db8::1"]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
    fs::write(fx.map(), render_geo_map(&ips)).unwrap();
    let full = real_test();
    assert!(full.success, "{}", full.stderr);

    // Negative control: the guard is invalid in http {}.
    let conf = fs::read_to_string(fx.nginx_conf()).unwrap();
    fs::write(
        fx.nginx_conf(),
        conf.replacen("http {\n", &format!("http {{\n    {GUARD_LINE}\n"), 1),
    )
    .unwrap();
    let bad = real_test();
    assert!(!bad.success);
    assert!(
        bad.stderr.contains("\"if\" directive is not allowed here"),
        "{}",
        bad.stderr
    );
}
