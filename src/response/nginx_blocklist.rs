//! Application-layer enforcement for sites behind a reverse proxy / CDN.
//!
//! When a site is proxied (e.g. Cloudflare with `real_ip_header
//! CF-Connecting-IP`), nginx logs the real visitor IP but the TCP packets
//! arrive from the CDN edge. A kernel block of the attacker's IP is then a
//! no-op for that site. This module mirrors the active block list into an
//! nginx `geo` map that the operator includes once:
//!
//! ```nginx
//! # http { ... }
//! include /etc/aegis/nginx-blocklist.conf;
//! # server { ... }   (or a shared snippet)
//! if ($aegis_blocked) { return 444; }
//! ```
//!
//! `geo` keys on `$remote_addr`, which the realip module has already
//! replaced with the visitor IP, so proxied attackers are refused at the
//! application layer while direct attackers are already dropped by the
//! kernel. The file is written atomically and nginx is reloaded only when
//! the content changed, at most once per `min_reload_interval_secs`.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tracing::{debug, info, warn};

use crate::config::schema::NginxBlocklistConfig;
use crate::response::runner::CommandRunner;

/// The only reload commands Aegis will run (exact argv). The daemon runs as
/// root, so an arbitrary configured command would be a privilege-escalation
/// path for anyone who can edit the config; a fixed allowlist removes that.
pub const ALLOWED_RELOAD_COMMANDS: &[&[&str]] = &[
    &["systemctl", "reload", "nginx"],
    &["/usr/bin/systemctl", "reload", "nginx"],
    &["/bin/systemctl", "reload", "nginx"],
    &["nginx", "-s", "reload"],
    &["/usr/sbin/nginx", "-s", "reload"],
];

/// Directories the generated map may be written to.
pub const ALLOWED_PATH_DIRS: &[&str] = &["/etc/aegis/", "/etc/nginx/"];

/// True if `cmd` is exactly one of `ALLOWED_RELOAD_COMMANDS`.
pub fn reload_command_allowed(cmd: &[String]) -> bool {
    ALLOWED_RELOAD_COMMANDS
        .iter()
        .any(|a| a.len() == cmd.len() && a.iter().zip(cmd).all(|(x, y)| *x == y))
}

/// True if `path` is an absolute `.conf` file directly or below one of
/// `ALLOWED_PATH_DIRS`, with no `..` / `.` components.
pub fn blocklist_path_allowed(path: &str) -> bool {
    let p = Path::new(path);
    p.is_absolute()
        && path.ends_with(".conf")
        && !path.split('/').any(|c| c == ".." || c == ".")
        && ALLOWED_PATH_DIRS
            .iter()
            .any(|d| path.starts_with(d) && path.len() > d.len())
}

/// Render the nginx `geo` map for the given IPs (sorted, deduplicated).
pub fn render_geo_map(ips: &BTreeSet<IpAddr>) -> String {
    let mut s = String::new();
    s.push_str("# Managed by Aegis - do not edit; regenerated automatically.\n");
    s.push_str("# Include in the nginx http{} block, then in server{} blocks:\n");
    s.push_str("#   if ($aegis_blocked) { return 444; }\n");
    s.push_str("geo $aegis_blocked {\n    default 0;\n");
    for ip in ips {
        s.push_str(&format!("    {} 1;\n", ip));
    }
    s.push_str("}\n");
    s
}

/// Write `content` to `path` atomically (temp file in the same directory,
/// then rename). Mode 0644: the list is not secret and nginx workers may
/// need to read it.
fn atomic_write(path: &Path, content: &str) -> Result<()> {
    use std::io::Write;
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let tmp = dir.join(format!(
        ".{}.tmp.{}",
        path.file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "nginx-blocklist.conf".into()),
        std::process::id()
    ));
    let _ = std::fs::remove_file(&tmp);
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o644);
        }
        let mut f = opts
            .open(&tmp)
            .with_context(|| format!("create {}", tmp.display()))?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("rename into {}", path.display()));
    }
    Ok(())
}

/// Keeps the nginx blocklist file in sync with the active block list.
pub struct NginxBlocklist {
    path: PathBuf,
    reload_command: Vec<String>,
    min_reload_interval: Duration,
    runner: Arc<dyn CommandRunner>,
    last_content: Option<String>,
    last_reload: Option<Instant>,
    pending_reload: bool,
}

impl NginxBlocklist {
    /// Returns `None` (feature stays off) if the configured path or reload
    /// command is not on the allowlists; validation reports the same.
    pub fn new(cfg: &NginxBlocklistConfig, runner: Arc<dyn CommandRunner>) -> Option<Self> {
        if !blocklist_path_allowed(&cfg.path) {
            warn!(path = %cfg.path, "nginx blocklist path not allowed; feature disabled");
            return None;
        }
        if !reload_command_allowed(&cfg.reload_command) {
            warn!(cmd = ?cfg.reload_command, "nginx reload command not allowed; feature disabled");
            return None;
        }
        Some(Self {
            path: PathBuf::from(&cfg.path),
            reload_command: cfg.reload_command.clone(),
            min_reload_interval: Duration::from_secs(cfg.min_reload_interval_secs.max(1)),
            runner,
            last_content: std::fs::read_to_string(&cfg.path).ok(),
            last_reload: None,
            pending_reload: false,
        })
    }

    /// Test-only constructor that skips the path allowlist (temp dirs).
    #[cfg(test)]
    fn new_unchecked_path(cfg: &NginxBlocklistConfig, runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            path: PathBuf::from(&cfg.path),
            reload_command: cfg.reload_command.clone(),
            min_reload_interval: Duration::from_secs(cfg.min_reload_interval_secs.max(1)),
            runner,
            last_content: std::fs::read_to_string(&cfg.path).ok(),
            last_reload: None,
            pending_reload: false,
        }
    }

    /// Sync the file with `ips`. Returns `true` if the file was rewritten.
    /// Reloads nginx when the content changed (rate limited; a change that
    /// lands inside the interval is reloaded on a later call).
    pub fn sync(&mut self, ips: &BTreeSet<IpAddr>, now: Instant) -> Result<bool> {
        let content = render_geo_map(ips);
        let changed = self.last_content.as_deref() != Some(content.as_str());
        if changed {
            atomic_write(&self.path, &content)?;
            debug!(path = %self.path.display(), entries = ips.len(), "nginx blocklist rewritten");
            self.last_content = Some(content);
            self.pending_reload = true;
        }
        if self.pending_reload {
            let due = self
                .last_reload
                .is_none_or(|t| now.duration_since(t) >= self.min_reload_interval);
            if due {
                self.reload(now);
            }
        }
        Ok(changed)
    }

    fn reload(&mut self, now: Instant) {
        self.last_reload = Some(now);
        let Some((prog, args)) = self.reload_command.split_first() else {
            self.pending_reload = false;
            return;
        };
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        match self.runner.run(prog, &args, None) {
            Ok(out) if out.success => {
                info!("nginx reloaded with updated Aegis blocklist");
                self.pending_reload = false;
            }
            Ok(out) => {
                warn!(stderr = %out.stderr.trim(), "nginx reload failed; will retry");
            }
            Err(e) => {
                warn!(error = %e, "nginx reload command could not be run; will retry");
            }
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::response::runner::CmdOutput;
    use std::sync::Mutex;

    #[derive(Default)]
    struct RecordingRunner {
        calls: Mutex<Vec<String>>,
        fail: bool,
    }

    impl CommandRunner for RecordingRunner {
        fn run(
            &self,
            program: &str,
            args: &[&str],
            _stdin: Option<&str>,
        ) -> std::io::Result<CmdOutput> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("{} {}", program, args.join(" ")));
            Ok(CmdOutput {
                success: !self.fail,
                stdout: String::new(),
                stderr: if self.fail {
                    "boom".into()
                } else {
                    String::new()
                },
            })
        }
    }

    fn cfg(path: &Path) -> NginxBlocklistConfig {
        NginxBlocklistConfig {
            enabled: true,
            path: path.to_string_lossy().to_string(),
            reload_command: vec!["nginx".into(), "-s".into(), "reload".into()],
            min_reload_interval_secs: 30,
        }
    }

    fn ips(list: &[&str]) -> BTreeSet<IpAddr> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    #[test]
    fn reload_command_allowlist_is_exact() {
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(reload_command_allowed(&v(&[
            "systemctl",
            "reload",
            "nginx"
        ])));
        assert!(reload_command_allowed(&v(&[
            "/usr/sbin/nginx",
            "-s",
            "reload"
        ])));
        assert!(!reload_command_allowed(&v(&["sh", "-c", "id"])));
        assert!(!reload_command_allowed(&v(&[
            "systemctl",
            "reload",
            "nginx",
            "; id"
        ])));
        assert!(!reload_command_allowed(&v(&["systemctl", "stop", "nginx"])));
        assert!(!reload_command_allowed(&v(&["/tmp/nginx", "-s", "reload"])));
        assert!(!reload_command_allowed(&[]));
    }

    #[test]
    fn path_allowlist() {
        assert!(blocklist_path_allowed("/etc/aegis/nginx-blocklist.conf"));
        assert!(blocklist_path_allowed("/etc/nginx/conf.d/aegis.conf"));
        assert!(!blocklist_path_allowed("/etc/aegis/../shadow.conf"));
        assert!(!blocklist_path_allowed("/etc/cron.d/x.conf"));
        assert!(!blocklist_path_allowed("/etc/aegis/x.sh"));
        assert!(!blocklist_path_allowed("etc/aegis/x.conf"));
        assert!(!blocklist_path_allowed("/etc/aegisx/x.conf"));
    }

    #[test]
    fn constructor_refuses_disallowed_settings() {
        let runner: Arc<dyn CommandRunner> = Arc::new(RecordingRunner::default());
        let mut c = cfg(Path::new("/etc/aegis/nginx-blocklist.conf"));
        assert!(NginxBlocklist::new(&c, runner.clone()).is_some());
        c.reload_command = vec!["sh".into(), "-c".into(), "id".into()];
        assert!(NginxBlocklist::new(&c, runner.clone()).is_none());
        let c2 = cfg(Path::new("/tmp/evil.conf"));
        assert!(NginxBlocklist::new(&c2, runner).is_none());
    }

    #[test]
    fn render_is_sorted_and_valid_shape() {
        let out = render_geo_map(&ips(&["203.0.113.9", "198.51.100.1", "2001:db8::1"]));
        assert!(out.contains("geo $aegis_blocked {\n    default 0;\n"));
        let a = out.find("198.51.100.1 1;").unwrap();
        let b = out.find("203.0.113.9 1;").unwrap();
        assert!(a < b);
        assert!(out.contains("    2001:db8::1 1;\n"));
        assert!(out.trim_end().ends_with('}'));
    }

    #[test]
    fn empty_list_still_defines_variable() {
        let out = render_geo_map(&BTreeSet::new());
        assert!(out.contains("default 0;"));
        assert!(!out.contains(" 1;"));
    }

    #[test]
    fn writes_and_reloads_only_on_change_with_rate_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nginx-blocklist.conf");
        let runner = Arc::new(RecordingRunner::default());
        let mut nb = NginxBlocklist::new_unchecked_path(&cfg(&path), runner.clone());
        let t0 = Instant::now();

        assert!(nb.sync(&ips(&["203.0.113.1"]), t0).unwrap());
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .contains("203.0.113.1 1;"));
        assert_eq!(runner.calls.lock().unwrap().len(), 1);
        assert_eq!(runner.calls.lock().unwrap()[0], "nginx -s reload");

        // Same content: no rewrite, no reload.
        assert!(!nb
            .sync(&ips(&["203.0.113.1"]), t0 + Duration::from_secs(1))
            .unwrap());
        assert_eq!(runner.calls.lock().unwrap().len(), 1);

        // Changed inside the interval: rewritten, reload deferred.
        assert!(nb
            .sync(
                &ips(&["203.0.113.1", "203.0.113.2"]),
                t0 + Duration::from_secs(5)
            )
            .unwrap());
        assert_eq!(runner.calls.lock().unwrap().len(), 1);

        // After the interval the pending reload happens without a new change.
        assert!(!nb
            .sync(
                &ips(&["203.0.113.1", "203.0.113.2"]),
                t0 + Duration::from_secs(40)
            )
            .unwrap());
        assert_eq!(runner.calls.lock().unwrap().len(), 2);
    }

    #[test]
    fn failed_reload_is_retried() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bl.conf");
        let runner = Arc::new(RecordingRunner {
            fail: true,
            ..Default::default()
        });
        let mut nb = NginxBlocklist::new_unchecked_path(&cfg(&path), runner.clone());
        let t0 = Instant::now();
        nb.sync(&ips(&["203.0.113.1"]), t0).unwrap();
        nb.sync(&ips(&["203.0.113.1"]), t0 + Duration::from_secs(31))
            .unwrap();
        assert_eq!(runner.calls.lock().unwrap().len(), 2);
    }

    #[test]
    fn existing_identical_file_does_not_trigger_reload_on_start() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bl.conf");
        std::fs::write(&path, render_geo_map(&ips(&["203.0.113.1"]))).unwrap();
        let runner = Arc::new(RecordingRunner::default());
        let mut nb = NginxBlocklist::new_unchecked_path(&cfg(&path), runner.clone());
        assert!(!nb.sync(&ips(&["203.0.113.1"]), Instant::now()).unwrap());
        assert!(runner.calls.lock().unwrap().is_empty());
    }
}
