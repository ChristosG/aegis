//! Authentication monitoring (v4 WP-B).
//!
//! Sources:
//! * journald (`journalctl -f -o json`, real time) when `auth.journald` is
//!   `auto` and journalctl exists, or `on`. Ubuntu 24.04's sshd logs only
//!   there.
//! * `auth.log` / `secure` files via [`LogCursors`], polled every
//!   [`FILE_POLL_SECS`] seconds inside watch mode and on every `scan()`.
//!
//! Both feed one [`AuthAnalyzer`] (per-IP sliding windows that persist
//! across scans, cross-source dedup). Successful logins from public IPs are
//! recorded in the [`TrustedIps`] store.

pub mod analyzer;
pub mod classify;
pub mod journald;

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use async_trait::async_trait;
use chrono::Utc;

use crate::config::schema::AuthConfig;
use crate::core::threat::ThreatEvent;
use crate::modules::ScanModule;
use crate::util::log_cursor::LogCursors;
use crate::util::trusted_ips::TrustedIps;

pub use analyzer::{AnalyzerConfig, AuthAnalyzer, LogRecord, Source};
pub use classify::{classify_sshd_line, SshEvent};

/// File-source poll interval inside watch mode.
pub const FILE_POLL_SECS: u64 = 5;

/// Resolved `auth.journald` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournaldMode {
    Auto,
    On,
    Off,
}

impl JournaldMode {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "on" | "true" | "yes" | "always" => Self::On,
            "off" | "false" | "no" | "never" => Self::Off,
            "auto" | "" => Self::Auto,
            other => {
                tracing::warn!(value = other, "Unknown auth.journald value, using \"auto\"");
                Self::Auto
            }
        }
    }
}

/// Authentication monitoring module.
pub struct AuthModule {
    config: AuthConfig,
    data_dir: PathBuf,
    analyzer: Mutex<AuthAnalyzer>,
    /// journalctl binary to run, when the journald source is enabled.
    journalctl: Option<PathBuf>,
    /// True while a journalctl child is running.
    journald_live: Arc<AtomicBool>,
}

impl AuthModule {
    pub fn new(config: AuthConfig, data_dir: PathBuf) -> Self {
        let journalctl = match JournaldMode::parse(&config.journald) {
            JournaldMode::Off => None,
            JournaldMode::Auto => journald::find_journalctl(),
            JournaldMode::On => {
                Some(journald::find_journalctl().unwrap_or_else(|| PathBuf::from("journalctl")))
            }
        };
        let slow_window =
            crate::core::scheduler::Scheduler::parse_duration(&config.slow_brute_force_window)
                .unwrap_or_else(|e| {
                    tracing::warn!(error = %e, "Invalid auth.slow_brute_force_window, using 24h");
                    std::time::Duration::from_secs(86_400)
                });
        let mut analyzer = AuthAnalyzer::new(AnalyzerConfig {
            threshold: config.brute_force_threshold as usize,
            window: chrono::Duration::seconds(config.brute_force_window.min(86_400 * 7) as i64),
            slow_threshold: config.slow_brute_force_threshold as usize,
            slow_window: chrono::Duration::seconds(slow_window.as_secs().min(86_400 * 30) as i64),
            alert_root_login: config.alert_root_login,
            alert_new_ip: config.alert_new_ip,
        });
        analyzer.set_dedup(journalctl.is_some());
        Self {
            config,
            data_dir,
            analyzer: Mutex::new(analyzer),
            journalctl,
            journald_live: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Whether the journald source is enabled for this module.
    pub fn journald_enabled(&self) -> bool {
        self.journalctl.is_some()
    }

    fn with_analyzer<T>(&self, f: impl FnOnce(&mut AuthAnalyzer) -> T) -> T {
        let mut guard = self
            .analyzer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&mut guard)
    }

    /// Feed records into the analyzer, then persist trust for any accepted
    /// logins.
    fn ingest(&self, records: &[LogRecord]) -> Vec<ThreatEvent> {
        let (events, candidates) = self.with_analyzer(|a| {
            let ev: Vec<ThreatEvent> = records.iter().flat_map(|r| a.ingest(r)).collect();
            (ev, a.take_trust_candidates())
        });
        if !candidates.is_empty() {
            self.record_trust(&candidates);
        }
        events
    }

    fn record_trust(&self, candidates: &[(IpAddr, String)]) {
        let days = self.config.trust_successful_logins_days;
        if days == 0 {
            return;
        }
        let eligible: Vec<_> = candidates
            .iter()
            .filter(|(ip, _)| crate::util::trusted_ips::is_trust_eligible(ip))
            .collect();
        if eligible.is_empty() {
            return;
        }
        let path = TrustedIps::path_in(&self.data_dir);
        let mut store = TrustedIps::load(&path);
        let now = Utc::now();
        store.prune(now);
        for (ip, user) in eligible {
            if store.mark(*ip, user, now, days) {
                tracing::info!(ip = %ip, user = %user, days, "Successful SSH login: IP trusted");
            }
        }
        if let Err(e) = store.save(&path) {
            tracing::warn!(error = %e, "Failed to persist trusted_ips.json");
        }
    }

    /// Read new lines from the file sources and turn sshd lines into records.
    fn read_file_records(&self) -> Vec<LogRecord> {
        let cursor_path = LogCursors::path_for_module("auth", &self.data_dir);
        let mut cursors = LogCursors::load(&cursor_path);
        let journald_live = self.journald_live.load(Ordering::SeqCst);
        let mut records = Vec::new();

        for log_path_str in &self.config.log_paths {
            let log_path = Path::new(log_path_str);
            if !log_path.exists() {
                tracing::debug!(path = %log_path_str, "Auth log file not found, skipping");
                continue;
            }
            let lines = match cursors.read_lines(log_path, 10_000) {
                Ok(lines) => lines,
                Err(e) => {
                    tracing::warn!(path = %log_path_str, error = %e, "Failed to read auth log");
                    continue;
                }
            };
            for line in &lines {
                let parsed = classify::parse_syslog_line(line);
                if parsed.program.is_some_and(|p| !p.starts_with("sshd")) {
                    continue;
                }
                let ts = parsed.ts.unwrap_or_else(Utc::now);
                // `message repeated N times` is expanded only for lines with
                // an sshd program tag, and as a count on one record (never
                // N cloned records).
                let is_sshd = parsed.program.is_some_and(|p| p.starts_with("sshd"));
                let (message, repeat) = match classify::expand_repeated(parsed.message) {
                    Some(_) if !is_sshd => continue,
                    // journald has the individual lines; the compressed
                    // summary would defeat dedup.
                    Some(_) if journald_live => continue,
                    Some((inner, n)) => (inner, n),
                    None => (parsed.message, 1),
                };
                let mut rec = LogRecord::new(ts, parsed.pid, message.to_string(), Source::File);
                rec.repeat = repeat;
                records.push(rec);
            }
        }

        if let Err(e) = cursors.save(&cursor_path) {
            tracing::warn!(error = %e, "Failed to save auth log cursor");
        }
        records
    }

    fn scan_files(&self) -> Vec<ThreatEvent> {
        let records = self.read_file_records();
        self.ingest(&records)
    }
}

/// Returns true if the IP address is in a private/reserved range.
#[cfg(test)]
fn is_private_ip(ip: &IpAddr) -> bool {
    crate::util::ip::is_private(ip)
}

#[async_trait]
impl ScanModule for AuthModule {
    fn name(&self) -> &str {
        "auth"
    }

    async fn scan(&self) -> Result<Vec<ThreatEvent>> {
        tracing::debug!(
            "Running auth scan (brute_force_threshold={}, window={}s)",
            self.config.brute_force_threshold,
            self.config.brute_force_window
        );
        let threats = self.scan_files();
        self.with_analyzer(|a| a.prune(Utc::now()));
        super::log_scan_complete("auth", threats.len());
        Ok(threats)
    }

    async fn watch(
        &self,
        tx: tokio::sync::mpsc::Sender<ThreatEvent>,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Result<()> {
        if cancel.is_cancelled() {
            return Ok(());
        }
        let (rec_tx, mut rec_rx) = tokio::sync::mpsc::channel::<LogRecord>(4096);
        let child_cancel = cancel.child_token();
        let journal_task = self.journalctl.clone().map(|program| {
            tracing::info!(program = %program.display(), "auth: journald source enabled");
            tokio::spawn(journald::run_supervisor(
                journald::JournalctlSpawner { program },
                journald::SupervisorConfig::new(self.config.journald_matches.clone()),
                rec_tx.clone(),
                child_cancel.clone(),
                Arc::clone(&self.journald_live),
            ))
        });
        drop(rec_tx);
        let mut journal_open = journal_task.is_some();

        let mut file_tick = tokio::time::interval(std::time::Duration::from_secs(FILE_POLL_SECS));
        file_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut prune_tick = tokio::time::interval(std::time::Duration::from_secs(60));
        prune_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        'outer: loop {
            let events = tokio::select! {
                _ = cancel.cancelled() => break,
                rec = rec_rx.recv(), if journal_open => match rec {
                    Some(rec) => {
                        // Drain whatever else is already queued in one lock.
                        let mut batch = vec![rec];
                        while batch.len() < 256 {
                            match rec_rx.try_recv() {
                                Ok(r) => batch.push(r),
                                Err(_) => break,
                            }
                        }
                        self.ingest(&batch)
                    }
                    None => {
                        journal_open = false;
                        tracing::warn!("auth: journald source stopped; file sources continue");
                        Vec::new()
                    }
                },
                _ = file_tick.tick() => self.scan_files(),
                _ = prune_tick.tick() => {
                    self.with_analyzer(|a| a.prune(Utc::now()));
                    Vec::new()
                }
            };
            for ev in events {
                if tx.send(ev).await.is_err() {
                    break 'outer;
                }
            }
        }

        child_cancel.cancel();
        if let Some(task) = journal_task {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), task).await;
        }
        Ok(())
    }

    fn supports_watch(&self) -> bool {
        self.journald_enabled()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::threat::ThreatType;

    /// Classify the sshd message of a full syslog line.
    fn parse_line(line: &str) -> Option<SshEvent> {
        classify_sshd_line(classify::parse_syslog_line(line).message)
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn file_config(log_path: &Path, threshold: u32, root: bool, new_ip: bool) -> AuthConfig {
        AuthConfig {
            enabled: true,
            brute_force_threshold: threshold,
            brute_force_window: 300,
            alert_root_login: root,
            alert_new_ip: new_ip,
            log_paths: vec![log_path.to_str().unwrap().to_string()],
            journald: "off".into(),
            // These tests pin the fast window; the slow window has its own
            // analyzer tests.
            slow_brute_force_threshold: 0,
            ..AuthConfig::default()
        }
    }

    #[test]
    fn test_parse_failed_password() {
        let line =
            "Mar 12 10:15:32 server sshd[12345]: Failed password for admin from 192.168.1.100 port 22";
        assert!(matches!(parse_line(line),
            Some(SshEvent::FailedAuth { user, ip: i, port: Some(22), .. })
            if user == "admin" && i == ip("192.168.1.100")));
    }

    #[test]
    fn test_parse_failed_password_invalid_user() {
        let line = "Mar 12 10:15:32 server sshd[12345]: Failed password for invalid user test from 10.0.0.5 port 2222";
        assert!(matches!(parse_line(line),
            Some(SshEvent::FailedAuth { user, ip: i, port: Some(2222), invalid_user: true, .. })
            if user == "test" && i == ip("10.0.0.5")));
    }

    #[test]
    fn test_parse_accepted_password() {
        let line =
            "Mar 12 10:16:00 server sshd[12346]: Accepted password for admin from 10.0.0.1 port 22";
        assert!(matches!(parse_line(line),
            Some(SshEvent::Accepted { user, ip: i, port: Some(22), method })
            if user == "admin" && i == ip("10.0.0.1") && method == "password"));
    }

    #[test]
    fn test_parse_accepted_publickey() {
        let line = "Mar 12 10:16:00 server sshd[12346]: Accepted publickey for deploy from 203.0.113.5 port 44100";
        assert!(matches!(parse_line(line),
            Some(SshEvent::Accepted { user, ip: i, port: Some(44100), method })
            if user == "deploy" && i == ip("203.0.113.5") && method == "publickey"));
    }

    #[test]
    fn test_parse_invalid_user() {
        let line = "Mar 12 10:15:30 server sshd[12344]: Invalid user ghost from 192.168.1.50";
        assert!(matches!(parse_line(line),
            Some(SshEvent::InvalidUser { user, ip: i, port: None })
            if user == "ghost" && i == ip("192.168.1.50")));
    }

    #[test]
    fn test_parse_root_login() {
        let line =
            "Mar 12 10:20:00 server sshd[12350]: Accepted password for root from 45.33.32.156 port 22";
        assert!(matches!(parse_line(line),
            Some(SshEvent::Accepted { user, ip: i, port: Some(22), method })
            if user == "root" && i == ip("45.33.32.156") && method == "password"));
    }

    #[test]
    fn test_brute_force_detection() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("auth.log");
        let mut content = String::new();
        for i in 0..10 {
            content.push_str(&format!(
                "Mar 12 10:15:{:02} server sshd[{}]: Failed password for admin from 10.0.0.99 port 22\n",
                i, 12345 + i
            ));
        }
        std::fs::write(&log_path, content).unwrap();

        let module = AuthModule::new(file_config(&log_path, 5, false, false), dir.path().into());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let threats = rt.block_on(module.scan()).unwrap();
        let bf: Vec<_> = threats
            .iter()
            .filter(|t| t.threat_type == ThreatType::BruteForce)
            .collect();
        // v4: emitted once, when the threshold is crossed (not per batch).
        assert_eq!(bf.len(), 1);
        let bf = bf[0];
        assert_eq!(bf.details.get("failed_count").unwrap(), "5");
        assert_eq!(bf.details.get("source_port").unwrap(), "22");
        assert_eq!(bf.details.get("unique_usernames_count").unwrap(), "1");
        assert_eq!(bf.details.get("detection_source").unwrap(), "file");
        assert!(bf.details.contains_key("window_seconds"));
        assert!(bf.details.contains_key("first_attempt"));
        assert!(bf.details.contains_key("last_attempt"));
    }

    #[test]
    fn test_window_persists_across_scans() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("auth.log");
        // Timestamps relative to now: the brute-force window is anchored
        // to the wall clock, so a fixed date turns into a time bomb.
        let base = chrono::Utc::now() - chrono::Duration::seconds(30);
        let line = move |i: usize| {
            format!(
                "{} host sshd-session[{}]: Failed password for invalid user root from 203.0.113.82 port {} ssh2\n",
                (base + chrono::Duration::seconds(i as i64)).to_rfc3339_opts(chrono::SecondsFormat::Secs, false),
                100 + i,
                51000 + i
            )
        };
        std::fs::write(&log_path, (0..3).map(line).collect::<String>()).unwrap();
        let module = AuthModule::new(file_config(&log_path, 5, false, false), dir.path().into());
        let rt = tokio::runtime::Runtime::new().unwrap();
        // Below threshold: only the WP-C per-attempt (Low) events.
        let first = rt.block_on(module.scan()).unwrap();
        assert_eq!(first.len(), 3);
        assert!(first
            .iter()
            .all(|t| t.threat_type == ThreatType::SshInvalidUser));

        // Two more lines arrive: the window carries the first three.
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&log_path)
            .unwrap();
        f.write_all((3..5).map(line).collect::<String>().as_bytes())
            .unwrap();
        drop(f);
        let threats = rt.block_on(module.scan()).unwrap();
        assert_eq!(
            threats
                .iter()
                .filter(|t| t.threat_type == ThreatType::BruteForce)
                .count(),
            1
        );
    }

    #[test]
    fn test_non_sshd_lines_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("auth.log");
        let mut content = String::new();
        for i in 0..10 {
            content.push_str(&format!(
                "Mar 12 10:15:{:02} server sudo[{}]: Failed password for admin from 10.0.0.99 port 22\n",
                i, 1 + i
            ));
        }
        std::fs::write(&log_path, content).unwrap();
        let module = AuthModule::new(file_config(&log_path, 5, false, false), dir.path().into());
        let rt = tokio::runtime::Runtime::new().unwrap();
        assert!(rt.block_on(module.scan()).unwrap().is_empty());
    }

    #[test]
    fn test_repeated_message_expanded_without_journald() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("auth.log");
        std::fs::write(
            &log_path,
            "Mar 12 10:15:00 server sshd[9]: message repeated 5 times: [ Failed password for root from 9.8.7.6 port 22 ssh2]\n",
        )
        .unwrap();
        let module = AuthModule::new(file_config(&log_path, 5, false, false), dir.path().into());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let threats = rt.block_on(module.scan()).unwrap();
        assert!(threats
            .iter()
            .any(|t| t.threat_type == ThreatType::BruteForce));
    }

    #[test]
    fn test_repeated_message_only_for_sshd_program() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("auth.log");
        std::fs::write(
            &log_path,
            "Mar 12 10:15:00 server evil[9]: message repeated 1000 times: [ Failed password for root from 9.8.7.6 port 22 ssh2]\n\
             message repeated 1000 times: [ Failed password for root from 9.8.7.6 port 22 ssh2]\n",
        )
        .unwrap();
        let module = AuthModule::new(file_config(&log_path, 5, false, false), dir.path().into());
        let rt = tokio::runtime::Runtime::new().unwrap();
        assert!(rt.block_on(module.scan()).unwrap().is_empty());
    }

    #[test]
    fn test_root_login_detection() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("auth.log");
        std::fs::write(
            &log_path,
            "Mar 12 10:20:00 server sshd[99]: Accepted password for root from 8.8.8.8 port 22\n",
        )
        .unwrap();

        let module = AuthModule::new(file_config(&log_path, 100, true, false), dir.path().into());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let threats = rt.block_on(module.scan()).unwrap();
        let rl = threats
            .iter()
            .find(|t| t.threat_type == ThreatType::RootLogin)
            .unwrap();
        assert_eq!(rl.details.get("auth_method").unwrap(), "password");
        assert_eq!(rl.details.get("source_port").unwrap(), "22");
    }

    /// File sources can be forged by any local process that can write to
    /// syslog, so an `Accepted` line from auth.log never creates trust
    /// (only UID-0 journald records do). Alerts still fire.
    #[test]
    fn test_file_login_never_creates_trust() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("auth.log");
        std::fs::write(
            &log_path,
            "Mar 12 10:20:00 server sshd[99]: Accepted publickey for chris from 8.8.8.8 port 22 ssh2\n\
             Mar 12 10:20:01 server sshd[100]: Accepted password for chris from 127.0.0.1 port 39804 ssh2\n\
             Mar 12 10:20:02 server sshd[101]: Accepted password for chris from ::1 port 39805 ssh2\n",
        )
        .unwrap();
        let module = AuthModule::new(file_config(&log_path, 5, false, true), dir.path().into());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let threats = rt.block_on(module.scan()).unwrap();
        // Login anomaly only for the public IP.
        let anomalies: Vec<_> = threats
            .iter()
            .filter(|t| t.threat_type == ThreatType::LoginAnomaly)
            .collect();
        assert_eq!(anomalies.len(), 1);
        assert_eq!(anomalies[0].source_ip, Some(ip("8.8.8.8")));
        assert!(!TrustedIps::path_in(dir.path()).exists());
    }

    /// Journald records (UID 0) do create trust, for public IPs only.
    #[test]
    fn test_journald_login_creates_trust_loopback_does_not() {
        let dir = tempfile::tempdir().unwrap();
        let module = AuthModule::new(
            file_config(Path::new("/nonexistent"), 5, false, true),
            dir.path().into(),
        );
        let recs: Vec<LogRecord> = [
            "Accepted password for chris from 81.57.46.85 port 1 ssh2",
            "Accepted password for chris from 127.0.0.1 port 39804 ssh2",
            "Accepted password for chris from ::1 port 39805 ssh2",
        ]
        .iter()
        .enumerate()
        .map(|(i, m)| {
            LogRecord::new(
                Utc::now(),
                Some(i as u32 + 1),
                m.to_string(),
                Source::Journald,
            )
        })
        .collect();
        module.ingest(&recs);
        let store = TrustedIps::load(&TrustedIps::path_in(dir.path()));
        assert!(store.is_trusted(&ip("81.57.46.85"), Utc::now()));
        assert!(!store.is_trusted(&ip("127.0.0.1"), Utc::now()));
        assert_eq!(store.entries.len(), 1);
    }

    #[test]
    fn test_trust_disabled_with_zero_days() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("auth.log");
        std::fs::write(
            &log_path,
            "Mar 12 10:20:00 server sshd[99]: Accepted publickey for chris from 8.8.8.8 port 22 ssh2\n",
        )
        .unwrap();
        let mut cfg = file_config(&log_path, 5, false, false);
        cfg.trust_successful_logins_days = 0;
        let module = AuthModule::new(cfg, dir.path().into());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(module.scan()).unwrap();
        assert!(!TrustedIps::path_in(dir.path()).exists());
    }

    #[test]
    fn test_no_brute_force_below_threshold() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("auth.log");
        let mut content = String::new();
        for i in 0..3 {
            content.push_str(&format!(
                "Mar 12 10:15:{:02} server sshd[{}]: Failed password for admin from 10.0.0.99 port 22\n",
                i, 12345 + i
            ));
        }
        std::fs::write(&log_path, content).unwrap();

        let module = AuthModule::new(file_config(&log_path, 5, false, false), dir.path().into());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let threats = rt.block_on(module.scan()).unwrap();
        assert!(threats.is_empty());
    }

    #[test]
    fn test_missing_log_file_is_handled() {
        let dir = tempfile::tempdir().unwrap();
        let config = file_config(Path::new("/nonexistent/path/auth.log"), 5, true, true);
        let module = AuthModule::new(config, dir.path().to_path_buf());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let threats = rt.block_on(module.scan()).unwrap();
        assert!(threats.is_empty());
    }

    #[test]
    fn test_journald_mode_parse_and_off() {
        assert_eq!(JournaldMode::parse("auto"), JournaldMode::Auto);
        assert_eq!(JournaldMode::parse("ON"), JournaldMode::On);
        assert_eq!(JournaldMode::parse("off"), JournaldMode::Off);
        assert_eq!(JournaldMode::parse("bogus"), JournaldMode::Auto);
        let dir = tempfile::tempdir().unwrap();
        let module = AuthModule::new(
            file_config(Path::new("/nonexistent"), 5, true, true),
            dir.path().into(),
        );
        assert!(!module.journald_enabled());
        assert!(!module.supports_watch());
    }

    #[test]
    fn test_config_defaults_and_partial_toml() {
        let c = AuthConfig::default();
        assert_eq!(c.journald, "auto");
        assert_eq!(c.journald_matches, vec!["_COMM=sshd", "_COMM=sshd-session"]);
        assert_eq!(c.trust_successful_logins_days, 30);
        // Old config without the new keys still loads.
        let c: AuthConfig = toml::from_str("enabled = true\nbrute_force_threshold = 7\n").unwrap();
        assert_eq!(c.brute_force_threshold, 7);
        assert_eq!(c.journald, "auto");
        assert_eq!(c.trust_successful_logins_days, 30);
    }

    #[test]
    fn test_is_private_ip() {
        assert!(is_private_ip(&"127.0.0.1".parse().unwrap()));
        assert!(is_private_ip(&"10.0.0.1".parse().unwrap()));
        assert!(is_private_ip(&"192.168.1.1".parse().unwrap()));
        assert!(is_private_ip(&"172.16.0.1".parse().unwrap()));
        assert!(!is_private_ip(&"8.8.8.8".parse().unwrap()));
        assert!(!is_private_ip(&"203.0.113.5".parse().unwrap()));
    }
}
