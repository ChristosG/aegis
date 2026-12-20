//! journald source for the auth module (v4 WP-B).
//!
//! Runs `journalctl -f -o json --since now <matches joined by +>` as a
//! long-lived child (explicit argv, never a shell), parses each JSON line
//! into a [`LogRecord`] and forwards it on a channel. The child is restarted
//! with exponential backoff when it exits; after the first record, restarts
//! resume with `--after-cursor` so nothing is lost or replayed.
//!
//! Spawning is abstracted behind [`JournalSpawner`] so the supervisor can be
//! tested with in-memory streams.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use tokio::io::{AsyncBufRead, AsyncBufReadExt};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::modules::auth::analyzer::{LogRecord, Source};

/// A journald record plus its cursor.
#[derive(Debug, Clone)]
pub struct JournalEntry {
    pub record: LogRecord,
    pub cursor: Option<String>,
    pub comm: Option<String>,
}

/// Turn a journald JSON field into a string. journald emits non-UTF-8
/// values as an array of byte values, and multi-valued fields as an array
/// of values; both are handled.
fn field_string(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Array(items) => {
            if !items.is_empty() && items.iter().all(|i| i.is_u64()) {
                let bytes: Vec<u8> = items
                    .iter()
                    .filter_map(|i| i.as_u64())
                    .map(|b| b.min(255) as u8)
                    .collect();
                Some(String::from_utf8_lossy(&bytes).into_owned())
            } else {
                items.iter().find_map(field_string)
            }
        }
        _ => None,
    }
}

/// Parse one line of `journalctl -o json` output.
///
/// Provenance: only records whose trusted `_UID` field is `"0"` are
/// accepted. journald fills underscore-prefixed fields itself from the
/// sender's kernel credentials and drops client-supplied ones, so an
/// unprivileged process cannot fake a root-sshd record (e.g. via
/// `logger -t sshd` or `systemd-cat`). Every attack-relevant sshd record is
/// logged by root; per-user post-login session records (`_UID=1000`) are not
/// needed and are dropped.
pub fn parse_journal_json(line: &str) -> Option<JournalEntry> {
    let v: serde_json::Value = serde_json::from_str(line.trim()).ok()?;
    if v.get("_UID").and_then(field_string).as_deref() != Some("0") {
        return None;
    }
    let message = field_string(v.get("MESSAGE")?)?;
    let ts = v
        .get("__REALTIME_TIMESTAMP")
        .and_then(field_string)
        .and_then(|s| s.parse::<i64>().ok())
        .and_then(DateTime::<Utc>::from_timestamp_micros)
        .unwrap_or_else(Utc::now);
    let pid = v
        .get("_PID")
        .and_then(field_string)
        .and_then(|s| s.parse::<u32>().ok());
    let cursor = v.get("__CURSOR").and_then(field_string);
    let comm = v.get("_COMM").and_then(field_string);
    Some(JournalEntry {
        record: LogRecord::new(ts, pid, message, Source::Journald),
        cursor,
        comm,
    })
}

/// Whether a configured match is a plain `FIELD=value` journal match.
/// Anything else (options, `+`, empty) is rejected so config can never
/// inject journalctl flags.
pub fn is_valid_match(m: &str) -> bool {
    let Some((field, value)) = m.split_once('=') else {
        return false;
    };
    !field.is_empty()
        && field
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && !value.is_empty()
        && !value.chars().any(char::is_control)
}

fn is_valid_cursor(c: &str) -> bool {
    !c.is_empty() && c.len() <= 1024 && !c.starts_with('-') && !c.chars().any(char::is_control)
}

/// Build the journalctl argv (without the program name).
///
/// Matches are separated by `+`, which journalctl treats as a logical OR
/// between match groups (`_COMM=sshd + _COMM=sshd-session`).
pub fn build_journalctl_args(matches: &[String], after_cursor: Option<&str>) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "-f".into(),
        "-o".into(),
        "json".into(),
        "--quiet".into(),
        // -f implies -n 10; we never want a tail replay.
        "--no-tail".into(),
    ];
    match after_cursor.filter(|c| is_valid_cursor(c)) {
        Some(c) => args.push(format!("--after-cursor={c}")),
        None => {
            args.push("--since".into());
            args.push("now".into());
        }
    }
    let mut first = true;
    for m in matches.iter().filter(|m| is_valid_match(m)) {
        if !first {
            args.push("+".into());
        }
        args.push(m.clone());
        first = false;
    }
    args
}

/// Locate the journalctl binary: well-known absolute paths first, then PATH.
pub fn find_journalctl() -> Option<PathBuf> {
    for p in ["/usr/bin/journalctl", "/bin/journalctl"] {
        if Path::new(p).is_file() {
            return Some(PathBuf::from(p));
        }
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join("journalctl"))
        .find(|p| p.is_absolute() && p.is_file())
}

/// A running journal stream: line reader plus the child that owns it.
pub struct JournalStream {
    pub reader: Box<dyn AsyncBufRead + Unpin + Send>,
    pub child: Option<tokio::process::Child>,
}

/// Starts a journal stream with the given argv.
pub trait JournalSpawner: Send + Sync {
    fn spawn(&self, args: &[String]) -> io::Result<JournalStream>;
}

/// Real spawner: `tokio::process::Command` with explicit args.
pub struct JournalctlSpawner {
    pub program: PathBuf,
}

impl JournalSpawner for JournalctlSpawner {
    fn spawn(&self, args: &[String]) -> io::Result<JournalStream> {
        let mut child = tokio::process::Command::new(&self.program)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("journalctl stdout not captured"))?;
        Ok(JournalStream {
            reader: Box::new(tokio::io::BufReader::new(stdout)),
            child: Some(child),
        })
    }
}

/// Supervisor settings.
#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    pub matches: Vec<String>,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    /// A child that ran at least this long resets the backoff.
    pub healthy_after: Duration,
}

impl SupervisorConfig {
    pub fn new(matches: Vec<String>) -> Self {
        Self {
            matches,
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(60),
            healthy_after: Duration::from_secs(60),
        }
    }
}

/// Run journalctl until `cancel` fires, restarting it with backoff.
/// `live` is true while a child is running. Returns when cancelled or when
/// the receiver is dropped.
pub async fn run_supervisor<S: JournalSpawner>(
    spawner: S,
    cfg: SupervisorConfig,
    tx: mpsc::Sender<LogRecord>,
    cancel: CancellationToken,
    live: Arc<AtomicBool>,
) {
    let mut cursor: Option<String> = None;
    let mut backoff = cfg.initial_backoff;
    let mut warned_invalid = false;

    loop {
        if cancel.is_cancelled() {
            break;
        }
        if !warned_invalid {
            for m in cfg.matches.iter().filter(|m| !is_valid_match(m)) {
                tracing::warn!(r#match = %m, "Ignoring invalid auth.journald_matches entry");
            }
            warned_invalid = true;
        }
        let args = build_journalctl_args(&cfg.matches, cursor.as_deref());
        let started = Instant::now();
        match spawner.spawn(&args) {
            Ok(mut stream) => {
                tracing::info!("journald sshd stream started");
                live.store(true, Ordering::SeqCst);
                let mut lines = stream.reader.lines();
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => {
                            live.store(false, Ordering::SeqCst);
                            if let Some(mut c) = stream.child.take() {
                                let _ = c.start_kill();
                                let _ = c.wait().await;
                            }
                            return;
                        }
                        line = lines.next_line() => match line {
                            Ok(Some(l)) => {
                                let Some(entry) = parse_journal_json(&l) else { continue };
                                if let Some(c) = entry.cursor {
                                    cursor = Some(c);
                                }
                                if tx.send(entry.record).await.is_err() {
                                    live.store(false, Ordering::SeqCst);
                                    return;
                                }
                            }
                            Ok(None) => break,
                            Err(e) => {
                                tracing::warn!(error = %e, "journald stream read error");
                                break;
                            }
                        }
                    }
                }
                live.store(false, Ordering::SeqCst);
                let status = match stream.child.take() {
                    Some(mut c) => {
                        let _ = c.start_kill();
                        c.wait().await.ok()
                    }
                    None => None,
                };
                tracing::warn!(
                    ?status,
                    "journald sshd stream ended; restarting with backoff"
                );
            }
            Err(e) => {
                tracing::warn!(error = %e, "Failed to spawn journalctl");
            }
        }
        if started.elapsed() >= cfg.healthy_after {
            backoff = cfg.initial_backoff;
        }
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(cfg.max_backoff);
    }
    live.store(false, Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn args_default_matches() {
        let m = vec!["_COMM=sshd".to_string(), "_COMM=sshd-session".to_string()];
        assert_eq!(
            build_journalctl_args(&m, None),
            vec![
                "-f",
                "-o",
                "json",
                "--quiet",
                "--no-tail",
                "--since",
                "now",
                "_COMM=sshd",
                "+",
                "_COMM=sshd-session"
            ]
        );
    }

    #[test]
    fn args_after_cursor_and_invalid_matches() {
        let m = vec![
            "--output=cat".to_string(),
            "_COMM=sshd".to_string(),
            "+".to_string(),
            "lower=x".to_string(),
            "_SYSTEMD_UNIT=ssh.service".to_string(),
        ];
        let args = build_journalctl_args(&m, Some("s=abc;i=1"));
        assert!(args.contains(&"--after-cursor=s=abc;i=1".to_string()));
        assert!(!args.contains(&"now".to_string()));
        assert_eq!(
            &args[args.len() - 3..],
            &["_COMM=sshd", "+", "_SYSTEMD_UNIT=ssh.service"]
        );
        // A cursor that looks like an option is never used.
        let args = build_journalctl_args(&m, Some("--foo"));
        assert!(args.contains(&"now".to_string()));
    }

    #[test]
    fn parse_string_message() {
        let line = r#"{"__CURSOR":"s=1;i=2","__REALTIME_TIMESTAMP":"1766224532123456","_PID":"4242","_UID":"0","_COMM":"sshd-session","MESSAGE":"Failed password for invalid user root from 164.30.17.82 port 51122 ssh2"}"#;
        let e = parse_journal_json(line).unwrap();
        assert_eq!(e.record.pid, Some(4242));
        assert_eq!(e.record.ts.timestamp(), 1_766_224_532);
        assert_eq!(e.cursor.as_deref(), Some("s=1;i=2"));
        assert_eq!(e.comm.as_deref(), Some("sshd-session"));
        assert!(e.record.message.starts_with("Failed password"));
        assert_eq!(e.record.source, Source::Journald);
    }

    #[test]
    fn parse_byte_array_message() {
        // "Invalid user \xff from 1.2.3.4 port 1" as a byte array.
        let mut bytes: Vec<u8> = b"Invalid user ".to_vec();
        bytes.push(0xff);
        bytes.extend_from_slice(b" from 1.2.3.4 port 1");
        let arr = bytes
            .iter()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let line = format!(r#"{{"MESSAGE":[{arr}],"_PID":"1","_UID":"0"}}"#);
        let e = parse_journal_json(&line).unwrap();
        assert!(e.record.message.starts_with("Invalid user "));
        assert!(e.record.message.ends_with(" from 1.2.3.4 port 1"));
        assert!(crate::modules::auth::classify::classify_sshd_line(&e.record.message).is_some());
    }

    #[test]
    fn parse_rejects_garbage_and_missing_message() {
        assert!(parse_journal_json("not json").is_none());
        assert!(parse_journal_json(r#"{"_PID":"1"}"#).is_none());
        assert!(parse_journal_json(r#"{"MESSAGE":null,"_UID":"0"}"#).is_none());
    }

    #[test]
    fn parse_requires_uid_zero() {
        let msg = "Accepted password for chris from 8.8.8.8 port 1 ssh2";
        let with = |uid: &str| format!(r#"{{"MESSAGE":"{msg}","_PID":"7",{uid}"_COMM":"sshd"}}"#);
        assert!(parse_journal_json(&with(r#""_UID":"0","#)).is_some());
        // Missing, non-root, or an untrusted look-alike field: dropped.
        assert!(parse_journal_json(&with("")).is_none());
        assert!(parse_journal_json(&with(r#""_UID":"1000","#)).is_none());
        assert!(parse_journal_json(&with(r#""UID":"0","#)).is_none());
        assert!(parse_journal_json(&with(r#""_UID":"00","#)).is_none());
        // journald always emits strings; a numeric 0 is still uid 0.
        assert!(parse_journal_json(&with(r#""_UID":0,"#)).is_some());
    }

    /// Fake spawner: hands out canned outputs, then fails.
    struct FakeSpawner {
        outputs: Mutex<Vec<&'static str>>,
        calls: Arc<Mutex<Vec<Vec<String>>>>,
    }

    impl JournalSpawner for FakeSpawner {
        fn spawn(&self, args: &[String]) -> io::Result<JournalStream> {
            self.calls.lock().unwrap().push(args.to_vec());
            let mut outs = self.outputs.lock().unwrap();
            if outs.is_empty() {
                return Err(io::Error::other("no more"));
            }
            let out = outs.remove(0);
            Ok(JournalStream {
                reader: Box::new(tokio::io::BufReader::new(out.as_bytes())),
                child: None,
            })
        }
    }

    #[tokio::test]
    async fn supervisor_restarts_and_resumes_from_cursor() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let spawner = FakeSpawner {
            outputs: Mutex::new(vec![
                "{\"__CURSOR\":\"c1\",\"_PID\":\"1\",\"_UID\":\"0\",\"MESSAGE\":\"Invalid user a from 1.2.3.4 port 1\"}\nnot json\n",
                "{\"__CURSOR\":\"c2\",\"_PID\":\"2\",\"_UID\":\"0\",\"MESSAGE\":\"Invalid user b from 1.2.3.4 port 2\"}\n",
            ]),
            calls: Arc::clone(&calls),
        };
        let mut cfg = SupervisorConfig::new(vec!["_COMM=sshd".into()]);
        cfg.initial_backoff = Duration::from_millis(5);
        cfg.max_backoff = Duration::from_millis(20);
        let (tx, mut rx) = mpsc::channel(16);
        let cancel = CancellationToken::new();
        let live = Arc::new(AtomicBool::new(false));
        let task = tokio::spawn(run_supervisor(
            spawner,
            cfg,
            tx,
            cancel.clone(),
            Arc::clone(&live),
        ));

        let r1 = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let r2 = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r1.pid, Some(1));
        assert_eq!(r2.pid, Some(2));

        // Let it hit the failing spawn at least once, then cancel.
        tokio::time::sleep(Duration::from_millis(60)).await;
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        assert!(!live.load(Ordering::SeqCst));

        let calls = calls.lock().unwrap();
        assert!(calls.len() >= 3, "restarted after EOF and after failure");
        assert!(calls[0].contains(&"now".to_string()));
        assert!(calls[1].contains(&"--after-cursor=c1".to_string()));
        assert!(calls[2].contains(&"--after-cursor=c2".to_string()));
    }

    #[tokio::test]
    async fn supervisor_exits_promptly_on_cancel() {
        struct Pending;
        impl JournalSpawner for Pending {
            fn spawn(&self, _args: &[String]) -> io::Result<JournalStream> {
                // A reader that never yields.
                let (r, w) = tokio::io::duplex(64);
                std::mem::forget(w);
                Ok(JournalStream {
                    reader: Box::new(tokio::io::BufReader::new(r)),
                    child: None,
                })
            }
        }
        let (tx, _rx) = mpsc::channel(1);
        let cancel = CancellationToken::new();
        let live = Arc::new(AtomicBool::new(false));
        let task = tokio::spawn(run_supervisor(
            Pending,
            SupervisorConfig::new(vec!["_COMM=sshd".into()]),
            tx,
            cancel.clone(),
            Arc::clone(&live),
        ));
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(live.load(Ordering::SeqCst));
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        assert!(!live.load(Ordering::SeqCst));
    }
}

/// Replay harness for real journald data. Ignored by default; run with
/// `AEGIS_REPLAY_JOURNAL=/path/to/ssh.jsonl cargo test replay_real_journal -- --ignored --nocapture`
/// where the file comes from
/// `journalctl _COMM=sshd + _COMM=sshd-session --since -30d -o json`.
#[cfg(test)]
mod replay {
    use super::parse_journal_json;
    use crate::modules::auth::analyzer::{AnalyzerConfig, AuthAnalyzer};
    use std::collections::BTreeMap;

    #[test]
    #[ignore]
    fn replay_real_journal() {
        let Ok(path) = std::env::var("AEGIS_REPLAY_JOURNAL") else {
            return;
        };
        let text = std::fs::read_to_string(path).expect("read replay file");
        // Shipped defaults: fast 5/300s, slow 8 weighted/24h.
        let mut analyzer = AuthAnalyzer::new(AnalyzerConfig::default());
        let mut bf_ips: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut by_type: BTreeMap<String, usize> = BTreeMap::new();
        let mut parsed = 0usize;
        // WP-C: run the reputation engine over the same events.
        let mut rep = crate::core::reputation::ReplayBlocker::default();
        let mut attempt_ips: std::collections::BTreeSet<String> = Default::default();
        for line in text.lines() {
            let Some(entry) = parse_journal_json(line) else {
                continue;
            };
            parsed += 1;
            for ev in analyzer.ingest(&entry.record) {
                let ip = ev.source_ip.map(|i| i.to_string()).unwrap_or_default();
                rep.feed(&ev, entry.record.ts);
                let per_attempt = matches!(
                    ev.threat_type,
                    crate::core::threat::ThreatType::SshInvalidUser
                        | crate::core::threat::ThreatType::SshFailedAuth
                );
                if per_attempt {
                    attempt_ips.insert(ip.clone());
                } else {
                    println!(
                        "{} {:?} {} {}",
                        entry.record.ts, ev.severity, ev.threat_type, ip
                    );
                }
                *by_type.entry(ev.threat_type.to_string()).or_default() += 1;
                if ev.threat_type == crate::core::threat::ThreatType::BruteForce {
                    bf_ips
                        .entry(ip.clone())
                        .or_default()
                        .push(ev.details.get("pattern").cloned().unwrap_or_default());
                }
            }
        }
        println!("parsed={parsed} events={by_type:?}");
        println!(
            "brute_force events={} unique_ips={}",
            bf_ips.values().map(Vec::len).sum::<usize>(),
            bf_ips.len()
        );
        for owner in ["127.0.0.1", "::1", "81.57.46.85"] {
            assert!(
                !bf_ips.contains_key(owner),
                "owner IP {owner} must never produce brute_force"
            );
        }
        println!(
            "reputation: public attempt IPs={} blocked IPs={} by={:?}",
            attempt_ips.len(),
            rep.blocked.len(),
            rep.summary()
        );
        for owner in ["127.0.0.1", "::1", "81.57.46.85"] {
            let ip: std::net::IpAddr = owner.parse().unwrap();
            assert!(
                !rep.blocked.contains_key(&ip),
                "owner IP {owner} must never be blocked by reputation"
            );
        }
        println!("trust candidates={:?}", analyzer.take_trust_candidates());
    }
}
