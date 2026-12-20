//! v4.2: CLI → running daemon control channel.
//!
//! `aegis block` / `aegis unblock` used to change the firewall and the block
//! list on disk from the CLI process. With the daemon running, that missed
//! the daemon's in-memory state: the nginx blocklist and the Cloudflare edge
//! list (which follow it) never changed, and the daemon's next save could
//! undo the edit. Now the CLI drops a request into a mailbox the daemon
//! polls every second, and waits for the daemon's answer.
//!
//! The mailbox is a directory under the data dir (`/root/.aegis/control`),
//! mode 0700; the daemon only accepts files owned by its own uid, so only
//! root can steer a root daemon. Files are written to a temp name and
//! renamed, so a half-written request is never read. Works in both packages
//! (no web dashboard needed) and survives a daemon restart: a request that
//! was never picked up is removed by the CLI when it gives up waiting.

use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

const REQ_SUFFIX: &str = ".req.json";
const ACK_SUFFIX: &str = ".ack.json";
/// Requests older than this are dropped unanswered (the CLI gave up).
const STALE_AFTER: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ControlOp {
    Block {
        ip: IpAddr,
        /// None = permanent.
        expires_at: Option<DateTime<Utc>>,
        reason: String,
    },
    Unblock {
        ip: IpAddr,
    },
    /// Send a test desktop notification from the daemon.
    NotifyTest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlRequest {
    pub id: String,
    pub created_at: DateTime<Utc>,
    #[serde(flatten)]
    pub op: ControlOp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlAck {
    pub id: String,
    pub ok: bool,
    /// For unblock: whether the IP was in the block list.
    pub changed: bool,
    pub message: String,
}

/// The mailbox directory for a data dir.
pub fn control_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("control")
}

fn ensure_dir(dir: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("cannot create {}", dir.display()))
}

/// Write `bytes` to `dir/name` atomically, mode 0600.
fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let tmp = dir.join(format!(".{name}.tmp"));
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("cannot write {}", tmp.display()))?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, dir.join(name)).context("cannot publish control file")?;
    Ok(())
}

/// A fresh request id (time + pid + counter: unique per host).
pub fn new_id() -> String {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    format!(
        "{}-{}-{}",
        Utc::now().format("%Y%m%dT%H%M%S%.6f"),
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    )
}

/// CLI side: queue a request. Returns its id.
pub fn submit(dir: &Path, op: ControlOp) -> Result<String> {
    ensure_dir(dir)?;
    let req = ControlRequest {
        id: new_id(),
        created_at: Utc::now(),
        op,
    };
    let bytes = serde_json::to_vec(&req)?;
    write_atomic(dir, &format!("{}{REQ_SUFFIX}", req.id), &bytes)?;
    Ok(req.id)
}

/// What the CLI saw after waiting.
#[derive(Debug, PartialEq, Eq)]
pub enum WaitOutcome {
    Answered(ControlAck),
    /// The daemon took the request but has not answered yet.
    Taken,
    /// Nobody picked it up; the request was withdrawn.
    NotTaken,
}

/// CLI side: wait up to `timeout` for the daemon's answer.
pub fn wait(dir: &Path, id: &str, timeout: Duration) -> WaitOutcome {
    let req = dir.join(format!("{id}{REQ_SUFFIX}"));
    let ack = dir.join(format!("{id}{ACK_SUFFIX}"));
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Ok(bytes) = fs::read(&ack) {
            let _ = fs::remove_file(&ack);
            if let Ok(a) = serde_json::from_slice::<ControlAck>(&bytes) {
                return WaitOutcome::Answered(a);
            }
        }
        if std::time::Instant::now() >= deadline {
            // Withdraw it; if it is already gone the daemon has it.
            return match fs::remove_file(&req) {
                Ok(()) => WaitOutcome::NotTaken,
                Err(_) => WaitOutcome::Taken,
            };
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Daemon side: take every pending request (oldest first), removing the
/// files. Files not owned by `owner_uid`, unreadable, malformed or stale
/// are removed and skipped.
pub fn take(dir: &Path, owner_uid: u32, now: DateTime<Utc>) -> Vec<ControlRequest> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in rd.flatten() {
        let path = e.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(REQ_SUFFIX) || name.starts_with('.') {
            continue;
        }
        let trusted = fs::symlink_metadata(&path)
            .map(|m| m.file_type().is_file() && m.uid() == owner_uid)
            .unwrap_or(false);
        let parsed = trusted
            .then(|| fs::read(&path).ok())
            .flatten()
            .and_then(|b| serde_json::from_slice::<ControlRequest>(&b).ok());
        let _ = fs::remove_file(&path);
        match parsed {
            Some(r)
                if format!("{}{REQ_SUFFIX}", r.id) == name
                    && (now - r.created_at).to_std().unwrap_or_default() < STALE_AFTER =>
            {
                out.push(r)
            }
            _ => tracing::warn!(file = %path.display(), "Ignored invalid control request"),
        }
    }
    out.sort_by_key(|r| r.created_at);
    out
}

/// Daemon side: answer a request.
pub fn answer(dir: &Path, ack: &ControlAck) -> Result<()> {
    write_atomic(
        dir,
        &format!("{}{ACK_SUFFIX}", ack.id),
        &serde_json::to_vec(ack)?,
    )
}

/// Remove answers nobody collected (the CLI was interrupted).
pub fn sweep_acks(dir: &Path, older_than: Duration) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let old = e
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age > older_than);
        let is_ack = e
            .file_name()
            .to_str()
            .is_some_and(|n| n.ends_with(ACK_SUFFIX));
        if old && is_ack {
            let _ = fs::remove_file(e.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn me() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    #[test]
    fn request_round_trip_and_answer() {
        let d = tempfile::tempdir().unwrap();
        let dir = control_dir(d.path());
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        let id = submit(&dir, ControlOp::Unblock { ip }).unwrap();
        assert_eq!(
            fs::metadata(&dir).unwrap().mode() & 0o777,
            0o700,
            "mailbox is private"
        );
        let got = take(&dir, me(), Utc::now());
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].id, id);
        assert_eq!(got[0].op, ControlOp::Unblock { ip });
        assert!(take(&dir, me(), Utc::now()).is_empty(), "taken once");
        let ack = ControlAck {
            id: id.clone(),
            ok: true,
            changed: true,
            message: "unblocked".into(),
        };
        answer(&dir, &ack).unwrap();
        assert_eq!(
            wait(&dir, &id, Duration::from_millis(10)),
            WaitOutcome::Answered(ack)
        );
        assert_eq!(
            fs::read_dir(&dir).unwrap().count(),
            0,
            "nothing left behind"
        );
    }

    #[test]
    fn unanswered_request_is_withdrawn_or_reported_taken() {
        let d = tempfile::tempdir().unwrap();
        let dir = control_dir(d.path());
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        let id = submit(&dir, ControlOp::Unblock { ip }).unwrap();
        assert_eq!(
            wait(&dir, &id, Duration::from_millis(60)),
            WaitOutcome::NotTaken
        );
        assert!(
            take(&dir, me(), Utc::now()).is_empty(),
            "withdrawn request never runs"
        );
        let id = submit(&dir, ControlOp::Unblock { ip }).unwrap();
        assert_eq!(take(&dir, me(), Utc::now()).len(), 1);
        assert_eq!(
            wait(&dir, &id, Duration::from_millis(60)),
            WaitOutcome::Taken
        );
    }

    #[test]
    fn foreign_stale_and_malformed_requests_are_dropped() {
        let d = tempfile::tempdir().unwrap();
        let dir = control_dir(d.path());
        ensure_dir(&dir).unwrap();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        // Wrong owner (we pretend the daemon runs as another uid).
        submit(&dir, ControlOp::Unblock { ip }).unwrap();
        assert!(take(&dir, me().wrapping_add(1), Utc::now()).is_empty());
        // Stale.
        submit(&dir, ControlOp::Unblock { ip }).unwrap();
        assert!(take(&dir, me(), Utc::now() + chrono::Duration::minutes(5)).is_empty());
        // Malformed, and an id that does not match its file name.
        fs::write(dir.join("x.req.json"), "{not json").unwrap();
        let mut r = ControlRequest {
            id: "other".into(),
            created_at: Utc::now(),
            op: ControlOp::Unblock { ip },
        };
        fs::write(dir.join("y.req.json"), serde_json::to_vec(&r).unwrap()).unwrap();
        assert!(take(&dir, me(), Utc::now()).is_empty());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0, "all removed");
        // A good one with a block op still works, in time order.
        r.id = "a".into();
        r.op = ControlOp::Block {
            ip,
            expires_at: None,
            reason: "manual".into(),
        };
        fs::write(dir.join("a.req.json"), serde_json::to_vec(&r).unwrap()).unwrap();
        assert_eq!(take(&dir, me(), Utc::now())[0].op, r.op);
    }
}
