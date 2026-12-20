//! Successful-login trust store (v4 WP-B).
//!
//! When sshd reports `Accepted ...` for a login from a public IP, that IP is
//! recorded here for `auth.trust_successful_logins_days`. The engine consults
//! the store before auto-response: a trusted source IP is never blocked (the
//! action is downgraded to Alert).
//!
//! Loopback, private, link-local, CGNAT and other non-public addresses are
//! never recorded. The owner reaches sshd through cloudflared, so his logins
//! arrive from 127.0.0.1 / ::1, and trusting loopback would be meaningless.
//!
//! Storage: `data_dir/trusted_ips.json`, written atomically (temp file in the
//! same directory, fsync, rename). The auth module is the only writer; the
//! engine reads through [`TrustedIpsReader`], which reloads when the file's
//! mtime changes.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::util::ip::canonicalize;

/// File name of the trust store inside `data_dir`.
pub const TRUSTED_IPS_FILE: &str = "trusted_ips.json";

/// One trusted IP.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustedEntry {
    /// Most recent user that logged in from this IP.
    pub user: String,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    /// Number of successful logins observed.
    pub logins: u64,
}

/// Persistent set of trusted IPs with per-entry expiry.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrustedIps {
    /// Keyed by the canonical textual IP (IPv4-mapped IPv6 collapsed to v4).
    #[serde(default)]
    pub entries: HashMap<String, TrustedEntry>,
}

/// Whether a successful login from `ip` may create trust. Only globally
/// routable unicast addresses qualify.
pub fn is_trust_eligible(ip: &IpAddr) -> bool {
    let ip = canonicalize(*ip);
    if crate::util::ip::is_private(&ip) || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            // 100.64.0.0/10 CGNAT (Tailscale and carrier NAT)
            let cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
            !(cgnat || v4.is_documentation() || v4.is_broadcast() || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            // 2001:db8::/32 documentation
            let seg = v6.segments();
            !(seg[0] == 0x2001 && seg[1] == 0x0db8)
        }
    }
}

impl TrustedIps {
    /// Path of the store for a given data directory.
    pub fn path_in(data_dir: &Path) -> PathBuf {
        data_dir.join(TRUSTED_IPS_FILE)
    }

    /// Load from disk. A missing or unreadable file yields an empty store.
    pub fn load(path: &Path) -> Self {
        match fs::read_to_string(path) {
            Ok(json) => serde_json::from_str(&json).unwrap_or_else(|e| {
                tracing::warn!(path = %path.display(), error = %e, "Corrupt trusted_ips.json, starting empty");
                Self::default()
            }),
            Err(_) => Self::default(),
        }
    }

    /// Atomically write the store: temp file in the same directory, fsync,
    /// then rename over the destination.
    pub fn save(&self, path: &Path) -> Result<()> {
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        let json = serde_json::to_string_pretty(self)?;
        let tmp = dir.join(format!(
            ".{}.tmp.{}",
            path.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| TRUSTED_IPS_FILE.to_string()),
            std::process::id()
        ));
        {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts
                .open(&tmp)
                .with_context(|| format!("open {}", tmp.display()))?;
            f.write_all(json.as_bytes())?;
            f.sync_all()?;
        }
        fs::rename(&tmp, path).with_context(|| format!("rename to {}", path.display()))?;
        Ok(())
    }

    /// Record a successful login from `ip`. Returns true when the IP was not
    /// trusted before (new or previously expired). Ineligible IPs and
    /// `days == 0` are ignored (returns false).
    pub fn mark(&mut self, ip: IpAddr, user: &str, now: DateTime<Utc>, days: u64) -> bool {
        if days == 0 || !is_trust_eligible(&ip) {
            return false;
        }
        let key = canonicalize(ip).to_string();
        let expires_at = now + Duration::days(days.min(36_500) as i64);
        match self.entries.get_mut(&key) {
            Some(e) => {
                let was_active = e.expires_at > now;
                e.user = user.to_string();
                e.last_seen = now;
                e.expires_at = expires_at;
                e.logins = e.logins.saturating_add(1);
                !was_active
            }
            None => {
                self.entries.insert(
                    key,
                    TrustedEntry {
                        user: user.to_string(),
                        first_seen: now,
                        last_seen: now,
                        expires_at,
                        logins: 1,
                    },
                );
                true
            }
        }
    }

    /// Whether `ip` is currently trusted.
    pub fn is_trusted(&self, ip: &IpAddr, now: DateTime<Utc>) -> bool {
        self.entries
            .get(&canonicalize(*ip).to_string())
            .is_some_and(|e| e.expires_at > now)
    }

    /// Remove expired entries. Returns how many were removed.
    pub fn prune(&mut self, now: DateTime<Utc>) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, e| e.expires_at > now);
        before - self.entries.len()
    }
}

/// Read-only, mtime-cached view of the trust store for the engine.
pub struct TrustedIpsReader {
    path: PathBuf,
    cache: Mutex<(Option<SystemTime>, TrustedIps)>,
}

impl TrustedIpsReader {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            path: TrustedIps::path_in(data_dir),
            cache: Mutex::new((None, TrustedIps::default())),
        }
    }

    /// Whether `ip` is trusted right now. Reloads the file when its mtime
    /// changed since the last call. Never fails: I/O problems mean "not
    /// trusted".
    pub fn is_trusted(&self, ip: &IpAddr) -> bool {
        let mtime = fs::metadata(&self.path).and_then(|m| m.modified()).ok();
        let Ok(mut guard) = self.cache.lock() else {
            return false;
        };
        if guard.0 != mtime {
            guard.1 = match mtime {
                Some(_) => TrustedIps::load(&self.path),
                None => TrustedIps::default(),
            };
            guard.0 = mtime;
        }
        guard.1.is_trusted(ip, Utc::now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn test_eligibility() {
        assert!(is_trust_eligible(&ip("8.8.8.8")));
        assert!(is_trust_eligible(&ip("2a00:1450:4001:80b::200e")));
        assert!(!is_trust_eligible(&ip("127.0.0.1")));
        assert!(!is_trust_eligible(&ip("::1")));
        assert!(!is_trust_eligible(&ip("::ffff:127.0.0.1")));
        assert!(!is_trust_eligible(&ip("10.1.2.3")));
        assert!(!is_trust_eligible(&ip("192.168.1.5")));
        assert!(!is_trust_eligible(&ip("172.20.0.1")));
        assert!(!is_trust_eligible(&ip("100.100.1.1")));
        assert!(!is_trust_eligible(&ip("fe80::1")));
        assert!(!is_trust_eligible(&ip("fd00::1")));
        assert!(!is_trust_eligible(&ip("0.0.0.0")));
    }

    #[test]
    fn test_mark_and_expiry() {
        let now = Utc::now();
        let mut t = TrustedIps::default();
        assert!(t.mark(ip("203.0.114.7"), "chris", now, 30));
        assert!(!t.mark(ip("203.0.114.7"), "chris", now, 30));
        assert!(t.is_trusted(&ip("203.0.114.7"), now));
        assert!(t.is_trusted(&ip("::ffff:203.0.114.7"), now));
        assert!(!t.is_trusted(&ip("203.0.114.7"), now + Duration::days(31)));
        assert_eq!(t.prune(now + Duration::days(31)), 1);
        assert!(t.entries.is_empty());
    }

    #[test]
    fn test_loopback_and_disabled_never_trusted() {
        let now = Utc::now();
        let mut t = TrustedIps::default();
        assert!(!t.mark(ip("127.0.0.1"), "chris", now, 30));
        assert!(!t.mark(ip("::1"), "chris", now, 30));
        assert!(!t.mark(ip("8.8.8.8"), "chris", now, 0));
        assert!(t.entries.is_empty());
    }

    #[test]
    fn test_save_load_roundtrip_and_reader() {
        let dir = tempfile::tempdir().unwrap();
        let path = TrustedIps::path_in(dir.path());
        let reader = TrustedIpsReader::new(dir.path());
        assert!(!reader.is_trusted(&ip("8.8.4.4")));

        let mut t = TrustedIps::default();
        t.mark(ip("8.8.4.4"), "root", Utc::now(), 30);
        t.save(&path).unwrap();

        let loaded = TrustedIps::load(&path);
        assert!(loaded.is_trusted(&ip("8.8.4.4"), Utc::now()));
        assert!(reader.is_trusted(&ip("8.8.4.4")));
        // No temp files left behind.
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn test_corrupt_file_loads_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = TrustedIps::path_in(dir.path());
        fs::write(&path, "{not json").unwrap();
        assert!(TrustedIps::load(&path).entries.is_empty());
    }
}
