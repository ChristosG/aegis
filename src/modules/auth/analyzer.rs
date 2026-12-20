//! Stateful, I/O-free SSH auth analyzer (v4 WP-B).
//!
//! Both sources (journald stream and auth.log/secure files) feed
//! [`LogRecord`]s into one [`AuthAnalyzer`]. The analyzer keeps per-IP
//! sliding windows across calls, so detection no longer depends on how log
//! lines happen to be batched.
//!
//! # Attempt counting (no double counting)
//!
//! One SSH connection can produce several lines for one guess, e.g.
//! `Invalid user x from IP port P` followed by
//! `Failed password for invalid user x from IP port P ssh2` and
//! `Connection closed by invalid user x IP port P [preauth]`.
//! Lines are grouped per connection (key: sshd PID, else IP+port, else IP)
//! and counted like this:
//!
//! * `Invalid user` and `User X from IP not allowed because ...` count 1
//!   attempt and leave a *credit* on the connection (sshd logs exactly one
//!   of the two per connection).
//! * `Failed <method>` counts 1, unless it can consume that credit (it is the
//!   same guess as the `Invalid user` / `not allowed` line). `Failed none`
//!   never counts: the `none` method is the client asking which methods
//!   exist, not a guess.
//! * `Connection closed/reset by` / `Disconnected from` an
//!   (invalid|authenticating) user, `maximum authentication attempts
//!   exceeded` and `Disconnecting ... Too many authentication failures`
//!   count 1 only when nothing on the connection has counted yet. This
//!   catches bots that try keys only against `PasswordAuthentication no`
//!   (no `Failed` line is logged for them) without adding to real failures.
//!
//! So: invalid user + 1 password = 1, valid user + 6 passwords (MaxAuthTries)
//! = 6, key-only bot = 1 per connection.
//!
//! # Two windows
//!
//! * **Fast** (`brute_force_threshold` attempts in `brute_force_window`):
//!   every attempt weighs 1. Emits `brute_force` with `pattern=burst`.
//! * **Slow** (`slow_brute_force_threshold` weighted attempts in
//!   `slow_brute_force_window`, default 8 in 24h): real attackers seen in
//!   production make at most ~4 attempts per 5 minutes per IP but keep it up
//!   for days. Attempts against invalid/disallowed users or `root` weigh 2.
//!   Emits `brute_force` with `pattern=low_and_slow`. Loopback is excluded
//!   from the slow window: the owner's own logins arrive there via
//!   cloudflared, and a loopback attacker would trip the fast window anyway.
//!
//! Each window emits once per crossing and re-arms only after a full window
//! without attempts.
//!
//! Protocol probes (bad banner, failed kex, no identification string) count
//! at most once per connection. `kex_exchange_identification` lines carry no
//! IP; they are attributed when the same PID later logs
//! `Connection closed by IP port N`.
//!
//! # Trust
//!
//! `Accepted` logins are reported as trust candidates only for journald
//! records (which the journald parser only accepts with the kernel-attested
//! `_UID=0`). File-source lines can be forged by any local process that can
//! write to syslog, so they never create trust.
//!
//! # Cross-source dedup
//!
//! On distros where journald forwards to rsyslog, the same sshd line can be
//! seen in both sources. A record is dropped when a record with the same
//! message and a compatible PID was seen from the *other* source within
//! [`DEDUP_TOLERANCE_SECS`]; that earlier record is consumed, so N identical
//! lines from one source still cancel exactly N from the other.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;

use chrono::{DateTime, Duration, Utc};

use crate::core::threat::{ThreatEvent, ThreatSeverity, ThreatType};
use crate::modules::auth::classify::{classify_sshd_line, SshEvent};
use crate::util::ip::{canonicalize, is_private};

/// Protocol probes from one IP inside the window that trigger
/// `ssh_protocol_probe`.
pub const PROBE_THRESHOLD: usize = 10;
/// Max timestamp distance for two records to be the same line.
pub const DEDUP_TOLERANCE_SECS: i64 = 5;
/// Weight of an attempt against an invalid/disallowed user or root in the
/// slow window.
pub const HEAVY_WEIGHT: u32 = 2;
/// Upper bound for a record's repeat count (`message repeated N times`).
pub const MAX_REPEAT: u32 = 1000;
/// How long dedup and per-connection state is kept.
const STATE_RETENTION_SECS: i64 = 600;
/// Hard caps to bound memory under a flood.
const MAX_CONNS: usize = 100_000;
const MAX_DEDUP: usize = 50_000;
const MAX_USERS_PER_IP: usize = 50;

/// Where a record came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Journald,
    File,
}

impl Source {
    fn as_str(self) -> &'static str {
        match self {
            Source::Journald => "journald",
            Source::File => "file",
        }
    }
}

/// One sshd log message with its metadata.
#[derive(Debug, Clone)]
pub struct LogRecord {
    pub ts: DateTime<Utc>,
    pub pid: Option<u32>,
    pub message: String,
    pub source: Source,
    /// How many identical lines this record stands for (rsyslog's
    /// `message repeated N times`). 1 for a normal line; capped at
    /// [`MAX_REPEAT`]. Carried as a count instead of cloning records.
    pub repeat: u32,
}

impl LogRecord {
    pub fn new(ts: DateTime<Utc>, pid: Option<u32>, message: String, source: Source) -> Self {
        Self {
            ts,
            pid,
            message,
            source,
            repeat: 1,
        }
    }
}

/// Analyzer settings (copied from `AuthConfig`).
#[derive(Debug, Clone)]
pub struct AnalyzerConfig {
    pub threshold: usize,
    pub window: Duration,
    /// Weighted attempts for the low-and-slow window (0 disables).
    pub slow_threshold: usize,
    pub slow_window: Duration,
    pub alert_root_login: bool,
    pub alert_new_ip: bool,
}

impl Default for AnalyzerConfig {
    fn default() -> Self {
        Self {
            threshold: 5,
            window: Duration::seconds(300),
            slow_threshold: 8,
            slow_window: Duration::hours(24),
            alert_root_login: true,
            alert_new_ip: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ConnKey {
    Pid(u32),
    Addr(IpAddr, u16),
    Ip(IpAddr),
}

#[derive(Debug, Default)]
struct ConnState {
    ip: Option<IpAddr>,
    counted: u32,
    invalid_credit: bool,
    pending_probe: Option<&'static str>,
    probe_counted: bool,
    last_seen: Option<DateTime<Utc>>,
}

#[derive(Debug)]
struct Hit {
    ts: DateTime<Utc>,
    user: Option<String>,
    port: Option<u16>,
    detail: &'static str,
    /// Number of real attempts this hit stands for.
    attempts: u32,
    /// Contribution to the window total.
    weight: u32,
}

/// Sliding window for one IP. `alerted` stays set until a full window
/// passes without hits (re-arm).
#[derive(Debug, Default)]
struct IpWindow {
    hits: VecDeque<Hit>,
    newest: Option<DateTime<Utc>>,
    alerted: bool,
}

impl IpWindow {
    fn total(&self) -> u64 {
        self.hits.iter().map(|h| u64::from(h.weight)).sum()
    }

    /// Add a hit; returns true when the weighted total crosses `threshold`
    /// for the first time since the window last cleared.
    fn push(&mut self, hit: Hit, window: Duration, threshold: usize) -> bool {
        let newest = self.newest.map_or(hit.ts, |n| n.max(hit.ts));
        self.newest = Some(newest);
        let cutoff = newest - window;
        self.hits.retain(|h| h.ts >= cutoff);
        if self.hits.is_empty() {
            self.alerted = false;
        }
        if hit.ts >= cutoff {
            self.hits.push_back(hit);
        }
        let cap = threshold.saturating_mul(4).max(256);
        while self.hits.len() > cap {
            self.hits.pop_front();
        }
        if threshold > 0 && !self.alerted && self.total() >= threshold as u64 {
            self.alerted = true;
            return true;
        }
        false
    }

    fn prune(&mut self, now: DateTime<Utc>, window: Duration) {
        let cutoff = now - window;
        self.hits.retain(|h| h.ts >= cutoff);
        if self.hits.is_empty() {
            self.alerted = false;
        }
    }
}

/// (timestamp, pid, source) of a record not yet matched by the other source.
type SeenRecord = (DateTime<Utc>, Option<u32>, Source);

#[derive(Debug, Default)]
struct Dedup {
    entries: HashMap<String, VecDeque<SeenRecord>>,
    total: usize,
}

impl Dedup {
    /// True when `rec` duplicates an unconsumed record from the other source.
    fn is_duplicate(&mut self, rec: &LogRecord) -> bool {
        let tol = Duration::seconds(DEDUP_TOLERANCE_SECS);
        if let Some(q) = self.entries.get_mut(&rec.message) {
            let pos = q.iter().position(|(ts, pid, src)| {
                *src != rec.source
                    && (*ts - rec.ts).abs() <= tol
                    && match (pid, rec.pid) {
                        (Some(a), Some(b)) => *a == b,
                        _ => true,
                    }
            });
            if let Some(pos) = pos {
                q.remove(pos);
                self.total = self.total.saturating_sub(1);
                if q.is_empty() {
                    self.entries.remove(&rec.message);
                }
                return true;
            }
        }
        self.entries
            .entry(rec.message.clone())
            .or_default()
            .push_back((rec.ts, rec.pid, rec.source));
        self.total += 1;
        false
    }

    fn prune(&mut self, now: DateTime<Utc>) {
        let cutoff = now - Duration::seconds(STATE_RETENTION_SECS);
        self.entries.retain(|_, q| {
            q.retain(|(ts, _, _)| *ts >= cutoff);
            !q.is_empty()
        });
        self.total = self.entries.values().map(VecDeque::len).sum();
        if self.total > MAX_DEDUP {
            self.entries.clear();
            self.total = 0;
        }
    }
}

/// One counted authentication attempt, ready for the windows.
struct Attempt {
    ip: IpAddr,
    ts: DateTime<Utc>,
    user: Option<String>,
    port: Option<u16>,
    kind: &'static str,
    source: Source,
    /// Number of attempts (>= 1).
    count: u32,
    /// Invalid/disallowed user or root: weighs [`HEAVY_WEIGHT`] in the slow
    /// window.
    heavy: bool,
}

/// The analyzer. Feed it with [`AuthAnalyzer::ingest`]; call
/// [`AuthAnalyzer::prune`] periodically.
pub struct AuthAnalyzer {
    cfg: AnalyzerConfig,
    conns: HashMap<ConnKey, ConnState>,
    attempts: HashMap<IpAddr, IpWindow>,
    slow: HashMap<IpAddr, IpWindow>,
    probes: HashMap<IpAddr, IpWindow>,
    dedup: Dedup,
    dedup_enabled: bool,
    trust_candidates: Vec<(IpAddr, String)>,
}

impl AuthAnalyzer {
    pub fn new(cfg: AnalyzerConfig) -> Self {
        Self {
            cfg,
            conns: HashMap::new(),
            attempts: HashMap::new(),
            slow: HashMap::new(),
            probes: HashMap::new(),
            dedup: Dedup::default(),
            dedup_enabled: true,
            trust_candidates: Vec::new(),
        }
    }

    /// Enable/disable cross-source dedup (pointless with a single source).
    pub fn set_dedup(&mut self, enabled: bool) {
        self.dedup_enabled = enabled;
    }

    /// Successful logins from journald records since the last call:
    /// (ip, user). The trust store still checks IP eligibility.
    pub fn take_trust_candidates(&mut self) -> Vec<(IpAddr, String)> {
        std::mem::take(&mut self.trust_candidates)
    }

    /// Process one record and return any threats it triggers.
    pub fn ingest(&mut self, rec: &LogRecord) -> Vec<ThreatEvent> {
        let Some(ev) = classify_sshd_line(&rec.message) else {
            return Vec::new();
        };
        if self.dedup_enabled && self.dedup.is_duplicate(rec) {
            return Vec::new();
        }
        self.handle(ev, rec)
    }

    fn conn_key(pid: Option<u32>, ip: Option<IpAddr>, port: Option<u16>) -> Option<ConnKey> {
        match (pid, ip, port) {
            (Some(pid), _, _) => Some(ConnKey::Pid(pid)),
            (None, Some(ip), Some(port)) => Some(ConnKey::Addr(ip, port)),
            (None, Some(ip), None) => Some(ConnKey::Ip(ip)),
            (None, None, _) => None,
        }
    }

    fn conn(&mut self, key: ConnKey, ip: Option<IpAddr>, ts: DateTime<Utc>) -> &mut ConnState {
        if self.conns.len() >= MAX_CONNS && !self.conns.contains_key(&key) {
            let cutoff = ts - Duration::seconds(120);
            self.conns
                .retain(|_, c| c.last_seen.is_some_and(|t| t >= cutoff));
            if self.conns.len() >= MAX_CONNS {
                self.conns.clear();
            }
        }
        let c = self.conns.entry(key).or_default();
        // PID reuse with a different peer: start over.
        if let (Some(old), Some(new)) = (c.ip, ip) {
            if old != new {
                *c = ConnState::default();
            }
        }
        if c.ip.is_none() {
            c.ip = ip;
        }
        c.last_seen = Some(ts);
        c
    }

    fn handle(&mut self, ev: SshEvent, rec: &LogRecord) -> Vec<ThreatEvent> {
        let ts = rec.ts;
        let rep = rec.repeat.clamp(1, MAX_REPEAT);
        let ip = ev.ip();
        let port = ev.port();
        let Some(key) = Self::conn_key(rec.pid, ip, port) else {
            return Vec::new();
        };
        let keyed_by_pid = matches!(key, ConnKey::Pid(_));
        let mut out = Vec::new();
        let attempt = |ip, user: Option<String>, port, kind, count, heavy| Attempt {
            ip,
            ts,
            user,
            port,
            kind,
            source: rec.source,
            count,
            heavy,
        };

        match ev {
            SshEvent::InvalidUser { user, ip, port } => {
                let c = self.conn(key, Some(ip), ts);
                c.counted += rep;
                c.invalid_credit = true;
                out.extend(self.attempt(attempt(ip, Some(user), port, "invalid_user", rep, true)));
            }
            SshEvent::DisallowedUser { user, ip, .. } => {
                let c = self.conn(key, Some(ip), ts);
                c.counted += rep;
                c.invalid_credit = true;
                out.extend(self.attempt(attempt(
                    ip,
                    Some(user),
                    None,
                    "disallowed_user",
                    rep,
                    true,
                )));
            }
            SshEvent::FailedAuth {
                user,
                ip,
                port,
                method,
                invalid_user,
            } => {
                let c = self.conn(key, Some(ip), ts);
                if method == "none" {
                    return out;
                }
                let mut n = rep;
                if c.invalid_credit {
                    c.invalid_credit = false;
                    n -= 1;
                }
                if n == 0 {
                    return out;
                }
                c.counted += n;
                let heavy = invalid_user || user == "root";
                out.extend(self.attempt(attempt(ip, Some(user), port, "failed_auth", n, heavy)));
            }
            SshEvent::PreauthClose {
                user,
                ip,
                port,
                invalid_user,
            } => {
                let c = self.conn(key, Some(ip), ts);
                if c.counted == 0 {
                    c.counted = 1;
                    let heavy = invalid_user || user.as_deref() == Some("root");
                    out.extend(self.attempt(attempt(ip, user, port, "preauth_close", 1, heavy)));
                }
            }
            SshEvent::MaxAuthExceeded {
                user,
                ip,
                port,
                invalid_user,
            } => {
                let c = self.conn(key, Some(ip), ts);
                if c.counted == 0 {
                    c.counted = 1;
                    let heavy = invalid_user || user.as_deref() == Some("root");
                    out.extend(self.attempt(attempt(
                        ip,
                        user,
                        port,
                        "max_auth_exceeded",
                        1,
                        heavy,
                    )));
                }
            }
            SshEvent::ProtocolProbe { ip, port, reason } => {
                let c = self.conn(key, ip, ts);
                if c.probe_counted {
                    return out;
                }
                match ip {
                    Some(ip) => {
                        c.probe_counted = true;
                        c.pending_probe = None;
                        out.extend(self.probe(ip, ts, port, reason, rec.source));
                    }
                    None => {
                        // Only attributable through the PID.
                        if keyed_by_pid {
                            c.pending_probe = Some(reason);
                        }
                    }
                }
            }
            SshEvent::ConnectionClosed { ip, port } => {
                let c = self.conn(key, Some(ip), ts);
                if let Some(reason) = c.pending_probe.take() {
                    if !c.probe_counted {
                        c.probe_counted = true;
                        out.extend(self.probe(ip, ts, port, reason, rec.source));
                    }
                }
            }
            SshEvent::Accepted {
                user,
                ip,
                port,
                method,
            } => {
                out.extend(self.accepted(&user, ip, port, &method, rec.source));
            }
        }
        out
    }

    /// Feed one counted attempt into the fast and slow windows.
    ///
    /// v4 WP-C: every counted attempt from a public IP also yields one
    /// Low-severity per-attempt event (`ssh_invalid_user` for invalid,
    /// disallowed or root users, `ssh_failed_auth` otherwise) with
    /// `signal_count` = attempts. They never block on their own (default
    /// override `log`) but feed the reputation engine, which catches
    /// distributed botnets making 1-2 attempts per IP.
    fn attempt(&mut self, a: Attempt) -> Vec<ThreatEvent> {
        let mut out = Vec::new();
        if !is_private(&a.ip) {
            out.push(per_attempt_event(&a));
        }
        let hit = |weight: u32| Hit {
            ts: a.ts,
            user: a.user.clone(),
            port: a.port,
            detail: a.kind,
            attempts: a.count,
            weight,
        };

        let (window, threshold) = (self.cfg.window, self.cfg.threshold);
        let w = self.attempts.entry(a.ip).or_default();
        if w.push(hit(a.count), window, threshold) {
            out.push(brute_force_event(
                a.ip, w, threshold, window, a.source, "burst",
            ));
        }

        let (swindow, sthreshold) = (self.cfg.slow_window, self.cfg.slow_threshold);
        if sthreshold > 0 && !canonicalize(a.ip).is_loopback() {
            let weight = a
                .count
                .saturating_mul(if a.heavy { HEAVY_WEIGHT } else { 1 });
            let w = self.slow.entry(a.ip).or_default();
            if w.push(hit(weight), swindow, sthreshold) {
                out.push(brute_force_event(
                    a.ip,
                    w,
                    sthreshold,
                    swindow,
                    a.source,
                    "low_and_slow",
                ));
            }
        }
        out
    }

    fn probe(
        &mut self,
        ip: IpAddr,
        ts: DateTime<Utc>,
        port: Option<u16>,
        reason: &'static str,
        source: Source,
    ) -> Option<ThreatEvent> {
        let window = self.cfg.window;
        let w = self.probes.entry(ip).or_default();
        let hit = Hit {
            ts,
            user: None,
            port,
            detail: reason,
            attempts: 1,
            weight: 1,
        };
        if !w.push(hit, window, PROBE_THRESHOLD) {
            return None;
        }
        let count = w.hits.len();
        let mut reasons: Vec<&str> = w
            .hits
            .iter()
            .map(|h| h.detail)
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        reasons.sort_unstable();
        // There is no dedicated ThreatType for this (adding one would require
        // touching the response engine's exhaustive key map); it is reported
        // as a scanner probe against sshd, tagged `ssh_protocol_probe`.
        Some(
            ThreatEvent::new(
                ThreatType::ScannerProbe,
                "auth",
                format!(
                    "SSH protocol probe burst: {} malformed/aborted handshakes from {} within {}s",
                    count,
                    ip,
                    window.num_seconds()
                ),
            )
            .with_severity(ThreatSeverity::Medium)
            .with_source_ip(ip)
            .with_target("sshd")
            .with_detail("probe_type", "ssh_protocol_probe")
            .with_detail("probe_count", count.to_string())
            // WP-C: reputation adds ssh_protocol_probe (15) per probe, so a
            // real burst (>= PROBE_THRESHOLD = 10) reaches the threshold.
            .with_detail("signal_count", count.to_string())
            .with_detail("threshold", PROBE_THRESHOLD.to_string())
            .with_detail("reasons", reasons.join(","))
            .with_detail("detection_source", source.as_str()),
        )
    }

    fn accepted(
        &mut self,
        user: &str,
        ip: IpAddr,
        port: Option<u16>,
        method: &str,
        source: Source,
    ) -> Vec<ThreatEvent> {
        let mut out = Vec::new();
        // Trust only from journald (UID-0-attested) records; see module docs.
        if source == Source::Journald {
            self.trust_candidates.push((ip, user.to_string()));
        }
        let port_s = port.map(|p| p.to_string()).unwrap_or_default();

        if self.cfg.alert_root_login && user == "root" {
            out.push(
                ThreatEvent::new(
                    ThreatType::RootLogin,
                    "auth",
                    format!("Root login accepted from {}", ip),
                )
                .with_source_ip(ip)
                .with_target("root")
                .with_detail("auth_method", method)
                .with_detail("source_port", port_s.clone())
                .with_detail("detection_source", source.as_str()),
            );
        }
        if self.cfg.alert_new_ip && !is_private(&ip) {
            out.push(
                ThreatEvent::new(
                    ThreatType::LoginAnomaly,
                    "auth",
                    format!("Successful login for '{}' from external IP {}", user, ip),
                )
                .with_severity(ThreatSeverity::Info)
                .with_source_ip(ip)
                .with_target(user)
                .with_detail("login_type", "external_ip")
                .with_detail("auth_method", method)
                .with_detail("source_port", port_s)
                .with_detail("detection_source", source.as_str()),
            );
        }
        out
    }

    /// Drop expired windows, connection state and dedup entries.
    pub fn prune(&mut self, now: DateTime<Utc>) {
        for (map, window) in [
            (&mut self.attempts, self.cfg.window),
            (&mut self.slow, self.cfg.slow_window),
            (&mut self.probes, self.cfg.window),
        ] {
            map.retain(|_, w| {
                w.prune(now, window);
                !w.hits.is_empty()
            });
        }
        let cutoff = now - Duration::seconds(STATE_RETENTION_SECS);
        self.conns
            .retain(|_, c| c.last_seen.is_some_and(|t| t >= cutoff));
        self.dedup.prune(now);
    }

    /// Number of IPs currently tracked (all windows). For tests/metrics.
    pub fn tracked_ips(&self) -> usize {
        self.attempts.len() + self.slow.len() + self.probes.len()
    }
}

/// Build the `brute_force` event for a window that just crossed.
/// Low-severity per-attempt event (see [`AuthAnalyzer::attempt`]).
fn per_attempt_event(a: &Attempt) -> ThreatEvent {
    let (tt, what) = if a.heavy {
        (ThreatType::SshInvalidUser, "invalid/root/disallowed user")
    } else {
        (ThreatType::SshFailedAuth, "failed authentication")
    };
    let user: String = a.user.as_deref().unwrap_or("").chars().take(64).collect();
    ThreatEvent::new(
        tt,
        "auth",
        format!(
            "SSH {} for '{}' from {} ({} attempt(s))",
            what, user, a.ip, a.count
        ),
    )
    .with_severity(ThreatSeverity::Low)
    .with_source_ip(a.ip)
    .with_target("sshd")
    .with_detail("username", user)
    .with_detail("attempt_kind", a.kind)
    .with_detail("signal_count", a.count.to_string())
    .with_detail(
        "source_port",
        a.port.map(|p| p.to_string()).unwrap_or_default(),
    )
    .with_detail("detection_source", a.source.as_str())
}

fn brute_force_event(
    ip: IpAddr,
    w: &IpWindow,
    threshold: usize,
    window: Duration,
    source: Source,
    pattern: &'static str,
) -> ThreatEvent {
    let attempts: u64 = w.hits.iter().map(|h| u64::from(h.attempts)).sum();
    let score = w.total();
    let mut users: Vec<&str> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    for h in &w.hits {
        if let Some(u) = h.user.as_deref() {
            if seen.len() < MAX_USERS_PER_IP && seen.insert(u) {
                users.push(u);
            }
        }
    }
    let sample: Vec<String> = users
        .iter()
        .take(20)
        .map(|u| {
            if u.is_empty() {
                "<empty>".to_string()
            } else {
                u.chars().take(64).collect()
            }
        })
        .collect();
    let first = w.hits.iter().map(|h| h.ts).min();
    let last = w.hits.iter().map(|h| h.ts).max();
    let (first, last) = match (first, last) {
        (Some(f), Some(l)) => (f, l),
        _ => (Utc::now(), Utc::now()),
    };
    let source_port = w
        .hits
        .iter()
        .rev()
        .find_map(|h| h.port)
        .map(|p| p.to_string())
        .unwrap_or_default();
    let mut kinds: Vec<&str> = w
        .hits
        .iter()
        .map(|h| h.detail)
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    kinds.sort_unstable();

    let description = match pattern {
        "low_and_slow" => format!(
            "SSH low-and-slow brute force: {} attempts (weighted score {}) from {} within {}h",
            attempts,
            score,
            ip,
            window.num_hours()
        ),
        _ => format!(
            "SSH brute force detected: {} failed attempts from {} within {}s",
            attempts,
            ip,
            window.num_seconds()
        ),
    };

    ThreatEvent::new(ThreatType::BruteForce, "auth", description)
        .with_severity(ThreatSeverity::High)
        .with_source_ip(ip)
        .with_target("sshd")
        .with_detail("pattern", pattern)
        .with_detail("failed_count", attempts.to_string())
        .with_detail("weighted_score", score.to_string())
        .with_detail("threshold", threshold.to_string())
        .with_detail("window_config_seconds", window.num_seconds().to_string())
        .with_detail("usernames_targeted", sample.join(", "))
        .with_detail("unique_usernames_count", seen.len().to_string())
        .with_detail("source_port", source_port)
        .with_detail("attempt_kinds", kinds.join(","))
        .with_detail("window_seconds", (last - first).num_seconds().to_string())
        .with_detail("first_attempt", first.to_rfc3339())
        .with_detail("last_attempt", last.to_rfc3339())
        .with_detail("detection_source", source.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fast window only (slow window disabled), as before v4 follow-up.
    fn cfg(threshold: usize) -> AnalyzerConfig {
        AnalyzerConfig {
            threshold,
            window: Duration::seconds(300),
            slow_threshold: 0,
            ..AnalyzerConfig::default()
        }
    }

    /// Slow window only (fast window disabled).
    fn slow_cfg() -> AnalyzerConfig {
        AnalyzerConfig {
            threshold: 0,
            ..AnalyzerConfig::default()
        }
    }

    fn rec(ts: DateTime<Utc>, pid: u32, msg: &str, source: Source) -> LogRecord {
        LogRecord::new(ts, Some(pid), msg.to_string(), source)
    }

    fn feed(a: &mut AuthAnalyzer, recs: &[LogRecord]) -> Vec<ThreatEvent> {
        recs.iter().flat_map(|r| a.ingest(r)).collect()
    }

    fn brute(events: &[ThreatEvent]) -> Vec<&ThreatEvent> {
        events
            .iter()
            .filter(|e| e.threat_type == ThreatType::BruteForce)
            .collect()
    }

    #[test]
    fn root_password_spray_emits_once_at_threshold() {
        let mut a = AuthAnalyzer::new(cfg(5));
        let t0 = Utc::now();
        let mut events = Vec::new();
        for i in 0..12u32 {
            events.extend(a.ingest(&rec(
                t0 + Duration::seconds(i as i64),
                1000 + i,
                &format!(
                    "Failed password for invalid user root from 203.0.113.82 port {} ssh2",
                    51000 + i
                ),
                Source::Journald,
            )));
        }
        let bf = brute(&events);
        assert_eq!(bf.len(), 1, "emit exactly once per window crossing");
        assert_eq!(bf[0].severity, ThreatSeverity::High);
        assert_eq!(bf[0].source_ip, Some("203.0.113.82".parse().unwrap()));
        assert_eq!(bf[0].details["failed_count"], "5");
        assert_eq!(bf[0].details["detection_source"], "journald");
    }

    #[test]
    fn invalid_user_plus_failed_password_counts_once() {
        let mut a = AuthAnalyzer::new(cfg(3));
        let t0 = Utc::now();
        let mut events = Vec::new();
        // Two connections, each: Invalid user + Failed password + close.
        for (pid, port) in [(10u32, 1u16), (11, 2)] {
            events.extend(feed(
                &mut a,
                &[
                    rec(
                        t0,
                        pid,
                        &format!("Invalid user admin from 1.2.3.4 port {port}"),
                        Source::Journald,
                    ),
                    rec(
                        t0,
                        pid,
                        &format!(
                            "Failed none for invalid user admin from 1.2.3.4 port {port} ssh2"
                        ),
                        Source::Journald,
                    ),
                    rec(
                        t0,
                        pid,
                        &format!(
                            "Failed password for invalid user admin from 1.2.3.4 port {port} ssh2"
                        ),
                        Source::Journald,
                    ),
                    rec(
                        t0,
                        pid,
                        &format!(
                            "Connection closed by invalid user admin 1.2.3.4 port {port} [preauth]"
                        ),
                        Source::Journald,
                    ),
                ],
            ));
        }
        // 2 attempts < threshold 3
        assert!(brute(&events).is_empty());
        // A third connection crosses it.
        let ev = feed(
            &mut a,
            &[rec(
                t0,
                12,
                "Invalid user  from 1.2.3.4 port 3",
                Source::Journald,
            )],
        );
        assert_eq!(brute(&ev).len(), 1);
        assert_eq!(brute(&ev)[0].details["failed_count"], "3");
        assert!(brute(&ev)[0].details["usernames_targeted"].contains("<empty>"));
    }

    #[test]
    fn max_auth_tries_counts_each_password() {
        let mut a = AuthAnalyzer::new(cfg(6));
        let t0 = Utc::now();
        let mut recs: Vec<LogRecord> = (0..6)
            .map(|_| {
                rec(
                    t0,
                    77,
                    "Failed password for root from 9.9.9.9 port 5 ssh2",
                    Source::Journald,
                )
            })
            .collect();
        recs.push(rec(t0, 77, "error: maximum authentication attempts exceeded for root from 9.9.9.9 port 5 ssh2 [preauth]", Source::Journald));
        recs.push(rec(t0, 77, "Disconnecting authenticating user root 9.9.9.9 port 5: Too many authentication failures [preauth]", Source::Journald));
        let ev = feed(&mut a, &recs);
        assert_eq!(brute(&ev).len(), 1);
        assert_eq!(brute(&ev)[0].details["failed_count"], "6");
    }

    #[test]
    fn key_only_bot_counts_preauth_close() {
        let mut a = AuthAnalyzer::new(cfg(3));
        let t0 = Utc::now();
        let recs: Vec<LogRecord> = (0..3)
            .map(|i| {
                rec(
                    t0,
                    200 + i,
                    &format!(
                        "Connection closed by authenticating user root 5.6.7.8 port {} [preauth]",
                        100 + i
                    ),
                    Source::Journald,
                )
            })
            .collect();
        let ev = feed(&mut a, &recs);
        assert_eq!(brute(&ev).len(), 1);
    }

    #[test]
    fn rearm_only_after_window_clears() {
        let mut a = AuthAnalyzer::new(cfg(3));
        let t0 = Utc::now();
        let line =
            |port: u32| format!("Failed password for root from 2001:db8::7 port {port} ssh2");
        let mut n = 0u32;
        let mut at = |a: &mut AuthAnalyzer, secs: i64| {
            n += 1;
            a.ingest(&rec(
                t0 + Duration::seconds(secs),
                n,
                &line(n),
                Source::Journald,
            ))
        };
        let mut count = 0;
        // Continuous attack every 60s for 20 minutes: one alert only.
        for s in (0..1200).step_by(60) {
            count += brute(&at(&mut a, s)).len();
        }
        assert_eq!(count, 1);
        // Silence for > window, then a new burst: alert again.
        let mut count2 = 0;
        for s in [1600, 1601, 1602] {
            count2 += brute(&at(&mut a, s)).len();
        }
        assert_eq!(count2, 1);
    }

    #[test]
    fn spread_out_attempts_do_not_trigger() {
        let mut a = AuthAnalyzer::new(cfg(3));
        let t0 = Utc::now();
        let mut ev = Vec::new();
        for i in 0..5 {
            ev.extend(a.ingest(&rec(
                t0 + Duration::seconds(i * 400),
                i as u32,
                "Failed password for root from 1.1.1.1 port 1 ssh2",
                Source::Journald,
            )));
        }
        assert!(brute(&ev).is_empty());
    }

    #[test]
    fn cross_source_dedup() {
        let mut a = AuthAnalyzer::new(cfg(4));
        let t0 = Utc::now();
        let msg = "Failed password for root from 4.4.4.4 port 9 ssh2";
        // Same connection, 3 tries: journald and a forwarded file copy.
        let mut ev = Vec::new();
        for _ in 0..3 {
            ev.extend(a.ingest(&rec(t0, 55, msg, Source::Journald)));
        }
        for _ in 0..3 {
            ev.extend(a.ingest(&rec(t0 + Duration::seconds(1), 55, msg, Source::File)));
        }
        // Only 3 attempts counted, below threshold 4.
        assert!(brute(&ev).is_empty());
        // The 4th real attempt (journald) crosses it.
        let ev = a.ingest(&rec(t0, 55, msg, Source::Journald));
        assert_eq!(brute(&ev).len(), 1);
    }

    #[test]
    fn same_source_repeats_are_not_deduped() {
        let mut a = AuthAnalyzer::new(cfg(3));
        let t0 = Utc::now();
        let msg = "Failed password for root from 4.4.4.4 port 9 ssh2";
        let ev: Vec<_> = (0..3)
            .flat_map(|_| a.ingest(&rec(t0, 55, msg, Source::File)))
            .collect();
        assert_eq!(brute(&ev).len(), 1);
    }

    #[test]
    fn protocol_probe_burst() {
        let mut a = AuthAnalyzer::new(cfg(5));
        let t0 = Utc::now();
        let mut ev = Vec::new();
        for i in 0..10u32 {
            let pid = 3000 + i;
            // kex line without IP, attributed via the close line of the same PID.
            ev.extend(a.ingest(&rec(
                t0,
                pid,
                "error: kex_exchange_identification: Connection closed by remote host",
                Source::Journald,
            )));
            ev.extend(a.ingest(&rec(
                t0,
                pid,
                &format!("Connection closed by 45.1.1.1 port {}", 4000 + i),
                Source::Journald,
            )));
        }
        let probes: Vec<_> = ev
            .iter()
            .filter(|e| {
                e.details.get("probe_type").map(String::as_str) == Some("ssh_protocol_probe")
            })
            .collect();
        assert_eq!(probes.len(), 1);
        assert_eq!(probes[0].severity, ThreatSeverity::Medium);
        assert_eq!(probes[0].source_ip, Some("45.1.1.1".parse().unwrap()));
        assert!(brute(&ev).is_empty(), "probes are not auth attempts");
        // WP-C: the burst scores 15 x 10 = 150 in the reputation engine.
        assert_eq!(probes[0].details["signal_count"], "10");
        let mut rep = crate::core::reputation::ReputationEngine::default();
        let blk = rep.evaluate(probes[0], t0, false, false);
        assert!(blk.is_some(), "a real protocol-probe burst must block");
    }

    fn attempts_of(events: &[ThreatEvent]) -> Vec<&ThreatEvent> {
        events
            .iter()
            .filter(|e| {
                matches!(
                    e.threat_type,
                    ThreatType::SshInvalidUser | ThreatType::SshFailedAuth
                )
            })
            .collect()
    }

    #[test]
    fn per_attempt_events_for_public_ips_only() {
        let mut a = AuthAnalyzer::new(cfg(50));
        let t0 = Utc::now();
        let ev = feed(
            &mut a,
            &[
                rec(
                    t0,
                    1,
                    "Invalid user oracle from 203.0.113.20 port 1",
                    Source::Journald,
                ),
                // Same guess as the Invalid user line: not double counted.
                rec(
                    t0,
                    1,
                    "Failed password for invalid user oracle from 203.0.113.20 port 1 ssh2",
                    Source::Journald,
                ),
                rec(
                    t0,
                    2,
                    "Failed password for root from 198.51.100.21 port 2 ssh2",
                    Source::Journald,
                ),
                rec(
                    t0,
                    3,
                    "User admin from 203.0.113.22 not allowed because not listed in AllowUsers",
                    Source::Journald,
                ),
                rec(
                    t0,
                    4,
                    "Failed password for chris from 198.51.100.23 port 4 ssh2",
                    Source::Journald,
                ),
                // Loopback (cloudflared) and private sources emit nothing.
                rec(
                    t0,
                    5,
                    "Failed password for chris from 127.0.0.1 port 5 ssh2",
                    Source::Journald,
                ),
                rec(
                    t0,
                    6,
                    "Invalid user x from 192.168.1.9 port 6",
                    Source::Journald,
                ),
            ],
        );
        let at = attempts_of(&ev);
        let kinds: Vec<(String, ThreatType)> = at
            .iter()
            .map(|e| (e.source_ip.unwrap().to_string(), e.threat_type.clone()))
            .collect();
        assert_eq!(
            kinds,
            vec![
                ("203.0.113.20".to_string(), ThreatType::SshInvalidUser),
                ("198.51.100.21".to_string(), ThreatType::SshInvalidUser),
                ("203.0.113.22".to_string(), ThreatType::SshInvalidUser),
                ("198.51.100.23".to_string(), ThreatType::SshFailedAuth),
            ]
        );
        assert!(at.iter().all(|e| e.severity == ThreatSeverity::Low));
        assert_eq!(at[0].details["signal_count"], "1");
        assert!(brute(&ev).is_empty());
    }

    #[test]
    fn two_invalid_user_attempts_reach_reputation_threshold() {
        // Distributed botnet: 2 tries per IP never trip brute_force, but
        // ssh_invalid_user (50 each) blocks via reputation.
        let mut a = AuthAnalyzer::new(AnalyzerConfig::default());
        let mut rep = crate::core::reputation::ReputationEngine::default();
        let t0 = Utc::now();
        let mut blocks = 0;
        for (i, ip) in ["203.0.113.30", "203.0.113.30", "198.51.100.31"]
            .iter()
            .enumerate()
        {
            let ev = a.ingest(&rec(
                t0 + Duration::seconds(i as i64),
                100 + i as u32,
                &format!("Invalid user admin from {ip} port {}", 40000 + i),
                Source::Journald,
            ));
            assert!(brute(&ev).is_empty());
            for e in attempts_of(&ev) {
                if rep.evaluate(e, t0, false, false).is_some() {
                    blocks += 1;
                }
            }
        }
        assert_eq!(blocks, 1, "only the IP with two attempts is blocked");
    }

    #[test]
    fn probe_counted_once_per_connection() {
        let mut a = AuthAnalyzer::new(cfg(5));
        let t0 = Utc::now();
        let mut ev = Vec::new();
        for i in 0..9u32 {
            let pid = 5000 + i;
            ev.extend(a.ingest(&rec(
                t0,
                pid,
                "error: kex_exchange_identification: banner line contains invalid characters",
                Source::Journald,
            )));
            ev.extend(a.ingest(&rec(
                t0,
                pid,
                &format!(
                    "banner exchange: Connection from 45.2.2.2 port {}: invalid format",
                    i
                ),
                Source::Journald,
            )));
            ev.extend(a.ingest(&rec(
                t0,
                pid,
                &format!("Connection closed by 45.2.2.2 port {}", i),
                Source::Journald,
            )));
        }
        // 9 connections = 9 probes < 10
        assert!(ev.is_empty());
    }

    #[test]
    fn accepted_login_events_and_trust_candidates() {
        let mut a = AuthAnalyzer::new(cfg(5));
        let t0 = Utc::now();
        let ev = a.ingest(&rec(
            t0,
            1,
            "Accepted password for chris from 127.0.0.1 port 39804 ssh2",
            Source::Journald,
        ));
        assert!(ev.is_empty(), "loopback non-root login is silent");
        let ev = a.ingest(&rec(
            t0,
            2,
            "Accepted publickey for root from 8.8.8.8 port 1 ssh2: ED25519 SHA256:x",
            Source::Journald,
        ));
        assert!(ev.iter().any(|e| e.threat_type == ThreatType::RootLogin));
        assert!(ev.iter().any(
            |e| e.threat_type == ThreatType::LoginAnomaly && e.severity == ThreatSeverity::Info
        ));
        let cands = a.take_trust_candidates();
        assert_eq!(cands.len(), 2);
        assert!(a.take_trust_candidates().is_empty());
    }

    #[test]
    fn prune_drops_old_state() {
        let mut a = AuthAnalyzer::new(cfg(5));
        let t0 = Utc::now();
        a.ingest(&rec(
            t0,
            1,
            "Failed password for root from 1.2.3.4 port 1 ssh2",
            Source::Journald,
        ));
        assert_eq!(a.tracked_ips(), 1);
        a.prune(t0 + Duration::seconds(1000));
        assert_eq!(a.tracked_ips(), 0);
        assert!(a.conns.is_empty());
        assert_eq!(a.dedup.total, 0);
    }

    #[test]
    fn zero_threshold_never_fires() {
        let mut a = AuthAnalyzer::new(cfg(0));
        let t0 = Utc::now();
        let ev: Vec<_> = (0..20)
            .flat_map(|i| {
                a.ingest(&rec(
                    t0,
                    i,
                    "Failed password for root from 1.2.3.4 port 1 ssh2",
                    Source::Journald,
                ))
            })
            .collect();
        assert!(brute(&ev).is_empty());
    }

    #[test]
    fn file_accepted_never_creates_trust() {
        let mut a = AuthAnalyzer::new(cfg(5));
        let t0 = Utc::now();
        let ev = a.ingest(&rec(
            t0,
            2,
            "Accepted publickey for chris from 8.8.8.8 port 1 ssh2",
            Source::File,
        ));
        // Alerts still fire from file sources...
        assert!(ev.iter().any(|e| e.threat_type == ThreatType::LoginAnomaly));
        // ...but trust is never created from them.
        assert!(a.take_trust_candidates().is_empty());
    }

    #[test]
    fn repeat_count_is_weighted_not_cloned() {
        let mut a = AuthAnalyzer::new(cfg(5));
        let mut r = rec(
            Utc::now(),
            9,
            "Failed password for root from 9.8.7.6 port 22 ssh2",
            Source::File,
        );
        r.repeat = 5;
        let ev = a.ingest(&r);
        assert_eq!(brute(&ev).len(), 1);
        assert_eq!(brute(&ev)[0].details["failed_count"], "5");
        // One hit stored, not five.
        assert_eq!(
            a.attempts[&"9.8.7.6".parse::<IpAddr>().unwrap()].hits.len(),
            1
        );
        // Absurd counts are clamped.
        let mut r2 = r.clone();
        r2.message = "Failed password for root from 9.8.7.5 port 22 ssh2".into();
        r2.repeat = u32::MAX;
        let ev = a.ingest(&r2);
        assert_eq!(
            brute(&ev)[0].details["failed_count"],
            MAX_REPEAT.to_string()
        );
    }

    /// 203.0.113.82-style: one root attempt every ~2 hours. Fast window
    /// never sees more than 1; slow window (weight 2 for root/invalid)
    /// crosses 8 at the 4th attempt.
    #[test]
    fn low_and_slow_root_attacker() {
        let mut a = AuthAnalyzer::new(AnalyzerConfig::default());
        let t0 = Utc::now();
        let mut events = Vec::new();
        for i in 0..10u32 {
            let ts = t0 + Duration::hours(2 * i as i64);
            let pid = 100 + i;
            events.extend(a.ingest(&rec(
                ts,
                pid,
                "User root from 203.0.113.82 not allowed because not listed in AllowUsers",
                Source::Journald,
            )));
            events.extend(a.ingest(&rec(
                ts,
                pid,
                &format!(
                    "Failed password for invalid user root from 203.0.113.82 port {} ssh2",
                    50000 + i
                ),
                Source::Journald,
            )));
            events.extend(a.ingest(&rec(
                ts,
                pid,
                "Received disconnect from 203.0.113.82 port 50000:11: Bye Bye [preauth]",
                Source::Journald,
            )));
            events.extend(a.ingest(&rec(
                ts,
                pid,
                &format!(
                    "Disconnected from invalid user root 203.0.113.82 port {} [preauth]",
                    50000 + i
                ),
                Source::Journald,
            )));
        }
        let bf = brute(&events);
        assert_eq!(bf.len(), 1, "one low-and-slow event, no burst");
        assert_eq!(bf[0].details["pattern"], "low_and_slow");
        assert_eq!(bf[0].severity, ThreatSeverity::High);
        // 4 connections x 1 attempt (not-allowed + failed counted once) x weight 2
        assert_eq!(bf[0].details["failed_count"], "4");
        assert_eq!(bf[0].details["weighted_score"], "8");
    }

    #[test]
    fn disallowed_user_and_failed_password_count_once() {
        let mut a = AuthAnalyzer::new(cfg(2));
        let t0 = Utc::now();
        let ev = feed(
            &mut a,
            &[
                rec(t0, 1, "User root from 1.2.3.4 not allowed because not listed in AllowUsers", Source::Journald),
                rec(t0, 1, "Failed password for invalid user root from 1.2.3.4 port 5 ssh2", Source::Journald),
                rec(t0, 1, "Disconnecting invalid user root 1.2.3.4 port 5: Too many authentication failures [preauth]", Source::Journald),
            ],
        );
        assert!(brute(&ev).is_empty(), "1 attempt < 2");
        let ev = a.ingest(&rec(
            t0,
            1,
            "Failed password for invalid user root from 1.2.3.4 port 5 ssh2",
            Source::Journald,
        ));
        assert_eq!(
            brute(&ev).len(),
            1,
            "second password on same connection counts"
        );
    }

    #[test]
    fn slow_window_ordinary_user_weighs_one_and_rearms() {
        let mut a = AuthAnalyzer::new(slow_cfg());
        let t0 = Utc::now();
        let mut n = 0u32;
        let mut fire = |a: &mut AuthAnalyzer, h: i64| {
            n += 1;
            brute(&a.ingest(&rec(
                t0 + Duration::hours(h),
                n,
                &format!("Failed password for chris from 81.57.46.86 port {n} ssh2"),
                Source::Journald,
            )))
            .len()
        };
        let mut count = 0;
        for h in 0..7 {
            count += fire(&mut a, h);
        }
        assert_eq!(count, 0, "7 ordinary attempts < 8");
        count += fire(&mut a, 7);
        assert_eq!(count, 1);
        // Keeps going within 24h: no repeat.
        for h in 8..20 {
            count += fire(&mut a, h);
        }
        assert_eq!(count, 1);
        // Quiet for > 24h, then 8 more: fires again.
        for h in 50..58 {
            count += fire(&mut a, h);
        }
        assert_eq!(count, 2);
    }

    #[test]
    fn slow_window_ignores_loopback() {
        let mut a = AuthAnalyzer::new(slow_cfg());
        let t0 = Utc::now();
        let ev: Vec<_> = (0..30u32)
            .flat_map(|i| {
                a.ingest(&rec(
                    t0 + Duration::minutes(30 * i as i64),
                    i,
                    "Failed password for root from 127.0.0.1 port 5 ssh2",
                    Source::Journald,
                ))
            })
            .collect();
        assert!(brute(&ev).is_empty());
    }
}
