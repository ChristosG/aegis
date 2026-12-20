//! AbuseIPDB reporting (Aegis v4 WP-E).
//!
//! Opt-in: nothing leaves the host unless `[abuseipdb] enabled = true` *and*
//! an API key is configured (config or `AEGIS_ABUSEIPDB_KEY`).
//!
//! Design:
//! - [`decide`] / [`AbuseIpdbReporter::should_report`] are pure decisions
//!   (enabled, severity, block installed, public IP, whitelist, backoff,
//!   daily limit, per-IP cooldown).
//! - [`build_comment`] produces a sanitized comment that never includes the
//!   event's free-text description (which can contain local paths, vhost
//!   names or our own addresses). Only the threat type, a fixed phrase and
//!   the attacker's own request path (redacted + truncated) are sent.
//! - [`build_report_request`] constructs the HTTP request as plain data so
//!   it can be unit-tested without any network access.
//! - [`AbuseIpdbReporter::submit`] reserves the quota synchronously, then
//!   spawns the HTTP call so the daemon event loop never waits on it.
//! - State (per-IP last report, today's count, last 50 reports, backoff) is
//!   persisted to `data_dir/abuseipdb_state.json` with mode 0600.
//!
//! The API key is never logged, serialized into state, or returned by the
//! dashboard API.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use chrono::{DateTime, NaiveDate, SecondsFormat, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};

use crate::config::schema::{default_abuseipdb_categories, AbuseIpdbConfig, ResponseConfig};
use crate::core::threat::{ThreatEvent, ThreatSeverity};

/// AbuseIPDB v2 report endpoint.
pub const REPORT_URL: &str = "https://api.abuseipdb.com/api/v2/report";
/// State file name inside `general.data_dir`.
pub const STATE_FILE: &str = "abuseipdb_state.json";
/// Environment variable that overrides `[abuseipdb] api_key`.
pub const KEY_ENV: &str = "AEGIS_ABUSEIPDB_KEY";
/// How many past reports are kept in the persisted ring buffer.
pub const RING_CAPACITY: usize = 50;
/// AbuseIPDB's maximum comment length.
pub const MAX_COMMENT_CHARS: usize = 1024;
/// Maximum length of the attacker request path included in a comment.
pub const MAX_PATH_CHARS: usize = 120;
/// Hard timeout for one report request.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Default backoff after a 429 without a usable Retry-After header.
const DEFAULT_429_BACKOFF_SECS: i64 = 15 * 60;
/// Backoff after an authentication failure (bad key), to avoid hammering.
const AUTH_FAILURE_BACKOFF_SECS: i64 = 60 * 60;

// ---------------------------------------------------------------------------
// Decision types
// ---------------------------------------------------------------------------

/// Whether the triggering block actually installed a firewall rule.
///
/// Built from `bool` (the engine compares blocked state before/after
/// `respond()`) or directly from a [`crate::response::BlockOutcome`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockInstalled(pub bool);

impl From<bool> for BlockInstalled {
    fn from(b: bool) -> Self {
        BlockInstalled(b)
    }
}

impl From<&crate::response::BlockOutcome> for BlockInstalled {
    fn from(outcome: &crate::response::BlockOutcome) -> Self {
        BlockInstalled(outcome.did_install_rule())
    }
}

/// Result of [`decide`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Report the event with these AbuseIPDB categories.
    Report { categories: Vec<u8> },
    /// Do not report, with the reason.
    Skip(SkipReason),
}

/// Why an event is not reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    Disabled,
    NoApiKey,
    NoSourceIp,
    /// Threat type not in `report_threat_types` (spoofable or not an
    /// observed inbound attack).
    ThreatTypeNotAllowed,
    BelowMinSeverity,
    BlockNotInstalled,
    NotPublicIp,
    Whitelisted,
    BackingOff,
    DailyLimit,
    Cooldown,
}

/// Where the effective API key comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    Env,
    Config,
    None,
}

impl KeySource {
    pub fn as_str(&self) -> &'static str {
        match self {
            KeySource::Env => "env",
            KeySource::Config => "config",
            KeySource::None => "none",
        }
    }
}

/// Resolve the effective API key: a non-empty env override wins over config.
pub fn resolve_api_key_from(
    cfg: &AbuseIpdbConfig,
    env_value: Option<String>,
) -> (Option<String>, KeySource) {
    if let Some(k) = env_value
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty())
    {
        return (Some(k), KeySource::Env);
    }
    let k = cfg.api_key.trim();
    if k.is_empty() {
        (None, KeySource::None)
    } else {
        (Some(k.to_string()), KeySource::Config)
    }
}

/// [`resolve_api_key_from`] using the real `AEGIS_ABUSEIPDB_KEY` env var.
pub fn resolve_api_key(cfg: &AbuseIpdbConfig) -> (Option<String>, KeySource) {
    resolve_api_key_from(cfg, std::env::var(KEY_ENV).ok())
}

// ---------------------------------------------------------------------------
// Persisted state
// ---------------------------------------------------------------------------

/// One entry of the "last reports" ring buffer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportRecord {
    pub id: u64,
    pub ip: IpAddr,
    pub time: DateTime<Utc>,
    /// Threat type config key (e.g. `brute_force`).
    pub threat: String,
    pub categories: Vec<u8>,
    /// `pending`, `sent`, `duplicate`, `rate_limited`, `auth_error`,
    /// `http_<code>`, `timeout`, `network_error`, ...
    pub status: String,
    /// The sanitized comment that was sent.
    #[serde(default)]
    pub comment: String,
}

/// Reporter state persisted in `data_dir/abuseipdb_state.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReporterState {
    /// Last report time per IP (for the per-IP cooldown).
    #[serde(default)]
    pub last_report: HashMap<IpAddr, DateTime<Utc>>,
    /// UTC day that `today_count` refers to.
    #[serde(default)]
    pub day: Option<NaiveDate>,
    /// Reports attempted on `day`.
    #[serde(default)]
    pub today_count: u32,
    /// No reports until this time (set by 429 / auth failures).
    #[serde(default)]
    pub backoff_until: Option<DateTime<Utc>>,
    /// Most recent reports, oldest first, at most [`RING_CAPACITY`].
    #[serde(default)]
    pub recent: VecDeque<ReportRecord>,
    #[serde(default)]
    pub next_id: u64,
}

impl ReporterState {
    /// Reports counted for the UTC day containing `now` (rolls over at 00:00 UTC).
    pub fn count_for_day(&self, now: DateTime<Utc>) -> u32 {
        if self.day == Some(now.date_naive()) {
            self.today_count
        } else {
            0
        }
    }

    /// Reserve quota for a report and record it as `pending`. Returns the
    /// record id used by [`ReporterState::finish`].
    pub fn reserve(
        &mut self,
        ip: IpAddr,
        threat: &str,
        categories: &[u8],
        comment: &str,
        now: DateTime<Utc>,
    ) -> u64 {
        let today = now.date_naive();
        if self.day != Some(today) {
            self.day = Some(today);
            self.today_count = 0;
        }
        self.today_count = self.today_count.saturating_add(1);
        self.last_report.insert(ip, now);
        // Keep the cooldown map bounded: anything older than a day is moot.
        let cutoff = now - chrono::Duration::hours(24);
        self.last_report.retain(|_, t| *t >= cutoff);

        self.next_id = self.next_id.wrapping_add(1);
        let id = self.next_id;
        self.recent.push_back(ReportRecord {
            id,
            ip,
            time: now,
            threat: threat.to_string(),
            categories: categories.to_vec(),
            status: "pending".to_string(),
            comment: comment.to_string(),
        });
        while self.recent.len() > RING_CAPACITY {
            self.recent.pop_front();
        }
        id
    }

    /// Record the final status of a reserved report.
    pub fn finish(&mut self, id: u64, status: &str, backoff_until: Option<DateTime<Utc>>) {
        if let Some(rec) = self.recent.iter_mut().find(|r| r.id == id) {
            rec.status = status.to_string();
        }
        if let Some(until) = backoff_until {
            self.backoff_until = Some(self.backoff_until.map_or(until, |b| b.max(until)));
        }
    }

    /// Load state from disk; missing or corrupt files yield a fresh state.
    pub fn load(path: &Path) -> Self {
        match std::fs::read_to_string(path) {
            Ok(raw) => serde_json::from_str(&raw).unwrap_or_else(|e| {
                warn!(error = %e, "AbuseIPDB state file unreadable, starting fresh");
                Self::default()
            }),
            Err(_) => Self::default(),
        }
    }

    /// Atomically persist state (temp file + rename, mode 0600).
    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
        {
            use std::io::Write;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(json.as_bytes())?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
}

/// Load the persisted reporter state from a data directory (dashboard use).
pub fn load_state(data_dir: &Path) -> ReporterState {
    ReporterState::load(&data_dir.join(STATE_FILE))
}

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

/// Unwrap IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to plain IPv4.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || o[0] == 0                                  // 0.0.0.0/8
        || (o[0] == 100 && (o[1] & 0xC0) == 64)       // 100.64.0.0/10 CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)    // 192.0.0.0/24 IETF
        || (o[0] == 198 && (o[1] & 0xFE) == 18)       // 198.18.0.0/15 benchmarking
        || o[0] >= 240) // 240.0.0.0/4 reserved
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    // NAT64 well-known prefix embeds an IPv4 address.
    if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
        let o = ip.octets();
        return is_public_v4(Ipv4Addr::new(o[12], o[13], o[14], o[15]));
    }
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00          // fc00::/7 ULA
        || (s[0] & 0xffc0) == 0xfe80          // fe80::/10 link-local
        || (s[0] == 0x2001 && s[1] == 0x0db8) // 2001:db8::/32 documentation
        || s[0] == 0x0100) // 100::/64 discard
}

/// True for globally routable addresses (not private, loopback, link-local,
/// CGNAT, documentation, multicast, reserved, ...).
pub fn is_public_ip(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

/// Parse CIDR/IP strings leniently (bare IPs become host routes).
pub fn parse_nets(entries: &[String]) -> Vec<IpNet> {
    entries
        .iter()
        .filter_map(|s| {
            let s = s.trim();
            s.parse::<IpNet>()
                .ok()
                .or_else(|| s.parse::<IpAddr>().ok().map(IpNet::from))
        })
        .collect()
}

/// Threat-type config key for an event (`sqli_attempt` for SQL injection,
/// otherwise the snake_case serde name), robust to newly added variants.
pub fn threat_key(event: &ThreatEvent) -> String {
    let key = serde_json::to_value(&event.threat_type)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| "unknown".to_string());
    if key == "sql_injection" {
        "sqli_attempt".to_string()
    } else {
        key
    }
}

/// Categories for a threat key: configured map, then built-in defaults, then
/// `unknown`. Invalid ids (outside 1..=23) are dropped; never empty.
pub fn categories_for(cfg: &AbuseIpdbConfig, key: &str) -> Vec<u8> {
    let defaults = default_abuseipdb_categories();
    let raw = cfg
        .categories
        .get(key)
        .or_else(|| defaults.get(key))
        .or_else(|| cfg.categories.get("unknown"))
        .or_else(|| defaults.get("unknown"))
        .cloned()
        .unwrap_or_default();
    let mut out: Vec<u8> = Vec::new();
    for c in raw {
        if (1..=23).contains(&c) && !out.contains(&c) {
            out.push(c);
        }
    }
    if out.is_empty() {
        out.push(15);
    }
    out
}

/// The pure reporting decision.
///
/// `never_report` holds networks that must never be reported (the user
/// whitelist, plus infrastructure safety-pin ranges when no block happened).
pub fn decide(
    cfg: &AbuseIpdbConfig,
    key_present: bool,
    never_report: &[IpNet],
    state: &ReporterState,
    event: &ThreatEvent,
    installed: BlockInstalled,
    now: DateTime<Utc>,
) -> Decision {
    if !cfg.enabled {
        return Decision::Skip(SkipReason::Disabled);
    }
    if !key_present {
        return Decision::Skip(SkipReason::NoApiKey);
    }
    let Some(raw_ip) = event.source_ip else {
        return Decision::Skip(SkipReason::NoSourceIp);
    };
    let key = threat_key(event);
    if !cfg.report_threat_types.iter().any(|t| t.trim() == key) {
        return Decision::Skip(SkipReason::ThreatTypeNotAllowed);
    }
    let min = ThreatSeverity::from_str_loose(&cfg.min_severity).unwrap_or(ThreatSeverity::High);
    if event.severity < min {
        return Decision::Skip(SkipReason::BelowMinSeverity);
    }
    if cfg.report_on_block_only && !installed.0 {
        return Decision::Skip(SkipReason::BlockNotInstalled);
    }
    let ip = canonical_ip(raw_ip);
    if !is_public_ip(ip) {
        return Decision::Skip(SkipReason::NotPublicIp);
    }
    if never_report
        .iter()
        .any(|n| n.contains(&ip) || n.contains(&raw_ip))
    {
        return Decision::Skip(SkipReason::Whitelisted);
    }
    if state.backoff_until.is_some_and(|b| now < b) {
        return Decision::Skip(SkipReason::BackingOff);
    }
    if state.count_for_day(now) >= cfg.daily_limit {
        return Decision::Skip(SkipReason::DailyLimit);
    }
    let cooldown = chrono::Duration::minutes(i64::from(cfg.cooldown_minutes));
    if state
        .last_report
        .get(&ip)
        .is_some_and(|last| now - *last < cooldown)
    {
        return Decision::Skip(SkipReason::Cooldown);
    }
    Decision::Report {
        categories: categories_for(cfg, &key),
    }
}

// ---------------------------------------------------------------------------
// Comment sanitization
// ---------------------------------------------------------------------------

/// Host-specific strings that must never appear in a public report.
#[derive(Debug, Clone, Default)]
pub struct SanitizeContext {
    /// Our hostnames / vhost names (lowercase).
    pub own_hostnames: Vec<String>,
}

impl SanitizeContext {
    /// Normalize and add hostnames (lowercased, deduplicated, longest first).
    pub fn with_hostnames<I: IntoIterator<Item = String>>(mut self, names: I) -> Self {
        let mut set: HashSet<String> = self.own_hostnames.drain(..).collect();
        for n in names {
            let n = n
                .trim()
                .trim_start_matches("*.")
                .trim_end_matches('.')
                .to_ascii_lowercase();
            // Skip wildcards/regex names, catch-alls and non-identifying names.
            if n.len() < 3 || n == "localhost" || n.starts_with('~') || !n.is_ascii() {
                continue;
            }
            if n.chars().any(|c| c.is_whitespace() || c == '/') {
                continue;
            }
            set.insert(n);
        }
        let mut v: Vec<String> = set.into_iter().collect();
        v.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        self.own_hostnames = v;
        self
    }
}

/// Event detail keys that carry our own host/vhost name.
const HOST_DETAIL_KEYS: &[&str] = &["host", "vhost", "server_name", "hostname", "domain"];

/// IPs that are attack signatures, not identifying information.
fn is_signature_ip(ip: IpAddr) -> bool {
    matches!(
        ip.to_string().as_str(),
        "169.254.169.254" | "127.0.0.1" | "0.0.0.0" | "::1" | "fd00:ec2::254"
    )
}

/// Case-insensitive replacement of ASCII needles.
fn replace_ascii_ci(haystack: &str, needle: &str, with: &str) -> String {
    if needle.is_empty() {
        return haystack.to_string();
    }
    // ASCII lowercasing keeps byte offsets identical.
    let lower = haystack.to_ascii_lowercase();
    let mut out = String::with_capacity(haystack.len());
    let mut last = 0;
    for (idx, _) in lower.match_indices(needle) {
        if idx < last {
            continue;
        }
        out.push_str(&haystack[last..idx]);
        out.push_str(with);
        last = idx + needle.len();
    }
    out.push_str(&haystack[last..]);
    out
}

fn ip_candidate_regex() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r"[0-9A-Fa-f:.]{3,}").expect("valid regex"))
}

/// Replace IP literals (other than the attacker's and signature IPs) with `[ip]`.
fn redact_ips(s: &str, attacker: Option<IpAddr>) -> String {
    let attacker = attacker.map(canonical_ip);
    let mut out = String::with_capacity(s.len());
    let mut last = 0;
    for m in ip_candidate_regex().find_iter(s) {
        let cand = m.as_str().trim_matches(|c| c == '.' || c == ':');
        let Ok(ip) = cand.parse::<IpAddr>() else {
            continue;
        };
        if Some(canonical_ip(ip)) == attacker || is_signature_ip(ip) {
            continue;
        }
        let start = m.start() + m.as_str().find(cand).unwrap_or(0);
        out.push_str(&s[last..start]);
        out.push_str("[ip]");
        last = start + cand.len();
    }
    out.push_str(&s[last..]);
    out
}

/// Strip control characters and collapse whitespace.
fn clean_text(s: &str) -> String {
    let no_ctrl: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    no_ctrl.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
    t.push('\u{2026}');
    t
}

fn sanitize_fragment(s: &str, attacker: Option<IpAddr>, ctx: &SanitizeContext) -> String {
    let mut out = clean_text(s);
    for host in &ctx.own_hostnames {
        out = replace_ascii_ci(&out, host, "[host]");
    }
    redact_ips(&out, attacker)
}

fn detail_number(event: &ThreatEvent, keys: &[&str]) -> Option<u64> {
    keys.iter()
        .filter_map(|k| event.details.get(*k))
        .find_map(|v| v.trim().parse::<u64>().ok())
}

fn request_method(event: &ThreatEvent) -> Option<String> {
    let valid =
        |m: &str| !m.is_empty() && m.len() <= 10 && m.bytes().all(|b| b.is_ascii_uppercase());
    if let Some(m) = event.details.get("request_method").map(|m| m.trim()) {
        if valid(m) {
            return Some(m.to_string());
        }
    }
    let req = event.details.get("request")?;
    let m = req.split_whitespace().next()?;
    valid(m).then(|| m.to_string())
}

fn request_path(event: &ThreatEvent) -> Option<String> {
    if let Some(p) = event.details.get("request_path") {
        if !p.trim().is_empty() {
            return Some(p.trim().to_string());
        }
    }
    let req = event.details.get("request")?;
    let p = req.split_whitespace().nth(1)?;
    (!p.is_empty()).then(|| p.to_string())
}

fn short_description(event: &ThreatEvent, key: &str, ctx: &SanitizeContext) -> String {
    let with_count = |base: &str, n: Option<u64>, unit: &str| match n {
        Some(n) => format!("{} ({} {})", base, n, unit),
        None => base.to_string(),
    };
    match key {
        "brute_force" => with_count(
            "SSH/auth brute force",
            detail_number(event, &["failed_count", "attempts", "attempt_count"]),
            "failed logins",
        ),
        "port_scan" => with_count(
            "port scan",
            detail_number(event, &["unique_ports", "port_count"]),
            "ports",
        ),
        "ssh_protocol_probe" => "SSH protocol probe / banner scan".to_string(),
        "web_ddos" => with_count(
            "HTTP request flood",
            detail_number(event, &["request_count"]),
            "requests",
        ),
        "honeypot_connection" => "connection to a honeypot port".to_string(),
        "threat_intel_match" => "listed on threat-intelligence feeds".to_string(),
        _ => match request_path(event) {
            Some(path) => {
                let path = sanitize_fragment(&path, event.source_ip, ctx);
                let path = truncate_chars(&path, MAX_PATH_CHARS);
                match request_method(event) {
                    Some(m) => format!("web attack probe: {} {}", m, path),
                    None => format!("web attack probe: {}", path),
                }
            }
            None => "malicious activity blocked by host IDS".to_string(),
        },
    }
}

/// Build the sanitized report comment: `Aegis: <threat type> — <short description>`.
///
/// Uses only host names found in the event's own details; the reporter adds
/// the host's discovered hostnames/vhosts via [`build_comment_with`].
pub fn build_comment(event: &ThreatEvent) -> String {
    build_comment_with(event, &SanitizeContext::default())
}

/// [`build_comment`] with an explicit sanitization context.
pub fn build_comment_with(event: &ThreatEvent, ctx: &SanitizeContext) -> String {
    let event_hosts = HOST_DETAIL_KEYS
        .iter()
        .filter_map(|k| event.details.get(*k).cloned());
    let ctx = ctx.clone().with_hostnames(event_hosts);
    let key = threat_key(event);
    let short = short_description(event, &key, &ctx);
    let raw = format!("Aegis: {} \u{2014} {}", event.threat_type, short);
    let cleaned = sanitize_fragment(&raw, event.source_ip, &ctx);
    truncate_chars(&cleaned, MAX_COMMENT_CHARS)
}

/// Discover this host's own names: kernel hostname plus nginx/apache vhosts.
/// Best effort; unreadable files are ignored.
pub fn discover_own_hostnames() -> Vec<String> {
    let mut names = Vec::new();
    for p in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
        if let Ok(h) = std::fs::read_to_string(p) {
            let h = h.trim().to_string();
            if let Some(short) = h.split('.').next() {
                names.push(short.to_string());
            }
            names.push(h);
        }
    }
    let mut files: Vec<PathBuf> = vec![PathBuf::from("/etc/nginx/nginx.conf")];
    for dir in [
        "/etc/nginx/sites-enabled",
        "/etc/nginx/conf.d",
        "/etc/apache2/sites-enabled",
        "/etc/httpd/conf.d",
    ] {
        if let Ok(rd) = std::fs::read_dir(dir) {
            files.extend(rd.flatten().map(|e| e.path()).filter(|p| p.is_file()));
        }
    }
    for f in files {
        let Ok(content) = std::fs::read_to_string(&f) else {
            continue;
        };
        names.extend(parse_server_names(&content));
    }
    names
}

/// Extract `server_name` (nginx) and `ServerName`/`ServerAlias` (apache) values.
pub fn parse_server_names(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in content.lines() {
        let t = line.trim();
        let rest = ["server_name", "ServerName", "ServerAlias"]
            .iter()
            .find_map(|d| {
                t.strip_prefix(d)
                    .filter(|r| r.starts_with(char::is_whitespace))
            });
        if let Some(rest) = rest {
            for n in rest.trim_end_matches(';').split_whitespace() {
                let n = n.trim_end_matches(';');
                if n != "_" && !n.is_empty() {
                    out.push(n.to_string());
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// HTTP request construction (pure) and response classification
// ---------------------------------------------------------------------------

/// A fully-built report request, as plain data (no I/O).
#[derive(Clone, PartialEq, Eq)]
pub struct ReportRequest {
    pub method: &'static str,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub form: Vec<(String, String)>,
}

impl fmt::Debug for ReportRequest {
    // Never print the API key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let headers: Vec<(String, String)> = self
            .headers
            .iter()
            .map(|(k, v)| {
                if k.eq_ignore_ascii_case("key") {
                    (k.clone(), "***".to_string())
                } else {
                    (k.clone(), v.clone())
                }
            })
            .collect();
        f.debug_struct("ReportRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("headers", &headers)
            .field("form", &self.form)
            .finish()
    }
}

/// Build the `POST /api/v2/report` request.
pub fn build_report_request(
    api_key: &str,
    ip: IpAddr,
    categories: &[u8],
    comment: &str,
    timestamp: DateTime<Utc>,
) -> ReportRequest {
    let cats = categories
        .iter()
        .map(|c| c.to_string())
        .collect::<Vec<_>>()
        .join(",");
    ReportRequest {
        method: "POST",
        url: REPORT_URL.to_string(),
        headers: vec![
            ("Key".to_string(), api_key.to_string()),
            ("Accept".to_string(), "application/json".to_string()),
        ],
        form: vec![
            ("ip".to_string(), canonical_ip(ip).to_string()),
            ("categories".to_string(), cats),
            ("comment".to_string(), comment.to_string()),
            (
                "timestamp".to_string(),
                timestamp.to_rfc3339_opts(SecondsFormat::Secs, true),
            ),
        ],
    }
}

/// Map an AbuseIPDB HTTP response to a status string and optional backoff.
pub fn classify_response(
    status: u16,
    retry_after: Option<&str>,
    body: &str,
    now: DateTime<Utc>,
) -> (String, Option<DateTime<Utc>>) {
    match status {
        200..=299 => ("sent".to_string(), None),
        429 => {
            let lower = body.to_ascii_lowercase();
            if lower.contains("same ip") || lower.contains("once in 15 minutes") {
                // Per-IP duplicate: not a global rate limit.
                ("duplicate".to_string(), None)
            } else {
                let secs = retry_after
                    .and_then(|v| v.trim().parse::<i64>().ok())
                    .map(|s| s.clamp(60, 86_400))
                    .unwrap_or(DEFAULT_429_BACKOFF_SECS);
                (
                    "rate_limited".to_string(),
                    Some(now + chrono::Duration::seconds(secs)),
                )
            }
        }
        401 | 403 => (
            "auth_error".to_string(),
            Some(now + chrono::Duration::seconds(AUTH_FAILURE_BACKOFF_SECS)),
        ),
        other => (format!("http_{}", other), None),
    }
}

async fn send(client: &reqwest::Client, req: ReportRequest) -> (String, Option<DateTime<Utc>>) {
    let mut rb = client.post(&req.url);
    for (k, v) in &req.headers {
        rb = rb.header(k.as_str(), v.as_str());
    }
    rb = rb.form(&req.form);
    match tokio::time::timeout(REQUEST_TIMEOUT, rb.send()).await {
        Err(_) => ("timeout".to_string(), None),
        Ok(Err(e)) if e.is_timeout() => ("timeout".to_string(), None),
        Ok(Err(_)) => ("network_error".to_string(), None),
        Ok(Ok(resp)) => {
            let status = resp.status().as_u16();
            let retry_after = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let body = tokio::time::timeout(Duration::from_secs(5), resp.text())
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default();
            let body: String = body.chars().take(2048).collect();
            classify_response(status, retry_after.as_deref(), &body, Utc::now())
        }
    }
}

// ---------------------------------------------------------------------------
// Reporter
// ---------------------------------------------------------------------------

/// Owns the persisted reporter state and the HTTP client.
pub struct AbuseIpdbReporter {
    state_path: PathBuf,
    state: Arc<Mutex<ReporterState>>,
    client: OnceLock<Option<reqwest::Client>>,
    sanitize: OnceLock<SanitizeContext>,
}

fn lock(m: &Mutex<ReporterState>) -> MutexGuard<'_, ReporterState> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl AbuseIpdbReporter {
    /// Create a reporter whose state lives in `data_dir/abuseipdb_state.json`.
    pub fn new(data_dir: &Path) -> Self {
        let state_path = data_dir.join(STATE_FILE);
        let state = ReporterState::load(&state_path);
        Self {
            state_path,
            state: Arc::new(Mutex::new(state)),
            client: OnceLock::new(),
            sanitize: OnceLock::new(),
        }
    }

    /// Snapshot of the current state.
    pub fn state_snapshot(&self) -> ReporterState {
        lock(&self.state).clone()
    }

    /// Networks never to report: the user whitelist always, and the
    /// infrastructure safety pin when no firewall rule was installed.
    fn never_report(response: &ResponseConfig, installed: BlockInstalled) -> Vec<IpNet> {
        let mut nets = parse_nets(&response.whitelist);
        if !installed.0 {
            nets.extend(parse_nets(&response.well_known_destinations));
        }
        nets
    }

    /// Pure reporting decision against the current state.
    pub fn should_report(
        &self,
        cfg: &AbuseIpdbConfig,
        response: &ResponseConfig,
        event: &ThreatEvent,
        installed: BlockInstalled,
        now: DateTime<Utc>,
    ) -> Decision {
        let key_present = resolve_api_key(cfg).0.is_some();
        let never = Self::never_report(response, installed);
        decide(
            cfg,
            key_present,
            &never,
            &lock(&self.state),
            event,
            installed,
            now,
        )
    }

    fn client(&self) -> Option<reqwest::Client> {
        self.client
            .get_or_init(|| {
                reqwest::Client::builder()
                    .timeout(REQUEST_TIMEOUT)
                    .user_agent(concat!("aegis/", env!("CARGO_PKG_VERSION")))
                    .build()
                    .map_err(|e| warn!(error = %e, "AbuseIPDB: failed to build HTTP client"))
                    .ok()
            })
            .clone()
    }

    fn sanitize_ctx(&self) -> &SanitizeContext {
        self.sanitize
            .get_or_init(|| SanitizeContext::default().with_hostnames(discover_own_hostnames()))
    }

    /// Fire-and-forget: decide, reserve quota, then report on a spawned task.
    /// Never blocks on the network; a no-op when disabled.
    pub fn submit(
        &self,
        cfg: &AbuseIpdbConfig,
        response: &ResponseConfig,
        event: &ThreatEvent,
        installed: BlockInstalled,
    ) {
        if !cfg.enabled {
            return;
        }
        let now = Utc::now();
        let (key, _source) = resolve_api_key(cfg);
        let never = Self::never_report(response, installed);
        let mut state = lock(&self.state);
        let categories = match decide(cfg, key.is_some(), &never, &state, event, installed, now) {
            Decision::Report { categories } => categories,
            Decision::Skip(reason) => {
                debug!(?reason, "AbuseIPDB: not reporting event");
                return;
            }
        };
        let (Some(key), Some(raw_ip)) = (key, event.source_ip) else {
            return;
        };
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            debug!("AbuseIPDB: no async runtime, skipping report");
            return;
        };
        let ip = canonical_ip(raw_ip);
        let threat = threat_key(event);
        let comment = build_comment_with(event, self.sanitize_ctx());
        let id = state.reserve(ip, &threat, &categories, &comment, now);
        drop(state);

        let req = build_report_request(&key, ip, &categories, &comment, event.timestamp);
        let client = self.client();
        let state = Arc::clone(&self.state);
        let path = self.state_path.clone();
        handle.spawn(async move {
            let (status, backoff) = match client {
                Some(c) => send(&c, req).await,
                None => ("client_error".to_string(), None),
            };
            if status == "sent" {
                info!(ip = %ip, threat = %threat, categories = ?categories, "Reported attacker to AbuseIPDB");
            } else {
                warn!(ip = %ip, status = %status, "AbuseIPDB report not accepted");
            }
            let snapshot = {
                let mut s = lock(&state);
                s.finish(id, &status, backoff);
                s.clone()
            };
            let saved = tokio::task::spawn_blocking(move || snapshot.save(&path)).await;
            if let Ok(Err(e)) = saved {
                warn!(error = %e, "Failed to persist AbuseIPDB state");
            }
        });
    }
}

// ---------------------------------------------------------------------------
// Dashboard status (pure)
// ---------------------------------------------------------------------------

/// Masked hint for a key: only the last 4 characters are ever exposed.
pub fn key_hint(key: &str) -> String {
    let n = key.chars().count();
    if n < 8 {
        return "\u{2022}\u{2022}\u{2022}\u{2022}".to_string();
    }
    let last4: String = key.chars().skip(n - 4).collect();
    format!("\u{2022}\u{2022}\u{2022}\u{2022}{}", last4)
}

/// JSON status used by `GET /api/abuseipdb` and the `/defense` page.
/// Never contains the API key (only `key_set` and a last-4 hint).
pub fn status_json(
    cfg: &AbuseIpdbConfig,
    env_key: Option<String>,
    state: &ReporterState,
    now: DateTime<Utc>,
) -> serde_json::Value {
    let (key, source) = resolve_api_key_from(cfg, env_key);
    let recent: Vec<&ReportRecord> = state.recent.iter().rev().take(20).collect();
    serde_json::json!({
        "enabled": cfg.enabled,
        "key_set": key.is_some(),
        "key_source": source.as_str(),
        "key_hint": key.as_deref().map(key_hint),
        "min_severity": cfg.min_severity,
        "report_on_block_only": cfg.report_on_block_only,
        "cooldown_minutes": cfg.cooldown_minutes,
        "daily_limit": cfg.daily_limit,
        "today": now.date_naive().to_string(),
        "today_count": state.count_for_day(now),
        "backoff_until": state.backoff_until.filter(|b| *b > now),
        "recent": recent,
    })
}

// ---------------------------------------------------------------------------
// Tests (no network)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::threat::ThreatType;
    use chrono::TimeZone;

    const KEY: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 20, 12, 0, 0).unwrap()
    }

    fn enabled_cfg() -> AbuseIpdbConfig {
        AbuseIpdbConfig {
            enabled: true,
            api_key: KEY.into(),
            ..Default::default()
        }
    }

    fn event(tt: ThreatType, ip: &str, sev: ThreatSeverity) -> ThreatEvent {
        ThreatEvent::new(tt, "web", "desc")
            .with_source_ip(ip.parse().unwrap())
            .with_severity(sev)
    }

    fn d(cfg: &AbuseIpdbConfig, st: &ReporterState, ev: &ThreatEvent, inst: bool) -> Decision {
        decide(cfg, true, &[], st, ev, BlockInstalled(inst), now())
    }

    #[test]
    fn default_config_never_reports() {
        let cfg = AbuseIpdbConfig::default();
        let ev = event(ThreatType::BruteForce, "8.8.4.4", ThreatSeverity::Critical);
        assert_eq!(
            d(&cfg, &ReporterState::default(), &ev, true),
            Decision::Skip(SkipReason::Disabled)
        );
    }

    #[test]
    fn reports_public_blocked_high() {
        let cfg = enabled_cfg();
        let ev = event(ThreatType::BruteForce, "203.0.114.7", ThreatSeverity::High);
        assert_eq!(
            d(&cfg, &ReporterState::default(), &ev, true),
            Decision::Report {
                categories: vec![18, 22]
            }
        );
    }

    #[test]
    fn skip_reasons() {
        let cfg = enabled_cfg();
        let st = ReporterState::default();
        let pub_ip = "45.33.32.156";
        assert_eq!(
            decide(
                &cfg,
                false,
                &[],
                &st,
                &event(ThreatType::PortScan, pub_ip, ThreatSeverity::High),
                BlockInstalled(true),
                now()
            ),
            Decision::Skip(SkipReason::NoApiKey)
        );
        let no_ip = ThreatEvent::new(ThreatType::PortScan, "network", "x")
            .with_severity(ThreatSeverity::High);
        assert_eq!(
            d(&cfg, &st, &no_ip, true),
            Decision::Skip(SkipReason::NoSourceIp)
        );
        assert_eq!(
            d(
                &cfg,
                &st,
                &event(ThreatType::BruteForce, pub_ip, ThreatSeverity::Medium),
                true
            ),
            Decision::Skip(SkipReason::BelowMinSeverity)
        );
        assert_eq!(
            d(
                &cfg,
                &st,
                &event(ThreatType::BruteForce, pub_ip, ThreatSeverity::High),
                false
            ),
            Decision::Skip(SkipReason::BlockNotInstalled)
        );
        let wl: Vec<IpNet> = vec!["45.33.32.0/24".parse().unwrap()];
        assert_eq!(
            decide(
                &cfg,
                true,
                &wl,
                &st,
                &event(ThreatType::BruteForce, pub_ip, ThreatSeverity::High),
                BlockInstalled(true),
                now()
            ),
            Decision::Skip(SkipReason::Whitelisted)
        );
    }

    #[test]
    fn threat_type_allowlist_gates_spoofable_and_feed_types() {
        let cfg = enabled_cfg();
        let st = ReporterState::default();
        // Excluded by default: spoofable (SYN-only) and feed/outbound-derived.
        for tt in [
            ThreatType::PortScan,
            ThreatType::SynFlood,
            ThreatType::ThreatIntelMatch,
            ThreatType::TorExit,
            ThreatType::C2Beacon,
            ThreatType::SuspiciousConnection,
            ThreatType::NewOutboundDestination,
            ThreatType::DnsTunneling,
        ] {
            let ev = event(tt.clone(), "45.33.32.156", ThreatSeverity::Critical);
            assert_eq!(
                d(&cfg, &st, &ev, true),
                Decision::Skip(SkipReason::ThreatTypeNotAllowed),
                "{tt:?} must not be reported by default"
            );
        }
        // Allowed by default: directly observed inbound attacks.
        for tt in [
            ThreatType::BruteForce,
            ThreatType::ScannerProbe,
            ThreatType::PathTraversal,
            ThreatType::SqlInjection,
            ThreatType::WebDdos,
            ThreatType::HoneypotConnection,
        ] {
            let ev = event(tt.clone(), "45.33.32.156", ThreatSeverity::Critical);
            assert!(
                matches!(d(&cfg, &st, &ev, true), Decision::Report { .. }),
                "{tt:?} should be reportable"
            );
        }
        // Operators can opt a type in (or out) explicitly.
        let mut cfg2 = enabled_cfg();
        cfg2.report_threat_types = vec!["port_scan".into()];
        let ev = event(ThreatType::PortScan, "45.33.32.156", ThreatSeverity::High);
        assert_eq!(
            d(&cfg2, &st, &ev, true),
            Decision::Report {
                categories: vec![14]
            }
        );
        let ev = event(ThreatType::BruteForce, "45.33.32.156", ThreatSeverity::High);
        assert_eq!(
            d(&cfg2, &st, &ev, true),
            Decision::Skip(SkipReason::ThreatTypeNotAllowed)
        );
    }

    #[test]
    fn report_on_block_only_false_allows_unblocked() {
        let mut cfg = enabled_cfg();
        cfg.report_on_block_only = false;
        let ev = event(
            ThreatType::ScannerProbe,
            "45.33.32.156",
            ThreatSeverity::High,
        );
        assert!(matches!(
            d(&cfg, &ReporterState::default(), &ev, false),
            Decision::Report { .. }
        ));
    }

    #[test]
    fn non_public_ips_never_reported() {
        let cfg = enabled_cfg();
        for ip in [
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.254",
            "192.0.2.1",
            "198.51.100.2",
            "203.0.113.9",
            "0.1.2.3",
            "224.0.0.1",
            "255.255.255.255",
            "198.18.0.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "2001:db8::1",
            "::ffff:192.168.1.1",
            "64:ff9b::a00:1",
        ] {
            let ev = event(ThreatType::BruteForce, ip, ThreatSeverity::Critical);
            assert_eq!(
                d(&cfg, &ReporterState::default(), &ev, true),
                Decision::Skip(SkipReason::NotPublicIp),
                "{ip} should not be public"
            );
        }
        for ip in [
            "8.8.8.8",
            "100.128.0.1",
            "2a00:1450::1",
            "::ffff:45.33.32.156",
        ] {
            assert!(is_public_ip(ip.parse().unwrap()), "{ip} should be public");
        }
    }

    #[test]
    fn cooldown_and_daily_limit() {
        let mut cfg = enabled_cfg();
        let mut st = ReporterState::default();
        let ip: IpAddr = "45.33.32.156".parse().unwrap();
        let ev = event(ThreatType::BruteForce, "45.33.32.156", ThreatSeverity::High);

        st.reserve(
            ip,
            "brute_force",
            &[18],
            "c",
            now() - chrono::Duration::minutes(10),
        );
        assert_eq!(
            d(&cfg, &st, &ev, true),
            Decision::Skip(SkipReason::Cooldown)
        );
        // IPv4-mapped form hits the same cooldown entry.
        let mapped = event(
            ThreatType::BruteForce,
            "::ffff:45.33.32.156",
            ThreatSeverity::High,
        );
        assert_eq!(
            d(&cfg, &st, &mapped, true),
            Decision::Skip(SkipReason::Cooldown)
        );

        let st2 = {
            let mut s = ReporterState::default();
            s.reserve(
                ip,
                "brute_force",
                &[18],
                "c",
                now() - chrono::Duration::minutes(16),
            );
            s
        };
        assert!(matches!(d(&cfg, &st2, &ev, true), Decision::Report { .. }));

        cfg.daily_limit = 1;
        assert_eq!(
            d(&cfg, &st2, &ev, true),
            Decision::Skip(SkipReason::DailyLimit)
        );
        // Rolling UTC day: yesterday's count does not apply today.
        let mut st3 = ReporterState::default();
        st3.reserve(ip, "x", &[15], "c", now() - chrono::Duration::days(1));
        assert_eq!(st3.count_for_day(now()), 0);
        assert!(matches!(d(&cfg, &st3, &ev, true), Decision::Report { .. }));
    }

    #[test]
    fn backoff_skips_until_expiry() {
        let cfg = enabled_cfg();
        let st = ReporterState {
            backoff_until: Some(now() + chrono::Duration::minutes(5)),
            ..Default::default()
        };
        let ev = event(ThreatType::BruteForce, "45.33.32.156", ThreatSeverity::High);
        assert_eq!(
            d(&cfg, &st, &ev, true),
            Decision::Skip(SkipReason::BackingOff)
        );
        let st = ReporterState {
            backoff_until: Some(now() - chrono::Duration::minutes(1)),
            ..Default::default()
        };
        assert!(matches!(d(&cfg, &st, &ev, true), Decision::Report { .. }));
    }

    #[test]
    fn categories_mapping() {
        let mut cfg = AbuseIpdbConfig::default();
        assert_eq!(categories_for(&cfg, "sqli_attempt"), vec![16, 21]);
        assert_eq!(categories_for(&cfg, "sensitive_file_probe"), vec![21]);
        assert_eq!(categories_for(&cfg, "something_new"), vec![15]);
        // A partial user map still falls back to built-in defaults.
        cfg.categories.clear();
        cfg.categories.insert("port_scan".into(), vec![14, 99, 14]);
        assert_eq!(categories_for(&cfg, "port_scan"), vec![14]);
        assert_eq!(categories_for(&cfg, "brute_force"), vec![18, 22]);
        cfg.categories.insert("web_ddos".into(), vec![0]);
        assert_eq!(categories_for(&cfg, "web_ddos"), vec![15]);

        let ev = event(ThreatType::SqlInjection, "8.8.8.8", ThreatSeverity::High);
        assert_eq!(threat_key(&ev), "sqli_attempt");
        let ev = event(
            ThreatType::HoneypotConnection,
            "8.8.8.8",
            ThreatSeverity::High,
        );
        assert_eq!(threat_key(&ev), "honeypot_connection");
    }

    #[test]
    fn comment_basic_shape() {
        let ev = event(ThreatType::BruteForce, "45.33.32.156", ThreatSeverity::High)
            .with_detail("failed_count", "12");
        assert_eq!(
            build_comment(&ev),
            "Aegis: Brute Force \u{2014} SSH/auth brute force (12 failed logins)"
        );
    }

    #[test]
    fn comment_never_uses_description_or_local_paths() {
        let mut ev = ThreatEvent::new(
            ThreatType::PortScan,
            "network",
            "Port scan from 45.33.32.156 on myhost.example.org /var/log/secret.log 192.168.1.5",
        )
        .with_source_ip("45.33.32.156".parse().unwrap())
        .with_target("10.0.0.2:22");
        ev.details.insert("local_ip".into(), "203.0.113.200".into());
        let c = build_comment(&ev);
        assert_eq!(c, "Aegis: Port Scan \u{2014} port scan");
        assert!(!c.contains("/var/log"));
        assert!(!c.contains("myhost"));
    }

    #[test]
    fn comment_web_path_sanitized() {
        let ctx = SanitizeContext::default().with_hostnames(vec![
            "shop.example.com".to_string(),
            "*.blog.example.net".into(),
        ]);
        let ev = event(ThreatType::PathTraversal, "45.33.32.156", ThreatSeverity::High)
            .with_detail("request_method", "GET")
            .with_detail(
                "request_path",
                "/x?u=http://SHOP.example.com/a&b=8.8.8.8&me=45.33.32.156&m=169.254.169.254&h=cdn.blog.example.net\r\n",
            )
            .with_detail("vhost", "api.internal-site.io");
        let c = build_comment_with(&ev, &ctx);
        assert!(c.starts_with("Aegis: Path Traversal \u{2014} web attack probe: GET /x?u="));
        assert!(!c.to_ascii_lowercase().contains("shop.example.com"), "{c}");
        assert!(!c.contains("blog.example.net"), "{c}");
        assert!(!c.contains("8.8.8.8"), "{c}");
        assert!(c.contains("[host]"));
        assert!(c.contains("[ip]"));
        // Attacker IP and signature IPs are kept.
        assert!(c.contains("45.33.32.156"));
        assert!(c.contains("169.254.169.254"));
        assert!(!c.contains('\r') && !c.contains('\n'));

        // vhost from event details is stripped even without a context.
        let ev2 = event(
            ThreatType::ScannerProbe,
            "45.33.32.156",
            ThreatSeverity::High,
        )
        .with_detail("request", "GET /api.internal-site.io/.env HTTP/1.1")
        .with_detail("vhost", "api.internal-site.io");
        let c2 = build_comment(&ev2);
        assert_eq!(
            c2,
            "Aegis: Scanner Probe \u{2014} web attack probe: GET /[host]/.env"
        );
    }

    #[test]
    fn comment_path_truncated_and_bounded() {
        let long = format!("/{}", "a".repeat(5000));
        let ev = event(
            ThreatType::SqlInjection,
            "45.33.32.156",
            ThreatSeverity::High,
        )
        .with_detail("request_path", long);
        let c = build_comment(&ev);
        let prefix = "Aegis: SQL Injection \u{2014} web attack probe: ";
        assert!(c.starts_with(prefix));
        let path_part = &c[prefix.len()..];
        assert_eq!(path_part.chars().count(), MAX_PATH_CHARS);
        assert!(c.chars().count() <= MAX_COMMENT_CHARS);
        // Multibyte input does not panic on truncation.
        let ev = event(
            ThreatType::SqlInjection,
            "45.33.32.156",
            ThreatSeverity::High,
        )
        .with_detail("request_path", "/\u{00e9}".repeat(300));
        assert!(build_comment(&ev).chars().count() <= MAX_COMMENT_CHARS);
    }

    #[test]
    fn ipv6_redaction() {
        let ev = event(
            ThreatType::ScannerProbe,
            "2a00:1450::1",
            ThreatSeverity::High,
        )
        .with_detail(
            "request_path",
            "/p?a=2001:4860:4860::8888&b=2a00:1450::1&t=12:30",
        );
        let c = build_comment(&ev);
        assert!(!c.contains("2001:4860"), "{c}");
        assert!(c.contains("2a00:1450::1"));
        assert!(c.contains("t=12:30"));
    }

    #[test]
    fn parse_server_names_nginx_apache() {
        let conf = "server {\n  server_name a.example.com www.example.com _;\n}\n<VirtualHost *:80>\n ServerName b.example.org\n ServerAlias c.example.org\n</VirtualHost>\n# server_names_hash_bucket_size 64;\n";
        let names = parse_server_names(conf);
        assert_eq!(
            names,
            vec![
                "a.example.com",
                "www.example.com",
                "b.example.org",
                "c.example.org"
            ]
        );
    }

    #[test]
    fn request_construction() {
        let ts = now();
        let req = build_report_request(
            KEY,
            "::ffff:45.33.32.156".parse().unwrap(),
            &[18, 22],
            "Aegis: Brute Force \u{2014} x",
            ts,
        );
        assert_eq!(req.method, "POST");
        assert_eq!(req.url, "https://api.abuseipdb.com/api/v2/report");
        assert!(req.headers.contains(&("Key".into(), KEY.into())));
        assert!(req
            .headers
            .contains(&("Accept".into(), "application/json".into())));
        let form: HashMap<_, _> = req.form.iter().cloned().collect();
        assert_eq!(form["ip"], "45.33.32.156");
        assert_eq!(form["categories"], "18,22");
        assert_eq!(form["comment"], "Aegis: Brute Force \u{2014} x");
        assert_eq!(form["timestamp"], "2026-12-20T12:00:00Z");
        // Debug output never contains the key.
        let dbg = format!("{:?}", req);
        assert!(!dbg.contains(KEY));
        assert!(dbg.contains("***"));
    }

    #[test]
    fn response_classification() {
        let n = now();
        assert_eq!(classify_response(200, None, "{}", n), ("sent".into(), None));
        assert_eq!(
            classify_response(
                429,
                None,
                r#"{"errors":[{"detail":"You can only report the same IP address (`1.2.3.4`) once in 15 minutes."}]}"#,
                n
            ),
            ("duplicate".into(), None)
        );
        let (s, b) = classify_response(
            429,
            Some("120"),
            "Daily rate limit of 1000 requests exceeded",
            n,
        );
        assert_eq!(s, "rate_limited");
        assert_eq!(b, Some(n + chrono::Duration::seconds(120)));
        let (_, b) = classify_response(429, Some("junk"), "", n);
        assert_eq!(
            b,
            Some(n + chrono::Duration::seconds(DEFAULT_429_BACKOFF_SECS))
        );
        let (_, b) = classify_response(429, Some("1"), "", n);
        assert_eq!(b, Some(n + chrono::Duration::seconds(60)));
        let (s, b) = classify_response(401, None, "", n);
        assert_eq!(s, "auth_error");
        assert!(b.is_some());
        assert_eq!(
            classify_response(422, None, "", n),
            ("http_422".into(), None)
        );
    }

    #[test]
    fn state_ring_buffer_and_persistence() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(STATE_FILE);
        let mut st = ReporterState::default();
        let ip: IpAddr = "45.33.32.156".parse().unwrap();
        let mut last = 0;
        for i in 0..60 {
            last = st.reserve(
                ip,
                "brute_force",
                &[18],
                "c",
                now() + chrono::Duration::seconds(i),
            );
        }
        assert_eq!(st.recent.len(), RING_CAPACITY);
        assert_eq!(st.count_for_day(now()), 60);
        st.finish(last, "sent", None);
        st.finish(
            last - 1,
            "rate_limited",
            Some(now() + chrono::Duration::minutes(5)),
        );
        st.save(&path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains(KEY));

        let loaded = load_state(tmp.path());
        assert_eq!(loaded.recent.len(), RING_CAPACITY);
        assert_eq!(loaded.recent.back().unwrap().status, "sent");
        assert_eq!(loaded.today_count, 60);
        assert!(loaded.backoff_until.is_some());

        // Corrupt file -> fresh state.
        std::fs::write(&path, "not json").unwrap();
        assert_eq!(load_state(tmp.path()).today_count, 0);
    }

    #[test]
    fn status_json_never_leaks_key() {
        let cfg = enabled_cfg();
        let mut st = ReporterState::default();
        for i in 0..30 {
            st.reserve(
                "45.33.32.156".parse().unwrap(),
                "port_scan",
                &[14],
                "c",
                now() + chrono::Duration::seconds(i),
            );
        }
        let v = status_json(&cfg, None, &st, now());
        let s = v.to_string();
        assert!(!s.contains(KEY));
        assert_eq!(v["key_set"], true);
        assert_eq!(v["key_source"], "config");
        assert_eq!(v["key_hint"], "\u{2022}\u{2022}\u{2022}\u{2022}cdef");
        assert_eq!(v["today_count"], 30);
        assert_eq!(v["recent"].as_array().unwrap().len(), 20);
        // Newest first.
        assert_eq!(v["recent"][0]["id"], 30);

        let env = status_json(&AbuseIpdbConfig::default(), Some("  ".into()), &st, now());
        assert_eq!(env["key_set"], false);
        assert_eq!(env["key_source"], "none");
        assert!(env["key_hint"].is_null());
        let env = status_json(
            &AbuseIpdbConfig::default(),
            Some("Zz".repeat(20)),
            &st,
            now(),
        );
        assert_eq!(env["key_source"], "env");
    }

    #[test]
    fn block_installed_from_outcome() {
        use crate::response::BlockOutcome;
        assert_eq!(
            BlockInstalled::from(&BlockOutcome::Blocked),
            BlockInstalled(true)
        );
        assert_eq!(
            BlockInstalled::from(&BlockOutcome::AlreadyBlocked),
            BlockInstalled(false)
        );
        assert_eq!(BlockInstalled::from(true), BlockInstalled(true));
    }

    #[test]
    fn submit_disabled_is_noop() {
        let tmp = tempfile::tempdir().unwrap();
        let r = AbuseIpdbReporter::new(tmp.path());
        let ev = event(
            ThreatType::BruteForce,
            "45.33.32.156",
            ThreatSeverity::Critical,
        );
        r.submit(
            &AbuseIpdbConfig::default(),
            &ResponseConfig::default(),
            &ev,
            BlockInstalled(true),
        );
        assert!(r.state_snapshot().recent.is_empty());
        assert!(!tmp.path().join(STATE_FILE).exists());
    }

    #[test]
    fn should_report_honours_whitelist_and_safety_pin() {
        let tmp = tempfile::tempdir().unwrap();
        let r = AbuseIpdbReporter::new(tmp.path());
        let mut cfg = enabled_cfg();
        cfg.report_on_block_only = false;
        let resp = ResponseConfig {
            whitelist: vec!["45.33.32.156".into()],
            well_known_destinations: vec!["8.8.8.0/24".into()],
            ..Default::default()
        };
        let ev = event(ThreatType::BruteForce, "45.33.32.156", ThreatSeverity::High);
        assert_eq!(
            r.should_report(&cfg, &resp, &ev, BlockInstalled(true), now()),
            Decision::Skip(SkipReason::Whitelisted)
        );
        let ev = event(ThreatType::BruteForce, "8.8.8.8", ThreatSeverity::High);
        // Safety pin applies only when no block was installed.
        assert_eq!(
            r.should_report(&cfg, &resp, &ev, BlockInstalled(false), now()),
            Decision::Skip(SkipReason::Whitelisted)
        );
        assert!(matches!(
            r.should_report(&cfg, &resp, &ev, BlockInstalled(true), now()),
            Decision::Report { .. }
        ));
    }
}
