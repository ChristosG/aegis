//! v4 WP-C reputation engine: a per-IP score with exponential decay.
//!
//! Low-confidence signals (a single probe path, a nginx 444, a burst of 404s)
//! do not block on their own. Each inbound event adds
//! `weight(key) x signal_count` points to its source IP; the score halves
//! every `half_life_minutes`. When the score reaches `block_threshold` and
//! the event's own response would not block, [`ReputationEngine::evaluate`]
//! returns a synthesized `ReputationBlock` event, which the daemon runs
//! through the normal `respond()` path (whitelist, trusted IPs, safety pin,
//! strikes, AbuseIPDB, notifications all apply).
//!
//! Memory is bounded (`max_tracked_ips`, lowest scores evicted first) and the
//! table is persisted to `data_dir/reputation.json` (temp file + rename).

use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::config::schema::ReputationConfig;
use crate::core::threat::{ThreatEvent, ThreatType};

/// File name of the persisted table inside `data_dir`.
pub const REPUTATION_FILE: &str = "reputation.json";
/// Scores below this are forgotten during pruning.
const FORGET_BELOW: f64 = 1.0;
/// Upper bound on `signal_count` honoured per event.
const MAX_SIGNAL_COUNT: u32 = 100;
/// Minimum interval between two automatic saves.
const SAVE_INTERVAL_SECS: i64 = 60;

/// Signal key for the threat-feed listing bonus (`note_feed_listing`).
pub const FEED_SIGNAL: &str = "threat_feed";

/// One IP's reputation record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpReputation {
    /// Decayed score as of `updated`.
    pub score: f64,
    /// When `score` and `signals` were last decayed.
    pub updated: DateTime<Utc>,
    /// Per-signal contributions (decayed together with `score`).
    #[serde(default)]
    pub signals: BTreeMap<String, f64>,
    /// When a `reputation_block` was last synthesized for this IP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_block_emit: Option<DateTime<Utc>>,
}

impl IpReputation {
    fn decay_factor(&self, now: DateTime<Utc>, half_life_minutes: f64) -> f64 {
        let dt_min = (now - self.updated).num_milliseconds() as f64 / 60_000.0;
        if dt_min <= 0.0 || half_life_minutes <= 0.0 {
            return 1.0;
        }
        0.5f64.powf(dt_min / half_life_minutes)
    }

    fn decay_to(&mut self, now: DateTime<Utc>, half_life_minutes: f64) {
        let f = self.decay_factor(now, half_life_minutes);
        if f < 1.0 {
            self.score *= f;
            for v in self.signals.values_mut() {
                *v *= f;
            }
            self.signals.retain(|_, v| *v >= 0.05);
        }
        if now > self.updated {
            self.updated = now;
        }
    }

    /// Score at `now`, without mutating.
    pub fn score_at(&self, now: DateTime<Utc>, half_life_minutes: f64) -> f64 {
        self.score * self.decay_factor(now, half_life_minutes)
    }

    /// Top `n` signals at `now`, highest first.
    pub fn top_signals(
        &self,
        now: DateTime<Utc>,
        half_life_minutes: f64,
        n: usize,
    ) -> Vec<(String, f64)> {
        let f = self.decay_factor(now, half_life_minutes);
        let mut v: Vec<(String, f64)> = self
            .signals
            .iter()
            .map(|(k, s)| (k.clone(), s * f))
            .collect();
        v.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        v.truncate(n);
        v
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedTable {
    version: u32,
    entries: HashMap<IpAddr, IpReputation>,
}

/// `(ip, score, top signals)` row of [`ReputationEngine::top`].
pub type TopEntry = (IpAddr, f64, Vec<(String, f64)>);

/// Per-IP decaying reputation table.
#[derive(Debug, Clone)]
pub struct ReputationEngine {
    config: ReputationConfig,
    entries: HashMap<IpAddr, IpReputation>,
    /// Where to persist; `None` = in-memory only (tests, one-shot CLI).
    path: Option<PathBuf>,
    dirty: bool,
    last_save: Option<DateTime<Utc>>,
}

impl Default for ReputationEngine {
    fn default() -> Self {
        Self::new(ReputationConfig::default())
    }
}

/// Reputation key of an event: the `signal` detail (web `HttpAnomaly`), the
/// `probe_type` detail (auth `ssh_protocol_probe`), else the threat config
/// key (`sqli_attempt` for SQL injection).
pub fn reputation_key(event: &ThreatEvent) -> String {
    if let Some(sig) = event.details.get("signal") {
        if !sig.is_empty() {
            return sig.clone();
        }
    }
    if let Some(pt) = event.details.get("probe_type") {
        if !pt.is_empty() {
            return pt.clone();
        }
    }
    config_key(&event.threat_type)
}

/// Threat config key (snake_case serde name; `sqli_attempt` for SQL
/// injection), matching the response engine's override keys.
fn config_key(tt: &ThreatType) -> String {
    let key = serde_json::to_value(tt)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default();
    if key == "sql_injection" {
        "sqli_attempt".to_string()
    } else {
        key
    }
}

/// True for events whose `source_ip` is a remote party talking TO us.
/// Uses the response engine's direction classification (WP-A), so
/// outbound-destination types (C2, DNS, new destinations, feed matches on
/// live sockets, ...) never feed the inbound reputation score. A feed match
/// tagged `direction = "inbound"` (web/auth log IP) does count.
/// True if the event's source address may be forged: SYN-only kernel
/// evidence (`evidence=syn_only`) or a SYN flood (whose "top source" comes
/// from half-open connections). Such events must never add reputation,
/// otherwise an attacker could get any address (a CDN edge, a resolver)
/// blocked by spoofing SYNs from it.
fn is_spoofable(event: &ThreatEvent) -> bool {
    event.threat_type == ThreatType::SynFlood
        || event
            .details
            .get("evidence")
            .is_some_and(|e| e == "syn_only")
}

fn is_inbound(event: &ThreatEvent, key: &str) -> bool {
    if event.threat_type == ThreatType::ReputationBlock || is_spoofable(event) {
        return false;
    }
    let base = config_key(&event.threat_type);
    crate::response::classify_direction(
        Some(&base),
        event.details.get("direction").map(String::as_str),
    ) == crate::response::ThreatDirection::Inbound
        && (key == base || !crate::response::is_outbound_threat_type(key))
}

impl ReputationEngine {
    /// In-memory engine (no persistence).
    pub fn new(config: ReputationConfig) -> Self {
        Self {
            config,
            entries: HashMap::new(),
            path: None,
            dirty: false,
            last_save: None,
        }
    }

    /// Engine persisted at `data_dir/reputation.json`, loading any existing
    /// table. A missing or corrupt file starts empty.
    pub fn load(config: ReputationConfig, data_dir: &Path) -> Self {
        let path = data_dir.join(REPUTATION_FILE);
        let mut engine = Self::new(config);
        if let Ok(raw) = std::fs::read_to_string(&path) {
            match serde_json::from_str::<PersistedTable>(&raw) {
                Ok(t) => engine.entries = t.entries,
                Err(e) => {
                    tracing::warn!(path = %path.display(), error = %e, "Corrupt reputation.json, starting empty")
                }
            }
        }
        engine.path = Some(path);
        engine.prune(Utc::now());
        engine.dirty = false;
        engine
    }

    pub fn config(&self) -> &ReputationConfig {
        &self.config
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// v4.2: forget an IP (a human unblocked it: start it from a clean slate,
    /// so one more hit does not re-block it at once).
    pub fn forget(&mut self, ip: &IpAddr) {
        if self.entries.remove(ip).is_some() {
            self.dirty = true;
        }
    }

    /// Current decayed score of `ip` (0 when unknown).
    pub fn score(&self, ip: &IpAddr, now: DateTime<Utc>) -> f64 {
        self.entries
            .get(ip)
            .map(|e| e.score_at(now, self.config.half_life_minutes))
            .unwrap_or(0.0)
    }

    /// Add `points` for `key` to `ip` and return the new score.
    pub fn add(&mut self, ip: IpAddr, key: &str, points: f64, now: DateTime<Utc>) -> f64 {
        if !self.entries.contains_key(&ip) && self.entries.len() >= self.config.max_tracked_ips {
            self.evict(now);
        }
        let hl = self.config.half_life_minutes;
        let e = self.entries.entry(ip).or_insert_with(|| IpReputation {
            score: 0.0,
            updated: now,
            signals: BTreeMap::new(),
            last_block_emit: None,
        });
        e.decay_to(now, hl);
        e.score += points;
        *e.signals.entry(key.to_string()).or_insert(0.0) += points;
        self.dirty = true;
        e.score
    }

    /// One-off bonus for an IP that is listed in a threat feed, applied when
    /// it shows up in a scoring inbound event. Points are
    /// `weight("threat_feed") x feed_weight / 100`. Applied at most once
    /// until the previous bonus has decayed below 1 point, so repeated
    /// events do not stack it. Call before `evaluate` for the same event.
    /// Returns the points added (0 if none).
    pub fn note_feed_listing(
        &mut self,
        event: &ThreatEvent,
        feed_weight: u32,
        now: DateTime<Utc>,
    ) -> f64 {
        if !self.config.enabled || feed_weight == 0 {
            return 0.0;
        }
        let Some(ip) = event.source_ip else {
            return 0.0;
        };
        let key = reputation_key(event);
        if !is_inbound(event, &key) || self.config.weight(&key) <= 0.0 {
            return 0.0;
        }
        let per = self.config.weight(FEED_SIGNAL);
        if per <= 0.0 {
            return 0.0;
        }
        let hl = self.config.half_life_minutes;
        if let Some(e) = self.entries.get_mut(&ip) {
            e.decay_to(now, hl);
            if e.signals.get(FEED_SIGNAL).is_some_and(|v| *v >= 1.0) {
                return 0.0;
            }
        }
        let points = per * f64::from(feed_weight.min(100)) / 100.0;
        self.add(ip, FEED_SIGNAL, points, now);
        points
    }

    /// Feed one event. Returns a synthesized `ReputationBlock` event when the
    /// updated score is at/over the threshold, the event's own action does
    /// not block (`event_blocks == false`), the IP is not already blocked,
    /// and no block was synthesized for it within one half-life (so an IP
    /// that cannot be blocked, e.g. whitelisted, does not spam events).
    pub fn evaluate(
        &mut self,
        event: &ThreatEvent,
        now: DateTime<Utc>,
        event_blocks: bool,
        ip_blocked: bool,
    ) -> Option<ThreatEvent> {
        if !self.config.enabled {
            return None;
        }
        let ip = event.source_ip?;
        let key = reputation_key(event);
        if !is_inbound(event, &key) {
            return None;
        }
        let weight = self.config.weight(&key);
        if weight <= 0.0 {
            return None;
        }
        let count = event
            .details
            .get("signal_count")
            .and_then(|c| c.parse::<u32>().ok())
            .unwrap_or(1)
            .clamp(1, MAX_SIGNAL_COUNT);
        let score = self.add(ip, &key, weight * f64::from(count), now);

        if event_blocks || ip_blocked || score < self.config.block_threshold {
            return None;
        }
        let cooldown =
            Duration::milliseconds((self.config.half_life_minutes.max(1.0) * 60_000.0) as i64);
        let hl = self.config.half_life_minutes;
        let entry = self.entries.get_mut(&ip)?;
        if entry.last_block_emit.is_some_and(|t| now - t < cooldown) {
            return None;
        }
        entry.last_block_emit = Some(now);
        let top = entry.top_signals(now, hl, 3);
        Some(self.synthesize(ip, score, &top, event))
    }

    fn synthesize(
        &self,
        ip: IpAddr,
        score: f64,
        top: &[(String, f64)],
        trigger: &ThreatEvent,
    ) -> ThreatEvent {
        let top_str = top
            .iter()
            .map(|(k, v)| format!("{} {:.0}", k, v))
            .collect::<Vec<_>>()
            .join(", ");
        let mut ev = ThreatEvent::new(
            ThreatType::ReputationBlock,
            "reputation",
            format!(
                "Reputation score {:.0} >= {:.0} for {} (top signals: {})",
                score, self.config.block_threshold, ip, top_str
            ),
        )
        .with_source_ip(ip)
        .with_detail("score", format!("{:.1}", score))
        .with_detail("threshold", format!("{:.0}", self.config.block_threshold))
        .with_detail("top_signals", top_str)
        .with_detail("trigger_threat_type", reputation_key(trigger))
        .with_detail("trigger_event_id", trigger.id.clone());
        // Carry request context for the alert / AbuseIPDB comment.
        for k in [
            "request_path",
            "request_method",
            "request",
            "vhost",
            "user_agent",
        ] {
            if let Some(v) = trigger.details.get(k) {
                ev = ev.with_detail(k, v.clone());
            }
        }
        ev
    }

    /// Forget negligible scores.
    pub fn prune(&mut self, now: DateTime<Utc>) {
        let hl = self.config.half_life_minutes;
        let before = self.entries.len();
        self.entries
            .retain(|_, e| e.score_at(now, hl) >= FORGET_BELOW);
        if self.entries.len() != before {
            self.dirty = true;
        }
    }

    /// Make room for one new IP: drop negligible scores, then the lowest 10%.
    fn evict(&mut self, now: DateTime<Utc>) {
        self.prune(now);
        let max = self.config.max_tracked_ips;
        if self.entries.len() < max {
            return;
        }
        let hl = self.config.half_life_minutes;
        let mut scored: Vec<(IpAddr, f64)> = self
            .entries
            .iter()
            .map(|(ip, e)| (*ip, e.score_at(now, hl)))
            .collect();
        scored.sort_by(|a, b| a.1.total_cmp(&b.1));
        let drop_n = (self.entries.len() + 1 - max).max(max / 10).max(1);
        for (ip, _) in scored.into_iter().take(drop_n) {
            self.entries.remove(&ip);
        }
        self.dirty = true;
    }

    /// Highest-scored IPs at `now`: `(ip, score, top signals)`.
    pub fn top(&self, n: usize, now: DateTime<Utc>) -> Vec<TopEntry> {
        let hl = self.config.half_life_minutes;
        let mut v: Vec<(IpAddr, f64, &IpReputation)> = self
            .entries
            .iter()
            .map(|(ip, e)| (*ip, e.score_at(now, hl), e))
            .filter(|(_, s, _)| *s >= FORGET_BELOW)
            .collect();
        v.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        v.truncate(n);
        v.into_iter()
            .map(|(ip, s, e)| (ip, s, e.top_signals(now, hl, 5)))
            .collect()
    }

    /// Dashboard payload: `{ "top": [ { ip, score, signals: [{signal, points}] } ] }`.
    pub fn top_json(&self, n: usize, now: DateTime<Utc>) -> serde_json::Value {
        let top: Vec<serde_json::Value> = self
            .top(n, now)
            .into_iter()
            .map(|(ip, score, signals)| {
                let signals: Vec<serde_json::Value> = signals
                    .into_iter()
                    .map(|(k, v)| {
                        serde_json::json!({ "signal": k, "points": (v * 10.0).round() / 10.0 })
                    })
                    .collect();
                serde_json::json!({
                    "ip": ip.to_string(),
                    "score": (score * 10.0).round() / 10.0,
                    "signals": signals,
                })
            })
            .collect();
        serde_json::json!({
            "top": top,
            "tracked_ips": self.entries.len(),
            "block_threshold": self.config.block_threshold,
            "half_life_minutes": self.config.half_life_minutes,
        })
    }

    /// Save when dirty and at least a minute since the last save.
    pub fn maybe_persist(&mut self, now: DateTime<Utc>) {
        let due = self
            .last_save
            .is_none_or(|t| (now - t).num_seconds() >= SAVE_INTERVAL_SECS);
        if self.dirty && due {
            self.persist(now);
        }
    }

    /// Save now if dirty (shutdown path). No-op without a path.
    pub fn persist(&mut self, now: DateTime<Utc>) {
        let Some(path) = self.path.clone() else {
            return;
        };
        if !self.dirty {
            return;
        }
        self.prune(now);
        match self.save_to(&path) {
            Ok(()) => {
                self.dirty = false;
                self.last_save = Some(now);
            }
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "Failed to persist reputation table")
            }
        }
    }

    fn save_to(&self, path: &Path) -> anyhow::Result<()> {
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(dir)?;
        let table = PersistedTable {
            version: 1,
            entries: self.entries.clone(),
        };
        let json = serde_json::to_string(&table)?;
        let tmp = dir.join(format!(".{}.tmp.{}", REPUTATION_FILE, std::process::id()));
        {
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

/// Replay helper: does the response engine's per-event decision block?
/// Mirrors `ResponseEngine::determine_action` (overrides, then severity)
/// without constructing a firewall backend.
#[cfg(test)]
pub(crate) fn sim_event_blocks(
    cfg: &crate::config::schema::ResponseConfig,
    ev: &ThreatEvent,
) -> bool {
    use crate::core::threat::ThreatSeverity;
    match cfg.overrides.get(&config_key(&ev.threat_type)) {
        Some(a) => matches!(a.as_str(), "block" | "block_and_kill" | "blockandkill"),
        None => matches!(ev.severity, ThreatSeverity::High | ThreatSeverity::Critical),
    }
}

/// Replay helper: feeds events into a reputation engine and records which
/// IPs would be blocked (directly or via a synthesized reputation_block).
#[cfg(test)]
#[derive(Default)]
pub(crate) struct ReplayBlocker {
    pub engine: ReputationEngine,
    pub response: crate::config::schema::ResponseConfig,
    /// ip -> (first blocking key, time)
    pub blocked: BTreeMap<IpAddr, (String, DateTime<Utc>)>,
}

#[cfg(test)]
impl ReplayBlocker {
    pub fn feed(&mut self, ev: &ThreatEvent, now: DateTime<Utc>) {
        let Some(ip) = ev.source_ip else { return };
        if crate::util::ip::is_private(&ip) {
            return; // whitelisted by default
        }
        let blocks = sim_event_blocks(&self.response, ev);
        let already = self.blocked.contains_key(&ip);
        let synth = self.engine.evaluate(ev, now, blocks, already);
        if already {
            return;
        }
        if blocks {
            self.blocked.insert(ip, (reputation_key(ev), now));
        } else if let Some(s) = synth {
            let top = s.details.get("top_signals").cloned().unwrap_or_default();
            let first = top.split(',').next().unwrap_or("").trim();
            let first = first.rsplit_once(' ').map(|(k, _)| k).unwrap_or(first);
            self.blocked
                .insert(ip, (format!("reputation_block({})", first), now));
        }
    }

    pub fn summary(&self) -> BTreeMap<String, usize> {
        let mut m = BTreeMap::new();
        for (k, _) in self.blocked.values() {
            *m.entry(k.clone()).or_insert(0) += 1;
        }
        m
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn probe(src: &str) -> ThreatEvent {
        ThreatEvent::new(ThreatType::ScannerProbe, "web", "probe")
            .with_source_ip(ip(src))
            .with_detail("request_path", "/admin")
    }

    fn t0() -> DateTime<Utc> {
        "2026-12-20T12:00:00Z".parse().unwrap()
    }

    #[test]
    fn decay_halves_per_half_life() {
        let mut r = ReputationEngine::default();
        let a = ip("203.0.113.10");
        r.add(a, "scanner_probe", 80.0, t0());
        let s = r.score(&a, t0() + Duration::minutes(60));
        assert!((s - 40.0).abs() < 1e-6, "{}", s);
        let s = r.score(&a, t0() + Duration::minutes(120));
        assert!((s - 20.0).abs() < 1e-6, "{}", s);
        // Adding later decays first, then adds.
        let s = r.add(a, "scanner_probe", 10.0, t0() + Duration::minutes(60));
        assert!((s - 50.0).abs() < 1e-6, "{}", s);
    }

    #[test]
    fn three_probes_block_two_do_not() {
        let mut r = ReputationEngine::default();
        let e = probe("203.0.113.11");
        assert!(r.evaluate(&e, t0(), false, false).is_none());
        assert!(r
            .evaluate(&e, t0() + Duration::seconds(5), false, false)
            .is_none());
        let blk = r
            .evaluate(&e, t0() + Duration::seconds(10), false, false)
            .expect("third probe crosses 100");
        assert_eq!(blk.threat_type, ThreatType::ReputationBlock);
        assert_eq!(blk.source_ip, Some(ip("203.0.113.11")));
        assert!(blk.description.contains("scanner_probe"));
        assert!(blk.details["score"].parse::<f64>().unwrap() >= 100.0);
        assert_eq!(blk.details["request_path"], "/admin");
    }

    #[test]
    fn signal_count_multiplies_weight() {
        let mut r = ReputationEngine::default();
        let e = probe("203.0.113.12").with_detail("signal_count", "3");
        assert!(r.evaluate(&e, t0(), false, false).is_some());
        // Absurd counts are clamped.
        let e = probe("203.0.113.13").with_detail("signal_count", "999999");
        r.evaluate(&e, t0(), false, false);
        assert!(r.score(&ip("203.0.113.13"), t0()) <= 35.0 * MAX_SIGNAL_COUNT as f64);
    }

    #[test]
    fn signal_detail_selects_weight() {
        let mut r = ReputationEngine::default();
        let a = ip("198.51.100.7");
        let e = ThreatEvent::new(ThreatType::HttpAnomaly, "web", "444")
            .with_source_ip(a)
            .with_detail("signal", "http_444")
            .with_detail("signal_count", "4");
        assert!(r.evaluate(&e, t0(), false, false).is_none());
        assert!((r.score(&a, t0()) - 80.0).abs() < 1e-6);
        let e = ThreatEvent::new(ThreatType::ScannerProbe, "auth", "ssh")
            .with_source_ip(ip("198.51.100.8"))
            .with_detail("probe_type", "ssh_protocol_probe");
        r.evaluate(&e, t0(), false, false);
        assert!((r.score(&ip("198.51.100.8"), t0()) - 15.0).abs() < 1e-6);
    }

    #[test]
    fn no_synthesis_when_event_blocks_or_ip_blocked() {
        let mut r = ReputationEngine::default();
        let e = ThreatEvent::new(ThreatType::PathTraversal, "web", "t")
            .with_source_ip(ip("203.0.113.14"));
        // Score is recorded, but the event's own Block action handles it.
        assert!(r.evaluate(&e, t0(), true, false).is_none());
        assert!(r.score(&ip("203.0.113.14"), t0()) >= 100.0);
        let p = probe("203.0.113.14");
        assert!(r.evaluate(&p, t0(), false, true).is_none());
    }

    #[test]
    fn emits_once_then_cooldown() {
        let mut r = ReputationEngine::default();
        let e = probe("203.0.113.15").with_detail("signal_count", "3");
        assert!(r.evaluate(&e, t0(), false, false).is_some());
        // Block failed (e.g. whitelisted): no re-emit inside one half-life.
        assert!(r
            .evaluate(&e, t0() + Duration::minutes(10), false, false)
            .is_none());
        // After the cooldown, a still-high score emits again (block expired
        // -> repeat offender escalation via strikes).
        assert!(r
            .evaluate(&e, t0() + Duration::minutes(61), false, false)
            .is_some());
    }

    #[test]
    fn outbound_and_unweighted_events_ignored() {
        let mut r = ReputationEngine::default();
        for tt in [
            ThreatType::C2Beacon,
            ThreatType::NewOutboundDestination,
            ThreatType::ThreatIntelMatch,
            ThreatType::ReputationBlock,
            ThreatType::RootLogin,
            ThreatType::ReverseShell,
        ] {
            let e = ThreatEvent::new(tt, "x", "x").with_source_ip(ip("203.0.113.16"));
            assert!(r.evaluate(&e, t0(), false, false).is_none());
        }
        assert_eq!(r.score(&ip("203.0.113.16"), t0()), 0.0);
        assert!(r.is_empty());
        // No source IP -> nothing.
        let e = ThreatEvent::new(ThreatType::ScannerProbe, "web", "x");
        assert!(r.evaluate(&e, t0(), false, false).is_none());

        // A feed match seen on an inbound log IP counts once weighted.
        let mut cfg = ReputationConfig::default();
        cfg.weights.insert("threat_intel_match".into(), 40.0);
        let mut r = ReputationEngine::new(cfg);
        let e = ThreatEvent::new(ThreatType::ThreatIntelMatch, "web", "x")
            .with_source_ip(ip("203.0.113.16"));
        r.evaluate(&e, t0(), false, false);
        assert_eq!(r.score(&ip("203.0.113.16"), t0()), 0.0);
        let e = e.with_detail("direction", "inbound");
        r.evaluate(&e, t0(), false, false);
        assert_eq!(r.score(&ip("203.0.113.16"), t0()), 40.0);
    }

    #[test]
    fn disabled_engine_is_inert() {
        let cfg = ReputationConfig {
            enabled: false,
            ..Default::default()
        };
        let mut r = ReputationEngine::new(cfg);
        let e = probe("203.0.113.17").with_detail("signal_count", "10");
        assert!(r.evaluate(&e, t0(), false, false).is_none());
        assert!(r.is_empty());
    }

    #[test]
    fn bounded_memory_evicts_lowest() {
        let cfg = ReputationConfig {
            max_tracked_ips: 10,
            ..Default::default()
        };
        let mut r = ReputationEngine::new(cfg);
        for i in 0..10u8 {
            r.add(
                ip(&format!("198.51.100.{}", i + 1)),
                "scanner_probe",
                10.0 + f64::from(i),
                t0(),
            );
        }
        assert_eq!(r.len(), 10);
        r.add(ip("203.0.113.99"), "scanner_probe", 50.0, t0());
        assert!(r.len() <= 10);
        // Lowest (198.51.100.1, score 10) is gone; the newest and highest stay.
        assert_eq!(r.score(&ip("198.51.100.1"), t0()), 0.0);
        assert!(r.score(&ip("203.0.113.99"), t0()) > 0.0);
        assert!(r.score(&ip("198.51.100.10"), t0()) > 0.0);
    }

    #[test]
    fn top_and_json_shape() {
        let mut r = ReputationEngine::default();
        r.add(ip("203.0.113.20"), "scanner_probe", 70.0, t0());
        r.add(ip("203.0.113.20"), "http_444", 20.0, t0());
        r.add(ip("2001:db8::1"), "http_404_burst", 60.0, t0());
        let top = r.top(20, t0());
        assert_eq!(top[0].0, ip("203.0.113.20"));
        assert_eq!(top[0].2[0].0, "scanner_probe");
        let j = r.top_json(20, t0());
        assert_eq!(j["top"][0]["ip"], "203.0.113.20");
        assert_eq!(j["top"][0]["score"], 90.0);
        assert_eq!(j["top"][0]["signals"][0]["signal"], "scanner_probe");
        assert_eq!(j["top"][1]["ip"], "2001:db8::1");
    }

    #[test]
    fn persist_and_reload_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let now = Utc::now();
        let mut r = ReputationEngine::load(ReputationConfig::default(), dir.path());
        r.add(ip("203.0.113.30"), "scanner_probe", 70.0, now);
        r.maybe_persist(now);
        let path = dir.path().join(REPUTATION_FILE);
        assert!(path.exists());
        // No leftover temp file.
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty());
        let r2 = ReputationEngine::load(ReputationConfig::default(), dir.path());
        assert!((r2.score(&ip("203.0.113.30"), now) - 70.0).abs() < 0.01);

        // Corrupt file -> empty, no panic.
        std::fs::write(&path, "{not json").unwrap();
        let r3 = ReputationEngine::load(ReputationConfig::default(), dir.path());
        assert!(r3.is_empty());
    }

    #[test]
    fn in_memory_engine_never_writes() {
        let mut r = ReputationEngine::default();
        r.add(ip("203.0.113.31"), "scanner_probe", 70.0, t0());
        r.persist(t0()); // no path: no-op, no panic
        assert_eq!(r.len(), 1);
    }

    #[test]
    fn feed_listing_bonus_applies_once_and_only_to_scoring_events() {
        let mut rep = ReputationEngine::new(ReputationConfig::default());
        let ip: IpAddr = "203.0.113.60".parse().unwrap();
        let now = Utc::now();
        let probe = ThreatEvent::new(ThreatType::ScannerProbe, "web", "GET /wp-login.php")
            .with_source_ip(ip);
        // firehol-style weight 90 -> 40 * 0.9 = 36 points, once.
        assert_eq!(rep.note_feed_listing(&probe, 90, now), 36.0);
        assert_eq!(rep.note_feed_listing(&probe, 90, now), 0.0);
        // 36 + 35 (one probe) < 100; a second probe crosses (36 + 70 = 106).
        assert!(rep.evaluate(&probe, now, false, false).is_none());
        assert!(rep.evaluate(&probe, now, false, false).is_some());
        // Spoofable or outbound events get no bonus.
        let other: IpAddr = "203.0.113.61".parse().unwrap();
        let syn = ThreatEvent::new(ThreatType::PortScan, "kernel_guard", "x")
            .with_source_ip(other)
            .with_detail("evidence", "syn_only");
        assert_eq!(rep.note_feed_listing(&syn, 90, now), 0.0);
        let c2 = ThreatEvent::new(ThreatType::C2Beacon, "network", "x").with_source_ip(other);
        assert_eq!(rep.note_feed_listing(&c2, 90, now), 0.0);
        // After the bonus decays (5 half-lives -> ~1.1 pts, 6 -> ~0.6) it can apply again.
        let later = now + Duration::minutes(60 * 6);
        assert!(rep.note_feed_listing(&probe, 90, later) > 0.0);
    }

    #[test]
    fn spoofable_events_never_score() {
        let mut rep = ReputationEngine::new(ReputationConfig::default());
        let ip: IpAddr = "203.0.113.50".parse().unwrap();
        let now = Utc::now();
        let kernel_scan = ThreatEvent::new(ThreatType::PortScan, "kernel_guard", "x")
            .with_source_ip(ip)
            .with_detail("evidence", "syn_only");
        let flood = ThreatEvent::new(ThreatType::SynFlood, "network", "x").with_source_ip(ip);
        for _ in 0..5 {
            assert!(rep.evaluate(&kernel_scan, now, false, false).is_none());
            assert!(rep.evaluate(&flood, now, false, false).is_none());
        }
        assert!(rep.entries.get(&ip).is_none_or(|e| e.score == 0.0));
        // A handshake-verified port scan still scores.
        let real = ThreatEvent::new(ThreatType::PortScan, "network", "x").with_source_ip(ip);
        assert!(rep.evaluate(&real, now, false, false).is_some());
    }

    #[test]
    fn reputation_key_mapping() {
        let e = ThreatEvent::new(ThreatType::SqlInjection, "web", "x");
        assert_eq!(reputation_key(&e), "sqli_attempt");
        let e = ThreatEvent::new(ThreatType::SensitiveFileProbe, "web", "x");
        assert_eq!(reputation_key(&e), "sensitive_file_probe");
        let e = ThreatEvent::new(ThreatType::HttpAnomaly, "web", "x")
            .with_detail("signal", "http_404_flood");
        assert_eq!(reputation_key(&e), "http_404_flood");
    }
}
