use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use chrono::Utc;
use ipnet::IpNet;
use tracing::{debug, error, info, warn};

use crate::config::schema::ResponseConfig;
use crate::core::scheduler::Scheduler;
use crate::core::state::{AppState, BlockEntry};
use crate::core::threat::{ThreatEvent, ThreatType};
use crate::util::ip;

pub mod cloudflare;
pub mod crawler;
mod iptables;
pub mod nftset;
pub mod nginx_blocklist;
pub mod notify;
pub mod runner;

use iptables::IptablesBackend;
use nftset::{GuardOptions, NftSetBackend};
use runner::CommandRunner;

// ---------------------------------------------------------------------------
// FirewallBackend trait and implementations
// ---------------------------------------------------------------------------

/// Per-backend statistics for the dashboard (`ResponseEngine::firewall_stats`).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct FirewallStats {
    /// Active backend name: "nftset", "iptables", "nftables", "ufw".
    pub backend: String,
    /// Element/rule count per set or chain. For nftset: `block4`, `block6`,
    /// `allow4`, `allow6`, `feed4`, `feed6`, `probe4`, `probe6`.
    pub sets: BTreeMap<String, usize>,
}

/// Outcome of the one-time legacy `AEGIS_BLOCK` → nftset migration.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct LegacyMigrationReport {
    /// iptables/ip6tables families in which the legacy chain existed.
    pub chains_found: usize,
    /// Families whose legacy chain was deleted.
    pub chains_removed: usize,
    /// DROP rules found in the legacy chain(s).
    pub found: usize,
    /// Rules whose IP is still active in persisted state, copied to the set.
    pub migrated: usize,
    /// Orphan rules (not in state), not copied.
    pub dropped: usize,
    /// True if copying failed in some family and its chain was kept.
    pub aborted: bool,
}

/// Abstraction over the system firewall for blocking/unblocking IPs.
#[allow(dead_code)]
trait FirewallBackend: Send + Sync {
    /// Short backend name for logs and the dashboard.
    fn name(&self) -> &'static str {
        "custom"
    }
    /// One-time initialisation (create chains, tables, etc.).
    fn init(&self) -> Result<()>;
    /// Add a DROP rule for the given IP.
    fn block_ip(&self, ip: &IpAddr) -> Result<()>;
    /// Block with an optional kernel-side duration (`None` = permanent).
    /// Backends without native timeouts ignore the duration; for them the
    /// daemon housekeeping tick removes expired blocks.
    fn block_ip_for(&self, ip: &IpAddr, _duration: Option<Duration>) -> Result<()> {
        self.block_ip(ip)
    }
    /// Remove the DROP rule for the given IP.
    fn unblock_ip(&self, ip: &IpAddr) -> Result<()>;
    /// Re-install many blocks (startup restore). Returns how many
    /// succeeded. Backends may batch this into one transaction.
    fn restore_blocks(&self, entries: &[(IpAddr, Option<Duration>)]) -> usize {
        entries
            .iter()
            .filter(|(ip, d)| match self.block_ip_for(ip, *d) {
                Ok(()) => true,
                Err(e) => {
                    warn!(ip = %ip, error = %e, "Failed to restore firewall block");
                    false
                }
            })
            .count()
    }
    /// Enumerate all IPs currently blocked by this backend's managed chain.
    /// Used by the drift-detection reconciliation task (v2.6.0 Bucket D) to
    /// diff against `AppState.blocked_ips`.
    ///
    /// Returns an empty Vec on failure (e.g. iptables not available) rather
    /// than an error, so drift detection degrades gracefully on restricted
    /// test environments. Default impl returns empty for backward compat.
    fn list_blocked_ips(&self) -> Result<Vec<IpAddr>> {
        Ok(Vec::new())
    }
    /// Statistics for the dashboard. Default: the number of blocked IPs.
    fn stats(&self) -> FirewallStats {
        let mut sets = BTreeMap::new();
        sets.insert(
            "blocked".to_string(),
            self.list_blocked_ips().map(|v| v.len()).unwrap_or(0),
        );
        FirewallStats {
            backend: self.name().to_string(),
            sets,
        }
    }
    /// Networks the backend lets through in the kernel in addition to the
    /// user whitelist (nftset: `ALWAYS_ALLOW` + host IPv6 LAN). The
    /// response engine refuses to block these so a "block" is never a
    /// silent no-op. Valid after `init()`.
    fn kernel_allow_nets(&self) -> Vec<IpNet> {
        Vec::new()
    }
    /// Migrate a legacy iptables `AEGIS_BLOCK` chain into this backend.
    /// Only the nftset backend does anything.
    fn migrate_legacy(
        &self,
        _active: &[(IpAddr, Option<Duration>)],
    ) -> Option<LegacyMigrationReport> {
        None
    }
}

// -- nftables ---------------------------------------------------------------

struct NftablesBackend;

impl FirewallBackend for NftablesBackend {
    fn name(&self) -> &'static str {
        "nftables"
    }

    fn init(&self) -> Result<()> {
        // Ensure the aegis table and input chain exist. Errors ignored if
        // they already exist.
        let _ = Command::new("nft")
            .arg("add")
            .arg("table")
            .arg("inet")
            .arg("aegis")
            .output();

        let _ = Command::new("nft")
            .arg("add")
            .arg("chain")
            .arg("inet")
            .arg("aegis")
            .arg("input")
            .arg("{ type filter hook input priority 0; policy accept; }")
            .output();

        // Loopback safeguards — same rationale as IptablesBackend::init.
        // `nft insert rule` prepends, so these land at the top of the chain
        // and execute before any DROP rule that might be added later.
        // `inet` family rules cover both IPv4 and IPv6, so `iif "lo"` is
        // enough to protect ::1 alongside 127.0.0.0/8. We still add the
        // explicit address-family rules as belt-and-suspenders.
        let nft_guards: &[&[&str]] = &[
            &[
                "insert", "rule", "inet", "aegis", "input", "iif", "lo", "return",
            ],
            &[
                "insert",
                "rule",
                "inet",
                "aegis",
                "input",
                "ip",
                "saddr",
                "127.0.0.0/8",
                "return",
            ],
            &[
                "insert", "rule", "inet", "aegis", "input", "ip6", "saddr", "::1", "return",
            ],
        ];
        for guard in nft_guards {
            // nft has no -C equivalent; we check for presence by listing
            // the chain and grepping for the rule's distinguishing tokens.
            let list = Command::new("nft")
                .args(["list", "chain", "inet", "aegis", "input"])
                .output();
            let already_present = list
                .ok()
                .map(|out| {
                    let s = String::from_utf8_lossy(&out.stdout).into_owned();
                    // Match by the tail of the guard args (the rule body), e.g.
                    // `iif "lo" return`, `ip saddr 127.0.0.0/8 return`.
                    let tail: Vec<&str> = guard.iter().skip(5).copied().collect();
                    tail.iter().all(|t| s.contains(t))
                        && s.contains("return")
                        && (s.contains("iif") || s.contains("saddr"))
                })
                .unwrap_or(false);
            if !already_present {
                let out = Command::new("nft").args(*guard).output();
                if let Ok(out) = out {
                    if !out.status.success() {
                        let stderr = String::from_utf8_lossy(&out.stderr);
                        warn!(
                            rule = ?guard,
                            stderr = %stderr,
                            "Failed to install nft loopback guard; continuing"
                        );
                    }
                }
            }
        }

        Ok(())
    }

    fn block_ip(&self, ip: &IpAddr) -> Result<()> {
        // Check if a rule for this IP already exists to prevent duplicates.
        let list = Command::new("nft")
            .args(["list", "chain", "inet", "aegis", "input"])
            .output();
        if let Ok(ref out) = list {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let ip_str = ip.to_string();
            if stdout
                .lines()
                .any(|line| line.contains(&ip_str) && line.contains("drop"))
            {
                return Ok(()); // already blocked
            }
        }

        let saddr_expr = match ip {
            IpAddr::V4(_) => format!("ip saddr {}", ip),
            IpAddr::V6(_) => format!("ip6 saddr {}", ip),
        };

        let output = Command::new("nft")
            .arg("add")
            .arg("rule")
            .arg("inet")
            .arg("aegis")
            .arg("input")
            .arg(&saddr_expr)
            .arg("drop")
            .output()
            .context("Failed to execute nft block command")?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            anyhow::bail!("nft block failed for {}: {}", ip, stderr);
        }
        Ok(())
    }

    fn unblock_ip(&self, ip: &IpAddr) -> Result<()> {
        // nftables doesn't have a simple "delete by match" -- we need to find
        // the handle. For now we use `nft -a list chain` and parse it. This
        // is best-effort; a production system would track handles.
        let list = Command::new("nft")
            .arg("-a")
            .arg("list")
            .arg("chain")
            .arg("inet")
            .arg("aegis")
            .arg("input")
            .output()
            .context("Failed to list nft chain")?;

        let list_str = String::from_utf8_lossy(&list.stdout);
        let ip_str = ip.to_string();

        for line in list_str.lines() {
            if line.contains(&ip_str) && line.contains("drop") {
                // Try to extract handle number: "... # handle <N>"
                if let Some(handle) = line
                    .rsplit("handle ")
                    .next()
                    .and_then(|s| s.trim().parse::<u64>().ok())
                {
                    let del = Command::new("nft")
                        .arg("delete")
                        .arg("rule")
                        .arg("inet")
                        .arg("aegis")
                        .arg("input")
                        .arg("handle")
                        .arg(handle.to_string())
                        .output()
                        .context("Failed to delete nft rule")?;

                    if !del.status.success() {
                        let stderr = String::from_utf8_lossy(&del.stderr);
                        warn!(ip = %ip, "nft delete rule failed: {}", stderr);
                    }
                    return Ok(());
                }
            }
        }

        warn!(ip = %ip, "Could not find nft rule to delete");
        Ok(())
    }

    fn list_blocked_ips(&self) -> Result<Vec<IpAddr>> {
        // `nft list chain inet aegis input` produces lines like:
        //   ip saddr 1.2.3.4 drop
        //   ip6 saddr 2001:db8::1 drop
        let output = match Command::new("nft")
            .args(["list", "chain", "inet", "aegis", "input"])
            .output()
        {
            Ok(out) => out,
            Err(e) => {
                debug!(error = %e, "nft list chain failed; returning empty list");
                return Ok(Vec::new());
            }
        };

        if !output.status.success() {
            return Ok(Vec::new());
        }

        let text = String::from_utf8_lossy(&output.stdout);
        let ips = parse_nft_list_output(&text);
        Ok(ips)
    }
}

// -- ufw --------------------------------------------------------------------

struct UfwBackend;

impl FirewallBackend for UfwBackend {
    fn name(&self) -> &'static str {
        "ufw"
    }

    fn init(&self) -> Result<()> {
        // ufw manages its own chains; nothing special needed.
        Ok(())
    }

    fn block_ip(&self, ip: &IpAddr) -> Result<()> {
        // Check if a deny rule for this IP already exists to prevent duplicates.
        let status = Command::new("ufw").arg("status").output();
        if let Ok(ref out) = status {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let ip_str = ip.to_string();
            if stdout
                .lines()
                .any(|line| line.contains(&ip_str) && line.contains("DENY"))
            {
                return Ok(()); // already blocked
            }
        }

        let output = Command::new("ufw")
            .arg("deny")
            .arg("from")
            .arg(ip.to_string())
            .output()
            .context("Failed to execute ufw deny command")?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            anyhow::bail!("ufw deny failed for {}: {}", ip, stderr);
        }
        Ok(())
    }

    fn unblock_ip(&self, ip: &IpAddr) -> Result<()> {
        let output = Command::new("ufw")
            .arg("delete")
            .arg("deny")
            .arg("from")
            .arg(ip.to_string())
            .output()
            .context("Failed to execute ufw delete command")?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            anyhow::bail!("ufw delete deny failed for {}: {}", ip, stderr);
        }
        Ok(())
    }

    fn list_blocked_ips(&self) -> Result<Vec<IpAddr>> {
        // `ufw status` produces lines like:
        //   Anywhere                   DENY IN     1.2.3.4
        //   Anywhere (v6)              DENY IN     2001:db8::1
        let output = match Command::new("ufw").arg("status").output() {
            Ok(out) => out,
            Err(e) => {
                debug!(error = %e, "ufw status failed; returning empty list");
                return Ok(Vec::new());
            }
        };
        if !output.status.success() {
            return Ok(Vec::new());
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let ips = parse_ufw_status_output(&text);
        Ok(ips)
    }
}

// -- firewall list parsers (v2.6.0 Bucket D) --------------------------------
//
// Pulled out as free functions so we can unit-test them without spawning
// subprocesses. Each parser is tolerant of format variations — unparseable
// lines are silently skipped, which is safer than failing on unexpected
// output and losing all drift visibility.

/// Parse `iptables -S AEGIS_BLOCK -n` output into a list of IPs.
/// Ignores the `-N` chain-create line and any malformed entries.
fn parse_iptables_list_output(text: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if !line.starts_with("-A AEGIS_BLOCK") {
            continue;
        }
        // Find the `-s <addr>/<mask>` token.
        let tokens: Vec<&str> = line.split_whitespace().collect();
        for i in 0..tokens.len() {
            if tokens[i] == "-s" {
                if let Some(addr) = tokens.get(i + 1) {
                    // Strip /32 or /128 if present
                    let ip_str = addr.split('/').next().unwrap_or(addr);
                    if let Ok(ip) = ip_str.parse::<IpAddr>() {
                        out.push(ip);
                    }
                }
                break;
            }
        }
    }
    out
}

/// Parse `nft list chain inet aegis input` output into a list of IPs.
fn parse_nft_list_output(text: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        // Look for `ip saddr <addr>` or `ip6 saddr <addr>` followed by `drop`
        if !line.contains("saddr") || !line.contains("drop") {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        for i in 0..tokens.len() {
            if tokens[i] == "saddr" {
                if let Some(addr) = tokens.get(i + 1) {
                    let ip_str = addr.split('/').next().unwrap_or(addr);
                    if let Ok(ip) = ip_str.parse::<IpAddr>() {
                        out.push(ip);
                    }
                }
                break;
            }
        }
    }
    out
}

/// Parse `ufw status` output into a list of denied IPs.
fn parse_ufw_status_output(text: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for line in text.lines() {
        if !line.contains("DENY") {
            continue;
        }
        // The last whitespace-separated token is usually the source IP.
        if let Some(last) = line.split_whitespace().last() {
            if let Ok(ip) = last.parse::<IpAddr>() {
                out.push(ip);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// ResponseAction
// ---------------------------------------------------------------------------

/// Actions the response engine can take.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponseAction {
    /// Just log the event.
    Log,
    /// Send an alert (terminal, email, webhook).
    Alert,
    /// Block the source IP via firewall.
    Block,
    /// Kill the offending process.
    Kill,
    /// Block the IP and kill the process.
    BlockAndKill,
    /// Quarantine a file (move or copy to quarantine directory).
    Quarantine,
}

impl std::str::FromStr for ResponseAction {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s.to_lowercase().as_str() {
            "log" => Self::Log,
            "alert" => Self::Alert,
            "block" => Self::Block,
            "kill" => Self::Kill,
            "block+kill" | "block_kill" | "blockandkill" => Self::BlockAndKill,
            "quarantine" => Self::Quarantine,
            _ => Self::Log,
        })
    }
}

impl std::fmt::Display for ResponseAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ResponseAction::Log => write!(f, "log"),
            ResponseAction::Alert => write!(f, "alert"),
            ResponseAction::Block => write!(f, "block"),
            ResponseAction::Kill => write!(f, "kill"),
            ResponseAction::BlockAndKill => write!(f, "block+kill"),
            ResponseAction::Quarantine => write!(f, "quarantine"),
        }
    }
}

// ---------------------------------------------------------------------------
// BlockOutcome
// ---------------------------------------------------------------------------

/// Outcome of an attempted `block_ip()` call. The caller uses this to build
/// an accurate human-readable response message and to decide whether the
/// threat event was "handled" for purposes of the auto_responded flag.
///
/// Introduced in v2.6.0 Bucket A so we can distinguish "actually blocked"
/// from "would-have-blocked-but-skipped-for-X-reason" in the threat log,
/// fixing the ambiguity where `respond()` used to return
/// `"Blocked IP X"` even when the IP was whitelisted or rate-limited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockOutcome {
    /// Firewall rule installed and block entry added to state.
    Blocked,
    /// IP was already in state.blocked_ips; no-op.
    AlreadyBlocked,
    /// IP matched `response.whitelist` (user-curated allow list); skipped.
    Whitelisted,
    /// IP matched `response.well_known_destinations` (v2.6.0 safety pin).
    /// The string contains a short human-readable reason, e.g.
    /// `"Cloudflare CDN range"`.
    SafetyPinInfrastructure(String),
    /// Rate limit `max_blocks_per_minute` was hit; skipped.
    RateLimited,
    /// Zero-tolerance policy kicked in — this block is permanent
    /// (`expires_at = None`) regardless of strike count.
    /// Contains the threat type key that triggered it.
    BlockedPermanentZeroTolerance(String),
    /// v4 (WP-A): the source is a search-engine crawler verified by
    /// reverse + forward DNS (inbound threat types only). Contains the
    /// verified host name.
    VerifiedCrawler(String),
    /// v4: the IP is in a network the kernel always lets through
    /// (link-local, CGNAT, ULA, the host's own IPv6 LAN). Blocking it
    /// would be a silent no-op, so it is refused. Contains the reason.
    ProtectedNetwork(String),
}

impl BlockOutcome {
    /// Whether this outcome represents a successfully-installed firewall rule.
    /// Used by callers to set `auto_responded = true` on the threat event.
    pub fn did_install_rule(&self) -> bool {
        matches!(
            self,
            BlockOutcome::Blocked | BlockOutcome::BlockedPermanentZeroTolerance(_)
        )
    }

    /// A short human-readable description of the outcome, for logs and
    /// the threat event's `response_outcome` detail field.
    pub fn describe(&self, ip: IpAddr) -> String {
        match self {
            BlockOutcome::Blocked => format!("Blocked IP {}", ip),
            BlockOutcome::AlreadyBlocked => format!("IP {} was already blocked", ip),
            BlockOutcome::Whitelisted => {
                format!("IP {} is whitelisted, block skipped", ip)
            }
            BlockOutcome::SafetyPinInfrastructure(reason) => {
                format!(
                    "Safety pin: IP {} is in well_known_destinations ({}), block skipped",
                    ip, reason
                )
            }
            BlockOutcome::RateLimited => {
                format!("Rate limit exceeded, block of {} deferred", ip)
            }
            BlockOutcome::BlockedPermanentZeroTolerance(threat_key) => {
                format!(
                    "Blocked IP {} PERMANENTLY (zero-tolerance threat: {})",
                    ip, threat_key
                )
            }
            BlockOutcome::ProtectedNetwork(reason) => {
                format!(
                    "IP {} is in a protected network ({}), block skipped",
                    ip, reason
                )
            }
            BlockOutcome::VerifiedCrawler(host) => {
                format!(
                    "IP {} is a verified search-engine crawler ({}), block skipped",
                    ip, host
                )
            }
        }
    }
}

// ---------------------------------------------------------------------------
// ReconcileReport (v2.6.0 Bucket D)
// ---------------------------------------------------------------------------

/// Report from `ResponseEngine::reconcile_firewall_state()`. Contains a diff
/// between the persisted block list (`AppState.blocked_ips`) and the live
/// kernel firewall state (enumerated via `FirewallBackend::list_blocked_ips`).
///
/// Used by the daemon housekeeping loop to surface drift, and optionally
/// to auto-repair. See docs/specs/2026-04-05-aegis-v2-design.md §5.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ReconcileReport {
    /// How many entries are in `block_list.json` (the persisted state).
    pub persisted_count: usize,
    /// How many DROP rules are in the live firewall chain.
    pub firewall_count: usize,
    /// IPs that are persisted but NOT in the firewall chain — will be
    /// re-added if auto_reconcile_firewall is enabled. Typical causes:
    /// daemon restart, `apt remove aegis` followed by reinstall, manual
    /// `iptables -F AEGIS_BLOCK`.
    pub missing_from_firewall: Vec<IpAddr>,
    /// IPs that are in the firewall chain but NOT persisted — will be
    /// removed if auto_reconcile is enabled. Typical causes: stale rules
    /// from an older Aegis version, manual `iptables -A AEGIS_BLOCK` by
    /// the admin, or bugs in older Aegis that added rules without
    /// persisting the block entry.
    pub orphaned_in_firewall: Vec<IpAddr>,
    /// Whether this reconciliation actually applied firewall changes.
    /// False in warn-only mode (auto_reconcile_firewall = false) or when
    /// drift exceeds the safety threshold.
    pub auto_reconciled: bool,
}

impl ReconcileReport {
    /// Total drift: missing + orphaned.
    pub fn total_drift(&self) -> usize {
        self.missing_from_firewall.len() + self.orphaned_in_firewall.len()
    }

    /// Whether the persisted state and firewall state are fully in sync.
    pub fn is_in_sync(&self) -> bool {
        self.total_drift() == 0
    }
}

// ---------------------------------------------------------------------------
// ResponseEngine
// ---------------------------------------------------------------------------

/// The response engine determines what automated action to take for a given
/// threat event based on the configuration (severity-based defaults and
/// per-threat-type overrides).
pub struct ResponseEngine {
    config: ResponseConfig,
    /// Parsed whitelist CIDRs for fast containment checks.
    whitelist: Vec<IpNet>,
    /// Parsed well_known_destinations CIDRs (v2.6.0 safety pin). Unlike
    /// `whitelist`, these are "don't auto-block infrastructure" ranges
    /// shipped by the project and updated on each release. See
    /// docs/specs/2026-04-05-aegis-v2-design.md §2 for rationale.
    ///
    /// v4: consulted only for OUTBOUND threat types (see
    /// [`is_outbound_threat_type`]).
    well_known_destinations: Vec<IpNet>,
    /// v2.6.1 extra safety-pin CIDRs (`[network] excluded_destinations`:
    /// loopback / link-local). Unlike `well_known_destinations` these are
    /// enforced for every direction.
    never_block_extra: Vec<IpNet>,
    /// v4: CIDRs never auto-blocked for INBOUND threat types
    /// (`response.inbound_never_block`, Cloudflare edges by default).
    inbound_never_block: Vec<IpNet>,
    /// v4: networks refused in userspace because the kernel always lets
    /// them through (`nftset::ALWAYS_ALLOW` for every backend, plus the
    /// backend's `kernel_allow_nets()`).
    protected: Vec<IpNet>,
    /// v4: reverse+forward DNS crawler verification with a 24 h cache.
    crawler: crawler::CrawlerVerifier,
    /// Set of threat type config keys that should trigger first-offense
    /// permanent ban (v2.6.0 Bucket B). HashSet for O(1) lookup.
    zero_tolerance_threats: HashSet<String>,
    /// Firewall backend (nftset, iptables, nftables, or ufw).
    firewall: Box<dyn FirewallBackend>,
    /// Parsed default block duration.
    block_duration: Duration,
    /// Sliding window of recent block timestamps for rate-limiting.
    recent_blocks: std::sync::Mutex<VecDeque<Instant>>,
    /// Data directory for quarantine storage and other persistent data.
    data_dir: PathBuf,
    /// Optional GeoIP lookup engine.
    geoip: Option<crate::util::geoip::GeoIpLookup>,
}

/// Which backend `firewall_backend = "auto"` resolves to.
fn choose_auto_backend(nft_available: bool) -> &'static str {
    if nft_available {
        "nftset"
    } else {
        "iptables"
    }
}

/// Allow-list for the nftset `allow4`/`allow6` sets: the user whitelist
/// only (the backend adds `ALWAYS_ALLOW` and host networks).
/// `inbound_never_block` is deliberately NOT here: it is a userspace
/// refusal to auto-block, not a kernel exemption, so feed and manual
/// blocks still apply to those ranges.
fn nftset_allow_nets(config: &ResponseConfig) -> Vec<IpNet> {
    ip::parse_whitelist(&config.whitelist)
}

/// Build and initialise the configured firewall backend. With "auto", a
/// failing nftset initialisation falls back to iptables so the host is
/// never left without a working backend.
fn select_firewall_backend(
    config: &ResponseConfig,
    runner: Arc<dyn CommandRunner>,
) -> Box<dyn FirewallBackend> {
    let nftset = || -> Box<dyn FirewallBackend> {
        Box::new(NftSetBackend::new(
            runner.clone(),
            nftset_allow_nets(config),
            GuardOptions {
                preemptive_feed_block: config.preemptive_feed_block,
                port_scan_detect: config.port_scan_kernel_detect,
            },
        ))
    };
    let mode = config.firewall_backend.as_str();
    let is_auto = mode == "auto";
    let resolved = if is_auto {
        let choice = choose_auto_backend(nftset::is_available(&*runner));
        info!(backend = choice, "firewall_backend = auto");
        choice
    } else {
        mode
    };
    let firewall: Box<dyn FirewallBackend> = match resolved {
        "nftset" => nftset(),
        "nftables" => Box::new(NftablesBackend),
        "ufw" => Box::new(UfwBackend),
        _ => Box::new(IptablesBackend::new(runner.clone())), // default to iptables
    };

    // Initialise the firewall backend (best-effort; failure is logged but
    // not fatal so non-root test runs still work).
    match firewall.init() {
        Ok(()) => firewall,
        Err(e) if is_auto && firewall.name() == "nftset" => {
            warn!(error = %e, "nftset initialisation failed; falling back to iptables");
            let ipt = IptablesBackend::new(runner);
            if let Err(e) = ipt.init() {
                warn!(error = %e, "Firewall backend initialisation failed (may need root)");
            }
            Box::new(ipt)
        }
        Err(e) => {
            warn!(error = %e, backend = firewall.name(), "Firewall backend initialisation failed (may need root)");
            firewall
        }
    }
}

/// Remaining lifetime of a block entry (`None` = permanent). Entries that
/// are already past their expiry get a 1 s floor so a kernel timeout is
/// never zero.
pub fn remaining_duration(entry: &BlockEntry) -> Option<Duration> {
    entry.expires_at.map(|exp| {
        (exp - Utc::now())
            .to_std()
            .unwrap_or(Duration::from_secs(1))
            .max(Duration::from_secs(1))
    })
}

impl ResponseEngine {
    pub fn new(config: ResponseConfig, data_dir: PathBuf) -> Self {
        Self::new_with_extra_safety_pin(config, data_dir, &[])
    }

    /// v2.6.1: like `new`, but the caller supplies additional CIDR strings
    /// to merge into the safety-pin list (typically
    /// `[network] excluded_destinations`). Any block attempt against an IP
    /// in this list returns `BlockOutcome::SafetyPinInfrastructure` and
    /// never installs a firewall rule, whatever the threat direction.
    pub fn new_with_extra_safety_pin(
        config: ResponseConfig,
        data_dir: PathBuf,
        extra_safety_pin_cidrs: &[String],
    ) -> Self {
        let firewall = select_firewall_backend(&config, runner::system_runner());
        Self::assemble(
            config,
            data_dir,
            extra_safety_pin_cidrs,
            firewall,
            crawler::default_resolver(),
        )
    }

    /// Shared constructor body (also used by tests with mock backends).
    fn assemble(
        config: ResponseConfig,
        data_dir: PathBuf,
        extra_safety_pin_cidrs: &[String],
        firewall: Box<dyn FirewallBackend>,
        resolver: Arc<dyn crawler::CrawlerResolver>,
    ) -> Self {
        // Parse whitelist CIDRs at construction time.
        let whitelist = ip::parse_whitelist(&config.whitelist);

        // Parse well_known_destinations CIDRs (v2.6.0 safety pin). Reuses the
        // same parser as whitelist — invalid entries are logged and skipped,
        // never fail the startup. See docs/specs/2026-04-05-aegis-v2-design.md §2.
        let mut well_known_destinations = ip::parse_whitelist(&config.well_known_destinations);
        let never_block_extra = ip::parse_whitelist(extra_safety_pin_cidrs);
        if !never_block_extra.is_empty() {
            info!(
                count = never_block_extra.len(),
                "Merging [network] excluded_destinations into safety pin (loopback/link-local)"
            );
            well_known_destinations.extend(never_block_extra.iter().copied());
        }
        info!(
            count = well_known_destinations.len(),
            "Loaded well_known_destinations safety pin CIDR list"
        );
        let inbound_never_block = ip::parse_whitelist(&config.inbound_never_block);
        let mut protected: Vec<IpNet> = nftset::ALWAYS_ALLOW
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();
        protected.extend(firewall.kernel_allow_nets());

        // Build the zero-tolerance threat type set (v2.6.0 Bucket B).
        let zero_tolerance_threats: HashSet<String> =
            config.zero_tolerance_threats.iter().cloned().collect();
        if !zero_tolerance_threats.is_empty() {
            info!(
                types = ?zero_tolerance_threats,
                "Zero-tolerance threat types enabled (first offense = permanent ban)"
            );
        }

        // Parse default block duration; fall back to 24 hours.
        let block_duration = Scheduler::parse_duration(&config.default_block_duration)
            .unwrap_or_else(|_| {
                warn!(
                    duration = %config.default_block_duration,
                    "Invalid block duration, defaulting to 24h"
                );
                Duration::from_secs(86400)
            });

        // Initialize GeoIP lookup if configured.
        let geoip = if config.geoip.enabled {
            match crate::util::geoip::GeoIpLookup::new(&config.geoip) {
                Ok(lookup) => Some(lookup),
                Err(e) => {
                    warn!(error = %e, "GeoIP initialization failed, GeoIP blocking disabled");
                    None
                }
            }
        } else {
            None
        };

        let crawler =
            crawler::CrawlerVerifier::new(config.verified_crawler_domains.clone(), resolver);

        Self {
            config,
            whitelist,
            well_known_destinations,
            never_block_extra,
            inbound_never_block,
            protected,
            crawler,
            zero_tolerance_threats,
            firewall,
            block_duration,
            recent_blocks: std::sync::Mutex::new(VecDeque::new()),
            data_dir,
            geoip,
        }
    }

    /// Why `ip` is in a protected (kernel-allowed) network, if it is.
    fn protected_reason(&self, ip: &IpAddr) -> Option<String> {
        let ip = ip::canonicalize(*ip);
        self.protected
            .iter()
            .find(|n| n.contains(&ip))
            .map(|n| format!("protected network {}", n))
    }

    /// Name of the active firewall backend ("nftset", "iptables", ...).
    pub fn firewall_backend_name(&self) -> &'static str {
        self.firewall.name()
    }

    /// Backend name and per-set element counts, for the dashboard.
    pub fn firewall_stats(&self) -> FirewallStats {
        self.firewall.stats()
    }

    /// Parsed `inbound_never_block` CIDRs.
    pub fn inbound_never_block(&self) -> &[IpNet] {
        &self.inbound_never_block
    }

    /// Accessor for the safety pin CIDR list (for tests and the drift
    /// detection task).
    pub fn well_known_destinations(&self) -> &[IpNet] {
        &self.well_known_destinations
    }

    /// Check whether an IP falls in any of the project-shipped "don't
    /// auto-block" CIDR ranges. This is the v2.6.0 Bucket A safety pin.
    ///
    /// Separate from `ip::is_whitelisted` because the semantics differ:
    /// - `whitelist` = "never block this IP, user decision, full bypass"
    /// - `well_known_destinations` = "don't auto-block this, but still log
    ///   the detection so admin has visibility. User can still manually
    ///   `aegis block` this IP if they want."
    pub fn is_well_known_destination(&self, ip: &IpAddr) -> bool {
        ip::is_whitelisted(ip, &self.well_known_destinations)
    }

    /// Best-effort human-readable description of why an IP is in the safety
    /// pin list. Used to build the BlockOutcome::SafetyPinInfrastructure
    /// variant. Only used in logging/display paths — if we can't match a
    /// specific provider, we return "well-known infrastructure CIDR".
    fn describe_well_known_destination(&self, ip: &IpAddr) -> String {
        // Small lookup table mapping well-known CIDR prefixes to provider
        // names. Not exhaustive; when the IP matches a CIDR not in this
        // table we fall back to a generic label. Extended lookup via whois
        // is in Bucket C's ASN module.
        const KNOWN_PROVIDERS: &[(&str, &str)] = &[
            // v2.6.1: loopback + link-local labels for the
            // [network] excluded_destinations defaults. Helps operators
            // distinguish "Aegis refused to block 127.0.0.1" from a
            // legitimate CDN safety-pin trip in the threat log.
            ("127.0.0.0/8", "loopback (IPv4)"),
            ("::1/128", "loopback (IPv6)"),
            ("169.254.0.0/16", "link-local (IPv4)"),
            ("fe80::/10", "link-local (IPv6)"),
            ("160.79.104.0/21", "Anthropic API"),
            ("104.16.0.0/13", "Cloudflare"),
            ("104.24.0.0/14", "Cloudflare"),
            ("172.64.0.0/13", "Cloudflare"),
            ("162.158.0.0/15", "Cloudflare"),
            ("198.41.128.0/17", "Cloudflare"),
            ("140.82.112.0/20", "GitHub"),
            ("185.199.108.0/22", "GitHub Pages"),
            ("192.30.252.0/22", "GitHub"),
            ("13.224.0.0/14", "AWS CloudFront"),
            ("13.32.0.0/15", "AWS CloudFront"),
            ("13.35.0.0/16", "AWS CloudFront"),
            ("52.84.0.0/15", "AWS CloudFront"),
            ("54.192.0.0/16", "AWS CloudFront"),
            ("54.230.0.0/16", "AWS CloudFront"),
            ("99.84.0.0/16", "AWS CloudFront"),
            ("108.138.0.0/15", "AWS CloudFront"),
            ("108.156.0.0/14", "AWS CloudFront"),
            ("143.204.0.0/16", "AWS CloudFront"),
            ("66.102.0.0/20", "Google"),
            ("66.249.64.0/19", "Googlebot"),
            ("74.125.0.0/16", "Google"),
            ("142.250.0.0/15", "Google"),
            ("216.58.192.0/19", "Google"),
            ("172.217.0.0/16", "Google"),
            ("8.8.8.0/24", "Google DNS"),
            ("8.8.4.0/24", "Google DNS"),
            ("151.101.0.0/16", "Fastly CDN"),
            ("199.232.0.0/16", "Fastly CDN"),
            ("146.75.0.0/17", "Fastly CDN"),
            ("23.235.32.0/20", "Fastly CDN"),
        ];
        for (cidr_str, name) in KNOWN_PROVIDERS {
            if let Ok(cidr) = cidr_str.parse::<IpNet>() {
                if cidr.contains(ip) {
                    return (*name).to_string();
                }
            }
        }
        "well-known infrastructure CIDR".to_string()
    }

    /// Whether a given threat type config key is in the zero-tolerance list
    /// (v2.6.0 Bucket B). Used by block_ip() to decide whether to short-circuit
    /// the strike counter and jump straight to permanent ban.
    pub fn is_zero_tolerance(&self, threat_type_key: &str) -> bool {
        self.zero_tolerance_threats.contains(threat_type_key)
    }

    /// Determine the appropriate response action for a threat event.
    pub fn determine_action(&self, event: &ThreatEvent) -> ResponseAction {
        if !self.config.enabled {
            return ResponseAction::Log;
        }

        // GeoIP: if an event has a source IP from a blocked country, escalate to Block.
        // Not for events capped because they come from the user's own local
        // session: those are promised alert, never block.
        let session_capped = event.details.contains_key("protected_user_session");
        if let Some(geoip) = self.geoip.as_ref().filter(|_| !session_capped) {
            if let Some(source_ip) = event.source_ip {
                if let Some(_country) = geoip.should_block(&source_ip) {
                    return ResponseAction::Block;
                }
            }
        }

        // v2.6.2: a reverse-shell match emitted by the process module under
        // a known interactive dev-tool parent has been demoted to Medium and
        // tagged with `degraded_by_dev_parent`. Honor that hint by routing
        // through severity-based defaults instead of the per-threat-type
        // override (which is "kill" for reverse_shell). Without this short-
        // circuit a `[response.overrides] reverse_shell = "kill"` would still
        // kill the developer's process — defeating the demotion.
        // See incident 20260509004453373-1434.
        //
        // v4: the generic `DEGRADED_DETAIL` hint does the same for other
        // low-confidence detectors (kernel_guard SYN-only port scans).
        let degraded = |k: &str| event.details.get(k).map(String::as_str) == Some("true");
        if degraded("degraded_by_dev_parent") || degraded(DEGRADED_DETAIL) {
            return match event.severity {
                crate::core::threat::ThreatSeverity::Info
                | crate::core::threat::ThreatSeverity::Low => ResponseAction::Log,
                crate::core::threat::ThreatSeverity::Medium => ResponseAction::Alert,
                crate::core::threat::ThreatSeverity::High => ResponseAction::Block,
                crate::core::threat::ThreatSeverity::Critical => ResponseAction::BlockAndKill,
            };
        }

        // Check per-threat-type overrides first.
        let threat_key = threat_type_to_config_key(&event.threat_type);
        if let Some(action_str) = self.config.overrides.get(&threat_key) {
            return action_str
                .parse::<ResponseAction>()
                .unwrap_or(ResponseAction::Log);
        }

        // Fall back to severity-based defaults.
        match event.severity {
            crate::core::threat::ThreatSeverity::Info => ResponseAction::Log,
            crate::core::threat::ThreatSeverity::Low => ResponseAction::Log,
            crate::core::threat::ThreatSeverity::Medium => ResponseAction::Alert,
            crate::core::threat::ThreatSeverity::High => ResponseAction::Block,
            crate::core::threat::ThreatSeverity::Critical => ResponseAction::BlockAndKill,
        }
    }

    /// Execute the automated response for a threat event.
    /// Returns a description of what was done.
    ///
    /// v2.6.0: threads the threat type key through to `block_ip()` so the
    /// zero-tolerance policy (Bucket B) can check it, and uses the new
    /// `BlockOutcome` return type to build honest response messages.
    pub async fn respond(&self, event: &ThreatEvent, state: &mut AppState) -> Result<String> {
        let action = self.determine_action(event);

        if self.config.dry_run {
            let msg = format!(
                "[DRY RUN] Would execute: {} for {}",
                action, event.threat_type
            );
            info!("{}", msg);
            return Ok(msg);
        }

        // v2.6.2: best-effort desktop notification on destructive actions.
        // Fires before the action so the user sees it immediately even if
        // the kill/block fails. notify_action_taken() filters internally to
        // Kill/Block/BlockAndKill — for Log/Alert/Quarantine this is a no-op.
        //
        // Never under `cfg(test)`: unit tests must not pop real
        // notifications in the developer's desktop session.
        if self.config.desktop_notifications && !cfg!(test) {
            // Best-effort: never let a notification problem propagate.
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                notify::notify_action_taken(event, &action, self.config.desktop_notify_blocks);
            }))
            .ok();
        }

        // Config key for the current threat type (used for zero-tolerance check).
        let threat_key = threat_type_to_config_key(&event.threat_type);
        // v4: direction decides which safety pin applies.
        // The crawler cache is filled by the caller (the engine) via
        // `prefetch_crawler_verification()` before the state lock is taken;
        // block_ip only reads it.
        let direction = event_direction(event);

        match action {
            ResponseAction::Log => {
                let msg = format!("Logged: {}", event.description);
                Ok(msg)
            }
            ResponseAction::Alert => {
                let msg = format!("Alert raised: {}", event.description);
                info!("{}", msg);
                Ok(msg)
            }
            ResponseAction::Block => {
                if let Some(source_ip) = event.source_ip {
                    let outcome = self.block_ip_directed(
                        source_ip,
                        &event.description,
                        Some(&threat_key),
                        direction,
                        state,
                    )?;
                    Ok(outcome.describe(source_ip))
                } else {
                    Ok(format!("Alert (no IP to block): {}", event.description))
                }
            }
            ResponseAction::Kill => {
                let msg = self.kill_process(event)?;
                Ok(msg)
            }
            ResponseAction::BlockAndKill => {
                let mut msg = String::new();
                if let Some(source_ip) = event.source_ip {
                    let outcome = self.block_ip_directed(
                        source_ip,
                        &event.description,
                        Some(&threat_key),
                        direction,
                        state,
                    )?;
                    msg.push_str(&outcome.describe(source_ip));
                    msg.push_str("; ");
                }
                let kill_msg = self.kill_process(event)?;
                msg.push_str(&kill_msg);
                Ok(msg)
            }
            ResponseAction::Quarantine => {
                let msg = self.quarantine_file(event)?;
                Ok(msg)
            }
        }
    }

    /// v4: warm the crawler-verification cache for an event that is about
    /// to be blocked. Callers run it once per event, before taking the
    /// state lock. Cheap no-op unless the event is an inbound web event
    /// whose User-Agent names a known crawler, from a public, non-exempt IP
    /// that would be blocked. DNS is bounded at 4 s, at most 4 lookups run
    /// concurrently (excess is skipped) and failures are cached for 1 h.
    pub async fn prefetch_crawler_verification(&self, event: &ThreatEvent) {
        if !self.config.enabled || self.config.dry_run {
            return;
        }
        if !crawler::event_looks_like_crawler(event) {
            return;
        }
        let Some(source_ip) = event.source_ip else {
            return;
        };
        if !matches!(
            self.determine_action(event),
            ResponseAction::Block | ResponseAction::BlockAndKill
        ) {
            return;
        }
        if event_direction(event) != ThreatDirection::Inbound {
            return;
        }
        let ip = ip::canonicalize(source_ip);
        if ip::is_private(&ip)
            || ip::is_whitelisted(&ip, &self.whitelist)
            || ip::is_whitelisted(&ip, &self.never_block_extra)
            || ip::is_whitelisted(&ip, &self.protected)
            || ip::is_whitelisted(&ip, &self.inbound_never_block)
        {
            return;
        }
        let _ = self.crawler.verify(ip).await;
    }

    /// Block an IP address via the configured firewall backend.
    ///
    /// The direction is derived from the threat type key alone (see
    /// [`classify_direction`]); `respond()` uses [`Self::block_ip_directed`]
    /// so it can also honour an event's `direction` detail. Test-only
    /// convenience; production goes through `respond()`.
    #[cfg(test)]
    fn block_ip(
        &self,
        ip_addr: IpAddr,
        reason: &str,
        threat_type_key: Option<&str>,
        state: &mut AppState,
    ) -> Result<BlockOutcome> {
        let direction = classify_direction(threat_type_key, None);
        self.block_ip_directed(ip_addr, reason, threat_type_key, direction, state)
    }

    /// Block an IP address via the configured firewall backend.
    ///
    /// ## v2.6.0 changes
    ///
    /// - **Parameter** `threat_type_key`: the config key (e.g. `"path_traversal"`,
    ///   `"brute_force"`) of the detection that triggered this block. Used to
    ///   check against `response.zero_tolerance_threats` (Bucket B). Can be
    ///   `None` for manual/CLI blocks where zero-tolerance doesn't apply.
    /// - **Return type** `Result<BlockOutcome, anyhow::Error>`: lets callers
    ///   tell "actually blocked" apart from "skipped because whitelisted /
    ///   rate-limited / safety-pinned".
    ///
    /// ## Order of checks (matters for correctness)
    ///
    /// 1. Already blocked? → `AlreadyBlocked` (idempotent)
    /// 2. In user whitelist? → `Whitelisted` (user decision wins)
    /// 3. In `[network] excluded_destinations` (loopback/link-local)? →
    ///    `SafetyPinInfrastructure`, any direction
    /// 4. v4 direction-aware pin:
    ///    - outbound types: `well_known_destinations` → `SafetyPinInfrastructure`
    ///    - inbound types: `inbound_never_block` → `SafetyPinInfrastructure`,
    ///      then a cached verified crawler → `VerifiedCrawler`
    /// 5. Rate limit? → `RateLimited`
    /// 6. Expiry decision (zero-tolerance / strikes / default)
    /// 7. Firewall call with that duration (may fail → state untouched)
    /// 8. Strike bookkeeping + state entry → `Blocked` or
    ///    `BlockedPermanentZeroTolerance`
    fn block_ip_directed(
        &self,
        ip_addr: IpAddr,
        reason: &str,
        threat_type_key: Option<&str>,
        direction: ThreatDirection,
        state: &mut AppState,
    ) -> Result<BlockOutcome> {
        // Validate by round-tripping through IpAddr (already guaranteed by
        // the type system, but we re-parse for defence-in-depth if the IP
        // somehow came from an untrusted string somewhere).
        let validated: IpAddr = ip_addr
            .to_string()
            .parse()
            .context("IP address validation failed")?;

        // (1) Skip if this IP is already blocked (prevents duplicate rules).
        if state.is_ip_blocked(&validated) {
            info!(ip = %validated, "IP already blocked, skipping duplicate");
            return Ok(BlockOutcome::AlreadyBlocked);
        }

        // (2) Check user-curated whitelist. Highest priority — user decision wins.
        if ip::is_whitelisted(&validated, &self.whitelist) {
            info!(ip = %validated, "IP is whitelisted, skipping block");
            return Ok(BlockOutcome::Whitelisted);
        }

        // (3) Direction-independent never-block list (loopback/link-local).
        if ip::is_whitelisted(&validated, &self.never_block_extra) {
            let provider = self.describe_well_known_destination(&validated);
            warn!(
                ip = %validated,
                provider = %provider,
                reason = reason,
                "SAFETY PIN ACTIVATED: refusing to auto-block excluded destination"
            );
            return Ok(BlockOutcome::SafetyPinInfrastructure(provider));
        }

        // (3b) Networks the kernel always lets through: refuse instead of
        // reporting a block that would never drop a packet.
        if let Some(reason) = self.protected_reason(&validated) {
            info!(ip = %validated, reason = %reason, "IP is in a protected network, skipping block");
            return Ok(BlockOutcome::ProtectedNetwork(reason));
        }

        // (4) v4 direction-aware safety pin.
        match direction {
            ThreatDirection::Outbound => {
                // v2.6.0 Bucket A: never firewall CDN/cloud/code-host
                // destinations the host itself talks to (TRIAGE_PHASE_A0).
                if self.is_well_known_destination(&validated) {
                    let provider = self.describe_well_known_destination(&validated);
                    warn!(
                        ip = %validated,
                        provider = %provider,
                        reason = reason,
                        "SAFETY PIN ACTIVATED: refusing to auto-block well-known infrastructure IP"
                    );
                    return Ok(BlockOutcome::SafetyPinInfrastructure(provider));
                }
            }
            ThreatDirection::Inbound => {
                // Inbound attackers on GCP/AWS/etc. are fair game (F2);
                // only CDN edges that proxy our own sites and verified
                // search crawlers are exempt.
                if ip::is_whitelisted(&validated, &self.inbound_never_block) {
                    let provider = format!(
                        "inbound_never_block: {}",
                        self.describe_well_known_destination(&validated)
                    );
                    warn!(
                        ip = %validated,
                        provider = %provider,
                        reason = reason,
                        "SAFETY PIN ACTIVATED: refusing to auto-block inbound_never_block IP"
                    );
                    return Ok(BlockOutcome::SafetyPinInfrastructure(provider));
                }
                if let Some(host) = self.crawler.cached_crawler(&validated) {
                    info!(
                        ip = %validated,
                        host = %host,
                        reason = reason,
                        "Verified search-engine crawler, skipping block"
                    );
                    return Ok(BlockOutcome::VerifiedCrawler(host));
                }
            }
        }

        // (5) Rate limiting: prune entries older than 60 seconds, then check
        // whether we've exceeded the configured maximum.
        {
            let mut recent = self.recent_blocks.lock().unwrap();
            let cutoff = Instant::now() - Duration::from_secs(60);
            while recent.front().is_some_and(|t| *t < cutoff) {
                recent.pop_front();
            }

            if recent.len() as u32 >= self.config.max_blocks_per_minute {
                warn!(
                    ip = %validated,
                    blocks_in_window = recent.len(),
                    max = self.config.max_blocks_per_minute,
                    "Rate limit exceeded, skipping block"
                );
                return Ok(BlockOutcome::RateLimited);
            }

            recent.push_back(Instant::now());
        }

        // (6) Decide the expiry without mutating state, so a failed
        // firewall call leaves strikes untouched (same as before v4).
        //
        // Zero-tolerance (Bucket B) short-circuits to a permanent ban.
        // Otherwise the repeat-offender strike counter decides: this block
        // will be strike number `strike_count + 1`.
        let is_zero_tol = threat_type_key
            .map(|k| self.is_zero_tolerance(k))
            .unwrap_or(false);
        let window = Scheduler::parse_duration(&self.config.repeat_offender_window)
            .map(|d| chrono::Duration::from_std(d).unwrap_or(chrono::Duration::days(30)))
            .unwrap_or(chrono::Duration::days(30));
        let threshold = self.config.repeat_offender_threshold;
        let permanent = is_zero_tol
            || (threshold > 0
                && (state.is_escalated(&validated)
                    || state.strike_count(&validated, window) + 1 >= threshold as usize));
        let kernel_duration = if permanent {
            None
        } else {
            Some(self.block_duration)
        };

        // (7) Execute the firewall block (nftset: element with timeout).
        info!(ip = %validated, reason = reason, "Blocking IP address");
        if let Err(e) = self.firewall.block_ip_for(&validated, kernel_duration) {
            error!(ip = %validated, error = %e, "Firewall block failed — IP NOT added to block list");
            return Err(e);
        }

        // (8) Strike bookkeeping.
        if is_zero_tol {
            // Record a strike so the history is complete, then escalate.
            let _strike_count = state.record_strike(validated, reason, window);
            if !state.is_escalated(&validated) {
                state.mark_escalated(&validated);
            }
            warn!(
                ip = %validated,
                threat_type = ?threat_type_key,
                "ZERO-TOLERANCE: permanent ban on first offense"
            );
        } else if threshold > 0 {
            let strike_count = state.record_strike(validated, reason, window);
            if permanent {
                if !state.is_escalated(&validated) {
                    state.mark_escalated(&validated);
                }
                info!(
                    ip = %validated,
                    strikes = strike_count,
                    threshold = threshold,
                    "Repeat offender escalated to permanent ban"
                );
            }
        }

        let expires_at = if permanent {
            None
        } else {
            Some(
                Utc::now()
                    + chrono::Duration::from_std(self.block_duration)
                        .unwrap_or_else(|_| chrono::Duration::hours(24)),
            )
        };

        let entry = BlockEntry {
            ip: validated,
            blocked_at: Utc::now(),
            expires_at,
            reason: reason.to_string(),
            auto: true,
        };
        state.block_ip(entry);

        // Distinguish permanent zero-tolerance from normal block in the outcome
        // so callers and audit logs can tell them apart.
        if is_zero_tol {
            Ok(BlockOutcome::BlockedPermanentZeroTolerance(
                threat_type_key.unwrap_or("").to_string(),
            ))
        } else {
            Ok(BlockOutcome::Blocked)
        }
    }

    /// v2.6.0 Bucket D: compare the persisted block list against the live
    /// firewall chain and return a report of discrepancies. Optionally
    /// repairs drift if `config.auto_reconcile_firewall` is true.
    ///
    /// # Handling the large historical drift
    ///
    /// When this is first called on Chris's box, the report will contain a
    /// huge number of orphaned firewall rules (~500+ iptables rules that
    /// are NOT in block_list.json, mostly historical threat-intel-match
    /// blocks that were never cleaned up). The first-run behavior must not
    /// auto-reconcile that mess — it might silently remove manual admin
    /// decisions. So: the report is produced, but auto-repair only fires
    /// AFTER the operator has explicitly enabled `auto_reconcile_firewall`
    /// in config AND we've verified the drift is "small" (less than
    /// INITIAL_DRIFT_THRESHOLD entries out of sync). For larger drift,
    /// we log a warning and refuse to auto-repair even when enabled,
    /// pointing the operator at `aegis reconcile --first-run` (future CLI).
    pub fn reconcile_firewall_state(&self, state: &mut AppState) -> ReconcileReport {
        use std::collections::HashSet;

        const INITIAL_DRIFT_THRESHOLD: usize = 100;

        let persisted: HashSet<IpAddr> = state.blocked_ips.keys().copied().collect();
        let firewall: HashSet<IpAddr> = match self.firewall.list_blocked_ips() {
            Ok(ips) => ips.into_iter().collect(),
            Err(e) => {
                warn!(error = %e, "Firewall list_blocked_ips failed during reconciliation");
                HashSet::new()
            }
        };

        let missing_from_firewall: Vec<IpAddr> = persisted.difference(&firewall).copied().collect();
        let orphaned_in_firewall: Vec<IpAddr> = firewall.difference(&persisted).copied().collect();

        let total_drift = missing_from_firewall.len() + orphaned_in_firewall.len();

        info!(
            persisted = persisted.len(),
            firewall = firewall.len(),
            missing = missing_from_firewall.len(),
            orphaned = orphaned_in_firewall.len(),
            "Firewall drift reconciliation"
        );

        let mut auto_reconciled = false;
        if self.config.auto_reconcile_firewall {
            if total_drift > INITIAL_DRIFT_THRESHOLD {
                warn!(
                    total_drift = total_drift,
                    threshold = INITIAL_DRIFT_THRESHOLD,
                    "Drift exceeds safety threshold; skipping auto-reconciliation. \
                     Run `aegis reconcile --first-run` to clean up, or raise the \
                     threshold if this box legitimately has many rules."
                );
            } else {
                // Re-add missing rules. If a "missing" IP is actually
                // whitelisted, that means persisted state is corrupted
                // (e.g. from a pre-fix version that banned loopback). Don't
                // blindly re-install the rule — purge the bad entry so
                // state self-heals, and loudly warn the operator.
                for ip in &missing_from_firewall {
                    let canonical = ip::canonicalize(*ip);
                    if ip::is_whitelisted(&canonical, &self.whitelist) {
                        warn!(
                            ip = %ip,
                            canonical = %canonical,
                            "Reconcile: refusing to restore whitelisted IP; purging from state"
                        );
                        state.blocked_ips.remove(ip);
                        state.blocked_ips.remove(&canonical);
                        continue;
                    }
                    let duration = state.blocked_ips.get(ip).and_then(remaining_duration);
                    if let Err(e) = self.firewall.block_ip_for(ip, duration) {
                        warn!(ip = %ip, error = %e, "Reconcile: failed to re-add missing firewall rule");
                    } else {
                        info!(ip = %ip, "Reconcile: re-added missing firewall rule");
                    }
                }
                // Remove orphaned rules.
                for ip in &orphaned_in_firewall {
                    if let Err(e) = self.firewall.unblock_ip(ip) {
                        warn!(ip = %ip, error = %e, "Reconcile: failed to remove orphaned firewall rule");
                    } else {
                        info!(ip = %ip, "Reconcile: removed orphaned firewall rule");
                    }
                }
                auto_reconciled = true;
            }
        }

        ReconcileReport {
            persisted_count: persisted.len(),
            firewall_count: firewall.len(),
            missing_from_firewall,
            orphaned_in_firewall,
            auto_reconciled,
        }
    }

    /// Block an IP address via the configured firewall backend (manual/CLI use).
    ///
    /// Applies the user whitelist and loopback/RFC1918 sanity checks before
    /// touching the firewall backend. This is the code path used by
    /// `aegis block <ip>` and by the daemon startup restoration loop in
    /// `Engine::new` — both legitimately *ask* for a raw firewall block
    /// without going through the full detector pipeline, but neither should
    /// be allowed to cut loopback or RFC1918 traffic. The 2026-04-10
    /// incident happened in a related path; this guard keeps CLI and
    /// restoration honest even if persisted state has been corrupted.
    pub fn block_ip_firewall(&self, ip: &IpAddr) -> Result<()> {
        self.block_ip_firewall_for(ip, None)
    }

    /// Like [`Self::block_ip_firewall`] with a kernel-side duration
    /// (`None` = permanent). Only the nftset backend enforces durations in
    /// the kernel; for the others the housekeeping tick removes expired
    /// blocks.
    pub fn block_ip_firewall_for(&self, ip: &IpAddr, duration: Option<Duration>) -> Result<()> {
        let validated: IpAddr = ip
            .to_string()
            .parse()
            .context("IP address validation failed")?;
        // Canonicalize IPv4-mapped IPv6 so the whitelist check can catch
        // `::ffff:127.0.0.1` and friends even if an older block_list.json
        // persisted entries in the mapped form.
        let validated = ip::canonicalize(validated);
        if ip::is_whitelisted(&validated, &self.whitelist) {
            warn!(
                ip = %validated,
                "Refusing manual firewall block: IP is in the user whitelist"
            );
            anyhow::bail!(
                "IP {} is in the user whitelist and cannot be blocked via the firewall backend",
                validated
            );
        }
        if let Some(reason) = self.protected_reason(&validated) {
            warn!(ip = %validated, reason = %reason, "Refusing manual firewall block: protected network");
            anyhow::bail!(
                "IP {} is in a protected network ({}) and cannot be blocked",
                validated,
                reason
            );
        }
        info!(ip = %validated, "Blocking IP address via firewall");
        self.firewall.block_ip_for(&validated, duration)
    }

    /// Startup restore: re-install every persisted block (with its
    /// remaining duration), skipping whitelisted entries. Backends may
    /// batch this (nftset: one `nft -f -` transaction). Returns the number
    /// of restored blocks.
    pub fn restore_firewall_blocks(&self, active: &HashMap<IpAddr, BlockEntry>) -> usize {
        let entries: Vec<(IpAddr, Option<Duration>)> = active
            .iter()
            .filter(|(ip, _)| {
                let ip = ip::canonicalize(**ip);
                !self.is_whitelisted(&ip) && self.protected_reason(&ip).is_none()
            })
            .map(|(ip, e)| (ip::canonicalize(*ip), remaining_duration(e)))
            .collect();
        self.firewall.restore_blocks(&entries)
    }

    /// v4: move a legacy iptables `AEGIS_BLOCK` chain into the nftset
    /// sets (only IPs still active in `active`), then delete the chain and
    /// its INPUT/DOCKER-USER jumps. No-op for other backends. Idempotent.
    pub fn migrate_legacy_firewall(
        &self,
        active: &HashMap<IpAddr, BlockEntry>,
    ) -> Option<LegacyMigrationReport> {
        let entries: Vec<(IpAddr, Option<Duration>)> = active
            .iter()
            .filter(|(ip, _)| !self.is_whitelisted(&ip::canonicalize(**ip)))
            .map(|(ip, e)| (ip::canonicalize(*ip), remaining_duration(e)))
            .collect();
        self.firewall.migrate_legacy(&entries)
    }

    /// Public helper so other modules (e.g. `Engine::new` during startup
    /// restoration) can consult the same whitelist the response engine uses,
    /// without having to re-parse the CIDR list.
    pub fn is_whitelisted(&self, ip: &IpAddr) -> bool {
        ip::is_whitelisted(ip, &self.whitelist)
    }

    /// Remove an IP address from the firewall block list.
    pub fn unblock_ip_firewall(&self, ip: &IpAddr) -> Result<()> {
        let validated: IpAddr = ip
            .to_string()
            .parse()
            .context("IP address validation failed")?;
        info!(ip = %validated, "Unblocking IP address from firewall");
        self.firewall.unblock_ip(&validated)
    }

    /// Quarantine a file associated with a file integrity threat event.
    ///
    /// - **FileAdded**: moves the file into the quarantine directory (genuinely
    ///   protective — malware dropped in /usr/bin is removed from the filesystem).
    /// - **FileModified**: copies the file to quarantine for forensic analysis
    ///   (original left untouched — could be a legitimate package update).
    /// - **FileDeleted**: no-op, the file is already gone.
    ///
    /// A `.meta.json` sidecar is written alongside each quarantined file with
    /// the original path, timestamp, threat type, event details, and action.
    fn quarantine_file(&self, event: &ThreatEvent) -> Result<String> {
        use crate::core::threat::ThreatType;

        let file_path = match &event.target {
            Some(p) => std::path::Path::new(p),
            None => {
                let msg = format!(
                    "Quarantine requested but no target path in event: {}",
                    event.description
                );
                warn!("{}", msg);
                return Ok(msg);
            }
        };

        // FileDeleted — nothing to quarantine.
        if event.threat_type == ThreatType::FileDeleted {
            let msg = format!(
                "File already deleted, nothing to quarantine: {}",
                file_path.display()
            );
            info!("{}", msg);
            return Ok(msg);
        }

        // Race condition guard: file may have vanished since detection.
        if !file_path.exists() {
            let msg = format!(
                "File no longer exists, skipping quarantine: {}",
                file_path.display()
            );
            warn!("{}", msg);
            return Ok(msg);
        }

        // Ensure quarantine directory exists.
        let quarantine_dir = self.data_dir.join("quarantine");
        std::fs::create_dir_all(&quarantine_dir).with_context(|| {
            format!(
                "Failed to create quarantine dir: {}",
                quarantine_dir.display()
            )
        })?;

        // Build a unique quarantine filename: TIMESTAMP_originalname
        let timestamp = Utc::now().format("%Y%m%d_%H%M%S");
        let original_name = file_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "unknown".into());
        let quarantine_name = format!("{}_{}", timestamp, original_name);
        let quarantine_path = quarantine_dir.join(&quarantine_name);

        let action_taken = match event.threat_type {
            ThreatType::FileAdded => {
                // Move the file: try rename first, fall back to copy+remove
                // for cross-device moves.
                info!(
                    src = %file_path.display(),
                    dst = %quarantine_path.display(),
                    "Moving added file to quarantine"
                );
                if std::fs::rename(file_path, &quarantine_path).is_err() {
                    std::fs::copy(file_path, &quarantine_path).with_context(|| {
                        format!("Failed to copy {} to quarantine", file_path.display())
                    })?;
                    std::fs::remove_file(file_path).with_context(|| {
                        format!("Failed to remove original file {}", file_path.display())
                    })?;
                }
                "moved"
            }
            _ => {
                // FileModified (or any other file integrity type): copy only.
                info!(
                    src = %file_path.display(),
                    dst = %quarantine_path.display(),
                    "Copying modified file to quarantine for analysis"
                );
                std::fs::copy(file_path, &quarantine_path).with_context(|| {
                    format!("Failed to copy {} to quarantine", file_path.display())
                })?;
                "copied"
            }
        };

        // Write metadata sidecar.
        let meta_path = quarantine_dir.join(format!("{}.meta.json", quarantine_name));
        let meta = serde_json::json!({
            "original_path": file_path.to_string_lossy(),
            "quarantine_path": quarantine_path.to_string_lossy(),
            "timestamp": Utc::now().to_rfc3339(),
            "threat_type": format!("{}", event.threat_type),
            "action": action_taken,
            "severity": format!("{}", event.severity),
            "description": event.description,
            "details": event.details,
        });
        if let Err(e) = std::fs::write(
            &meta_path,
            serde_json::to_string_pretty(&meta).unwrap_or_default(),
        ) {
            warn!(error = %e, "Failed to write quarantine metadata");
        }

        let msg = format!(
            "Quarantined ({}) {} → {}",
            action_taken,
            file_path.display(),
            quarantine_path.display()
        );
        info!("{}", msg);
        Ok(msg)
    }

    /// Attempt to kill a process identified by the "pid" key in the threat
    /// event details. Sends SIGTERM first, waits briefly, then SIGKILL.
    fn kill_process(&self, event: &ThreatEvent) -> Result<String> {
        let pid_str = match event.details.get("pid") {
            Some(p) => p,
            None => {
                let msg = format!(
                    "Kill action requested but no PID in event details: {}",
                    event.description
                );
                warn!("{}", msg);
                return Ok(msg);
            }
        };

        let raw_pid: i32 = pid_str
            .parse()
            .with_context(|| format!("Invalid PID value: '{}'", pid_str))?;

        // kill(2) reads 0 as "my process group" and -1 as "every process":
        // only a real pid other than init is ever signalled.
        if raw_pid <= 1 {
            let msg = format!("Kill action refused: invalid PID {raw_pid}");
            warn!("{}", msg);
            return Ok(msg);
        }
        let pid = nix::unistd::Pid::from_raw(raw_pid);

        // A pid names a process only until it exits; the kernel then hands
        // the number to a new one. The detector records the start time of
        // the process it flagged: signal only if the pid still belongs to
        // that process. Without a recorded one, pin what runs now, so at
        // least the SIGKILL 2 s later can't hit a successor.
        // Only "no such process" counts as exited. Anything else unreadable
        // (the process controls its own name, and could try to make the
        // stat line unparsable) is still signalled, as before the check
        // existed: evasion must not be cheaper than being killed.
        use crate::util::proc_parse::{read_start_time, StartTime};
        let expected = event
            .details
            .get("start_time")
            .and_then(|s| s.parse::<u64>().ok());
        let start = match read_start_time(raw_pid.unsigned_abs()) {
            StartTime::Gone => return Ok(format!("Process {} already exited", raw_pid)),
            StartTime::At(t) if expected.is_some_and(|e| e != t) => {
                return Ok(format!(
                    "Process {raw_pid} already exited; its pid now belongs to another process, \
                     which was not signalled"
                ));
            }
            StartTime::At(t) => Some(t),
            StartTime::Unknown => {
                warn!(
                    pid = raw_pid,
                    "Start time unreadable; signalling by pid alone"
                );
                None
            }
        };
        let same_process = || match (start, read_start_time(raw_pid.unsigned_abs())) {
            (Some(s), StartTime::At(now)) => s == now,
            (_, StartTime::Gone) => false,
            _ => true,
        };

        // Send SIGTERM.
        info!(pid = raw_pid, "Sending SIGTERM to process");
        match nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM) {
            Ok(()) => {}
            Err(nix::errno::Errno::ESRCH) => {
                return Ok(format!("Process {} already exited", raw_pid));
            }
            Err(e) => {
                anyhow::bail!("Failed to send SIGTERM to PID {}: {}", raw_pid, e);
            }
        }

        // Wait 2 seconds, then check if process is still alive.
        std::thread::sleep(Duration::from_secs(2));

        // Check if process is still alive by sending signal 0.
        match nix::sys::signal::kill(pid, None) {
            Ok(()) if !same_process() => Ok(format!(
                "Process {raw_pid} terminated via SIGTERM (its pid was reused; not signalled again)"
            )),
            Ok(()) => {
                // Process still alive -- escalate to SIGKILL.
                info!(
                    pid = raw_pid,
                    "Process still alive after SIGTERM, sending SIGKILL"
                );
                match nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGKILL) {
                    Ok(()) => Ok(format!("Killed process {} (SIGTERM then SIGKILL)", raw_pid)),
                    Err(nix::errno::Errno::ESRCH) => {
                        Ok(format!("Process {} exited after SIGTERM", raw_pid))
                    }
                    Err(e) => {
                        anyhow::bail!("Failed to send SIGKILL to PID {}: {}", raw_pid, e);
                    }
                }
            }
            Err(nix::errno::Errno::ESRCH) => {
                Ok(format!("Process {} terminated via SIGTERM", raw_pid))
            }
            Err(e) => {
                // Could be EPERM or similar; report but don't fail hard.
                warn!(pid = raw_pid, error = %e, "Could not confirm process status after SIGTERM");
                Ok(format!(
                    "Sent SIGTERM to process {} (status check failed: {})",
                    raw_pid, e
                ))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Event detail that tells `determine_action` to ignore the per-type
/// override and use severity defaults (Medium → alert). Set by detectors
/// whose evidence is weak or spoofable (kernel_guard SYN-only port scans
/// with `port_scan_kernel_action = "alert"`).
pub const DEGRADED_DETAIL: &str = "response_degraded";

/// Traffic direction a threat describes, for the v4 safety pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreatDirection {
    /// A remote host attacking us (scans, brute force, web exploits...).
    Inbound,
    /// The remote end of a connection this host initiated.
    Outbound,
}

/// Threat type keys whose `source_ip` is the remote end of a connection
/// this host opened. For these the `well_known_destinations` safety pin
/// stays on, so a false positive can never firewall a CDN, GitHub or an
/// API the owner depends on ("outbound connectivity must never break").
///
/// Spec list: `c2_beacon`, `suspicious_connection`,
/// `new_outbound_destination`, `dns_*`, `data_exfiltration`, outbound
/// `threat_intel_match`. Also included, for the same reason:
/// `dga_domain` (DNS-derived), `tor_exit` (same socket matching as
/// threat_intel_match), `reverse_shell` and `crypto_miner` (the process
/// dials out to the remote; the process itself is killed anyway).
pub fn is_outbound_threat_type(key: &str) -> bool {
    matches!(
        key,
        "c2_beacon"
            | "suspicious_connection"
            | "new_outbound_destination"
            | "data_exfiltration"
            | "threat_intel_match"
            | "tor_exit"
            | "dga_domain"
            | "reverse_shell"
            | "crypto_miner"
    ) || key.starts_with("dns_")
}

/// Classify a threat. `direction_hint` (an event's `direction` detail) is
/// honoured only for feed-match types (`threat_intel_match`, `tor_exit`),
/// whose direction depends on where the IP was seen: a feed hit on a web
/// or auth log IP (`direction = "inbound"`) is an inbound threat. With no
/// key (manual blocks) the conservative outbound pin applies.
pub fn classify_direction(key: Option<&str>, direction_hint: Option<&str>) -> ThreatDirection {
    let Some(key) = key else {
        return ThreatDirection::Outbound;
    };
    if matches!(key, "threat_intel_match" | "tor_exit") && direction_hint == Some("inbound") {
        return ThreatDirection::Inbound;
    }
    if is_outbound_threat_type(key) {
        ThreatDirection::Outbound
    } else {
        ThreatDirection::Inbound
    }
}

/// Direction of a concrete event (type key + `direction` detail).
fn event_direction(event: &ThreatEvent) -> ThreatDirection {
    let key = threat_type_to_config_key(&event.threat_type);
    classify_direction(
        Some(&key),
        event.details.get("direction").map(String::as_str),
    )
}

/// Convert a ThreatType to the config key used in response.overrides.
fn threat_type_to_config_key(tt: &ThreatType) -> String {
    match tt {
        ThreatType::SynFlood => "syn_flood".into(),
        ThreatType::PortScan => "port_scan".into(),
        ThreatType::SuspiciousConnection => "suspicious_connection".into(),
        ThreatType::C2Beacon => "c2_beacon".into(),
        ThreatType::CryptoMiner => "crypto_miner".into(),
        ThreatType::ReverseShell => "reverse_shell".into(),
        ThreatType::SuspiciousBinary => "suspicious_binary".into(),
        ThreatType::BruteForce => "brute_force".into(),
        ThreatType::RootLogin => "root_login".into(),
        ThreatType::LoginAnomaly => "login_anomaly".into(),
        ThreatType::FileModified => "file_modified".into(),
        ThreatType::FileAdded => "file_added".into(),
        ThreatType::FileDeleted => "file_deleted".into(),
        ThreatType::ScannerProbe => "scanner_probe".into(),
        ThreatType::WebDdos => "web_ddos".into(),
        ThreatType::SqlInjection => "sqli_attempt".into(),
        ThreatType::PathTraversal => "path_traversal".into(),
        ThreatType::ThreatIntelMatch => "threat_intel_match".into(),
        ThreatType::TorExit => "tor_exit".into(),
        ThreatType::UnusualLoginTime => "unusual_login_time".into(),
        ThreatType::CronModified => "cron_modified".into(),
        ThreatType::SudoersModified => "sudoers_modified".into(),
        ThreatType::NewUserCreated => "new_user_created".into(),
        ThreatType::HoneypotConnection => "honeypot_connection".into(),
        ThreatType::ConnectionRateExceeded => "connection_rate_exceeded".into(),
        ThreatType::CertExpiringSoon => "cert_expiring_soon".into(),
        ThreatType::KernelModuleLoaded => "kernel_module_loaded".into(),
        ThreatType::NewOutboundDestination => "new_outbound_destination".into(),
        ThreatType::DgaDomain => "dga_domain".into(),
        ThreatType::DnsTunneling => "dns_tunneling".into(),
        ThreatType::ContainerEscape => "container_escape".into(),
        ThreatType::TlsBadFingerprint => "tls_bad_fingerprint".into(),
        ThreatType::YaraMatch => "yara_match".into(),
        ThreatType::RootkitDetected => "rootkit_detected".into(),
        ThreatType::HiddenProcess => "hidden_process".into(),
        ThreatType::LdPreloadHook => "ld_preload_hook".into(),
        ThreatType::SuspiciousCommand => "suspicious_command".into(),
        ThreatType::CisBenchmarkFail => "cis_benchmark_fail".into(),
        ThreatType::ForensicSnapshot => "forensic_snapshot".into(),
        ThreatType::SensitiveFileProbe => "sensitive_file_probe".into(),
        ThreatType::HttpAnomaly => "http_anomaly".into(),
        ThreatType::ReputationBlock => "reputation_block".into(),
        ThreatType::SshInvalidUser => "ssh_invalid_user".into(),
        ThreatType::SshFailedAuth => "ssh_failed_auth".into(),
        ThreatType::NginxConfigIssue => "nginx_config_issue".into(),
        ThreatType::IntegrationFailure => "integration_failure".into(),
        ThreatType::PackageFileTampered => "package_file_tampered".into(),
        ThreatType::PersistenceChange => "persistence_change".into(),
    }
}

// ---------------------------------------------------------------------------
// Tests (v2.6.0 Bucket A + B)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::schema::AegisConfig;
    use crate::core::state::AppState;
    use crate::core::threat::{ThreatEvent, ThreatSeverity, ThreatType};

    // -----------------------------------------------------------------------
    // Test helpers
    // -----------------------------------------------------------------------

    /// No-op firewall backend for tests. All operations succeed without
    /// touching iptables/nftables/ufw. Lets us unit-test block_ip() and
    /// respond() without needing root or real kernel firewall state.
    struct NoOpBackend;

    impl FirewallBackend for NoOpBackend {
        fn init(&self) -> Result<()> {
            Ok(())
        }
        fn block_ip(&self, _ip: &IpAddr) -> Result<()> {
            Ok(())
        }
        fn unblock_ip(&self, _ip: &IpAddr) -> Result<()> {
            Ok(())
        }
    }

    impl ResponseEngine {
        /// Test-only constructor. Bypasses the normal firewall-backend
        /// selection (which would need root for iptables) and injects a
        /// NoOpBackend instead.
        fn for_test(config: ResponseConfig) -> Self {
            Self::for_test_with_extra_safety_pin(config, &[])
        }

        fn for_test_with_extra_safety_pin(config: ResponseConfig, extra: &[String]) -> Self {
            Self::assemble(
                config,
                std::path::PathBuf::from("/tmp/aegis-test"),
                extra,
                Box::new(NoOpBackend),
                Arc::new(crawler::NullResolver),
            )
        }

        /// Test constructor with a custom crawler resolver.
        fn for_test_with_resolver(
            config: ResponseConfig,
            resolver: Arc<dyn crawler::CrawlerResolver>,
        ) -> Self {
            Self::assemble(
                config,
                std::path::PathBuf::from("/tmp/aegis-test"),
                &[],
                Box::new(NoOpBackend),
                resolver,
            )
        }
    }

    fn default_state() -> AppState {
        AppState::with_config(AegisConfig::default())
    }

    /// An nginx config finding has no source IP and must only ever alert,
    /// whatever severity it carries.
    #[tokio::test]
    async fn test_nginx_config_issue_only_alerts() {
        let engine = ResponseEngine::for_test(ResponseConfig::default());
        let mut state = default_state();
        for sev in [
            ThreatSeverity::Info,
            ThreatSeverity::Medium,
            ThreatSeverity::Critical,
        ] {
            for tt in [
                ThreatType::NginxConfigIssue,
                ThreatType::IntegrationFailure,
                ThreatType::PackageFileTampered,
                ThreatType::PersistenceChange,
            ] {
                let ev = ThreatEvent::new(tt, "health", "x").with_severity(sev);
                assert_eq!(engine.determine_action(&ev), ResponseAction::Alert);
                engine.respond(&ev, &mut state).await.unwrap();
            }
        }
        assert!(state.blocked_ips.is_empty());
    }

    // -----------------------------------------------------------------------
    // BlockOutcome unit tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_block_outcome_did_install_rule() {
        assert!(BlockOutcome::Blocked.did_install_rule());
        assert!(BlockOutcome::BlockedPermanentZeroTolerance("x".into()).did_install_rule());
        assert!(!BlockOutcome::AlreadyBlocked.did_install_rule());
        assert!(!BlockOutcome::Whitelisted.did_install_rule());
        assert!(!BlockOutcome::SafetyPinInfrastructure("x".into()).did_install_rule());
        assert!(!BlockOutcome::RateLimited.did_install_rule());
    }

    #[test]
    fn test_block_outcome_describe_messages_are_distinct() {
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let blocked = BlockOutcome::Blocked.describe(ip);
        let pinned = BlockOutcome::SafetyPinInfrastructure("Cloudflare".into()).describe(ip);
        let whitelisted = BlockOutcome::Whitelisted.describe(ip);
        let zero_tol =
            BlockOutcome::BlockedPermanentZeroTolerance("path_traversal".into()).describe(ip);

        // Each outcome produces a distinct message so operators can tell
        // them apart in the threat log.
        assert!(blocked.contains("Blocked IP 1.2.3.4"));
        assert!(pinned.contains("Safety pin") && pinned.contains("Cloudflare"));
        assert!(whitelisted.contains("whitelisted"));
        assert!(zero_tol.contains("PERMANENTLY") && zero_tol.contains("path_traversal"));
        assert_ne!(blocked, pinned);
        assert_ne!(blocked, zero_tol);
    }

    // -----------------------------------------------------------------------
    // Bucket A: safety pin tests (well_known_destinations)
    // -----------------------------------------------------------------------

    #[test]
    fn test_safety_pin_blocks_anthropic_ip() {
        // 160.79.104.10 is in Anthropic's ARIN-allocated range 160.79.104.0/21.
        // This is the exact IP that triggered Chris's original alert.
        let engine = ResponseEngine::for_test(ResponseConfig::default());
        let ip: IpAddr = "160.79.104.10".parse().unwrap();
        assert!(engine.is_well_known_destination(&ip));
    }

    #[test]
    fn test_safety_pin_blocks_cloudfront_ips() {
        let engine = ResponseEngine::for_test(ResponseConfig::default());
        // Exact IPs from Chris's AEGIS_BLOCK chain with 19k-23k packet drops.
        for ip_str in &[
            "13.224.185.97",
            "13.224.185.100",
            "13.224.185.102",
            "13.224.185.127",
        ] {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert!(
                engine.is_well_known_destination(&ip),
                "CloudFront IP {} should be in safety pin",
                ip_str
            );
        }
    }

    #[test]
    fn test_safety_pin_blocks_github_ips() {
        let engine = ResponseEngine::for_test(ResponseConfig::default());
        for ip_str in &["140.82.112.25", "140.82.112.26", "140.82.114.22"] {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert!(
                engine.is_well_known_destination(&ip),
                "GitHub IP {} should be in safety pin",
                ip_str
            );
        }
    }

    #[test]
    fn test_safety_pin_blocks_cloudflare_ips() {
        let engine = ResponseEngine::for_test(ResponseConfig::default());
        for ip_str in &["104.28.164.48", "104.16.1.1", "172.64.1.1", "162.158.1.1"] {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert!(
                engine.is_well_known_destination(&ip),
                "Cloudflare IP {} should be in safety pin",
                ip_str
            );
        }
    }

    #[test]
    fn test_safety_pin_does_not_block_random_public_ips() {
        let engine = ResponseEngine::for_test(ResponseConfig::default());
        // Random IPs that should NOT be in the safety pin list — if any of
        // these somehow match, the CIDR list is too broad and needs fixing.
        for ip_str in &["1.2.3.4", "203.0.113.233", "79.124.40.174", "45.148.10.187"] {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert!(
                !engine.is_well_known_destination(&ip),
                "Random public IP {} should NOT be in safety pin (list is too broad!)",
                ip_str
            );
        }
    }

    #[test]
    fn test_safety_pin_describe_provider_names() {
        let engine = ResponseEngine::for_test(ResponseConfig::default());
        let anthropic: IpAddr = "160.79.104.10".parse().unwrap();
        let cf: IpAddr = "104.16.1.1".parse().unwrap();
        let gh: IpAddr = "140.82.112.26".parse().unwrap();
        let cloudfront: IpAddr = "13.224.185.100".parse().unwrap();
        let google: IpAddr = "142.250.32.6".parse().unwrap();

        assert!(engine
            .describe_well_known_destination(&anthropic)
            .contains("Anthropic"));
        assert!(engine
            .describe_well_known_destination(&cf)
            .contains("Cloudflare"));
        assert!(engine
            .describe_well_known_destination(&gh)
            .contains("GitHub"));
        assert!(engine
            .describe_well_known_destination(&cloudfront)
            .contains("CloudFront"));
        assert!(engine
            .describe_well_known_destination(&google)
            .contains("Google"));
    }

    #[test]
    fn test_block_ip_safety_pin_skips_firewall_call() {
        let engine = ResponseEngine::for_test(ResponseConfig::default());
        let mut state = default_state();
        let ip: IpAddr = "13.224.185.100".parse().unwrap();

        let outcome = engine
            .block_ip(ip, "test beacon", Some("c2_beacon"), &mut state)
            .unwrap();

        match outcome {
            BlockOutcome::SafetyPinInfrastructure(provider) => {
                assert!(provider.contains("CloudFront"));
            }
            other => panic!("Expected SafetyPinInfrastructure, got {:?}", other),
        }

        // Verify no entry was added to state.blocked_ips
        assert!(!state.is_ip_blocked(&ip));
        assert!(state.blocked_ips.is_empty());
    }

    #[test]
    fn test_block_ip_loopback_excluded_via_extra_safety_pin() {
        // v2.6.1 regression test: when [network] excluded_destinations is
        // merged into the safety-pin list (via new_with_extra_safety_pin /
        // for_test_with_extra_safety_pin), block_ip() against 127.0.0.1
        // must short-circuit with SafetyPinInfrastructure and never hit
        // the firewall backend. This is the response-layer half of the
        // gradle/adb fix; the network-layer half is tested in
        // src/modules/network/mod.rs::excluded_destinations_tests.
        let mut config = ResponseConfig::default();
        // The default user whitelist contains 127.0.0.0/8 too, which would
        // short-circuit before the safety pin and produce BlockOutcome::
        // Whitelisted. Clear it so this test exercises ONLY the safety-pin
        // path that the new excluded_destinations integration installs.
        config.whitelist.clear();
        let extra = vec![
            "127.0.0.0/8".into(),
            "::1/128".into(),
            "169.254.0.0/16".into(),
            "fe80::/10".into(),
        ];
        let engine = ResponseEngine::for_test_with_extra_safety_pin(config, &extra);
        let mut state = default_state();

        for ip_str in &[
            "127.0.0.1",
            "127.5.5.5",
            "::1",
            "169.254.10.20",
            "fe80::abcd",
        ] {
            let ip: IpAddr = ip_str.parse().unwrap();
            let outcome = engine
                .block_ip(ip, "test loopback", Some("c2_beacon"), &mut state)
                .unwrap();
            assert!(
                matches!(outcome, BlockOutcome::SafetyPinInfrastructure(_)),
                "expected SafetyPinInfrastructure for {}, got {:?}",
                ip_str,
                outcome
            );
            assert!(
                !state.is_ip_blocked(&ip),
                "{} must NOT end up in the blocked-IP list",
                ip_str
            );
        }
        assert!(state.blocked_ips.is_empty());

        // Sanity: a public IP still gets blocked normally — protection
        // against external attackers is unchanged.
        let public: IpAddr = "203.0.113.5".parse().unwrap();
        let outcome = engine
            .block_ip(public, "test public", Some("c2_beacon"), &mut state)
            .unwrap();
        assert_eq!(outcome, BlockOutcome::Blocked);
    }

    #[test]
    fn test_block_ip_whitelist_wins_over_safety_pin() {
        // Construct a config where the same IP is in BOTH the user whitelist
        // AND the safety pin list. Expected: user whitelist wins (Whitelisted
        // outcome), because user choice is the highest priority.
        let mut config = ResponseConfig::default();
        config.whitelist.push("160.79.104.0/21".into()); // also in WKD default

        let engine = ResponseEngine::for_test(config);
        let mut state = default_state();
        let ip: IpAddr = "160.79.104.10".parse().unwrap();

        let outcome = engine
            .block_ip(ip, "test", Some("c2_beacon"), &mut state)
            .unwrap();
        assert_eq!(outcome, BlockOutcome::Whitelisted);
    }

    #[test]
    fn test_block_ip_non_infra_ip_does_block() {
        let engine = ResponseEngine::for_test(ResponseConfig::default());
        let mut state = default_state();
        let ip: IpAddr = "203.0.113.233".parse().unwrap(); // TEST-NET-3 (RFC 5737), not infra

        let outcome = engine
            .block_ip(
                ip,
                "brute force from this IP",
                Some("brute_force"),
                &mut state,
            )
            .unwrap();
        assert_eq!(outcome, BlockOutcome::Blocked);
        assert!(state.is_ip_blocked(&ip));
    }

    #[test]
    fn test_block_ip_empty_wkd_list_behaves_like_v2_5() {
        // Migration safety: a user who has explicitly set well_known_destinations = []
        // gets the v2.5.0 behavior (no safety pin).
        let mut config = ResponseConfig::default();
        config.well_known_destinations = vec![]; // empty list, not default

        let engine = ResponseEngine::for_test(config);
        let mut state = default_state();
        let ip: IpAddr = "13.224.185.100".parse().unwrap();

        // Without the safety pin, a CloudFront IP would get blocked (this is
        // the pre-v2.6.0 behavior we're documenting as a regression test).
        let outcome = engine
            .block_ip(ip, "test", Some("c2_beacon"), &mut state)
            .unwrap();
        assert_eq!(outcome, BlockOutcome::Blocked);
    }

    // -----------------------------------------------------------------------
    // Bucket B: zero-tolerance tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_zero_tolerance_default_is_reverse_shell_only() {
        // v4.0.1: web attack types are cross-site triggerable (a malicious
        // page can make a visitor's browser send them), so they are not
        // permaban-on-first-hit by default.
        let config = ResponseConfig::default();
        assert_eq!(config.zero_tolerance_threats, vec!["reverse_shell"]);
        for t in ["path_traversal", "sqli_attempt", "sensitive_file_probe"] {
            assert!(!config.zero_tolerance_threats.iter().any(|z| z == t));
        }
    }

    /// Config that opts web attack types back into zero-tolerance, to keep
    /// exercising the permaban machinery.
    fn zero_tol_web_config() -> ResponseConfig {
        ResponseConfig {
            zero_tolerance_threats: vec![
                "path_traversal".into(),
                "sqli_attempt".into(),
                "reverse_shell".into(),
            ],
            ..ResponseConfig::default()
        }
    }

    #[test]
    fn test_zero_tolerance_default_list_excludes_noisy_types() {
        // Conservative default: these types are NOT zero-tolerance because
        // they have higher false-positive rates.
        let config = ResponseConfig::default();
        assert!(!config
            .zero_tolerance_threats
            .iter()
            .any(|t| t == "web_ddos"));
        assert!(!config
            .zero_tolerance_threats
            .iter()
            .any(|t| t == "brute_force"));
        assert!(!config
            .zero_tolerance_threats
            .iter()
            .any(|t| t == "scanner_probe"));
    }

    #[test]
    fn test_is_zero_tolerance_lookup() {
        let engine = ResponseEngine::for_test(ResponseConfig::default());
        assert!(!engine.is_zero_tolerance("path_traversal"));
        assert!(!engine.is_zero_tolerance("sqli_attempt"));
        assert!(engine.is_zero_tolerance("reverse_shell"));
        let opted_in = ResponseEngine::for_test(zero_tol_web_config());
        assert!(opted_in.is_zero_tolerance("path_traversal"));
        assert!(opted_in.is_zero_tolerance("sqli_attempt"));
        assert!(!engine.is_zero_tolerance("brute_force"));
        assert!(!engine.is_zero_tolerance("web_ddos"));
        assert!(!engine.is_zero_tolerance("unknown_type"));
    }

    #[test]
    fn test_block_ip_zero_tolerance_first_offense_permaban() {
        let engine = ResponseEngine::for_test(zero_tol_web_config());
        let mut state = default_state();
        let ip: IpAddr = "203.0.113.233".parse().unwrap(); // not infra, not whitelisted

        // First offense on a zero-tolerance threat type
        let outcome = engine
            .block_ip(
                ip,
                "Path traversal attempt: /../../etc/passwd",
                Some("path_traversal"),
                &mut state,
            )
            .unwrap();

        match outcome {
            BlockOutcome::BlockedPermanentZeroTolerance(key) => {
                assert_eq!(key, "path_traversal");
            }
            other => panic!("Expected BlockedPermanentZeroTolerance, got {:?}", other),
        }

        // Block entry must have expires_at = None (permanent)
        assert!(state.is_ip_blocked(&ip));
        let entry = state.blocked_ips.get(&ip).unwrap();
        assert!(
            entry.expires_at.is_none(),
            "Zero-tolerance ban must be permanent"
        );
        assert!(entry.auto, "Should be marked as auto");

        // And the IP must be marked as escalated in strike history
        assert!(
            state.is_escalated(&ip),
            "Zero-tolerance should mark IP as escalated"
        );
    }

    #[test]
    fn test_block_ip_non_zero_tolerance_uses_normal_expiry() {
        let engine = ResponseEngine::for_test(ResponseConfig::default());
        let mut state = default_state();
        let ip: IpAddr = "203.0.113.233".parse().unwrap();

        // Normal (non-zero-tolerance) threat — first offense should be a
        // regular 24h ban, not permanent.
        let outcome = engine
            .block_ip(ip, "brute force", Some("brute_force"), &mut state)
            .unwrap();
        assert_eq!(outcome, BlockOutcome::Blocked);

        assert!(state.is_ip_blocked(&ip));
        let entry = state.blocked_ips.get(&ip).unwrap();
        assert!(
            entry.expires_at.is_some(),
            "Non-zero-tolerance first offense should have a time-bounded ban"
        );
    }

    #[test]
    fn test_zero_tolerance_does_not_override_whitelist() {
        let mut config = ResponseConfig::default();
        config.whitelist.push("203.0.113.0/24".into());
        let engine = ResponseEngine::for_test(config);
        let mut state = default_state();
        let ip: IpAddr = "203.0.113.42".parse().unwrap();

        // Even though this is a zero-tolerance threat type, the IP is in the
        // user's whitelist — whitelist wins.
        let outcome = engine
            .block_ip(ip, "sqli", Some("sqli_attempt"), &mut state)
            .unwrap();
        assert_eq!(outcome, BlockOutcome::Whitelisted);
        assert!(!state.is_ip_blocked(&ip));
    }

    #[test]
    fn test_zero_tolerance_does_not_override_safety_pin() {
        let engine = ResponseEngine::for_test(ResponseConfig::default());
        let mut state = default_state();
        // Cloudflare IP + path_traversal attempt — even though the threat
        // type is zero-tolerance, we must NOT auto-block Cloudflare IPs.
        let ip: IpAddr = "104.16.1.1".parse().unwrap();

        let outcome = engine
            .block_ip(ip, "sqli via CF", Some("sqli_attempt"), &mut state)
            .unwrap();
        match outcome {
            BlockOutcome::SafetyPinInfrastructure(_) => {}
            other => panic!("Safety pin must win over zero-tolerance, got {:?}", other),
        }
        assert!(!state.is_ip_blocked(&ip));
    }

    #[test]
    fn test_block_ip_already_blocked_is_idempotent() {
        let engine = ResponseEngine::for_test(ResponseConfig::default());
        let mut state = default_state();
        let ip: IpAddr = "203.0.113.233".parse().unwrap();

        // First block
        let first = engine
            .block_ip(ip, "test", Some("brute_force"), &mut state)
            .unwrap();
        assert_eq!(first, BlockOutcome::Blocked);

        // Second call on the same IP — should be AlreadyBlocked, idempotent
        let second = engine
            .block_ip(ip, "test2", Some("brute_force"), &mut state)
            .unwrap();
        assert_eq!(second, BlockOutcome::AlreadyBlocked);
    }

    #[test]
    fn test_block_ip_no_threat_type_key_no_zero_tolerance() {
        // Manual/CLI blocks pass None for threat_type_key. Zero-tolerance
        // must not apply in that path.
        let engine = ResponseEngine::for_test(ResponseConfig::default());
        let mut state = default_state();
        let ip: IpAddr = "203.0.113.233".parse().unwrap();

        let outcome = engine
            .block_ip(ip, "manual cli block", None, &mut state)
            .unwrap();
        assert_eq!(outcome, BlockOutcome::Blocked);
        let entry = state.blocked_ips.get(&ip).unwrap();
        assert!(entry.expires_at.is_some()); // normal time-bounded ban
    }

    // -----------------------------------------------------------------------
    // Integration: respond() produces accurate messages via BlockOutcome
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_respond_safety_pin_message_is_accurate() {
        let engine = ResponseEngine::for_test(ResponseConfig::default());
        let mut state = default_state();

        let event = ThreatEvent::new(
            ThreatType::C2Beacon,
            "network",
            "Potential C2 beacon: 11 connections to 160.79.104.10:443",
        )
        .with_source_ip("160.79.104.10".parse().unwrap())
        .with_severity(ThreatSeverity::Critical);

        let msg = engine.respond(&event, &mut state).await.unwrap();
        // The default override now says c2_beacon → alert, so we expect
        // an alert message, not a block attempt. This test also validates
        // the override downgrade (part of Bucket A).
        assert!(
            msg.contains("Alert") || msg.contains("alert"),
            "c2_beacon should be alerted, not blocked. Got: {}",
            msg
        );
        // No block should have happened
        let ip: IpAddr = "160.79.104.10".parse().unwrap();
        assert!(!state.is_ip_blocked(&ip));
    }

    #[tokio::test]
    async fn test_respond_path_traversal_triggers_zero_tolerance_permaban() {
        let engine = ResponseEngine::for_test(zero_tol_web_config());
        let mut state = default_state();
        let attacker: IpAddr = "203.0.113.233".parse().unwrap();

        let event = ThreatEvent::new(
            ThreatType::PathTraversal,
            "web",
            "Path traversal attempt: /../../etc/passwd",
        )
        .with_source_ip(attacker);

        let msg = engine.respond(&event, &mut state).await.unwrap();
        assert!(
            msg.contains("PERMANENTLY") || msg.contains("zero-tolerance"),
            "Expected zero-tolerance message, got: {}",
            msg
        );
        assert!(state.is_ip_blocked(&attacker));
        assert!(state.is_escalated(&attacker));
        assert!(state.blocked_ips[&attacker].expires_at.is_none());
    }

    #[tokio::test]
    async fn test_respond_path_traversal_default_is_instant_timed_block() {
        // Default config: still blocked on the first hit, but timed and
        // strike-counted, so a visitor tricked by a cross-site <img> is not
        // banned forever.
        let engine = ResponseEngine::for_test(ResponseConfig::default());
        let mut state = default_state();
        let ip: IpAddr = "203.0.113.234".parse().unwrap();
        let event = ThreatEvent::new(
            ThreatType::PathTraversal,
            "web",
            "Path traversal attempt: /../../etc/passwd",
        )
        .with_source_ip(ip);

        engine.respond(&event, &mut state).await.unwrap();
        assert!(state.is_ip_blocked(&ip), "first hit must still block");
        assert!(
            state.blocked_ips[&ip].expires_at.is_some(),
            "default web-attack block must be timed, not permanent"
        );
        assert!(!state.is_escalated(&ip));
    }

    // -----------------------------------------------------------------------
    // Backwards compat & regression
    // -----------------------------------------------------------------------

    #[test]
    fn test_config_default_has_c2_beacon_override_as_alert() {
        // Bucket A: the override was downgraded from "block" to "alert".
        // This test documents the new default and catches accidental reverts.
        let config = ResponseConfig::default();
        assert_eq!(
            config.overrides.get("c2_beacon").map(|s| s.as_str()),
            Some("alert")
        );
    }

    #[test]
    fn test_config_default_wkd_list_is_nonempty() {
        let config = ResponseConfig::default();
        assert!(
            !config.well_known_destinations.is_empty(),
            "Default WKD list must not be empty — the whole point of the safety pin"
        );
        // Sanity: a few critical entries must be present
        assert!(config
            .well_known_destinations
            .iter()
            .any(|c| c.starts_with("160.79.104")));
        assert!(config
            .well_known_destinations
            .iter()
            .any(|c| c.starts_with("140.82.112")));
        assert!(config
            .well_known_destinations
            .iter()
            .any(|c| c.starts_with("13.224.0")));
    }

    #[test]
    fn test_config_default_zero_tolerance_is_nonempty() {
        let config = ResponseConfig::default();
        assert!(!config.zero_tolerance_threats.is_empty());
    }

    // -----------------------------------------------------------------------
    // Bucket D: drift detection tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_iptables_list_output_basic() {
        let input = "\
-N AEGIS_BLOCK
-A AEGIS_BLOCK -s 1.2.3.4/32 -j DROP
-A AEGIS_BLOCK -s 5.6.7.8/32 -j DROP
-A AEGIS_BLOCK -s 2001:db8::1/128 -j DROP
";
        let ips = parse_iptables_list_output(input);
        assert_eq!(ips.len(), 3);
        assert!(ips.contains(&"1.2.3.4".parse().unwrap()));
        assert!(ips.contains(&"5.6.7.8".parse().unwrap()));
        assert!(ips.contains(&"2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn test_parse_iptables_list_output_ignores_chain_creation() {
        let input = "-N AEGIS_BLOCK\n";
        let ips = parse_iptables_list_output(input);
        assert!(ips.is_empty());
    }

    #[test]
    fn test_parse_iptables_list_output_ignores_malformed_lines() {
        let input = "\
-N AEGIS_BLOCK
-A AEGIS_BLOCK -s 1.2.3.4/32 -j DROP
random garbage line
-A AEGIS_BLOCK -s not-an-ip -j DROP
-A AEGIS_BLOCK -j DROP
-A AEGIS_BLOCK -s 9.8.7.6/32 -j DROP
";
        let ips = parse_iptables_list_output(input);
        // Only the two valid entries should parse.
        assert_eq!(ips.len(), 2);
        assert!(ips.contains(&"1.2.3.4".parse().unwrap()));
        assert!(ips.contains(&"9.8.7.6".parse().unwrap()));
    }

    #[test]
    fn test_parse_nft_list_output_basic() {
        let input = "\
table inet aegis {
    chain input {
        type filter hook input priority 0; policy accept;
        ip saddr 1.2.3.4 drop
        ip saddr 5.6.7.8 drop
        ip6 saddr 2001:db8::1 drop
    }
}
";
        let ips = parse_nft_list_output(input);
        assert_eq!(ips.len(), 3);
        assert!(ips.contains(&"1.2.3.4".parse().unwrap()));
        assert!(ips.contains(&"2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn test_parse_ufw_status_output_basic() {
        let input = "\
Status: active

To                         Action      From
--                         ------      ----
Anywhere                   DENY IN     1.2.3.4
Anywhere                   ALLOW IN    10.0.0.0/8
Anywhere (v6)              DENY IN     2001:db8::1
";
        let ips = parse_ufw_status_output(input);
        assert_eq!(ips.len(), 2);
        assert!(ips.contains(&"1.2.3.4".parse().unwrap()));
        assert!(ips.contains(&"2001:db8::1".parse().unwrap()));
    }

    /// Mock backend that lets tests control what list_blocked_ips returns,
    /// so we can exercise the reconcile logic without touching real iptables.
    struct MockFirewall {
        pub live_ips: std::sync::Mutex<Vec<IpAddr>>,
        pub block_calls: std::sync::Mutex<Vec<IpAddr>>,
        pub unblock_calls: std::sync::Mutex<Vec<IpAddr>>,
        pub durations: std::sync::Mutex<Vec<(IpAddr, Option<Duration>)>>,
    }

    impl FirewallBackend for MockFirewall {
        fn init(&self) -> Result<()> {
            Ok(())
        }
        fn block_ip(&self, ip: &IpAddr) -> Result<()> {
            self.block_calls.lock().unwrap().push(*ip);
            self.live_ips.lock().unwrap().push(*ip);
            Ok(())
        }
        fn block_ip_for(&self, ip: &IpAddr, duration: Option<Duration>) -> Result<()> {
            self.durations.lock().unwrap().push((*ip, duration));
            self.block_ip(ip)
        }
        fn unblock_ip(&self, ip: &IpAddr) -> Result<()> {
            self.unblock_calls.lock().unwrap().push(*ip);
            self.live_ips.lock().unwrap().retain(|x| x != ip);
            Ok(())
        }
        fn list_blocked_ips(&self) -> Result<Vec<IpAddr>> {
            Ok(self.live_ips.lock().unwrap().clone())
        }
    }

    fn response_engine_with_mock_firewall(
        config: ResponseConfig,
        live_ips: Vec<IpAddr>,
    ) -> (ResponseEngine, std::sync::Arc<MockFirewall>) {
        let mock = std::sync::Arc::new(MockFirewall {
            live_ips: std::sync::Mutex::new(live_ips),
            block_calls: std::sync::Mutex::new(Vec::new()),
            unblock_calls: std::sync::Mutex::new(Vec::new()),
            durations: std::sync::Mutex::new(Vec::new()),
        });
        let firewall: Box<dyn FirewallBackend> = {
            // We need a Box<dyn FirewallBackend>, but we also want to keep
            // a handle to the mock for assertions. Use a newtype that delegates.
            struct BackendDelegate(std::sync::Arc<MockFirewall>);
            impl FirewallBackend for BackendDelegate {
                fn init(&self) -> Result<()> {
                    self.0.init()
                }
                fn block_ip(&self, ip: &IpAddr) -> Result<()> {
                    self.0.block_ip(ip)
                }
                fn block_ip_for(&self, ip: &IpAddr, d: Option<Duration>) -> Result<()> {
                    self.0.block_ip_for(ip, d)
                }
                fn unblock_ip(&self, ip: &IpAddr) -> Result<()> {
                    self.0.unblock_ip(ip)
                }
                fn list_blocked_ips(&self) -> Result<Vec<IpAddr>> {
                    self.0.list_blocked_ips()
                }
            }
            Box::new(BackendDelegate(mock.clone()))
        };
        let engine = ResponseEngine::assemble(
            config,
            std::path::PathBuf::from("/tmp/aegis-test"),
            &[],
            firewall,
            Arc::new(crawler::NullResolver),
        );
        (engine, mock)
    }

    #[test]
    fn test_reconcile_report_no_drift() {
        let config = ResponseConfig::default();
        let (engine, _mock) = response_engine_with_mock_firewall(config, vec![]);
        let mut state = default_state();
        let report = engine.reconcile_firewall_state(&mut state);
        assert_eq!(report.persisted_count, 0);
        assert_eq!(report.firewall_count, 0);
        assert!(report.is_in_sync());
        assert_eq!(report.total_drift(), 0);
        assert!(!report.auto_reconciled); // nothing to do
    }

    #[test]
    fn test_reconcile_report_missing_from_firewall() {
        // Persisted: 3 IPs, Firewall: 1 IP → 2 missing
        let config = ResponseConfig::default();
        let fw_ip: IpAddr = "1.1.1.1".parse().unwrap();
        let (engine, _mock) = response_engine_with_mock_firewall(config, vec![fw_ip]);

        let mut state = default_state();
        for ip_str in &["1.1.1.1", "2.2.2.2", "3.3.3.3"] {
            state.block_ip(BlockEntry {
                ip: ip_str.parse().unwrap(),
                reason: "test".into(),
                blocked_at: Utc::now(),
                expires_at: None,
                auto: true,
            });
        }

        let report = engine.reconcile_firewall_state(&mut state);
        assert_eq!(report.persisted_count, 3);
        assert_eq!(report.firewall_count, 1);
        assert_eq!(report.missing_from_firewall.len(), 2);
        assert!(report.orphaned_in_firewall.is_empty());
    }

    #[test]
    fn test_reconcile_report_orphaned_in_firewall() {
        // Persisted: 1 IP, Firewall: 3 IPs → 2 orphaned
        let config = ResponseConfig::default();
        let (engine, _mock) = response_engine_with_mock_firewall(
            config,
            vec![
                "1.1.1.1".parse().unwrap(),
                "2.2.2.2".parse().unwrap(),
                "3.3.3.3".parse().unwrap(),
            ],
        );

        let mut state = default_state();
        state.block_ip(BlockEntry {
            ip: "1.1.1.1".parse().unwrap(),
            reason: "test".into(),
            blocked_at: Utc::now(),
            expires_at: None,
            auto: true,
        });

        let report = engine.reconcile_firewall_state(&mut state);
        assert_eq!(report.persisted_count, 1);
        assert_eq!(report.firewall_count, 3);
        assert!(report.missing_from_firewall.is_empty());
        assert_eq!(report.orphaned_in_firewall.len(), 2);
    }

    #[test]
    fn test_reconcile_auto_repair_disabled_by_default() {
        let config = ResponseConfig::default();
        assert!(!config.auto_reconcile_firewall); // verify default
        let (engine, mock) =
            response_engine_with_mock_firewall(config, vec!["1.1.1.1".parse().unwrap()]);
        let mut state = default_state();
        state.block_ip(BlockEntry {
            ip: "2.2.2.2".parse().unwrap(),
            reason: "test".into(),
            blocked_at: Utc::now(),
            expires_at: None,
            auto: true,
        });

        let _report = engine.reconcile_firewall_state(&mut state);
        // With auto_reconcile_firewall = false, no backend mutation calls.
        assert!(mock.block_calls.lock().unwrap().is_empty());
        assert!(mock.unblock_calls.lock().unwrap().is_empty());
    }

    #[test]
    fn test_reconcile_auto_repair_fixes_small_drift() {
        let mut config = ResponseConfig::default();
        config.auto_reconcile_firewall = true;

        let orphan: IpAddr = "9.9.9.9".parse().unwrap();
        let missing: IpAddr = "203.0.113.50".parse().unwrap();
        let (engine, mock) = response_engine_with_mock_firewall(config, vec![orphan]);

        let mut state = default_state();
        state.block_ip(BlockEntry {
            ip: missing,
            reason: "test".into(),
            blocked_at: Utc::now(),
            expires_at: None,
            auto: true,
        });

        let report = engine.reconcile_firewall_state(&mut state);
        assert!(report.auto_reconciled);
        // block_ip should have been called to add the missing IP
        assert!(mock.block_calls.lock().unwrap().contains(&missing));
        // unblock_ip should have been called to remove the orphan
        assert!(mock.unblock_calls.lock().unwrap().contains(&orphan));
    }

    #[test]
    fn test_reconcile_auto_repair_skips_when_drift_is_huge() {
        // When the drift count exceeds the safety threshold, auto-repair
        // must refuse to act even if enabled — prevents catastrophic
        // cleanup on a box that has many legitimate historical rules.
        let mut config = ResponseConfig::default();
        config.auto_reconcile_firewall = true;

        // Generate 200 orphaned IPs (above the 100 threshold)
        let orphans: Vec<IpAddr> = (1..=200u8)
            .map(|i| format!("10.0.0.{}", i).parse::<IpAddr>().unwrap())
            .collect();

        let (engine, mock) = response_engine_with_mock_firewall(config, orphans.clone());
        let mut state = default_state();

        let report = engine.reconcile_firewall_state(&mut state);
        assert_eq!(report.orphaned_in_firewall.len(), 200);
        // Auto-reconciled should be false because we crossed the threshold
        assert!(!report.auto_reconciled);
        // No unblock calls should have been made
        assert!(mock.unblock_calls.lock().unwrap().is_empty());
    }

    // -----------------------------------------------------------------------
    // 2026-04-10 incident regression tests
    // -----------------------------------------------------------------------
    //
    // These cover the loopback-outage class of bug. Each test fails on the
    // old code and passes on the fix; keep them in lockstep if the block
    // pipeline is ever refactored.

    #[test]
    fn test_block_ip_firewall_refuses_loopback() {
        // The public firewall API used to bypass the whitelist entirely.
        // With the fix, it must refuse loopback unconditionally — even
        // though the default whitelist contains 127.0.0.0/8.
        let config = ResponseConfig::default();
        let (engine, mock) = response_engine_with_mock_firewall(config, vec![]);
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        let result = engine.block_ip_firewall(&loopback);
        assert!(result.is_err(), "expected loopback block to be rejected");
        assert!(
            mock.block_calls.lock().unwrap().is_empty(),
            "backend must not have been called for a whitelisted IP"
        );
    }

    #[test]
    fn test_block_ip_firewall_refuses_rfc1918() {
        let config = ResponseConfig::default();
        let (engine, mock) = response_engine_with_mock_firewall(config, vec![]);
        for ip_str in ["10.0.0.1", "172.16.5.5", "192.168.1.1"] {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert!(
                engine.block_ip_firewall(&ip).is_err(),
                "expected {} to be rejected",
                ip_str
            );
        }
        assert!(mock.block_calls.lock().unwrap().is_empty());
    }

    #[test]
    fn test_block_ip_firewall_refuses_ipv4_mapped_loopback() {
        // The exact form that bit us on 2026-04-10: the detector had
        // `::ffff:127.0.0.1` in hand, and this path skipped the whitelist
        // because ipnet::IpNet can't match across IPv4/IPv6 family boundary.
        let config = ResponseConfig::default();
        let (engine, mock) = response_engine_with_mock_firewall(config, vec![]);
        let mapped_loopback: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert!(
            engine.block_ip_firewall(&mapped_loopback).is_err(),
            "::ffff:127.0.0.1 must be refused via canonicalization"
        );
        assert!(mock.block_calls.lock().unwrap().is_empty());
    }

    #[test]
    fn test_block_ip_firewall_still_blocks_public_ips() {
        // Regression guard: don't let the new safety checks break the
        // legitimate use case of blocking a real malicious IP.
        let config = ResponseConfig::default();
        let (engine, mock) = response_engine_with_mock_firewall(config, vec![]);
        let bad: IpAddr = "203.0.113.233".parse().unwrap();
        assert!(engine.block_ip_firewall(&bad).is_ok());
        assert_eq!(mock.block_calls.lock().unwrap().as_slice(), &[bad]);
    }

    #[test]
    fn test_reconcile_self_heals_whitelisted_missing_entry() {
        // Simulate the poisoned state we saw in Chris's block_list.json:
        // a loopback (or IPv4-mapped-loopback) entry that slipped in via
        // the pre-fix buggy detector. On reconcile with auto_reconcile
        // enabled, we must NOT re-install the rule — instead we purge it
        // from state so the next save rewrites block_list.json without it.
        let mut config = ResponseConfig::default();
        config.auto_reconcile_firewall = true;
        let (engine, mock) = response_engine_with_mock_firewall(config, vec![]);

        let mut state = default_state();
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        state.block_ip(BlockEntry {
            ip: loopback,
            reason: "pre-fix poisoning".into(),
            blocked_at: Utc::now(),
            expires_at: None,
            auto: true,
        });

        let _report = engine.reconcile_firewall_state(&mut state);

        // State must no longer contain the bad entry (self-heal)…
        assert!(
            !state.is_ip_blocked(&loopback),
            "reconcile must purge whitelisted entries from state"
        );
        // …and the backend must not have been asked to re-add it.
        assert!(
            mock.block_calls.lock().unwrap().is_empty(),
            "backend must not be called to re-add a whitelisted IP"
        );
    }

    #[test]
    fn test_is_whitelisted_helper_respects_config() {
        let config = ResponseConfig::default();
        let (engine, _mock) = response_engine_with_mock_firewall(config, vec![]);
        assert!(engine.is_whitelisted(&"127.0.0.1".parse().unwrap()));
        assert!(engine.is_whitelisted(&"::1".parse().unwrap()));
        assert!(engine.is_whitelisted(&"10.0.0.1".parse().unwrap()));
        // IPv4-mapped loopback — the original bug
        assert!(engine.is_whitelisted(&"::ffff:127.0.0.1".parse().unwrap()));
        assert!(!engine.is_whitelisted(&"8.8.8.8".parse().unwrap()));
    }

    // -----------------------------------------------------------------------
    // v4 WP-A: direction-aware safety pin, crawler verification, backends
    // -----------------------------------------------------------------------

    #[test]
    fn test_outbound_threat_type_classification() {
        for k in [
            "c2_beacon",
            "suspicious_connection",
            "new_outbound_destination",
            "dns_tunneling",
            "dns_anything_new",
            "data_exfiltration",
            "threat_intel_match",
            "dga_domain",
            "reverse_shell",
            "crypto_miner",
        ] {
            assert!(is_outbound_threat_type(k), "{k} should be outbound");
        }
        for k in [
            "scanner_probe",
            "brute_force",
            "port_scan",
            "path_traversal",
            "sqli_attempt",
            "web_ddos",
            "syn_flood",
            "honeypot_connection",
            "sensitive_file_probe",
        ] {
            assert!(!is_outbound_threat_type(k), "{k} should be inbound");
        }
    }

    #[test]
    fn test_classify_direction_hints() {
        use ThreatDirection::*;
        assert_eq!(classify_direction(None, None), Outbound);
        assert_eq!(classify_direction(Some("scanner_probe"), None), Inbound);
        assert_eq!(
            classify_direction(Some("threat_intel_match"), None),
            Outbound
        );
        assert_eq!(
            classify_direction(Some("threat_intel_match"), Some("inbound")),
            Inbound
        );
        // The hint cannot turn a genuinely outbound type inbound.
        assert_eq!(
            classify_direction(Some("c2_beacon"), Some("inbound")),
            Outbound
        );
    }

    #[test]
    fn test_inbound_gcp_scanner_is_blocked_but_outbound_is_pinned() {
        // F2: 34.64.0.0/10 is in well_known_destinations (GCP). An inbound
        // scanner there must be blocked; an outbound beacon must not.
        let engine = ResponseEngine::for_test(ResponseConfig::default());
        let mut state = default_state();
        let gcp: IpAddr = "34.70.12.34".parse().unwrap();
        assert!(engine.is_well_known_destination(&gcp));

        let out = engine
            .block_ip(gcp, "beacon", Some("c2_beacon"), &mut state)
            .unwrap();
        assert!(matches!(out, BlockOutcome::SafetyPinInfrastructure(_)));
        assert!(!state.is_ip_blocked(&gcp));

        let out = engine
            .block_ip(gcp, "GET /.env", Some("scanner_probe"), &mut state)
            .unwrap();
        assert_eq!(out, BlockOutcome::Blocked);
        assert!(state.is_ip_blocked(&gcp));
    }

    #[test]
    fn test_inbound_never_block_protects_cloudflare_edges() {
        let engine = ResponseEngine::for_test(ResponseConfig::default());
        let mut state = default_state();
        for ip_s in ["173.245.48.10", "131.0.72.1", "2606:4700::1111"] {
            let ip: IpAddr = ip_s.parse().unwrap();
            let out = engine
                .block_ip(ip, "probe via CF", Some("scanner_probe"), &mut state)
                .unwrap();
            match out {
                BlockOutcome::SafetyPinInfrastructure(r) => {
                    assert!(r.starts_with("inbound_never_block"), "{r}")
                }
                other => panic!("{ip_s}: expected inbound_never_block pin, got {other:?}"),
            }
        }
        assert!(state.blocked_ips.is_empty());
    }

    #[test]
    fn test_inbound_never_block_empty_allows_blocking() {
        let mut config = ResponseConfig::default();
        config.inbound_never_block.clear();
        let engine = ResponseEngine::for_test(config);
        let mut state = default_state();
        let ip: IpAddr = "173.245.48.10".parse().unwrap();
        let out = engine
            .block_ip(ip, "x", Some("scanner_probe"), &mut state)
            .unwrap();
        assert_eq!(out, BlockOutcome::Blocked);
    }

    #[test]
    fn test_excluded_destinations_pin_applies_to_inbound_too() {
        let mut config = ResponseConfig::default();
        config.whitelist.clear();
        let engine = ResponseEngine::for_test_with_extra_safety_pin(
            config,
            &["127.0.0.0/8".into(), "fe80::/10".into()],
        );
        let mut state = default_state();
        for ip_s in ["127.0.0.1", "fe80::1"] {
            let out = engine
                .block_ip(ip_s.parse().unwrap(), "x", Some("brute_force"), &mut state)
                .unwrap();
            assert!(matches!(out, BlockOutcome::SafetyPinInfrastructure(_)));
        }
        assert!(state.blocked_ips.is_empty());
    }

    #[test]
    fn test_cached_verified_crawler_skips_inbound_block_only() {
        let engine = ResponseEngine::for_test(ResponseConfig::default());
        let mut state = default_state();
        let bot: IpAddr = "66.249.66.1".parse().unwrap();
        engine
            .crawler
            .insert_for_test(bot, Some("crawl-66-249-66-1.googlebot.com".into()));
        let out = engine
            .block_ip(bot, "404 burst", Some("scanner_probe"), &mut state)
            .unwrap();
        assert_eq!(
            out,
            BlockOutcome::VerifiedCrawler("crawl-66-249-66-1.googlebot.com".into())
        );
        assert!(!out.did_install_rule());
        assert!(out.describe(bot).contains("verified search-engine crawler"));
        assert!(!state.is_ip_blocked(&bot));
    }

    #[tokio::test]
    async fn test_respond_verifies_crawler_before_blocking() {
        let resolver = Arc::new(crawler::tests::MockResolver::new(
            &[
                ("66.249.66.1", "crawl-66-249-66-1.googlebot.com"),
                ("34.70.1.2", "2.1.70.34.bc.googleusercontent.com"),
            ],
            &[
                ("crawl-66-249-66-1.googlebot.com", "66.249.66.1"),
                ("2.1.70.34.bc.googleusercontent.com", "34.70.1.2"),
            ],
        ));
        // WP-C: scanner_probe alone now alerts; blocks come as reputation_block.
        let engine =
            ResponseEngine::for_test_with_resolver(ResponseConfig::default(), resolver.clone());
        let mut state = default_state();
        let gbot_ua = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";

        let bot: IpAddr = "66.249.66.1".parse().unwrap();
        let ev = ThreatEvent::new(ThreatType::ReputationBlock, "reputation", "probe")
            .with_source_ip(bot)
            .with_severity(ThreatSeverity::High)
            .with_detail("user_agent", gbot_ua);
        engine.prefetch_crawler_verification(&ev).await;
        let msg = engine.respond(&ev, &mut state).await.unwrap();
        assert!(msg.contains("verified search-engine crawler"), "{msg}");
        assert!(!state.is_ip_blocked(&bot));

        // A GCP customer VM claiming to be Googlebot (googleusercontent PTR)
        // gets blocked.
        let vm: IpAddr = "34.70.1.2".parse().unwrap();
        let ev = ThreatEvent::new(ThreatType::ReputationBlock, "reputation", "GET /.env")
            .with_source_ip(vm)
            .with_severity(ThreatSeverity::High)
            .with_detail("user_agent", gbot_ua);
        engine.prefetch_crawler_verification(&ev).await;
        let msg = engine.respond(&ev, &mut state).await.unwrap();
        assert!(msg.contains("Blocked IP"), "{msg}");
        assert!(state.is_ip_blocked(&vm));
        assert_eq!(
            resolver
                .reverse_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            2
        );
    }

    #[tokio::test]
    async fn test_prefetch_skips_non_crawler_events_and_respond_never_resolves() {
        let resolver = Arc::new(crawler::tests::MockResolver::new(
            &[("66.249.66.1", "crawl-66-249-66-1.googlebot.com")],
            &[("crawl-66-249-66-1.googlebot.com", "66.249.66.1")],
        ));
        let engine =
            ResponseEngine::for_test_with_resolver(ResponseConfig::default(), resolver.clone());
        let mut state = default_state();
        let ip: IpAddr = "66.249.66.1".parse().unwrap();
        // Non-crawler UA, non-web module, and no UA at all: no DNS.
        for ev in [
            ThreatEvent::new(ThreatType::ScannerProbe, "web", "x")
                .with_source_ip(ip)
                .with_detail("user_agent", "curl/8.5"),
            ThreatEvent::new(ThreatType::BruteForce, "auth", "x")
                .with_source_ip(ip)
                .with_detail("user_agent", "Googlebot"),
            ThreatEvent::new(ThreatType::PortScan, "kernel_guard", "x").with_source_ip(ip),
        ] {
            engine.prefetch_crawler_verification(&ev).await;
        }
        // respond() itself never does DNS (prefetch runs once, in the engine).
        let ev = ThreatEvent::new(ThreatType::ScannerProbe, "web", "x")
            .with_source_ip(ip)
            .with_severity(ThreatSeverity::High)
            .with_detail("user_agent", "Googlebot/2.1");
        engine.respond(&ev, &mut state).await.unwrap();
        assert_eq!(
            resolver
                .reverse_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    #[test]
    fn test_protected_networks_are_refused_in_userspace() {
        // Kernel allow sets always pass these; a "block" would be a no-op.
        let engine = ResponseEngine::for_test(ResponseConfig::default());
        let mut state = default_state();
        for ip_s in ["100.64.1.1", "169.254.1.1", "fe80::1234", "fd00::1"] {
            let ip: IpAddr = ip_s.parse().unwrap();
            for key in ["scanner_probe", "c2_beacon"] {
                let out = engine.block_ip(ip, "x", Some(key), &mut state).unwrap();
                assert!(
                    matches!(out, BlockOutcome::ProtectedNetwork(_)),
                    "{ip_s}/{key}: {out:?}"
                );
                assert!(!out.did_install_rule());
            }
            assert!(engine.block_ip_firewall(&ip).is_err(), "{ip_s} manual");
        }
        assert!(state.blocked_ips.is_empty());
    }

    #[test]
    fn test_host_ipv6_lan_is_refused_in_userspace() {
        let m = runner::MockRunner::new(|prog, _, _| {
            Ok(if prog == "ip" {
                runner::CmdOutput::ok(
                    r#"[{"addr_info":[{"local":"2001:db8:1::5","prefixlen":64}]}]"#,
                )
            } else {
                runner::CmdOutput::ok("")
            })
        });
        let fw = NftSetBackend::new(
            m.clone(),
            vec![],
            GuardOptions {
                preemptive_feed_block: true,
                port_scan_detect: true,
            },
        );
        fw.init().unwrap();
        let engine = ResponseEngine::assemble(
            ResponseConfig::default(),
            PathBuf::from("/tmp/aegis-test"),
            &[],
            Box::new(fw),
            Arc::new(crawler::NullResolver),
        );
        let mut state = default_state();
        let lan: IpAddr = "2001:db8:1::42".parse().unwrap();
        let out = engine
            .block_ip(lan, "x", Some("brute_force"), &mut state)
            .unwrap();
        assert!(matches!(out, BlockOutcome::ProtectedNetwork(_)), "{out:?}");
        assert!(engine.block_ip_firewall(&lan).is_err());
        // Outside the host /64: blocked normally.
        let other: IpAddr = "2001:db8:2::42".parse().unwrap();
        let out = engine
            .block_ip(other, "x", Some("brute_force"), &mut state)
            .unwrap();
        assert_eq!(out, BlockOutcome::Blocked);
        // No nft call was issued for the refused address.
        assert!(!m.stdins().iter().any(|s| s.contains("2001:db8:1::42")));
    }

    #[test]
    fn test_degraded_detail_routes_to_severity_defaults() {
        // v4 (WP-F) default override is port_scan = "alert"; opt into block.
        let mut config = ResponseConfig::default();
        config.overrides.insert("port_scan".into(), "block".into());
        let engine = ResponseEngine::for_test(config);
        let ev = ThreatEvent::new(ThreatType::PortScan, "kernel_guard", "x")
            .with_source_ip("203.0.113.9".parse().unwrap())
            .with_severity(ThreatSeverity::Medium);
        // Override port_scan = "block" applies without the hint...
        assert_eq!(engine.determine_action(&ev), ResponseAction::Block);
        // ...and is ignored with it (Medium → alert).
        let ev = ev.with_detail(DEGRADED_DETAIL, "true");
        assert_eq!(engine.determine_action(&ev), ResponseAction::Alert);
    }

    #[tokio::test]
    async fn test_respond_threat_intel_inbound_hint_bypasses_wkd() {
        let mut config = ResponseConfig::default();
        config
            .overrides
            .insert("threat_intel_match".into(), "block".into());
        let engine = ResponseEngine::for_test(config);
        let mut state = default_state();
        let gcp: IpAddr = "34.70.12.34".parse().unwrap();

        let outbound = ThreatEvent::new(ThreatType::ThreatIntelMatch, "threat_intel", "socket")
            .with_source_ip(gcp);
        engine.respond(&outbound, &mut state).await.unwrap();
        assert!(!state.is_ip_blocked(&gcp));

        let inbound = ThreatEvent::new(
            ThreatType::ThreatIntelMatch,
            "web",
            "feed hit in access log",
        )
        .with_source_ip(gcp)
        .with_detail("direction", "inbound");
        engine.respond(&inbound, &mut state).await.unwrap();
        assert!(state.is_ip_blocked(&gcp));
    }

    #[test]
    fn test_block_ip_passes_duration_to_backend() {
        // Opt web types into zero-tolerance so `b` exercises the permanent path.
        let (engine, mock) = response_engine_with_mock_firewall(zero_tol_web_config(), vec![]);
        let mut state = default_state();
        let a: IpAddr = "203.0.113.233".parse().unwrap();
        let b: IpAddr = "203.0.113.235".parse().unwrap();
        engine
            .block_ip(a, "bf", Some("brute_force"), &mut state)
            .unwrap();
        engine
            .block_ip(b, "trav", Some("path_traversal"), &mut state)
            .unwrap();
        let d = mock.durations.lock().unwrap().clone();
        assert_eq!(d, vec![(a, Some(Duration::from_secs(86400))), (b, None)]);
    }

    #[test]
    fn test_block_ip_strike_escalation_sends_permanent_duration() {
        let (engine, mock) = response_engine_with_mock_firewall(ResponseConfig::default(), vec![]);
        let mut state = default_state();
        let ip: IpAddr = "203.0.113.233".parse().unwrap();
        // threshold = 3: third block is permanent.
        for _ in 0..3 {
            engine
                .block_ip(ip, "bf", Some("brute_force"), &mut state)
                .unwrap();
            state.unblock_ip(&ip);
        }
        let d = mock.durations.lock().unwrap().clone();
        assert_eq!(d.len(), 3);
        assert!(d[0].1.is_some() && d[1].1.is_some());
        assert_eq!(d[2].1, None);
        assert!(state.is_escalated(&ip));
    }

    #[test]
    fn test_failed_firewall_block_leaves_strikes_untouched() {
        struct FailingBackend;
        impl FirewallBackend for FailingBackend {
            fn init(&self) -> Result<()> {
                Ok(())
            }
            fn block_ip(&self, _ip: &IpAddr) -> Result<()> {
                anyhow::bail!("nope")
            }
            fn unblock_ip(&self, _ip: &IpAddr) -> Result<()> {
                Ok(())
            }
        }
        let engine = ResponseEngine::assemble(
            ResponseConfig::default(),
            PathBuf::from("/tmp/aegis-test"),
            &[],
            Box::new(FailingBackend),
            Arc::new(crawler::NullResolver),
        );
        let mut state = default_state();
        let ip: IpAddr = "203.0.113.233".parse().unwrap();
        assert!(engine
            .block_ip(ip, "x", Some("path_traversal"), &mut state)
            .is_err());
        assert!(state.strike_history.is_empty());
        assert!(!state.is_ip_blocked(&ip));
    }

    #[test]
    fn test_restore_firewall_blocks_skips_whitelist_and_keeps_durations() {
        let (engine, mock) = response_engine_with_mock_firewall(ResponseConfig::default(), vec![]);
        let mut active = HashMap::new();
        let perm: IpAddr = "203.0.113.1".parse().unwrap();
        let temp: IpAddr = "203.0.113.2".parse().unwrap();
        let lo: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        for (ip, exp) in [
            (perm, None),
            (temp, Some(Utc::now() + chrono::Duration::hours(1))),
            (lo, None),
        ] {
            active.insert(
                ip,
                BlockEntry {
                    ip,
                    blocked_at: Utc::now(),
                    expires_at: exp,
                    reason: "t".into(),
                    auto: true,
                },
            );
        }
        assert_eq!(engine.restore_firewall_blocks(&active), 2);
        let d = mock.durations.lock().unwrap().clone();
        assert_eq!(d.len(), 2);
        assert!(d.contains(&(perm, None)));
        let (_, temp_d) = d.iter().find(|(ip, _)| *ip == temp).unwrap();
        let secs = temp_d.unwrap().as_secs();
        assert!((3500..=3600).contains(&secs), "{secs}");
    }

    #[test]
    fn test_remaining_duration_floor() {
        let mut e = BlockEntry {
            ip: "1.2.3.4".parse().unwrap(),
            blocked_at: Utc::now(),
            expires_at: Some(Utc::now() - chrono::Duration::hours(1)),
            reason: "t".into(),
            auto: true,
        };
        assert_eq!(remaining_duration(&e), Some(Duration::from_secs(1)));
        e.expires_at = None;
        assert_eq!(remaining_duration(&e), None);
    }

    #[test]
    fn test_reconcile_readds_missing_with_remaining_duration() {
        let mut config = ResponseConfig::default();
        config.auto_reconcile_firewall = true;
        let (engine, mock) = response_engine_with_mock_firewall(config, vec![]);
        let mut state = default_state();
        let ip: IpAddr = "203.0.113.50".parse().unwrap();
        state.block_ip(BlockEntry {
            ip,
            reason: "t".into(),
            blocked_at: Utc::now(),
            expires_at: Some(Utc::now() + chrono::Duration::minutes(10)),
            auto: true,
        });
        engine.reconcile_firewall_state(&mut state);
        let d = mock.durations.lock().unwrap().clone();
        assert_eq!(d.len(), 1);
        assert!(d[0].1.is_some_and(|d| d.as_secs() <= 600));
    }

    #[test]
    fn test_choose_auto_backend() {
        assert_eq!(choose_auto_backend(true), "nftset");
        assert_eq!(choose_auto_backend(false), "iptables");
    }

    fn cfg_backend(mode: &str) -> ResponseConfig {
        let mut c = ResponseConfig::default();
        c.firewall_backend = mode.into();
        c
    }

    #[test]
    fn test_select_backend_auto_prefers_nftset() {
        let m = runner::MockRunner::all_ok();
        let fw = select_firewall_backend(&cfg_backend("auto"), m.clone());
        assert_eq!(fw.name(), "nftset");
        let cmds = m.cmdlines();
        assert_eq!(cmds[0], "nft list tables");
        assert!(cmds.contains(&"nft -f -".to_string()));
        // The allow sets carry the whitelist, but NOT inbound_never_block
        // (Cloudflare is a userspace refusal only).
        let ruleset = &m.stdins()[0];
        assert!(ruleset.contains("192.168.0.0/16"));
        assert!(!ruleset.contains("173.245.48.0/20"));
        assert!(!ruleset.contains("2606:4700::/32"));
    }

    #[test]
    fn test_select_backend_auto_without_nft_uses_iptables() {
        let m = runner::MockRunner::new(|prog, _, _| {
            if prog == "nft" {
                Ok(runner::CmdOutput::fail("Operation not permitted"))
            } else {
                Ok(runner::CmdOutput::ok(""))
            }
        });
        let fw = select_firewall_backend(&cfg_backend("auto"), m.clone());
        assert_eq!(fw.name(), "iptables");
        assert!(!m.cmdlines().iter().any(|c| c == "nft -f -"));
    }

    #[test]
    fn test_select_backend_auto_falls_back_when_nftset_init_fails() {
        let m = runner::MockRunner::new(|prog, args, _| {
            if prog == "nft" && args.first() == Some(&"-f") {
                Ok(runner::CmdOutput::fail("Error: syntax error"))
            } else {
                Ok(runner::CmdOutput::ok(""))
            }
        });
        let fw = select_firewall_backend(&cfg_backend("auto"), m.clone());
        assert_eq!(fw.name(), "iptables");
        assert!(m.cmdlines().iter().any(|c| c.starts_with("iptables ")));
    }

    #[test]
    fn test_select_backend_explicit_modes() {
        let m = runner::MockRunner::all_ok();
        assert_eq!(
            select_firewall_backend(&cfg_backend("nftset"), m.clone()).name(),
            "nftset"
        );
        assert!(!m.cmdlines().contains(&"nft list tables".to_string()));
        assert_eq!(
            select_firewall_backend(&cfg_backend("iptables"), runner::MockRunner::all_ok()).name(),
            "iptables"
        );
    }

    #[test]
    fn test_default_backend_is_auto() {
        assert_eq!(ResponseConfig::default().firewall_backend, "auto");
    }

    fn kill_event(pid: &str, start_time: Option<u64>) -> ThreatEvent {
        let mut e = ThreatEvent::new(ThreatType::SuspiciousBinary, "process", "test")
            .with_detail("pid", pid);
        if let Some(t) = start_time {
            e = e.with_detail("start_time", t.to_string());
        }
        e
    }

    #[test]
    fn kill_refuses_pid_zero_and_negative() {
        let engine = ResponseEngine::new(ResponseConfig::default(), PathBuf::from("/tmp/x"));
        for pid in ["0", "-1", "1", "-4242"] {
            let msg = engine.kill_process(&kill_event(pid, None)).unwrap();
            assert!(msg.contains("refused"), "{pid}: {msg}");
        }
    }

    #[test]
    fn kill_only_hits_the_process_that_was_flagged() {
        let engine = ResponseEngine::new(ResponseConfig::default(), PathBuf::from("/tmp/x"));
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        let crate::util::proc_parse::StartTime::At(start) =
            crate::util::proc_parse::read_start_time(pid)
        else {
            panic!("child start time");
        };
        // Same pid, different start time: a successor. Not signalled.
        let msg = engine
            .kill_process(&kill_event(&pid.to_string(), Some(start + 1)))
            .unwrap();
        assert!(msg.contains("not signalled"), "{msg}");
        assert!(child.try_wait().unwrap().is_none(), "still running");
        // The flagged process itself is killed.
        let msg = engine
            .kill_process(&kill_event(&pid.to_string(), Some(start)))
            .unwrap();
        // (Our unreaped child lingers as a zombie, so this may report the
        // SIGKILL escalation too.)
        assert!(
            msg.contains("terminated") || msg.contains("Killed"),
            "{msg}"
        );
        use std::os::unix::process::ExitStatusExt;
        assert!(child.wait().unwrap().signal().is_some(), "died by signal");
    }

    #[test]
    fn stat_fields_survive_odd_comm() {
        let stat =
            b"4242 (a) b (c) S 77 4242 4242 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 123456 0 0";
        assert_eq!(
            crate::util::proc_parse::parse_stat_ppid_start(stat),
            Some((77, 123456))
        );
        // A comm that is not UTF-8 (prctl PR_SET_NAME takes raw bytes).
        let mut odd = b"4242 (\xff\xfe) ".to_vec();
        odd.extend_from_slice(b"S 77 4242 4242 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 123456 0 0");
        assert_eq!(
            crate::util::proc_parse::parse_stat_ppid_start(&odd),
            Some((77, 123456))
        );
        assert_eq!(
            crate::util::proc_parse::read_start_time(u32::MAX - 7),
            crate::util::proc_parse::StartTime::Gone
        );
    }

    #[test]
    fn test_engine_built_in_tests_never_runs_commands() {
        // system_runner() is disabled under cfg(test): auto detection
        // fails closed to iptables, whose init errors without spawning.
        let engine = ResponseEngine::new(ResponseConfig::default(), PathBuf::from("/tmp/x"));
        assert_eq!(engine.firewall_backend_name(), "iptables");
    }

    #[test]
    fn test_firewall_stats_default_impl() {
        let (engine, _mock) = response_engine_with_mock_firewall(
            ResponseConfig::default(),
            vec!["1.1.1.1".parse().unwrap(), "2.2.2.2".parse().unwrap()],
        );
        let stats = engine.firewall_stats();
        assert_eq!(stats.backend, "custom");
        assert_eq!(stats.sets.get("blocked"), Some(&2));
    }

    #[test]
    fn test_notifications_are_disabled_in_tests() {
        // Regression: `cargo test` used to pop real desktop notifications
        // via notify-send from test_respond_path_traversal_*.
        let ev = ThreatEvent::new(ThreatType::PathTraversal, "web", "x")
            .with_source_ip("203.0.113.233".parse().unwrap());
        assert!(!notify::notify_action_taken(
            &ev,
            &ResponseAction::Block,
            true
        ));
    }
}
