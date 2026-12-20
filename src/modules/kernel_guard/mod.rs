//! `kernel_guard` module (Aegis v4 WP-A): companion of the `nftset`
//! firewall backend. Registered automatically by the engine whenever the
//! active backend is nftset, regardless of `[general] modules`.
//!
//! Every 15 s (native watch loop) it:
//! 1. **Feed sync** (`preemptive_feed_block`): when any high-weight feed
//!    file in the threat-intel `feed_dir` changes mtime (and at startup),
//!    loads CIDRs from feeds with `weight >= preemptive_min_weight` into
//!    `feed4`/`feed6`, minus every protected network (bogons, private and
//!    CGNAT space, host interface networks, whitelist,
//!    `inbound_never_block`), in one atomic `nft -f -` transaction. The
//!    guard rule only matches `ct state new`, so outbound connections are
//!    never affected.
//! 2. **Port-scan detection** (`port_scan_kernel_detect`): reads
//!    `probe4`/`probe6` (SYNs to local addresses, 60 s element timeout),
//!    counts distinct destination ports per source and emits `port_scan`
//!    for sources at or above `port_scan_distinct_ports`. The evidence is
//!    SYN-only and therefore spoofable (forged SYNs "from" a victim could
//!    get the victim blocked), so events are Medium with
//!    `evidence=syn_only`, and with `port_scan_kernel_action = "alert"`
//!    (default) they are marked degraded so the response engine only
//!    alerts. `"block"` lets the `port_scan` override apply.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use anyhow::Result;
use async_trait::async_trait;
use ipnet::IpNet;
use tracing::{debug, info, warn};

use crate::config::defaults::resolve_path;
use crate::config::schema::AegisConfig;
use crate::core::threat::{ThreatEvent, ThreatSeverity, ThreatType};
use crate::modules::threat_intel::{feed_file_path, file_mtime, parse_feed_content};
use crate::modules::ScanModule;
use crate::response::nftset;
use crate::response::runner::CommandRunner;
use crate::util::ip;

/// Watch-loop period.
pub const SCAN_INTERVAL: Duration = Duration::from_secs(15);
/// Do not re-emit `port_scan` for the same source within this window.
const REPORT_COOLDOWN: Duration = Duration::from_secs(600);

/// Networks that must never land in the feed sets even though public
/// feeds (firehol_level1 in particular) list them: loading them would cut
/// LAN, Docker bridges, Tailscale/CGNAT, loopback or multicast.
pub const PROTECTED_BOGONS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

/// Feed entries broader than this are dropped as implausible (a /7 in a
/// blocklist is a data error, not intelligence).
const MIN_PREFIX_V4: u8 = 8;
const MIN_PREFIX_V6: u8 = 16;

/// Result of [`filter_feed_networks`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FeedFilterResult {
    pub v4: Vec<IpNet>,
    pub v6: Vec<IpNet>,
    /// Entries dropped because they overlap a protected network.
    pub dropped_protected: usize,
    /// Entries dropped as too broad or IPv4-mapped.
    pub dropped_invalid: usize,
    /// Entries cut by `max_entries` (after aggregation).
    pub truncated: usize,
}

/// Whether two networks share any address (same family only).
fn overlaps(a: &IpNet, b: &IpNet) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

/// Static protected set: bogons + whitelist + `inbound_never_block`.
pub fn static_protected_networks(
    whitelist: &[String],
    inbound_never_block: &[String],
) -> Vec<IpNet> {
    let mut out: Vec<IpNet> = PROTECTED_BOGONS
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect();
    out.extend(ip::parse_whitelist(whitelist));
    out.extend(ip::parse_whitelist(inbound_never_block));
    out
}

/// Subtract protected networks from feed networks.
///
/// Deliberately simple and conservative: any feed CIDR that overlaps a
/// protected network is dropped whole (no range splitting). The kept
/// networks are then aggregated (exact union, so aggregation can never
/// re-introduce a protected address), split by family and capped at
/// `max_entries` in total (IPv4 first).
pub fn filter_feed_networks(
    nets: &[IpNet],
    protected: &[IpNet],
    max_entries: usize,
) -> FeedFilterResult {
    let mut res = FeedFilterResult::default();
    let mut keep4 = Vec::new();
    let mut keep6 = Vec::new();
    for net in nets {
        let net = net.trunc();
        let too_broad = match net {
            IpNet::V4(n) => n.prefix_len() < MIN_PREFIX_V4,
            IpNet::V6(n) => n.prefix_len() < MIN_PREFIX_V6 || n.addr().to_ipv4_mapped().is_some(),
        };
        if too_broad {
            res.dropped_invalid += 1;
            continue;
        }
        if protected.iter().any(|p| overlaps(p, &net)) {
            res.dropped_protected += 1;
            continue;
        }
        match net {
            IpNet::V4(_) => keep4.push(net),
            IpNet::V6(_) => keep6.push(net),
        }
    }
    let mut v4 = IpNet::aggregate(&keep4);
    let mut v6 = IpNet::aggregate(&keep6);
    if v4.len() > max_entries {
        res.truncated += v4.len() - max_entries;
        v4.truncate(max_entries);
    }
    let room = max_entries - v4.len();
    if v6.len() > room {
        res.truncated += v6.len() - room;
        v6.truncate(room);
    }
    res.v4 = v4;
    res.v6 = v6;
    res
}

/// `(feed name, mtime)` of the selected feeds, in name order.
type FeedSignature = Vec<(String, Option<SystemTime>)>;

struct Inner {
    feed_dir: PathBuf,
    /// Enabled feeds with weight >= preemptive_min_weight (name, weight).
    feeds: Vec<(String, u32)>,
    max_entries: usize,
    static_protected: Vec<IpNet>,
    preemptive: bool,
    port_scan: bool,
    threshold: usize,
    /// `port_scan_kernel_action != "block"`: mark events degraded.
    alert_only: bool,
    runner: Arc<dyn CommandRunner>,
    last_feed_signature: Mutex<Option<FeedSignature>>,
    reported: Mutex<HashMap<IpAddr, Instant>>,
}

impl Inner {
    fn feed_signature(&self) -> FeedSignature {
        self.feeds
            .iter()
            .map(|(name, _)| {
                (
                    name.clone(),
                    file_mtime(&feed_file_path(&self.feed_dir, name)),
                )
            })
            .collect()
    }

    fn host_networks(&self) -> Vec<IpNet> {
        match self.runner.run("ip", &["-j", "addr", "show"], None) {
            Ok(o) if o.success => nftset::parse_ip_addr_json(&o.stdout),
            _ => {
                debug!("kernel_guard: `ip -j addr show` unavailable; host networks not subtracted");
                Vec::new()
            }
        }
    }

    /// Re-load feed4/feed6 if any selected feed file changed since the last
    /// successful sync. Returns the filter result when a sync happened.
    fn sync_feeds_if_changed(&self) -> Result<Option<FeedFilterResult>> {
        let sig = self.feed_signature();
        {
            let last = self
                .last_feed_signature
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if last.as_ref() == Some(&sig) {
                return Ok(None);
            }
        }

        let mut nets = Vec::new();
        for (name, _) in &self.feeds {
            let path = feed_file_path(&self.feed_dir, name);
            match std::fs::read_to_string(&path) {
                Ok(content) => nets.extend(parse_feed_content(&content)),
                Err(e) => debug!(feed = %name, error = %e, "kernel_guard: feed file not readable"),
            }
        }
        let mut protected = self.static_protected.clone();
        protected.extend(self.host_networks());
        let res = filter_feed_networks(&nets, &protected, self.max_entries);
        nftset::apply_script(
            &*self.runner,
            &nftset::build_feed_sync_script(&res.v4, &res.v6),
        )?;
        info!(
            feeds = self.feeds.len(),
            parsed = nets.len(),
            loaded_v4 = res.v4.len(),
            loaded_v6 = res.v6.len(),
            dropped_protected = res.dropped_protected,
            dropped_invalid = res.dropped_invalid,
            truncated = res.truncated,
            "kernel_guard: preemptive feed sets synced"
        );
        if res.truncated > 0 {
            warn!(
                truncated = res.truncated,
                "kernel_guard: feed entries exceed preemptive_max_entries; extra entries not loaded"
            );
        }
        *self
            .last_feed_signature
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(sig);
        Ok(Some(res))
    }

    fn detect_port_scans(&self) -> Vec<ThreatEvent> {
        let mut elems = Vec::new();
        for set in ["probe4", "probe6"] {
            match nftset::list_set(&*self.runner, set) {
                Ok(e) => elems.extend(e),
                Err(e) => debug!(set, error = %e, "kernel_guard: cannot read probe set"),
            }
        }
        let sources = nftset::port_scan_sources(&elems, self.threshold);
        let mut reported = self.reported.lock().unwrap_or_else(|e| e.into_inner());
        reported.retain(|_, at| at.elapsed() < REPORT_COOLDOWN);
        let mut events = Vec::new();
        for (src, ports) in sources {
            if reported.contains_key(&src) {
                continue;
            }
            reported.insert(src, Instant::now());
            let sample: Vec<&str> = ports.iter().take(20).map(String::as_str).collect();
            let desc = format!(
                "Port scan from {}: {} distinct TCP ports in 60s (kernel probe set)",
                src,
                ports.len()
            );
            let mut ev = ThreatEvent::new(ThreatType::PortScan, "kernel_guard", &desc)
                .with_severity(ThreatSeverity::Medium)
                .with_source_ip(src)
                .with_detail("distinct_ports", ports.len().to_string())
                .with_detail("ports", sample.join(","))
                .with_detail("direction", "inbound")
                .with_detail("evidence", "syn_only")
                .with_detail("detector", "nftset probe");
            if self.alert_only {
                ev = ev.with_detail(crate::response::DEGRADED_DETAIL, "true");
            }
            events.push(ev);
        }
        events
    }

    fn tick(&self) -> Vec<ThreatEvent> {
        if self.preemptive {
            if let Err(e) = self.sync_feeds_if_changed() {
                warn!(error = %e, "kernel_guard: feed sync failed");
            }
        }
        if self.port_scan {
            self.detect_port_scans()
        } else {
            Vec::new()
        }
    }
}

/// See module docs.
pub struct KernelGuardModule {
    inner: Arc<Inner>,
}

impl KernelGuardModule {
    pub fn from_config(config: &AegisConfig, runner: Arc<dyn CommandRunner>) -> Self {
        let r = &config.response;
        let mut feeds: Vec<(String, u32)> = config
            .threat_intel
            .feeds
            .iter()
            .filter(|(_, f)| f.enabled && f.weight >= r.preemptive_min_weight)
            .map(|(n, f)| (n.clone(), f.weight))
            .collect();
        feeds.sort();
        Self {
            inner: Arc::new(Inner {
                feed_dir: resolve_path(&config.threat_intel.feed_dir),
                feeds,
                max_entries: r.preemptive_max_entries,
                static_protected: static_protected_networks(&r.whitelist, &r.inbound_never_block),
                preemptive: r.preemptive_feed_block,
                port_scan: r.port_scan_kernel_detect,
                threshold: r.port_scan_distinct_ports,
                alert_only: r.port_scan_kernel_action != "block",
                runner,
                last_feed_signature: Mutex::new(None),
                reported: Mutex::new(HashMap::new()),
            }),
        }
    }
}

#[async_trait]
impl ScanModule for KernelGuardModule {
    fn name(&self) -> &str {
        "kernel_guard"
    }

    async fn scan(&self) -> Result<Vec<ThreatEvent>> {
        let inner = Arc::clone(&self.inner);
        // nft subprocesses (a feed sync can carry ~10^5 elements) run off
        // the async workers.
        Ok(tokio::task::spawn_blocking(move || inner.tick()).await?)
    }

    async fn watch(
        &self,
        tx: tokio::sync::mpsc::Sender<ThreatEvent>,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Result<()> {
        let mut interval = tokio::time::interval(SCAN_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = interval.tick() => {
                    match self.scan().await {
                        Ok(events) => {
                            for ev in events {
                                if tx.send(ev).await.is_err() {
                                    return Ok(());
                                }
                            }
                        }
                        Err(e) => warn!(error = %e, "kernel_guard tick failed"),
                    }
                }
            }
        }
        Ok(())
    }

    fn supports_watch(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::response::runner::{CmdOutput, MockRunner};

    fn n(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn default_protected() -> Vec<IpNet> {
        let c = crate::config::schema::ResponseConfig::default();
        static_protected_networks(&c.whitelist, &c.inbound_never_block)
    }

    #[test]
    fn test_firehol_bogons_are_never_loaded() {
        // Real firehol_level1 head: bogons + private ranges + real entries.
        let firehol = parse_feed_content(
            "0.0.0.0/8\n1.10.16.0/20\n10.0.0.0/8\n100.64.0.0/10\n127.0.0.0/8\n\
             169.254.0.0/16\n172.16.0.0/12\n192.168.0.0/16\n224.0.0.0/3\n\
             5.188.10.0/23\n",
        );
        let res = filter_feed_networks(&firehol, &default_protected(), 200_000);
        assert_eq!(res.v4, vec![n("1.10.16.0/20"), n("5.188.10.0/23")]);
        assert_eq!(res.dropped_protected, 7);
        // 224.0.0.0/3 is caught by the too-broad guard before the overlap check.
        assert_eq!(res.dropped_invalid, 1);
        for bad in [
            "10.1.2.3",
            "192.168.1.1",
            "100.100.1.1",
            "127.0.0.1",
            "239.1.1.1",
        ] {
            let ip: IpAddr = bad.parse().unwrap();
            assert!(!res.v4.iter().any(|net| net.contains(&ip)), "{bad} loaded");
        }
    }

    #[test]
    fn test_supernet_of_protected_is_dropped_whole() {
        // 8.0.0.0/6 would contain 10/8; 192.0.0.0/8 contains 192.168/16.
        let res = filter_feed_networks(
            &[n("192.0.0.0/8"), n("11.0.0.0/8")],
            &default_protected(),
            10,
        );
        assert_eq!(res.v4, vec![n("11.0.0.0/8")]);
        assert_eq!(res.dropped_protected, 1);
    }

    #[test]
    fn test_inbound_never_block_and_whitelist_are_subtracted() {
        let res = filter_feed_networks(
            &[
                n("104.16.5.0/24"),
                n("173.245.48.1/32"),
                n("2606:4700::/48"),
                n("45.9.0.0/16"),
            ],
            &default_protected(),
            10,
        );
        assert_eq!(res.v4, vec![n("45.9.0.0/16")]);
        assert!(res.v6.is_empty());
        assert_eq!(res.dropped_protected, 3);
    }

    #[test]
    fn test_host_networks_are_subtracted() {
        let mut protected = default_protected();
        protected.push(n("203.0.113.0/29"));
        let res = filter_feed_networks(&[n("203.0.113.0/24"), n("203.0.114.0/24")], &protected, 10);
        assert_eq!(res.v4, vec![n("203.0.114.0/24")]);
    }

    #[test]
    fn test_ipv6_bogons_and_too_broad_and_mapped() {
        let res = filter_feed_networks(
            &[
                n("fd12:3456::/32"),
                n("fe80::1/128"),
                n("2001:db8::/32"),
                n("2000::/3"),
                n("::ffff:1.2.3.4/128"),
                n("1.0.0.0/7"),
            ],
            &default_protected(),
            10,
        );
        assert_eq!(res.v6, vec![n("2001:db8::/32")]);
        assert_eq!(res.dropped_protected, 2);
        assert_eq!(res.dropped_invalid, 3);
    }

    #[test]
    fn test_aggregation_and_dedupe() {
        // Spamhaus and firehol overlap heavily; interval sets reject
        // overlapping elements, so the result must be non-overlapping.
        let res = filter_feed_networks(
            &[
                n("5.0.0.0/24"),
                n("5.0.1.0/24"),
                n("5.0.0.7/32"),
                n("5.0.0.0/24"),
            ],
            &default_protected(),
            10,
        );
        assert_eq!(res.v4, vec![n("5.0.0.0/23")]);
    }

    #[test]
    fn test_cap_applies_across_families() {
        let nets: Vec<IpNet> = (0..10u8)
            .map(|i| n(&format!("45.{}.0.0/16", i * 2)))
            .chain(std::iter::once(n("2001:db8::/32")))
            .collect();
        let res = filter_feed_networks(&nets, &default_protected(), 4);
        assert_eq!(res.v4.len(), 4);
        assert!(res.v6.is_empty());
        assert_eq!(res.truncated, 7);
    }

    #[test]
    fn test_parse_ip_addr_json() {
        let json = r#"[
          {"ifindex":1,"ifname":"lo","addr_info":[
             {"family":"inet","local":"127.0.0.1","prefixlen":8},
             {"family":"inet6","local":"::1","prefixlen":128}]},
          {"ifindex":2,"ifname":"eth0","addr_info":[
             {"family":"inet","local":"203.0.113.5","prefixlen":29},
             {"family":"inet6","local":"2001:db8:1::5","prefixlen":64}]},
          {"ifindex":3,"ifname":"wg0","addr_info":[{"family":"inet","local":"100.64.1.1","prefixlen":0}]},
          {"ifindex":4,"ifname":"down0"}
        ]"#;
        let nets = nftset::parse_ip_addr_json(json);
        assert_eq!(
            nets,
            vec![
                n("127.0.0.0/8"),
                n("::1/128"),
                n("203.0.113.0/29"),
                n("2001:db8:1::/64")
            ]
        );
        assert!(nftset::parse_ip_addr_json("garbage").is_empty());
    }

    fn config_with_feeds(dir: &std::path::Path) -> AegisConfig {
        let mut c = AegisConfig::default();
        c.threat_intel.feed_dir = dir.to_string_lossy().into_owned();
        c
    }

    #[test]
    fn test_feed_selection_by_weight() {
        let tmp = tempfile::tempdir().unwrap();
        let m =
            KernelGuardModule::from_config(&config_with_feeds(tmp.path()), MockRunner::all_ok());
        let names: Vec<&str> = m.inner.feeds.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec!["firehol", "spamhaus_drop"]);
    }

    #[tokio::test]
    async fn test_feed_sync_runs_once_per_change() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            feed_file_path(tmp.path(), "firehol"),
            "10.0.0.0/8\n1.10.16.0/20\n192.168.0.0/16\n",
        )
        .unwrap();
        std::fs::write(
            feed_file_path(tmp.path(), "spamhaus_drop"),
            "1.10.16.0/20 ; SBL1\n2a0a:1::/32 ; SBL2\n",
        )
        .unwrap();
        // Lower-weight feed must be ignored.
        std::fs::write(feed_file_path(tmp.path(), "blocklist_de"), "9.9.9.9\n").unwrap();

        let mut cfg = config_with_feeds(tmp.path());
        cfg.response.port_scan_kernel_detect = false;
        let runner = MockRunner::new(|prog, _, _| {
            Ok(if prog == "ip" {
                CmdOutput::ok(r#"[{"addr_info":[{"local":"1.10.16.5","prefixlen":32}]}]"#)
            } else {
                CmdOutput::ok("")
            })
        });
        let m = KernelGuardModule::from_config(&cfg, runner.clone());

        assert!(m.scan().await.unwrap().is_empty());
        let stdins = runner.stdins();
        assert_eq!(stdins.len(), 1);
        // The host's own address is inside 1.10.16.0/20 → dropped; the
        // v6 entry stays; bogons and the low-weight feed never appear.
        assert_eq!(
            stdins[0],
            "flush set inet aegis_hd feed4\n\
             flush set inet aegis_hd feed6\n\
             add element inet aegis_hd feed6 { 2a0a:1::/32 }\n"
        );

        // No change → no second transaction.
        m.scan().await.unwrap();
        assert_eq!(runner.stdins().len(), 1);

        // mtime change → resync.
        let path = feed_file_path(tmp.path(), "firehol");
        std::fs::write(&path, "45.9.0.0/16\n").unwrap();
        let f = std::fs::File::options().write(true).open(&path).unwrap();
        f.set_modified(SystemTime::now() + Duration::from_secs(5))
            .unwrap();
        drop(f);
        m.scan().await.unwrap();
        let stdins = runner.stdins();
        assert_eq!(stdins.len(), 2);
        assert!(stdins[1].contains("feed4 { 45.9.0.0/16 }"));
    }

    #[tokio::test]
    async fn test_failed_sync_is_retried_next_tick() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(feed_file_path(tmp.path(), "firehol"), "45.9.0.0/16\n").unwrap();
        let mut cfg = config_with_feeds(tmp.path());
        cfg.response.port_scan_kernel_detect = false;
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let runner = MockRunner::new(move |prog, _, _| {
            if prog == "nft" && calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                return Ok(CmdOutput::fail("busy"));
            }
            Ok(CmdOutput::ok("[]"))
        });
        let m = KernelGuardModule::from_config(&cfg, runner.clone());
        m.scan().await.unwrap();
        m.scan().await.unwrap();
        assert_eq!(runner.stdins().len(), 2);
    }

    #[tokio::test]
    async fn test_preemptive_disabled_never_touches_feed_sets() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(feed_file_path(tmp.path(), "firehol"), "45.9.0.0/16\n").unwrap();
        let mut cfg = config_with_feeds(tmp.path());
        cfg.response.preemptive_feed_block = false;
        cfg.response.port_scan_kernel_detect = false;
        let runner = MockRunner::all_ok();
        let m = KernelGuardModule::from_config(&cfg, runner.clone());
        m.scan().await.unwrap();
        assert!(runner.cmdlines().is_empty());
    }

    fn probe_json(sources: &[(&str, std::ops::RangeInclusive<u16>)]) -> String {
        let mut elems: Vec<String> = Vec::new();
        for (src, ports) in sources {
            for p in ports.clone() {
                elems.push(format!(
                    r#"{{"elem":{{"val":{{"concat":["{}",{}]}},"timeout":60,"expires":30}}}}"#,
                    src, p
                ));
            }
        }
        format!(
            r#"{{"nftables":[{{"set":{{"name":"probe4","elem":[{}]}}}}]}}"#,
            elems.join(",")
        )
    }

    #[tokio::test]
    async fn test_port_scan_events_from_probe_sets() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = config_with_feeds(tmp.path());
        cfg.response.preemptive_feed_block = false;
        let runner = MockRunner::new(|_, args, _| {
            Ok(match args.get(5).copied() {
                Some("probe4") => CmdOutput::ok(probe_json(&[
                    ("198.51.100.7", 1..=20),
                    // Below threshold: not reported.
                    ("192.0.2.1", 22..=25),
                ])),
                _ => CmdOutput::ok(r#"{"nftables":[{"set":{"name":"probe6"}}]}"#),
            })
        });
        let m = KernelGuardModule::from_config(&cfg, runner.clone());
        let events = m.scan().await.unwrap();
        assert_eq!(events.len(), 1);
        let ev = &events[0];
        assert_eq!(ev.threat_type, ThreatType::PortScan);
        assert_eq!(ev.severity, ThreatSeverity::Medium);
        assert_eq!(
            ev.details.get("evidence").map(String::as_str),
            Some("syn_only")
        );
        // Default action "alert": degraded, so the response engine only alerts.
        assert_eq!(
            ev.details
                .get(crate::response::DEGRADED_DETAIL)
                .map(String::as_str),
            Some("true")
        );
        let engine = crate::response::ResponseEngine::new(
            cfg.response.clone(),
            std::path::PathBuf::from("/tmp/aegis-test"),
        );
        assert_eq!(
            engine.determine_action(ev),
            crate::response::ResponseAction::Alert
        );
        assert_eq!(ev.source_ip, Some("198.51.100.7".parse().unwrap()));
        assert_eq!(
            ev.details.get("distinct_ports").map(String::as_str),
            Some("20")
        );
        assert_eq!(
            runner.cmdlines(),
            vec![
                "nft -j list set inet aegis_hd probe4",
                "nft -j list set inet aegis_hd probe6"
            ]
        );
        // Cooldown: same source not re-reported on the next tick.
        assert!(m.scan().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_port_scan_kernel_action_block_uses_override() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = config_with_feeds(tmp.path());
        cfg.response.preemptive_feed_block = false;
        cfg.response.port_scan_kernel_action = "block".into();
        // v4 (WP-F) default override is port_scan = "alert"; opt into block.
        cfg.response
            .overrides
            .insert("port_scan".into(), "block".into());
        let runner = MockRunner::new(|_, args, _| {
            Ok(match args.get(5).copied() {
                Some("probe4") => CmdOutput::ok(probe_json(&[("198.51.100.7", 1..=20)])),
                _ => CmdOutput::ok(r#"{"nftables":[]}"#),
            })
        });
        let m = KernelGuardModule::from_config(&cfg, runner);
        let events = m.scan().await.unwrap();
        assert_eq!(events.len(), 1);
        assert!(!events[0]
            .details
            .contains_key(crate::response::DEGRADED_DETAIL));
        let engine = crate::response::ResponseEngine::new(
            cfg.response.clone(),
            std::path::PathBuf::from("/tmp/aegis-test"),
        );
        assert_eq!(
            engine.determine_action(&events[0]),
            crate::response::ResponseAction::Block
        );
    }

    #[test]
    fn test_module_metadata() {
        let tmp = tempfile::tempdir().unwrap();
        let m =
            KernelGuardModule::from_config(&config_with_feeds(tmp.path()), MockRunner::all_ok());
        assert_eq!(m.name(), "kernel_guard");
        assert!(m.supports_watch());
        assert_eq!(SCAN_INTERVAL, Duration::from_secs(15));
    }
}
