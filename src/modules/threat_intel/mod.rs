use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use async_trait::async_trait;
use ipnet::IpNet;
use tracing::{debug, info, warn};

use crate::config::defaults::resolve_path;
use crate::config::schema::{FeedConfig, ThreatIntelConfig};
use crate::core::scheduler::Scheduler;
use crate::core::state::IpLookup;
use crate::core::threat::{ThreatEvent, ThreatSeverity, ThreatType};
use crate::modules::ScanModule;
use crate::util::ip::is_private;
use crate::util::proc_parse::parse_tcp_line;

/// Threat intelligence module: cross-references active connections and
/// logged IPs against curated threat intelligence feeds (FireHOL, Spamhaus,
/// blocklist.de, etc.) to identify communications with known-malicious hosts.
pub struct ThreatIntelModule {
    config: ThreatIntelConfig,
    /// Parsed lookup plus the feed-file signature it was built from. The
    /// lookup is rebuilt only when a feed file's mtime changes (it used to
    /// be re-parsed on every scan, F10).
    lookup_cache: Mutex<Option<(FeedSignature, Arc<IpLookup>)>>,
}

/// `(feed name, cache-file mtime)` for every enabled feed, sorted by name.
pub type FeedSignature = Vec<(String, Option<SystemTime>)>;

/// Path of a feed's cache file inside `feed_dir`.
pub fn feed_file_path(feed_dir: &Path, feed_name: &str) -> PathBuf {
    feed_dir.join(format!("{}.txt", feed_name))
}

/// Modification time of a file, if it exists.
pub fn file_mtime(path: &Path) -> Option<SystemTime> {
    path.metadata().and_then(|m| m.modified()).ok()
}

/// Parse a feed file into networks. Plain IPs become host networks
/// (`/32`, `/128`). Comments (`#`, `;`) and blank lines are skipped; for
/// lines like Spamhaus DROP (`1.2.3.0/24 ; SBL123`) only the first token is
/// used. Unparseable tokens are skipped.
pub fn parse_feed_content(content: &str) -> Vec<IpNet> {
    let mut out = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let token = line.split([';', ' ', '\t']).next().unwrap_or("").trim();
        if token.is_empty() {
            continue;
        }
        if token.contains('/') {
            match token.parse::<IpNet>() {
                Ok(net) => out.push(net),
                Err(e) => debug!(token = %token, error = %e, "Failed to parse CIDR"),
            }
        } else {
            match token.parse::<IpAddr>() {
                Ok(ip) => out.push(IpNet::from(ip)),
                Err(e) => debug!(token = %token, error = %e, "Failed to parse IP"),
            }
        }
    }
    out
}

impl ThreatIntelModule {
    pub fn new(config: ThreatIntelConfig) -> Self {
        Self {
            config,
            lookup_cache: Mutex::new(None),
        }
    }

    /// Download staleness threshold: `update_interval` (default "6h"),
    /// falling back to 24 h if it does not parse.
    fn update_max_age(&self) -> Duration {
        Scheduler::parse_duration(&self.config.update_interval)
            .unwrap_or(Duration::from_secs(24 * 3600))
    }

    /// Current signature of the enabled feeds' cache files.
    pub fn feed_signature(&self) -> FeedSignature {
        let dir = resolve_path(&self.config.feed_dir);
        let mut sig: FeedSignature = self
            .config
            .feeds
            .iter()
            .filter(|(_, f)| f.enabled)
            .map(|(name, _)| (name.clone(), file_mtime(&feed_file_path(&dir, name))))
            .collect();
        sig.sort();
        sig
    }

    /// Parsed lookup, rebuilt only when a feed file changed.
    pub fn cached_lookup(&self) -> Result<Arc<IpLookup>> {
        let sig = self.feed_signature();
        {
            let cache = self.lookup_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((cached_sig, lookup)) = cache.as_ref() {
                if *cached_sig == sig {
                    debug!("Threat intel feeds unchanged; reusing parsed lookup");
                    return Ok(Arc::clone(lookup));
                }
            }
        }
        let lookup = Arc::new(self.build_ip_lookup()?);
        *self.lookup_cache.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((sig, Arc::clone(&lookup)));
        Ok(lookup)
    }

    /// Return the resolved feed cache directory, creating it if necessary.
    fn feed_cache_dir(&self) -> Result<PathBuf> {
        let dir = resolve_path(&self.config.feed_dir);
        if !dir.exists() {
            std::fs::create_dir_all(&dir)
                .with_context(|| format!("Failed to create feed cache dir: {}", dir.display()))?;
        }
        Ok(dir)
    }

    /// Return the cache file path for a given feed name.
    fn feed_cache_path(&self, feed_name: &str) -> Result<PathBuf> {
        let dir = self.feed_cache_dir()?;
        Ok(dir.join(format!("{}.txt", feed_name)))
    }

    /// Check whether a cached feed file is stale (older than `max_age`).
    fn is_feed_stale(path: &Path, max_age: Duration) -> bool {
        if !path.exists() {
            return true;
        }

        match path.metadata().and_then(|m| m.modified()) {
            Ok(modified) => {
                let age = modified.elapsed().unwrap_or(Duration::from_secs(u64::MAX));
                age > max_age
            }
            Err(_) => true,
        }
    }

    /// Download feeds that are stale or missing. Uses reqwest async client.
    async fn refresh_feeds(&self) -> Result<()> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .context("Failed to create HTTP client")?;
        let max_age = self.update_max_age();

        for (feed_name, feed_config) in &self.config.feeds {
            if !feed_config.enabled {
                debug!(feed = %feed_name, "Feed disabled, skipping download");
                continue;
            }

            let cache_path = match self.feed_cache_path(feed_name) {
                Ok(p) => p,
                Err(e) => {
                    warn!(feed = %feed_name, error = %e, "Cannot determine cache path");
                    continue;
                }
            };

            if !Self::is_feed_stale(&cache_path, max_age) {
                debug!(feed = %feed_name, "Feed cache is fresh, skipping download");
                continue;
            }

            info!(feed = %feed_name, url = %feed_config.url, "Downloading threat feed");

            match Self::download_feed(&client, feed_config).await {
                Ok(body) => {
                    if let Err(e) = std::fs::write(&cache_path, &body) {
                        warn!(
                            feed = %feed_name,
                            error = %e,
                            "Failed to write feed cache file"
                        );
                    } else {
                        info!(
                            feed = %feed_name,
                            bytes = body.len(),
                            "Feed downloaded and cached"
                        );
                    }
                }
                Err(e) => {
                    warn!(
                        feed = %feed_name,
                        error = %e,
                        "Failed to download feed, using stale cache if available"
                    );
                }
            }
        }

        Ok(())
    }

    /// Download a single feed and return its body as a string.
    async fn download_feed(client: &reqwest::Client, feed_config: &FeedConfig) -> Result<String> {
        let mut request = client.get(&feed_config.url);

        if let Some(ref api_key) = feed_config.api_key {
            request = request.header("Authorization", format!("Bearer {}", api_key));
        }

        let response = request
            .send()
            .await
            .with_context(|| format!("HTTP request failed for {}", feed_config.url))?;

        let status = response.status();
        if !status.is_success() {
            anyhow::bail!(
                "Feed download returned HTTP {}: {}",
                status,
                feed_config.url
            );
        }

        let body = response
            .text()
            .await
            .with_context(|| format!("Failed to read response body from {}", feed_config.url))?;

        Ok(body)
    }

    /// Parse all cached feeds into an IpLookup structure.
    ///
    /// Feed names are interned (stored once, referenced by u8 index) to avoid
    /// cloning a String per IP. All CIDR ranges are stored as CIDRs rather than
    /// enumerating individual host IPs, which dramatically reduces memory usage.
    fn build_ip_lookup(&self) -> Result<IpLookup> {
        let mut lookup = IpLookup::new();

        for (feed_name, feed_config) in &self.config.feeds {
            if !feed_config.enabled {
                continue;
            }

            let cache_path = match self.feed_cache_path(feed_name) {
                Ok(p) => p,
                Err(e) => {
                    warn!(feed = %feed_name, error = %e, "Cannot determine cache path");
                    continue;
                }
            };

            if !cache_path.exists() {
                debug!(feed = %feed_name, "No cache file found, skipping");
                continue;
            }

            let content = match std::fs::read_to_string(&cache_path) {
                Ok(c) => c,
                Err(e) => {
                    warn!(
                        feed = %feed_name,
                        error = %e,
                        "Failed to read feed cache file"
                    );
                    continue;
                }
            };

            // Intern this feed's name once — all entries share the same u8 index.
            let feed_idx = lookup.intern_feed(feed_name);

            let mut count = 0u64;
            for net in parse_feed_content(&content) {
                if net.prefix_len() == net.max_prefix_len() {
                    lookup.insert(net.addr(), feed_idx, feed_config.weight);
                } else {
                    lookup.insert_cidr(net, feed_idx, feed_config.weight);
                }
                count += 1;
            }

            info!(
                feed = %feed_name,
                entries = count,
                "Parsed threat intel feed"
            );
        }

        info!(
            individual_ips = lookup.len(),
            cidr_ranges = lookup.cidr_count(),
            "Built threat intel IP lookup table"
        );

        Ok(lookup)
    }

    /// Read current TCP connections from /proc/net/tcp and /proc/net/tcp6.
    fn read_active_connections(&self) -> Vec<(IpAddr, u16, IpAddr, u16)> {
        let mut connections = Vec::new();

        for path in &["/proc/net/tcp", "/proc/net/tcp6"] {
            let p = Path::new(path);
            if !p.exists() {
                debug!(path = %path, "TCP proc file does not exist, skipping");
                continue;
            }

            let content = match std::fs::read_to_string(p) {
                Ok(c) => c,
                Err(e) => {
                    warn!(path = %path, error = %e, "Failed to read TCP proc file");
                    continue;
                }
            };

            for line in content.lines().skip(1) {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }

                match parse_tcp_line(line) {
                    Ok((local_ip, local_port, remote_ip, remote_port, _state)) => {
                        connections.push((local_ip, local_port, remote_ip, remote_port));
                    }
                    Err(e) => {
                        debug!(error = %e, "Failed to parse TCP line");
                    }
                }
            }
        }

        connections
    }

    /// Cross-reference active connections against the IP lookup table.
    fn check_connections(
        &self,
        connections: &[(IpAddr, u16, IpAddr, u16)],
        lookup: &IpLookup,
    ) -> Vec<ThreatEvent> {
        let mut threats = Vec::new();
        // Track remote IPs we've already reported to avoid duplicates
        let mut reported: std::collections::HashSet<IpAddr> = std::collections::HashSet::new();

        for &(local_ip, local_port, remote_ip, remote_port) in connections {
            // Skip private/loopback and unspecified addresses
            if is_private(&remote_ip) {
                continue;
            }

            // Skip if we already reported this remote IP
            if reported.contains(&remote_ip) {
                continue;
            }

            if let Some((max_weight, feeds)) = lookup.lookup_with_details(&remote_ip) {
                reported.insert(remote_ip);

                // Get the feed details for this IP
                let feed_details = feeds
                    .iter()
                    .map(|(name, weight)| format!("{}({})", name, weight))
                    .collect::<Vec<_>>()
                    .join(", ");

                let feed_names: Vec<&str> = feeds.iter().map(|(name, _)| name.as_str()).collect();

                // Check if this is a Tor exit node (special handling)
                let is_tor = feed_names
                    .iter()
                    .any(|name| name.contains("tor") || name.contains("Tor"));

                if is_tor {
                    let description = format!(
                        "Connection from/to Tor exit node: {} (local {}:{})",
                        remote_ip, local_ip, local_port
                    );

                    let event = ThreatEvent::new(ThreatType::TorExit, "threat_intel", &description)
                        .with_severity(ThreatSeverity::Info)
                        .with_source_ip(remote_ip)
                        .with_target(format!("{}:{}", local_ip, local_port))
                        .with_detail("feeds", &feed_details)
                        .with_detail("max_weight", max_weight.to_string())
                        .with_detail("remote_port", remote_port.to_string());

                    info!(
                        remote_ip = %remote_ip,
                        feeds = %feed_details,
                        "Tor exit node connection detected"
                    );

                    threats.push(event);
                } else {
                    let description = format!(
                        "Connection to known malicious IP: {} (feeds: {}, max_weight: {})",
                        remote_ip, feed_details, max_weight
                    );

                    let event = ThreatEvent::new(
                        ThreatType::ThreatIntelMatch,
                        "threat_intel",
                        &description,
                    )
                    .with_source_ip(remote_ip)
                    .with_target(format!("{}:{}", local_ip, local_port))
                    .with_detail("feeds", &feed_details)
                    .with_detail("max_weight", max_weight.to_string())
                    .with_detail("remote_port", remote_port.to_string())
                    .with_detail("local_port", local_port.to_string());

                    warn!(
                        remote_ip = %remote_ip,
                        feeds = %feed_details,
                        max_weight = max_weight,
                        "Threat intel match detected"
                    );

                    threats.push(event);
                }
            }
        }

        threats
    }
}

#[async_trait]
impl ScanModule for ThreatIntelModule {
    fn name(&self) -> &str {
        "threat_intel"
    }

    async fn scan(&self) -> Result<Vec<ThreatEvent>> {
        info!(
            "Running threat intel scan (feeds={}, update_on_scan={})",
            self.config.feeds.len(),
            self.config.update_on_scan
        );

        // Step 1: Optionally download/refresh feeds
        if self.config.update_on_scan {
            if let Err(e) = self.refresh_feeds().await {
                warn!(error = %e, "Failed to refresh threat intel feeds, using cached data");
            }
        }

        // Step 2: Parse feeds into an IpLookup (cached until a feed file changes)
        let lookup = self.cached_lookup()?;

        if lookup.is_empty() {
            info!("No threat intel data loaded, skipping connection check");
            return Ok(Vec::new());
        }

        // Step 3: Read current connections
        let connections = self.read_active_connections();
        debug!(
            total_connections = connections.len(),
            "Read active TCP connections"
        );

        // Step 4: Cross-reference
        let threats = self.check_connections(&connections, lookup.as_ref());

        info!(count = threats.len(), "Threat intel scan complete");
        Ok(threats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::schema::FeedConfig;
    use std::collections::HashMap;

    fn module_with_feed(dir: &Path) -> ThreatIntelModule {
        let mut feeds = HashMap::new();
        feeds.insert(
            "firehol".to_string(),
            FeedConfig {
                url: "https://example.invalid/feed".into(),
                enabled: true,
                weight: 90,
                api_key: None,
                min_confidence: None,
            },
        );
        ThreatIntelModule::new(ThreatIntelConfig {
            enabled: true,
            feed_dir: dir.to_string_lossy().into_owned(),
            update_on_scan: false,
            update_interval: "6h".into(),
            feeds,
        })
    }

    #[test]
    fn test_parse_feed_content_formats() {
        let content = "\
# firehol_level1
; comment
10.0.0.0/8
1.2.3.4
5.6.7.0/24 ; SBL123456
2001:db8::/32
\t
not-an-ip
9.9.9.9\tsomething
";
        let nets = parse_feed_content(content);
        let want: Vec<IpNet> = [
            "10.0.0.0/8",
            "1.2.3.4/32",
            "5.6.7.0/24",
            "2001:db8::/32",
            "9.9.9.9/32",
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
        assert_eq!(nets, want);
    }

    #[test]
    fn test_lookup_cached_until_mtime_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let path = feed_file_path(tmp.path(), "firehol");
        std::fs::write(&path, "1.2.3.4\n").unwrap();
        let m = module_with_feed(tmp.path());

        let a = m.cached_lookup().unwrap();
        let b = m.cached_lookup().unwrap();
        assert!(Arc::ptr_eq(&a, &b), "unchanged feeds must reuse the lookup");
        assert!(a.lookup(&"1.2.3.4".parse().unwrap()).is_some());

        std::fs::write(&path, "5.6.7.8\n").unwrap();
        let f = std::fs::File::options().write(true).open(&path).unwrap();
        f.set_modified(SystemTime::now() + Duration::from_secs(10))
            .unwrap();
        drop(f);
        let c = m.cached_lookup().unwrap();
        assert!(!Arc::ptr_eq(&a, &c), "changed mtime must rebuild");
        assert!(c.lookup(&"5.6.7.8".parse().unwrap()).is_some());
        assert!(c.lookup(&"1.2.3.4".parse().unwrap()).is_none());
    }

    #[test]
    fn test_is_feed_stale_honours_max_age() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("f.txt");
        assert!(ThreatIntelModule::is_feed_stale(
            &path,
            Duration::from_secs(60)
        ));
        std::fs::write(&path, "x").unwrap();
        let f = std::fs::File::options().write(true).open(&path).unwrap();
        f.set_modified(SystemTime::now() - Duration::from_secs(2 * 3600))
            .unwrap();
        drop(f);
        assert!(ThreatIntelModule::is_feed_stale(
            &path,
            Duration::from_secs(3600)
        ));
        assert!(!ThreatIntelModule::is_feed_stale(
            &path,
            Duration::from_secs(6 * 3600)
        ));
    }

    #[test]
    fn test_update_max_age_parses_config() {
        let tmp = tempfile::tempdir().unwrap();
        let mut m = module_with_feed(tmp.path());
        assert_eq!(m.update_max_age(), Duration::from_secs(6 * 3600));
        m.config.update_interval = "garbage".into();
        assert_eq!(m.update_max_age(), Duration::from_secs(24 * 3600));
    }
}
