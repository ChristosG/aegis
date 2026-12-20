//! Verified search-engine crawler detection (reverse + forward DNS).
//!
//! An IP counts as a verified crawler when:
//! 1. its PTR name ends with one of `verified_crawler_domains`
//!    (e.g. `.googlebot.com`), and
//! 2. a forward lookup of that name returns the same IP.
//!
//! This is the method Google, Bing, Apple, Yandex and Baidu document for
//! verifying their bots. A PTR alone is attacker-controlled (anyone can
//! set `crawl.googlebot.com` as the PTR of their own IP), hence step 2.
//!
//! Results (positive and negative) are cached in memory for 24 h.
//! `ResponseEngine::respond()` (async) fills the cache before the sync
//! `block_ip()` consults it.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tracing::{debug, info};

use crate::util::ip::canonicalize;

/// How long a verification result is trusted.
pub const CACHE_TTL: Duration = Duration::from_secs(24 * 3600);
/// Upper bound on cached entries (oldest-first eviction of expired ones,
/// then a full clear as a last resort).
const MAX_CACHE_ENTRIES: usize = 50_000;
/// Wall-clock bound on one verification (PTR + forward).
const VERIFY_TIMEOUT: Duration = Duration::from_secs(4);

/// DNS operations needed for verification (mockable in tests).
#[async_trait]
pub trait CrawlerResolver: Send + Sync {
    /// PTR names for `ip` (empty if none).
    async fn reverse(&self, ip: IpAddr) -> Vec<String>;
    /// Addresses for `name` (empty if none).
    async fn forward(&self, name: &str) -> Vec<IpAddr>;
}

/// Production resolver: `getent hosts <ip>` for PTR (NSS-aware, no new
/// dependency, no unsafe), `tokio::net::lookup_host` for forward.
pub struct SystemResolver;

#[async_trait]
impl CrawlerResolver for SystemResolver {
    async fn reverse(&self, ip: IpAddr) -> Vec<String> {
        let out = tokio::process::Command::new("getent")
            .arg("hosts")
            .arg(ip.to_string())
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output()
            .await;
        match out {
            Ok(o) if o.status.success() => parse_getent_hosts(&String::from_utf8_lossy(&o.stdout)),
            Ok(_) => Vec::new(),
            Err(e) => {
                debug!(error = %e, "getent not available for PTR lookup");
                Vec::new()
            }
        }
    }

    async fn forward(&self, name: &str) -> Vec<IpAddr> {
        match tokio::net::lookup_host((name, 0u16)).await {
            Ok(addrs) => addrs.map(|a| a.ip()).collect(),
            Err(_) => Vec::new(),
        }
    }
}

/// Resolver that never resolves anything (used in test builds so no test
/// performs real DNS).
pub struct NullResolver;

#[async_trait]
impl CrawlerResolver for NullResolver {
    async fn reverse(&self, _ip: IpAddr) -> Vec<String> {
        Vec::new()
    }
    async fn forward(&self, _name: &str) -> Vec<IpAddr> {
        Vec::new()
    }
}

/// The resolver production code should use (a [`NullResolver`] in tests).
pub fn default_resolver() -> Arc<dyn CrawlerResolver> {
    #[cfg(test)]
    {
        Arc::new(NullResolver)
    }
    #[cfg(not(test))]
    {
        Arc::new(SystemResolver)
    }
}

/// Parse `getent hosts` output (`<addr> <canonical> [aliases...]`) into
/// host names.
pub fn parse_getent_hosts(out: &str) -> Vec<String> {
    out.lines()
        .flat_map(|line| line.split_whitespace().skip(1))
        .map(|s| s.trim_end_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Whether `name` is inside one of the crawler `domains`. Each domain is
/// matched as a label suffix: `.googlebot.com` matches
/// `crawl-1.googlebot.com` but not `evilgooglebot.com`, and
/// `.google.com` does not match `x.googleusercontent.com`.
pub fn crawler_domain_matches(name: &str, domains: &[String]) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    domains.iter().any(|d| {
        let d = d.trim().trim_end_matches('.').to_ascii_lowercase();
        let bare = d.trim_start_matches('.');
        if bare.is_empty() {
            return false;
        }
        name.ends_with(&format!(".{}", bare))
    })
}

/// Full reverse+forward verification. Returns the verified host name.
pub async fn verify_crawler(
    ip: IpAddr,
    resolver: &dyn CrawlerResolver,
    domains: &[String],
) -> Option<String> {
    let ip = canonicalize(ip);
    for name in resolver.reverse(ip).await {
        if !crawler_domain_matches(&name, domains) {
            continue;
        }
        let forward = resolver.forward(&name).await;
        if forward.iter().any(|a| canonicalize(*a) == ip) {
            return Some(name);
        }
    }
    None
}

/// Cached verifier shared by the response engine.
pub struct CrawlerVerifier {
    domains: Vec<String>,
    resolver: Arc<dyn CrawlerResolver>,
    cache: Mutex<HashMap<IpAddr, (Instant, Option<String>)>>,
}

impl CrawlerVerifier {
    pub fn new(domains: Vec<String>, resolver: Arc<dyn CrawlerResolver>) -> Self {
        Self {
            domains,
            resolver,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Cached result, if fresh: `Some(Some(name))` = verified crawler,
    /// `Some(None)` = checked and not a crawler, `None` = unknown.
    pub fn cached(&self, ip: &IpAddr) -> Option<Option<String>> {
        let ip = canonicalize(*ip);
        let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache
            .get(&ip)
            .filter(|(at, _)| at.elapsed() < CACHE_TTL)
            .map(|(_, v)| v.clone())
    }

    /// Verified crawler name from the cache only (sync; used by block_ip).
    pub fn cached_crawler(&self, ip: &IpAddr) -> Option<String> {
        self.cached(ip).flatten()
    }

    /// Verify (or return the cached result). Bounded by a timeout; a
    /// timeout is cached as "not a crawler" only for this call (not stored),
    /// so a slow resolver does not poison the cache.
    pub async fn verify(&self, ip: IpAddr) -> Option<String> {
        if self.domains.is_empty() {
            return None;
        }
        let ip = canonicalize(ip);
        if let Some(hit) = self.cached(&ip) {
            return hit;
        }
        let result = match tokio::time::timeout(
            VERIFY_TIMEOUT,
            verify_crawler(ip, &*self.resolver, &self.domains),
        )
        .await
        {
            Ok(r) => r,
            Err(_) => {
                debug!(ip = %ip, "crawler verification timed out");
                return None;
            }
        };
        if let Some(ref name) = result {
            info!(ip = %ip, host = %name, "Verified search-engine crawler (rDNS + forward DNS)");
        }
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= MAX_CACHE_ENTRIES {
            cache.retain(|_, (at, _)| at.elapsed() < CACHE_TTL);
            if cache.len() >= MAX_CACHE_ENTRIES {
                cache.clear();
            }
        }
        cache.insert(ip, (Instant::now(), result.clone()));
        result
    }

    #[cfg(test)]
    pub fn insert_for_test(&self, ip: IpAddr, value: Option<String>) {
        self.cache
            .lock()
            .unwrap()
            .insert(canonicalize(ip), (Instant::now(), value));
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Static mock resolver: PTR and A/AAAA tables.
    pub struct MockResolver {
        pub ptr: HashMap<IpAddr, Vec<String>>,
        pub fwd: HashMap<String, Vec<IpAddr>>,
        pub reverse_calls: AtomicUsize,
    }

    impl MockResolver {
        pub fn new(ptr: &[(&str, &str)], fwd: &[(&str, &str)]) -> Self {
            let mut p: HashMap<IpAddr, Vec<String>> = HashMap::new();
            for (ip, name) in ptr {
                p.entry(ip.parse().unwrap())
                    .or_default()
                    .push(name.to_string());
            }
            let mut f: HashMap<String, Vec<IpAddr>> = HashMap::new();
            for (name, ip) in fwd {
                f.entry(name.to_string())
                    .or_default()
                    .push(ip.parse().unwrap());
            }
            Self {
                ptr: p,
                fwd: f,
                reverse_calls: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl CrawlerResolver for MockResolver {
        async fn reverse(&self, ip: IpAddr) -> Vec<String> {
            self.reverse_calls.fetch_add(1, Ordering::SeqCst);
            self.ptr.get(&ip).cloned().unwrap_or_default()
        }
        async fn forward(&self, name: &str) -> Vec<IpAddr> {
            self.fwd.get(name).cloned().unwrap_or_default()
        }
    }

    fn domains() -> Vec<String> {
        crate::config::schema::ResponseConfig::default().verified_crawler_domains
    }

    #[test]
    fn test_parse_getent_hosts() {
        let out = "66.249.66.1     crawl-66-249-66-1.googlebot.com\n";
        assert_eq!(
            parse_getent_hosts(out),
            vec!["crawl-66-249-66-1.googlebot.com"]
        );
        let out = "2001:db8::1  Host.Example.COM. alias.example.com\n";
        assert_eq!(
            parse_getent_hosts(out),
            vec!["host.example.com", "alias.example.com"]
        );
        assert!(parse_getent_hosts("").is_empty());
    }

    #[test]
    fn test_crawler_domain_matches() {
        let d = domains();
        assert!(crawler_domain_matches(
            "crawl-66-249-66-1.googlebot.com",
            &d
        ));
        assert!(crawler_domain_matches(
            "rate-limited-proxy-66-249-90-77.google.com",
            &d
        ));
        assert!(crawler_domain_matches(
            "msnbot-157-55-39-1.search.msn.com.",
            &d
        ));
        assert!(crawler_domain_matches("17-58-1-1.applebot.apple.com", &d));
        assert!(crawler_domain_matches("BAIDUSPIDER-1.crawl.baidu.com", &d));
        // Google Cloud customers must NOT pass (F2).
        assert!(!crawler_domain_matches(
            "1.2.3.4.bc.googleusercontent.com",
            &d
        ));
        // Suffix must be label-aligned.
        assert!(!crawler_domain_matches("evilgooglebot.com", &d));
        assert!(!crawler_domain_matches("googlebot.com.evil.net", &d));
        assert!(!crawler_domain_matches("", &d));
    }

    #[test]
    fn test_default_domains_exclude_googleusercontent() {
        assert!(!domains().iter().any(|d| d.contains("googleusercontent")));
    }

    #[tokio::test]
    async fn test_verify_crawler_requires_forward_confirmation() {
        let r = MockResolver::new(
            &[
                ("66.249.66.1", "crawl-66-249-66-1.googlebot.com"),
                // Attacker sets a fake PTR on their own IP.
                ("203.0.113.5", "crawl-fake.googlebot.com"),
            ],
            &[
                ("crawl-66-249-66-1.googlebot.com", "66.249.66.1"),
                // Forward of the fake name points elsewhere.
                ("crawl-fake.googlebot.com", "66.249.66.200"),
            ],
        );
        let d = domains();
        assert_eq!(
            verify_crawler("66.249.66.1".parse().unwrap(), &r, &d).await,
            Some("crawl-66-249-66-1.googlebot.com".into())
        );
        assert_eq!(
            verify_crawler("203.0.113.5".parse().unwrap(), &r, &d).await,
            None
        );
        assert_eq!(
            verify_crawler("198.51.100.1".parse().unwrap(), &r, &d).await,
            None
        );
    }

    #[tokio::test]
    async fn test_verify_crawler_rejects_googleusercontent_even_if_forward_matches() {
        let r = MockResolver::new(
            &[("34.70.1.2", "2.1.70.34.bc.googleusercontent.com")],
            &[("2.1.70.34.bc.googleusercontent.com", "34.70.1.2")],
        );
        assert_eq!(
            verify_crawler("34.70.1.2".parse().unwrap(), &r, &domains()).await,
            None
        );
    }

    #[tokio::test]
    async fn test_verifier_caches_results() {
        let r = Arc::new(MockResolver::new(
            &[("66.249.66.1", "crawl-66-249-66-1.googlebot.com")],
            &[("crawl-66-249-66-1.googlebot.com", "66.249.66.1")],
        ));
        let v = CrawlerVerifier::new(domains(), r.clone());
        let ip: IpAddr = "66.249.66.1".parse().unwrap();
        let other: IpAddr = "203.0.113.9".parse().unwrap();
        assert!(v.cached(&ip).is_none());
        assert!(v.verify(ip).await.is_some());
        assert!(v.verify(ip).await.is_some());
        assert!(v.verify(other).await.is_none());
        assert!(v.verify(other).await.is_none());
        assert_eq!(r.reverse_calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            v.cached_crawler(&ip).as_deref(),
            Some("crawl-66-249-66-1.googlebot.com")
        );
        assert_eq!(v.cached(&other), Some(None));
    }

    #[tokio::test]
    async fn test_verifier_with_no_domains_never_resolves() {
        let r = Arc::new(MockResolver::new(&[], &[]));
        let v = CrawlerVerifier::new(vec![], r.clone());
        assert!(v.verify("66.249.66.1".parse().unwrap()).await.is_none());
        assert_eq!(r.reverse_calls.load(Ordering::SeqCst), 0);
    }
}
