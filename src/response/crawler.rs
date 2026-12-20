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
//! Results (positive and negative) are cached in memory for 24 h;
//! timeouts and resolver failures are cached as negative for 1 h.
//!
//! Lookups are expensive and can stall, so verification only runs for
//! events that plausibly come from a crawler: web-module events whose
//! `user_agent` / `user_agents` detail contains a known crawler token
//! ([`event_looks_like_crawler`]). At most 4 verifications run at once;
//! when saturated, the lookup is skipped (the block proceeds).
//! The engine calls `ResponseEngine::prefetch_crawler_verification()`
//! before taking the state lock; the sync `block_ip()` consults the cache.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tracing::{debug, info};

use crate::core::threat::ThreatEvent;
use crate::util::ip::canonicalize;

/// How long a verification result is trusted.
pub const CACHE_TTL: Duration = Duration::from_secs(24 * 3600);
/// How long a timeout or resolver failure is remembered (as "not a crawler").
pub const FAILURE_TTL: Duration = Duration::from_secs(3600);
/// Maximum verifications in flight; more are skipped, not queued.
pub const MAX_CONCURRENT_VERIFICATIONS: usize = 4;

/// User-agent tokens of the crawlers whose operators publish rDNS
/// verification. Matched case-insensitively.
pub const CRAWLER_UA_TOKENS: &[&str] = &[
    "Googlebot",
    "bingbot",
    "Applebot",
    "YandexBot",
    "Baiduspider",
    "DuckDuckBot",
    "Slurp",
    "Google-InspectionTool",
    "Storebot-Google",
    "AdsBot-Google",
];

/// Whether an event plausibly comes from a search crawler: emitted by the
/// web module, or synthesized by the reputation engine from web signals
/// (it copies the trigger's `user_agent`), with a `user_agent` (single
/// request) or `user_agents` (aggregated, e.g. web_ddos) detail containing
/// a crawler token. Only such events are worth a DNS round-trip.
pub fn event_looks_like_crawler(event: &ThreatEvent) -> bool {
    if event.source_module != "web" && event.source_module != "reputation" {
        return false;
    }
    ["user_agent", "user_agents"].iter().any(|k| {
        event.details.get(*k).is_some_and(|ua| {
            let ua = ua.to_ascii_lowercase();
            CRAWLER_UA_TOKENS
                .iter()
                .any(|t| ua.contains(&t.to_ascii_lowercase()))
        })
    })
}
/// Upper bound on cached entries (oldest-first eviction of expired ones,
/// then a full clear as a last resort).
const MAX_CACHE_ENTRIES: usize = 50_000;
/// Wall-clock bound on one verification (PTR + forward).
const VERIFY_TIMEOUT: Duration = Duration::from_secs(4);

/// DNS operations needed for verification (mockable in tests).
#[async_trait]
pub trait CrawlerResolver: Send + Sync {
    /// PTR names for `ip` (`Ok(empty)` if none, `Err` if the lookup failed).
    async fn reverse(&self, ip: IpAddr) -> Result<Vec<String>, String>;
    /// Addresses for `name` (`Err` if the lookup failed).
    async fn forward(&self, name: &str) -> Result<Vec<IpAddr>, String>;
}

/// Production resolver: `getent hosts <ip>` for PTR (NSS-aware, no new
/// dependency, no unsafe), `tokio::net::lookup_host` for forward.
pub struct SystemResolver;

#[async_trait]
impl CrawlerResolver for SystemResolver {
    async fn reverse(&self, ip: IpAddr) -> Result<Vec<String>, String> {
        let out = tokio::process::Command::new("getent")
            .arg("hosts")
            .arg(ip.to_string())
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output()
            .await;
        match out {
            Ok(o) if o.status.success() => {
                Ok(parse_getent_hosts(&String::from_utf8_lossy(&o.stdout)))
            }
            // getent exit status 2: key not found (no PTR) — a real answer.
            Ok(o) if o.status.code() == Some(2) => Ok(Vec::new()),
            Ok(o) => Err(format!("getent hosts exited with {}", o.status)),
            Err(e) => {
                debug!(error = %e, "getent not available for PTR lookup");
                Err(e.to_string())
            }
        }
    }

    async fn forward(&self, name: &str) -> Result<Vec<IpAddr>, String> {
        tokio::net::lookup_host((name, 0u16))
            .await
            .map(|addrs| addrs.map(|a| a.ip()).collect())
            .map_err(|e| e.to_string())
    }
}

/// Resolver that never resolves anything (used in test builds so no test
/// performs real DNS).
pub struct NullResolver;

#[async_trait]
impl CrawlerResolver for NullResolver {
    async fn reverse(&self, _ip: IpAddr) -> Result<Vec<String>, String> {
        Ok(Vec::new())
    }
    async fn forward(&self, _name: &str) -> Result<Vec<IpAddr>, String> {
        Ok(Vec::new())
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
/// `.googlebot.com` does not match `x.googleusercontent.com`.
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

/// Result of one reverse+forward verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verification {
    /// Verified crawler; the confirmed host name.
    Crawler(String),
    /// Definitive answer: not a crawler.
    NotCrawler,
    /// A lookup failed; the answer is unknown.
    Failed,
}

/// Full reverse+forward verification.
pub async fn verify_crawler(
    ip: IpAddr,
    resolver: &dyn CrawlerResolver,
    domains: &[String],
) -> Verification {
    let ip = canonicalize(ip);
    let names = match resolver.reverse(ip).await {
        Ok(n) => n,
        Err(e) => {
            debug!(ip = %ip, error = %e, "PTR lookup failed");
            return Verification::Failed;
        }
    };
    let mut failed = false;
    for name in names {
        if !crawler_domain_matches(&name, domains) {
            continue;
        }
        match resolver.forward(&name).await {
            Ok(fwd) if fwd.iter().any(|a| canonicalize(*a) == ip) => {
                return Verification::Crawler(name);
            }
            Ok(_) => {}
            Err(e) => {
                debug!(name = %name, error = %e, "forward lookup failed");
                failed = true;
            }
        }
    }
    if failed {
        Verification::Failed
    } else {
        Verification::NotCrawler
    }
}

/// (stored at, ttl, verified host name or `None` = not a crawler).
type CacheEntry = (Instant, Duration, Option<String>);

/// Cached verifier shared by the response engine.
pub struct CrawlerVerifier {
    domains: Vec<String>,
    resolver: Arc<dyn CrawlerResolver>,
    cache: Mutex<HashMap<IpAddr, CacheEntry>>,
    inflight: tokio::sync::Semaphore,
    timeout: Duration,
}

impl CrawlerVerifier {
    pub fn new(domains: Vec<String>, resolver: Arc<dyn CrawlerResolver>) -> Self {
        Self {
            domains,
            resolver,
            cache: Mutex::new(HashMap::new()),
            inflight: tokio::sync::Semaphore::new(MAX_CONCURRENT_VERIFICATIONS),
            timeout: VERIFY_TIMEOUT,
        }
    }

    /// Cached result, if fresh: `Some(Some(name))` = verified crawler,
    /// `Some(None)` = checked and not a crawler, `None` = unknown.
    pub fn cached(&self, ip: &IpAddr) -> Option<Option<String>> {
        let ip = canonicalize(*ip);
        let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache
            .get(&ip)
            .filter(|(at, ttl, _)| at.elapsed() < *ttl)
            .map(|(_, _, v)| v.clone())
    }

    /// Verified crawler name from the cache only (sync; used by block_ip).
    pub fn cached_crawler(&self, ip: &IpAddr) -> Option<String> {
        self.cached(ip).flatten()
    }

    fn store(&self, ip: IpAddr, ttl: Duration, value: Option<String>) {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= MAX_CACHE_ENTRIES {
            cache.retain(|_, (at, ttl, _)| at.elapsed() < *ttl);
            if cache.len() >= MAX_CACHE_ENTRIES {
                cache.clear();
            }
        }
        cache.insert(ip, (Instant::now(), ttl, value));
    }

    /// Verify (or return the cached result). Bounded by a timeout. A
    /// timeout or resolver failure is cached as "not a crawler" for
    /// [`FAILURE_TTL`]. If [`MAX_CONCURRENT_VERIFICATIONS`] lookups are
    /// already running, returns `None` immediately without caching.
    pub async fn verify(&self, ip: IpAddr) -> Option<String> {
        if self.domains.is_empty() {
            return None;
        }
        let ip = canonicalize(ip);
        if let Some(hit) = self.cached(&ip) {
            return hit;
        }
        let Ok(_permit) = self.inflight.try_acquire() else {
            debug!(ip = %ip, "crawler verification saturated; skipping lookup");
            return None;
        };
        let outcome = tokio::time::timeout(
            self.timeout,
            verify_crawler(ip, &*self.resolver, &self.domains),
        )
        .await
        .unwrap_or_else(|_| {
            debug!(ip = %ip, "crawler verification timed out");
            Verification::Failed
        });
        match outcome {
            Verification::Crawler(name) => {
                info!(ip = %ip, host = %name, "Verified search-engine crawler (rDNS + forward DNS)");
                self.store(ip, CACHE_TTL, Some(name.clone()));
                Some(name)
            }
            Verification::NotCrawler => {
                self.store(ip, CACHE_TTL, None);
                None
            }
            Verification::Failed => {
                self.store(ip, FAILURE_TTL, None);
                None
            }
        }
    }

    #[cfg(test)]
    fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    #[cfg(test)]
    fn cached_ttl(&self, ip: &IpAddr) -> Option<Duration> {
        self.cache.lock().unwrap().get(ip).map(|(_, ttl, _)| *ttl)
    }

    #[cfg(test)]
    pub fn insert_for_test(&self, ip: IpAddr, value: Option<String>) {
        self.cache
            .lock()
            .unwrap()
            .insert(canonicalize(ip), (Instant::now(), CACHE_TTL, value));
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
        async fn reverse(&self, ip: IpAddr) -> Result<Vec<String>, String> {
            self.reverse_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.ptr.get(&ip).cloned().unwrap_or_default())
        }
        async fn forward(&self, name: &str) -> Result<Vec<IpAddr>, String> {
            Ok(self.fwd.get(name).cloned().unwrap_or_default())
        }
    }

    /// Resolver whose PTR lookups fail or hang.
    struct BrokenResolver {
        hang: bool,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl CrawlerResolver for BrokenResolver {
        async fn reverse(&self, _ip: IpAddr) -> Result<Vec<String>, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.hang {
                tokio::time::sleep(Duration::from_secs(3600)).await;
            }
            Err("SERVFAIL".into())
        }
        async fn forward(&self, _name: &str) -> Result<Vec<IpAddr>, String> {
            Err("SERVFAIL".into())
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
            "crawl-66-249-66-1.geo.googlebot.com",
            &d
        ));
        // `.google.com` is no longer a default: too broad (any Google host).
        assert!(!crawler_domain_matches(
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
    fn test_event_looks_like_crawler() {
        use crate::core::threat::{ThreatEvent, ThreatType};
        let ev = |module: &str, key: &str, ua: &str| {
            ThreatEvent::new(ThreatType::ScannerProbe, module, "x").with_detail(key, ua)
        };
        let gb = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
        assert!(event_looks_like_crawler(&ev("web", "user_agent", gb)));
        // Reputation blocks built from web signals must be verified too,
        // or a real Googlebot accumulating 404s would be blocked.
        assert!(event_looks_like_crawler(&ev(
            "reputation",
            "user_agent",
            gb
        )));
        assert!(!event_looks_like_crawler(&ev("auth", "user_agent", gb)));
        assert!(event_looks_like_crawler(&ev(
            "web",
            "user_agents",
            "curl/8.0, Mozilla/5.0 (compatible; bingbot/2.0)"
        )));
        assert!(event_looks_like_crawler(&ev(
            "web",
            "user_agent",
            "yandexbot/3.0"
        )));
        assert!(event_looks_like_crawler(&ev(
            "web",
            "user_agent",
            "Mozilla/5.0 (compatible; Google-InspectionTool/1.0)"
        )));
        // Not a crawler UA, or not a web event, or no UA at all.
        assert!(!event_looks_like_crawler(&ev(
            "web",
            "user_agent",
            "python-requests/2.31"
        )));
        assert!(!event_looks_like_crawler(&ev("auth", "user_agent", gb)));
        assert!(!event_looks_like_crawler(&ThreatEvent::new(
            ThreatType::PortScan,
            "web",
            "x"
        )));
    }

    #[tokio::test]
    async fn test_failure_is_cached_negative_for_one_hour() {
        let r = Arc::new(BrokenResolver {
            hang: false,
            calls: AtomicUsize::new(0),
        });
        let v = CrawlerVerifier::new(domains(), r.clone());
        let ip: IpAddr = "66.249.66.9".parse().unwrap();
        assert!(v.verify(ip).await.is_none());
        assert!(v.verify(ip).await.is_none());
        assert_eq!(r.calls.load(Ordering::SeqCst), 1);
        assert_eq!(v.cached(&ip), Some(None));
        assert_eq!(v.cached_ttl(&ip), Some(FAILURE_TTL));
    }

    #[tokio::test]
    async fn test_timeout_is_cached_negative_for_one_hour() {
        let r = Arc::new(BrokenResolver {
            hang: true,
            calls: AtomicUsize::new(0),
        });
        let v = CrawlerVerifier::new(domains(), r.clone()).with_timeout(Duration::from_millis(20));
        let ip: IpAddr = "66.249.66.10".parse().unwrap();
        assert!(v.verify(ip).await.is_none());
        assert_eq!(v.cached_ttl(&ip), Some(FAILURE_TTL));
        assert!(v.verify(ip).await.is_none());
        assert_eq!(r.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_concurrency_is_capped_and_excess_skipped() {
        let r = Arc::new(BrokenResolver {
            hang: true,
            calls: AtomicUsize::new(0),
        });
        let v = Arc::new(
            CrawlerVerifier::new(domains(), r.clone()).with_timeout(Duration::from_millis(300)),
        );
        let mut handles = Vec::new();
        for i in 0..MAX_CONCURRENT_VERIFICATIONS {
            let v = v.clone();
            handles.push(tokio::spawn(async move {
                v.verify(format!("66.249.66.{}", 100 + i).parse().unwrap())
                    .await
            }));
        }
        // Let the 4 verifications start and park on the hanging resolver.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(r.calls.load(Ordering::SeqCst), MAX_CONCURRENT_VERIFICATIONS);
        // Saturated: the 5th returns immediately, no lookup, nothing cached.
        let extra: IpAddr = "66.249.66.200".parse().unwrap();
        assert!(v.verify(extra).await.is_none());
        assert_eq!(r.calls.load(Ordering::SeqCst), MAX_CONCURRENT_VERIFICATIONS);
        assert!(v.cached(&extra).is_none());
        for h in handles {
            assert!(h.await.unwrap().is_none());
        }
    }

    #[test]
    fn test_default_domains_exclude_googleusercontent() {
        assert!(!domains().iter().any(|d| d == ".google.com"));
        assert!(domains().iter().any(|d| d == ".googlebot.com"));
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
            Verification::Crawler("crawl-66-249-66-1.googlebot.com".into())
        );
        assert_eq!(
            verify_crawler("203.0.113.5".parse().unwrap(), &r, &d).await,
            Verification::NotCrawler
        );
        assert_eq!(
            verify_crawler("198.51.100.1".parse().unwrap(), &r, &d).await,
            Verification::NotCrawler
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
            Verification::NotCrawler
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
