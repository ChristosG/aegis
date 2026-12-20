use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::Result;
use async_trait::async_trait;
use regex::Regex;

use crate::config::schema::WebConfig;
use crate::core::threat::{ThreatEvent, ThreatType};
use crate::modules::ScanModule;
use crate::util::log_cursor::LogCursors;

/// Web application security module: parses web server access logs to detect
/// DDoS attacks, SQL injection attempts, path traversal attacks, sensitive
/// file grabs, known vulnerability scanners, and (v4 WP-C) low-confidence
/// behaviour signals (`http_444`, `http_404_burst`, `http_404_flood`) that
/// the reputation engine accumulates per IP.
///
/// ## Log formats
///
/// Auto-detected per line:
/// * nginx/apache `combined`;
/// * `combined` with a leading `$host` (recommended `log_format aegis`, see
///   aegis.toml), optionally `host:port`;
/// * `combined` with a trailing `$host` field.
///
/// When a host is present it is added to every event as the `vhost` detail.
pub struct WebModule {
    config: WebConfig,
    data_dir: PathBuf,
    /// Per-IP state that must survive across scans (404 / 444 windows).
    analyzer: Mutex<WebAnalyzer>,
}

impl WebModule {
    pub fn new(config: WebConfig, data_dir: PathBuf) -> Self {
        let analyzer = Mutex::new(WebAnalyzer::new(config.clone()));
        Self {
            config,
            data_dir,
            analyzer,
        }
    }
}

/// Parsed representation of a single access log entry.
#[derive(Debug, Clone)]
struct AccessLogEntry {
    ip: String,
    /// `$time_local` as epoch seconds (None if unparseable).
    ts: Option<i64>,
    request: String,
    status: u16,
    bytes: u64,
    referer: String,
    user_agent: String,
    /// `$host`, when the log format carries it.
    vhost: Option<String>,
}

/// Common WebSocket path prefixes used as fallback auto-detection when no
/// explicit `ddos_high_traffic_paths` are configured. Traffic on these paths
/// is counted against the higher DDoS threshold to avoid false positives on
/// legitimate real-time connections (chat, live updates, etc.).
const WEBSOCKET_PATH_PREFIXES: &[&str] = &[
    "/ws/",
    "/ws",
    "/wss/",
    "/wss",
    "/socket.io/",
    "/socket.io",
    "/sockjs/",
    "/sockjs",
    "/cable",
    "/hub",
];

/// Static asset path prefixes — excluded from DDoS counting entirely.
/// Modern SPAs (Next.js, Vite, Webpack, Nuxt) emit dozens of these per page
/// load. Counting them as DDoS traffic causes false positives on legitimate
/// browser users.
const STATIC_ASSET_PATH_PREFIXES: &[&str] = &[
    "/_next/static/",
    "/_next/image",
    "/_next/data/",
    "/_nuxt/",
    "/static/",
    "/assets/",
    "/public/",
    "/build/",
    "/dist/",
];

/// Static asset file extensions — excluded from DDoS counting entirely.
/// Matched against the path portion of the request URL after stripping any
/// query string. nginx serves these cheaply; an attacker fetching only static
/// files cannot meaningfully harm the origin.
const STATIC_ASSET_EXTENSIONS: &[&str] = &[
    ".ico", ".css", ".js", ".mjs", ".map", ".json", ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".avif", ".bmp", ".mp4", ".webm", ".mp3",
    ".wav", ".ogg",
];

/// Server-Sent Events / streaming path prefixes — auto-classified as
/// high-traffic (counted against `ddos_high_traffic_threshold`, not excluded,
/// so a real flood of stream opens against e.g. a local vLLM server still
/// trips the alarm).
const SSE_PATH_PREFIXES: &[&str] = &[
    "/sse",
    "/events",
    "/stream",
    "/v1/chat/completions",
    "/v1/completions",
    "/api/chat",
    "/api/stream",
    "/api/sse",
];

/// v4 WP-C: extensions that never count as a scanner probe or toward the
/// 404 signal (browsers fetch missing source maps, icons and images all the
/// time; calibrated on production traffic).
const PROBE_EXEMPT_EXTENSIONS: &[&str] = &[
    ".js", ".css", ".map", ".png", ".jpg", ".jpeg", ".svg", ".ico", ".woff", ".woff2", ".webp",
    ".gif",
];

/// v4 WP-C: a probe path only counts when the server refused it.
const PROBE_STATUSES: &[u16] = &[400, 403, 404, 405, 410, 444];

/// v4 WP-C: paths that are never probes (RFC 8615 `.well-known` incl. ACME
/// challenges and security.txt, crawler files).
const BENIGN_PATHS: &[&str] = &[
    "/robots.txt",
    "/sitemap.xml",
    "/favicon.ico",
    "/ads.txt",
    "/app-ads.txt",
    "/humans.txt",
    "/apple-app-site-association",
];

/// v4 WP-C behaviour-signal window (seconds).
const SIGNAL_WINDOW_SECS: i64 = 300;
/// Max `http_444` hits counted per IP per window.
const HTTP_444_CAP_PER_WINDOW: usize = 10;
/// 404 burst / flood: count of 404s in the window...
const HTTP_404_BURST: usize = 10;
const HTTP_404_FLOOD: usize = 25;
/// ...and minimum share of 404s among the IP's requests in the window.
const HTTP_404_MIN_RATIO: f64 = 0.70;
/// Memory bounds for the per-IP windows.
const MAX_WINDOW_REQS_PER_IP: usize = 5_000;
const MAX_WINDOW_IPS: usize = 200_000;

/// Pick the per-endpoint rule that applies to `path`, if any.
///
/// Returns the index of the winning rule in `rules`, or `None` if no rule matches.
///
/// **Match semantics (longest-match wins, exact beats prefix on ties):**
/// 1. Iterate every rule and find the ones that match `path`:
///    - `match_type == "exact"`  → rule.path must equal `path`
///    - `match_type == "prefix"` → `path` must start with `rule.path`
///    - any other `match_type` → ignored (validation rejects it at startup)
/// 2. Among matchers, pick the one with the **longest `rule.path`**.
/// 3. If two rules tie on length, the one with `match_type == "exact"` wins.
/// 4. If still tied, the earlier index in `rules` wins (stable, deterministic).
///
/// ┌──────────────────────────────────────────────────────────────────────┐
/// │  ⚠  CHRIS — security-critical core. The unit tests in `mod tests`    │
/// │  below (search for `test_pick_endpoint_rule_*`) are the spec — you   │
/// │  own them. Add cases that lock in the invariants above, especially   │
/// │  the tie-breakers. The current implementation is my first cut; if    │
/// │  your tests catch a bug, fix the function, not the test.             │
/// └──────────────────────────────────────────────────────────────────────┘
pub fn pick_endpoint_rule(
    path: &str,
    rules: &[crate::config::schema::EndpointThreshold],
) -> Option<usize> {
    let mut best: Option<(usize, usize, bool)> = None; // (idx, path_len, is_exact)
    for (i, r) in rules.iter().enumerate() {
        let matched = match r.match_type.as_str() {
            "exact" => r.path == path,
            "prefix" => path.starts_with(r.path.as_str()),
            _ => false,
        };
        if !matched {
            continue;
        }
        let is_exact = r.match_type == "exact";
        let len = r.path.len();
        let take = match best {
            None => true,
            Some((_, blen, bexact)) => {
                if len > blen {
                    true
                } else if len == blen {
                    // Exact beats prefix on equal length.
                    is_exact && !bexact
                } else {
                    false
                }
            }
        };
        if take {
            best = Some((i, len, is_exact));
        }
    }
    best.map(|(i, _, _)| i)
}

/// Returns true if `path` (query-string stripped) is a static asset that
/// should be excluded from DDoS counting.
fn is_static_asset_path(path: &str, extra_prefixes: &[String]) -> bool {
    if STATIC_ASSET_PATH_PREFIXES
        .iter()
        .any(|p| path.starts_with(p))
    {
        return true;
    }
    if extra_prefixes.iter().any(|p| path.starts_with(p.as_str())) {
        return true;
    }
    // Extension match — lowercase the tail for case-insensitive comparison.
    if let Some(dot_idx) = path.rfind('.') {
        let ext = &path[dot_idx..];
        // Fast ASCII lowercase comparison.
        for known in STATIC_ASSET_EXTENSIONS {
            if ext.eq_ignore_ascii_case(known) {
                return true;
            }
        }
    }
    false
}

/// Common scanner paths that indicate automated probing. Matched as
/// prefixes of the normalized path, and only when the response status is in
/// [`PROBE_STATUSES`] (a real app may live under e.g. `/console`).
/// `/.env` and `/.git/config` moved to the sensitive-file list;
/// `/.well-known` is benign (ACME, security.txt).
const SCANNER_PATHS: &[&str] = &[
    "/wp-admin",
    "/wp-login.php",
    "/phpinfo.php",
    "/phpmyadmin",
    "/admin",
    "/.git",
    "/actuator",
    "/console",
    "/manager/html",
    "/solr",
    "/debug",
    "/server-status",
    "/server-info",
    // v4 WP-C (seen in production): VCS metadata and classic exploit targets.
    "/.svn",
    "/.hg",
    "/.bzr",
    "/wordpress",
    "/xmlrpc.php",
    "/cgi-bin",
    "/vendor/phpunit",
    "/boaform",
];

// ─── URL normalization (pure) ─────────────────────────────────────────────

/// Decode `%XX` escapes once. Invalid escapes are kept verbatim; invalid
/// UTF-8 is replaced (lossy), which is fine for matching.
fn percent_decode_once(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = |b: u8| (b as char).to_digit(16);
            if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Iterative percent-decoding, at most 3 rounds (catches `%252e` double and
/// triple encoding), stopping early once stable.
fn percent_decode_iter(input: &str) -> String {
    let mut cur = input.to_string();
    for _ in 0..3 {
        let next = percent_decode_once(&cur);
        if next == cur {
            break;
        }
        cur = next;
    }
    cur
}

/// Collapse runs of `/` into one.
fn collapse_slashes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_slash = false;
    for c in s.chars() {
        if c == '/' {
            if !prev_slash {
                out.push(c);
            }
            prev_slash = true;
        } else {
            out.push(c);
            prev_slash = false;
        }
    }
    out
}

/// v4 WP-C: canonical form of a request target for matching.
///
/// * split path and query at the first raw `?`;
/// * query: `+` → space (before decoding, so `%2b` stays a literal `+`);
/// * iterative percent-decoding, max 3 rounds;
/// * `\` → `/`;
/// * path: collapse `//` (the query keeps `http://` intact);
/// * lowercase.
///
/// Returns `path` or `path?query`. Pure; never panics.
pub fn normalize_url(raw: &str) -> String {
    let (path, query) = match raw.find('?') {
        Some(i) => (&raw[..i], Some(&raw[i + 1..])),
        None => (raw, None),
    };
    let path = percent_decode_iter(path).replace('\\', "/");
    let mut out = collapse_slashes(&path).to_lowercase();
    if let Some(q) = query {
        let q = percent_decode_iter(&q.replace('+', " ")).replace('\\', "/");
        out.push('?');
        out.push_str(&q.to_lowercase());
    }
    out
}

/// Path part (before the first `?`) of a normalized URL.
fn norm_path(norm: &str) -> &str {
    norm.split('?').next().unwrap_or(norm)
}

/// Benign well-known paths are never probes.
fn is_benign_path(path: &str) -> bool {
    path == "/.well-known" || path.starts_with("/.well-known/") || BENIGN_PATHS.contains(&path)
}

/// Static-asset extension (calibrated list) on a normalized path.
fn has_probe_exempt_ext(path: &str) -> bool {
    let last = path.rsplit('/').next().unwrap_or(path);
    match last.rfind('.') {
        Some(i) => PROBE_EXEMPT_EXTENSIONS.contains(&&last[i..]),
        None => false,
    }
}

/// Scanner-probe path matched by a normalized path, if any.
fn probe_path_match(path: &str) -> Option<&'static str> {
    SCANNER_PATHS.iter().copied().find(|p| path.starts_with(p))
}

/// v4 WP-C: does `ua` identify a scanner from `agents`?
///
/// Plain substring match (case-insensitive), except `httpx`: it only matches
/// as the projectdiscovery product token (`httpx/...` at the start, or a UA
/// mentioning `projectdiscovery`), so the Python `python-httpx/0.27` client
/// library is not a scanner.
pub fn scanner_ua_match<'a>(ua: &str, agents: &'a [String]) -> Option<&'a str> {
    let ua = ua.to_lowercase();
    agents.iter().map(String::as_str).find(|agent| {
        let a = agent.to_lowercase();
        if a.is_empty() {
            return false;
        }
        if a == "httpx" {
            return ua == "httpx"
                || ua.starts_with("httpx/")
                || ua.starts_with("httpx ")
                || ua.contains("projectdiscovery");
        }
        ua.contains(&a)
    })
}

/// Compiled set of regexes and patterns for web log analysis.
/// Access log line layout: optional leading `$host` (or `host:port`),
/// combined fields, then anything trailing (checked for a `$host` in
/// `parse_line`).
const ACCESS_LOG_PATTERN: &str =
    r#"^(?:(\S+) )?(\S+) \S+ \S+ \[([^\]]+)\] "([^"]*)" (\d{3}) (\d+|-) "([^"]*)" "([^"]*)"(.*)$"#;

/// True when the web module can parse `line` (same test as its own line
/// parser). Used by `nginx_audit` to check a site's custom `log_format`.
pub fn is_parseable_access_line(line: &str) -> bool {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(ACCESS_LOG_PATTERN).expect("access log regex"));
    re.captures(line.trim_end())
        .is_some_and(|c| c[5].parse::<u16>().is_ok())
}

struct WebPatterns {
    access_log: Regex,
    sqli_patterns: Vec<Regex>,
    /// Generic SQL tokens that only count together with `sqli_context`.
    sqli_generic: Regex,
    sqli_context: Regex,
    traversal_patterns: Vec<Regex>,
    /// (label, regex, counts even when the server answered 200/304)
    sensitive_patterns: Vec<(&'static str, Regex, bool)>,
}

impl WebPatterns {
    fn compile() -> Self {
        let access_log = Regex::new(ACCESS_LOG_PATTERN).expect("access log regex");

        // Matched against the normalized (decoded, lowercased) URL.
        let sqli_patterns = [
            // UNION [ALL|DISTINCT] SELECT, incl. UNION/**/SELECT
            r"\bunion(?:\s|/\*.*?\*/|\()+(?:(?:all|distinct)(?:\s|/\*.*?\*/)+)?\(?select\b",
            // ' or '1'='1 / ' and 1=1 / " or "a"="a
            r#"['"]\s*(?:or|and|\|\||&&)\s+['"]?\w+['"]?\s*(?:=|<|>|like\b)"#,
            // and 1=1 / AND 1234=1234 / or 1=1
            r"\b(?:and|or)\s+\(?\d+\s*=\s*\d+",
            // stacked queries
            r"[';]\s*;?\s*(?:drop|delete|insert|update|shutdown|exec|declare)\s+",
            r"';\s*select\b",
            // time-based
            r"\b(?:sleep|pg_sleep|benchmark)\s*\(\s*\d",
            r"\bwaitfor\s+delay\s+'",
            // schema / error-based / file
            r"information_schema",
            r"\b(?:extractvalue|updatexml)\s*\(",
            r"\bload_file\s*\(",
            r"\binto\s+(?:out|dump)file\b",
            r"@@version",
            r"\bxp_cmdshell\b",
            r"\bconvert\s*\(\s*int\s*,",
            r"\(\s*select\b",
            r"\border\s+by\s+\d+\s*(?:--|#)",
            // trailing comment after a quote / paren / digit: 1'-- -, 1)--
            r#"(?:['")]|\d)\s*--[\s-]*$"#,
        ]
        .iter()
        .map(|p| Regex::new(p).expect("sqli regex"))
        .collect();

        let sqli_generic = Regex::new(r"table_name|column_name|/\*").expect("sqli generic tokens");
        let sqli_context =
            Regex::new(r"\bunion\b|\bselect\b|information_schema").expect("sqli context");

        let traversal_patterns = [
            r"\.\./",
            r"\.\.;/",
            r"/etc/passwd",
            r"/etc/shadow",
            r"/proc/self/",
            r"/proc/version",
            r"\x00",
            r"\bwin\.ini\b",
            r"\bboot\.ini\b",
        ]
        .iter()
        .map(|p| Regex::new(p).expect("traversal regex"))
        .collect();

        let sensitive_patterns = vec![
            ("dotenv", r"/\.env(?:[^a-z0-9]|$)", false),
            ("git_config", r"/\.git/(?:config|head)\b", false),
            ("aws_credentials", r"\.aws/credentials", false),
            ("vite_fs", r"/@fs/", false),
            (
                "config_backup",
                r"(?:wp-config|configuration|config|settings|database|db|localsettings)\.php[._~-]|wp-config\.(?:bak|old|orig|save|swp|txt)\b",
                false,
            ),
            ("ssh_dir", r"/\.ssh/", false),
            ("ssh_private_key", r"\bid_(?:rsa|dsa|ecdsa|ed25519)\b", false),
            ("etc_passwd", r"/etc/passwd", false),
            ("proc_environ", r"/proc/self/environ", false),
            // SSRF to cloud metadata: counts whatever the status (a 200 on
            // e.g. `/icon.svg?x=http://169.254.169.254/` is no excuse).
            (
                "cloud_metadata",
                // URL-shaped only: a path segment or a parameter value
                // (`=http://169.254.169.254/...`, `/169.254.169.254/...`),
                // not any substring (e.g. inside free text).
                r"(?:^|[=/])(?:[a-z][a-z0-9+.-]*:/{1,2})?(?:169\.254\.169\.254|metadata\.google\.internal)(?:[:/?#&]|$)",
                true,
            ),
        ]
        .into_iter()
        .map(|(l, p, always)| (l, Regex::new(p).expect("sensitive regex"), always))
        .collect();

        Self {
            access_log,
            sqli_patterns,
            sqli_generic,
            sqli_context,
            traversal_patterns,
            sensitive_patterns,
        }
    }

    /// Parse one access log line (combined, leading `$host`, or trailing
    /// `$host`; auto-detected).
    fn parse_line(&self, line: &str) -> Option<AccessLogEntry> {
        let caps = self.access_log.captures(line.trim_end())?;
        let status: u16 = caps[5].parse().ok()?;
        let bytes: u64 = caps[6].parse().unwrap_or(0);
        let leading = caps.get(1).map(|m| m.as_str());
        let trailing = caps.get(9).map(|m| m.as_str().trim()).unwrap_or("");
        let vhost = match leading {
            Some(h) => clean_host(h),
            None => parse_trailing_host(trailing),
        };
        Some(AccessLogEntry {
            ip: caps[2].to_string(),
            ts: parse_nginx_timestamp(&caps[3]),
            request: caps[4].to_string(),
            status,
            bytes,
            referer: caps[7].to_string(),
            user_agent: caps[8].to_string(),
            vhost,
        })
    }

    /// SQL injection on a normalized URL.
    fn is_sqli(&self, norm: &str) -> bool {
        self.sqli_patterns.iter().any(|re| re.is_match(norm))
            || (self.sqli_generic.is_match(norm) && self.sqli_context.is_match(norm))
    }

    /// Path traversal on a normalized URL.
    fn is_path_traversal(&self, norm: &str) -> bool {
        self.traversal_patterns.iter().any(|re| re.is_match(norm))
    }

    /// Sensitive-file / metadata probe on a normalized URL:
    /// `(label, counts_regardless_of_status)`.
    fn sensitive_match(&self, norm: &str) -> Option<(&'static str, bool)> {
        self.sensitive_patterns
            .iter()
            .find(|(_, re, _)| re.is_match(norm))
            .map(|(l, _, always)| (*l, *always))
    }
}

/// Normalize a leading `$host` (strip `:port`, lowercase; `-`/empty = none).
fn clean_host(h: &str) -> Option<String> {
    let h = h.trim_matches('"').to_lowercase();
    if h.is_empty() || h == "-" {
        return None;
    }
    // Keep bracketed IPv6 literals intact; strip a trailing :port otherwise.
    let h = if h.starts_with('[') {
        h.split(']')
            .next()
            .map(|s| format!("{}]", s))
            .unwrap_or(h.clone())
    } else if h.matches(':').count() == 1 {
        h.split(':').next().unwrap_or(&h).to_string()
    } else {
        h.clone()
    };
    Some(h)
}

/// A trailing single field is a `$host` only if it looks like one (a name
/// with a letter, `_`, or an IP literal), so e.g. `$request_time` is not.
fn parse_trailing_host(trailing: &str) -> Option<String> {
    if trailing.is_empty() || trailing.split_whitespace().count() != 1 {
        return None;
    }
    let t = trailing.trim_matches('"');
    let valid_chars = t
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']'));
    if !valid_chars {
        return None;
    }
    let looks_named = t.chars().any(|c| c.is_ascii_alphabetic() || c == '_');
    let is_ip = t
        .trim_matches(|c| c == '[' || c == ']')
        .parse::<IpAddr>()
        .is_ok();
    if looks_named || is_ip {
        clean_host(t)
    } else {
        None
    }
}

/// Extract the request path from a full request line like "GET /path HTTP/1.1".
fn extract_request_path(request: &str) -> &str {
    // The request is typically "METHOD /path HTTP/version"
    // Extract the path portion (the second token)
    let parts: Vec<&str> = request.splitn(3, ' ').collect();
    if parts.len() >= 2 {
        parts[1]
    } else {
        request
    }
}

/// Extract the request method (first token) from a request line like "GET /path HTTP/1.1".
fn extract_request_method(request: &str) -> &str {
    request.split_whitespace().next().unwrap_or("-")
}

/// Format a byte count as a human-readable string (e.g., "1.5 KB", "2.3 MB").
/// Values <= 1024 are returned as plain integers (e.g., "512").
fn format_bytes(b: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;

    let bf = b as f64;
    if bf >= GB {
        format!("{:.1} GB", bf / GB)
    } else if bf >= MB {
        format!("{:.1} MB", bf / MB)
    } else if bf > KB {
        format!("{:.1} KB", bf / KB)
    } else {
        b.to_string()
    }
}

/// Parse a nginx timestamp like "10/Oct/2023:13:55:36 +0000" and return epoch seconds.
/// Returns None if parsing fails.
fn parse_nginx_timestamp(ts: &str) -> Option<i64> {
    if let Ok(dt) = chrono::DateTime::parse_from_str(ts, "%d/%b/%Y:%H:%M:%S %z") {
        return Some(dt.timestamp());
    }
    // Format: dd/Mon/YYYY:HH:MM:SS (no zone: assume UTC)
    chrono::NaiveDateTime::parse_from_str(
        ts.split_once(' ').map(|(dt, _)| dt).unwrap_or(ts),
        "%d/%b/%Y:%H:%M:%S",
    )
    .ok()
    .map(|ndt| ndt.and_utc().timestamp())
}

/// Common details for a per-request event.
fn request_event(
    tt: ThreatType,
    description: String,
    entry: &AccessLogEntry,
    request_path: &str,
) -> ThreatEvent {
    let mut event = ThreatEvent::new(tt, "web", description)
        .with_detail("request", entry.request.clone())
        .with_detail("user_agent", entry.user_agent.clone())
        .with_detail("status", entry.status.to_string())
        .with_detail(
            "request_method",
            extract_request_method(&entry.request).to_string(),
        )
        .with_detail("request_path", request_path.to_string())
        .with_detail("referer", entry.referer.clone())
        .with_detail("response_bytes", format_bytes(entry.bytes));
    if let Some(v) = &entry.vhost {
        event = event.with_detail("vhost", v.clone());
    }
    if let Ok(ip) = entry.ip.parse::<IpAddr>() {
        event = event.with_source_ip(ip);
    }
    event
}

// ─── Per-IP behaviour windows (persist across scans) ──────────────────────

#[derive(Debug, Default)]
struct IpWindow {
    /// Non-444 requests in the window: (ts, counts as a 404).
    reqs: VecDeque<(i64, bool)>,
    n404: usize,
    /// 444 hits already counted in the window (capped).
    counted_444: VecDeque<i64>,
    /// Highest 404 level emitted in the current episode (1 burst, 2 flood).
    level_404: u8,
    last_404_emit: Option<i64>,
    last_ts: i64,
}

impl IpWindow {
    fn prune(&mut self, now: i64) {
        let cutoff = now - SIGNAL_WINDOW_SECS;
        while self.reqs.front().is_some_and(|(t, _)| *t <= cutoff) {
            if let Some((_, is404)) = self.reqs.pop_front() {
                if is404 {
                    self.n404 -= 1;
                }
            }
        }
        while self.counted_444.front().is_some_and(|t| *t <= cutoff) {
            self.counted_444.pop_front();
        }
    }

    /// Record a non-444 request; returns the 404 level to emit, if any.
    fn push_req(&mut self, ts: i64, is404: bool) -> Option<u8> {
        self.prune(ts);
        self.reqs.push_back((ts, is404));
        if is404 {
            self.n404 += 1;
        }
        if self.reqs.len() > MAX_WINDOW_REQS_PER_IP {
            if let Some((_, old404)) = self.reqs.pop_front() {
                if old404 {
                    self.n404 -= 1;
                }
            }
        }
        let total = self.reqs.len();
        let ratio = self.n404 as f64 / total.max(1) as f64;
        let level = if ratio < HTTP_404_MIN_RATIO {
            0
        } else if self.n404 >= HTTP_404_FLOOD {
            2
        } else if self.n404 >= HTTP_404_BURST {
            1
        } else {
            0
        };
        if self
            .last_404_emit
            .is_some_and(|t| ts - t >= SIGNAL_WINDOW_SECS)
        {
            self.level_404 = 0;
        }
        if level > self.level_404 {
            self.level_404 = level;
            self.last_404_emit = Some(ts);
            return Some(level);
        }
        None
    }

    /// Record a 444; returns true if it is counted (under the cap).
    fn push_444(&mut self, ts: i64) -> bool {
        self.prune(ts);
        if self.counted_444.len() < HTTP_444_CAP_PER_WINDOW {
            self.counted_444.push_back(ts);
            true
        } else {
            false
        }
    }
}

/// Per-IP aggregation inside one batch (one event per type per IP).
#[derive(Default)]
struct IpBatch {
    probe_count: u32,
    probe: Option<(usize, String)>,
    ua_scanner: bool,
    sensitive_count: u32,
    sensitive: Option<(usize, &'static str)>,
    sqli: Option<usize>,
    traversal: Option<usize>,
    new_444: u32,
    last_444: Option<usize>,
}

/// Stateful analyzer: per-entry detections, DDoS, and the per-IP 404/444
/// windows. I/O-free (the module reads the logs), so the replay harness can
/// drive it with recorded traffic.
struct WebAnalyzer {
    config: WebConfig,
    patterns: WebPatterns,
    windows: HashMap<String, IpWindow>,
}

impl WebAnalyzer {
    fn new(config: WebConfig) -> Self {
        Self {
            config,
            patterns: WebPatterns::compile(),
            windows: HashMap::new(),
        }
    }

    fn analyze(&mut self, entries: &[AccessLogEntry]) -> Vec<ThreatEvent> {
        let mut threats = Vec::new();
        let mut order: Vec<String> = Vec::new();
        let mut batch: HashMap<String, IpBatch> = HashMap::new();
        let fallback_ts = chrono::Utc::now().timestamp();
        let mut max_ts = i64::MIN;

        for (idx, entry) in entries.iter().enumerate() {
            let raw_path = extract_request_path(&entry.request);
            let norm = normalize_url(raw_path);
            let path = norm_path(&norm);
            let benign = is_benign_path(path);
            let exempt_ext = has_probe_exempt_ext(path);
            let ts = entry.ts.unwrap_or(fallback_ts);
            max_ts = max_ts.max(ts);

            if !batch.contains_key(&entry.ip) {
                order.push(entry.ip.clone());
            }
            let b = batch.entry(entry.ip.clone()).or_default();

            // --- Scanner: self-identifying UA, or a refused probe path ---
            if self.config.detect_scanners {
                if let Some(agent) =
                    scanner_ua_match(&entry.user_agent, &self.config.scanner_agents)
                {
                    b.probe_count += 1;
                    if !b.ua_scanner {
                        b.ua_scanner = true;
                        b.probe = Some((idx, format!("scanner user-agent: {}", agent)));
                    }
                } else if !benign && !exempt_ext && PROBE_STATUSES.contains(&entry.status) {
                    if let Some(p) = probe_path_match(path) {
                        b.probe_count += 1;
                        if b.probe.is_none() {
                            b.probe = Some((idx, format!("scanner probe path: {}", p)));
                        }
                    }
                }
            }

            // --- Sensitive file / metadata SSRF ---
            if self.config.detect_sensitive_files {
                if let Some((label, always)) = self.patterns.sensitive_match(&norm) {
                    if always || !matches!(entry.status, 200 | 304) {
                        b.sensitive_count += 1;
                        if b.sensitive.is_none() {
                            b.sensitive = Some((idx, label));
                        }
                    }
                }
            }

            if self.config.detect_sqli && b.sqli.is_none() && self.patterns.is_sqli(&norm) {
                b.sqli = Some(idx);
            }
            if self.config.detect_path_traversal
                && b.traversal.is_none()
                && self.patterns.is_path_traversal(&norm)
            {
                b.traversal = Some(idx);
            }

            // --- Behaviour windows: 444 and 404 ratio ---
            let w = self.windows.entry(entry.ip.clone()).or_default();
            w.last_ts = w.last_ts.max(ts);
            if entry.status == 444 {
                if w.push_444(ts) {
                    b.new_444 += 1;
                    b.last_444 = Some(idx);
                }
            } else {
                let is404 = entry.status == 404 && !benign && !exempt_ext;
                if let Some(level) = w.push_req(ts, is404) {
                    let (n404, total) = (w.n404, w.reqs.len());
                    threats.push(http_404_event(entry, raw_path, level, n404, total));
                }
            }
        }

        for ip in &order {
            let Some(b) = batch.get(ip) else { continue };
            self.emit_batch(ip, b, entries, &mut threats);
        }

        threats.extend(detect_ddos(&self.config, entries));
        self.gc_windows(max_ts);
        threats
    }

    fn emit_batch(
        &self,
        ip: &str,
        b: &IpBatch,
        entries: &[AccessLogEntry],
        threats: &mut Vec<ThreatEvent>,
    ) {
        let path_of = |i: usize| extract_request_path(&entries[i].request).to_string();

        if let Some((i, reason)) = &b.probe {
            let e = &entries[*i];
            let mut ev = request_event(
                ThreatType::ScannerProbe,
                format!(
                    "Scanner/probe detected from {} ({}, {} request(s))",
                    ip, reason, b.probe_count
                ),
                e,
                &path_of(*i),
            )
            .with_detail("reason", reason.clone())
            .with_detail("signal_count", b.probe_count.to_string());
            if b.ua_scanner {
                // Self-identifying scanner UA: weight `scanner_ua` (blocks
                // on its own) instead of the path-probe weight.
                ev = ev
                    .with_detail("evidence", "user_agent")
                    .with_detail("signal", "scanner_ua");
            } else {
                ev = ev.with_detail("evidence", "probe_path");
            }
            threats.push(ev);
        }

        if let Some((i, label)) = b.sensitive {
            let e = &entries[i];
            let p = path_of(i);
            threats.push(
                request_event(
                    ThreatType::SensitiveFileProbe,
                    format!(
                        "Sensitive file probe from {}: {} {} ({}, status {})",
                        ip,
                        extract_request_method(&e.request),
                        p,
                        label,
                        e.status
                    ),
                    e,
                    &p,
                )
                .with_detail("reason", label)
                .with_detail("normalized_url", normalize_url(&p))
                .with_detail("signal_count", b.sensitive_count.to_string()),
            );
        }

        if let Some(i) = b.sqli {
            let p = path_of(i);
            threats.push(
                request_event(
                    ThreatType::SqlInjection,
                    format!("SQL injection attempt detected from {}", ip),
                    &entries[i],
                    &p,
                )
                .with_detail("normalized_url", normalize_url(&p)),
            );
        }

        if let Some(i) = b.traversal {
            let p = path_of(i);
            threats.push(
                request_event(
                    ThreatType::PathTraversal,
                    format!("Path traversal attempt detected from {}", ip),
                    &entries[i],
                    &p,
                )
                .with_detail("normalized_url", normalize_url(&p)),
            );
        }

        if let (true, Some(i)) = (b.new_444 > 0, b.last_444) {
            let e = &entries[i];
            threats.push(
                request_event(
                    ThreatType::HttpAnomaly,
                    format!(
                        "{} request(s) from {} closed with 444 (default-deny vhost)",
                        b.new_444, ip
                    ),
                    e,
                    &path_of(i),
                )
                .with_target("http_444")
                .with_detail("signal", "http_444")
                .with_detail("signal_count", b.new_444.to_string()),
            );
        }
    }

    /// Drop windows idle for longer than two windows; hard cap on IPs.
    fn gc_windows(&mut self, max_ts: i64) {
        if max_ts == i64::MIN {
            return;
        }
        let cutoff = max_ts - 2 * SIGNAL_WINDOW_SECS;
        self.windows.retain(|_, w| w.last_ts >= cutoff);
        if self.windows.len() > MAX_WINDOW_IPS {
            tracing::warn!(
                ips = self.windows.len(),
                "Web signal windows over cap; resetting"
            );
            self.windows.clear();
        }
    }
}

/// `http_404_burst` / `http_404_flood` event.
fn http_404_event(
    entry: &AccessLogEntry,
    raw_path: &str,
    level: u8,
    n404: usize,
    total: usize,
) -> ThreatEvent {
    let signal = if level >= 2 {
        "http_404_flood"
    } else {
        "http_404_burst"
    };
    request_event(
        ThreatType::HttpAnomaly,
        format!(
            "{}: {} 404s out of {} requests from {} within {}s",
            signal, n404, total, entry.ip, SIGNAL_WINDOW_SECS
        ),
        entry,
        raw_path,
    )
    .with_target(signal)
    .with_detail("signal", signal)
    .with_detail("count_404", n404.to_string())
    .with_detail("window_requests", total.to_string())
    .with_detail("window_seconds", SIGNAL_WINDOW_SECS.to_string())
}

/// Per-IP request-rate (DDoS) detection over one batch. Unchanged v3 logic:
/// static assets excluded, WebSocket/SSE/high-traffic paths and
/// per-endpoint rules use their own thresholds.
fn detect_ddos(config: &WebConfig, entries: &[AccessLogEntry]) -> Vec<ThreatEvent> {
    let mut threats = Vec::new();
    // --- DDoS Detection ---
    // Count requests per IP, split into normal vs high-traffic paths.
    // High-traffic paths (WebSocket, chat, streaming) use a separate,
    // higher threshold to avoid false positives on legitimate real-time traffic.
    let ht_paths = &config.ddos_high_traffic_paths;
    let endpoint_rules = &config.endpoint_thresholds;
    let mut ip_timestamps: HashMap<String, Vec<i64>> = HashMap::new();
    let mut ip_request_count: HashMap<String, u64> = HashMap::new();
    let mut ip_ht_count: HashMap<String, u64> = HashMap::new();
    // Per-endpoint counts keyed by (ip, rule_idx). A request matching an
    // endpoint rule is counted ONLY against that rule (not against
    // normal/HT) — operators who declare a rule are explicitly opting that
    // path out of the global thresholds.
    let mut ip_endpoint_count: HashMap<(String, usize), u64> = HashMap::new();
    let mut ip_paths: HashMap<String, HashMap<String, u32>> = HashMap::new();
    let mut ip_user_agents: HashMap<String, HashSet<String>> = HashMap::new();

    for entry in entries {
        let raw_path = entry.request.split_whitespace().nth(1).unwrap_or("");
        // Strip query string for path classification — static assets
        // often carry cache-busting query params (e.g. ?v=1.2.3).
        let request_path = raw_path.split('?').next().unwrap_or(raw_path);

        // Track paths and user agents per IP for DDoS enrichment.
        // We populate this even for excluded static assets so that, if a
        // real attack does fire, the forensic detail isn't degraded.
        *ip_paths
            .entry(entry.ip.clone())
            .or_default()
            .entry(request_path.to_string())
            .or_insert(0) += 1;
        ip_user_agents
            .entry(entry.ip.clone())
            .or_default()
            .insert(entry.user_agent.clone());

        // Static assets (favicons, /_next/static/*, *.css, *.js, fonts,
        // images) are excluded from DDoS counting entirely. A single SPA
        // page load can easily emit 100+ such requests; treating them as
        // attack traffic was the source of the user-reported false
        // positives.
        if is_static_asset_path(request_path, &config.ddos_static_paths) {
            continue;
        }

        // Per-endpoint rule overrides — if a rule matches, count there
        // and skip the normal/HT classification.
        if let Some(rule_idx) = pick_endpoint_rule(request_path, endpoint_rules) {
            *ip_endpoint_count
                .entry((entry.ip.clone(), rule_idx))
                .or_insert(0) += 1;
            if let Some(ts) = entry.ts {
                ip_timestamps.entry(entry.ip.clone()).or_default().push(ts);
            }
            continue;
        }

        let is_ws_status = entry.status == 101;
        let is_ws_path = WEBSOCKET_PATH_PREFIXES
            .iter()
            .any(|p| request_path.starts_with(p));
        let is_sse_path = SSE_PATH_PREFIXES
            .iter()
            .any(|p| request_path.starts_with(p));
        let is_ht = is_ws_status
            || is_ws_path
            || is_sse_path
            || (!ht_paths.is_empty()
                && ht_paths
                    .iter()
                    .any(|prefix| request_path.starts_with(prefix.as_str())));

        if is_ws_status {
            tracing::debug!(ip = %entry.ip, path = %request_path, "WebSocket upgrade detected, using high-traffic threshold");
        }

        if is_ht {
            *ip_ht_count.entry(entry.ip.clone()).or_insert(0) += 1;
        } else {
            *ip_request_count.entry(entry.ip.clone()).or_insert(0) += 1;
        }
        if let Some(ts) = entry.ts {
            ip_timestamps.entry(entry.ip.clone()).or_default().push(ts);
        }
    }

    // Check normal-path requests against standard threshold
    let ddos_threshold = config.ddos_threshold as u64;
    let ht_threshold = config.ddos_high_traffic_threshold as u64;

    // Merge counts: flag if EITHER normal exceeds normal threshold
    // OR high-traffic exceeds high-traffic threshold
    // OR any per-endpoint rule's count exceeds its rule threshold.
    let mut all_ips: std::collections::HashSet<String> = ip_request_count.keys().cloned().collect();
    all_ips.extend(ip_ht_count.keys().cloned());
    all_ips.extend(ip_endpoint_count.keys().map(|(ip, _)| ip.clone()));

    for ip_str in &all_ips {
        let normal_count = ip_request_count.get(ip_str).copied().unwrap_or(0);
        let ht_count = ip_ht_count.get(ip_str).copied().unwrap_or(0);
        // Sum per-endpoint counts for this IP for the total/RPM math.
        let ep_total: u64 = ip_endpoint_count
            .iter()
            .filter(|((ip, _), _)| ip == ip_str)
            .map(|(_, c)| *c)
            .sum();
        let total_count = normal_count + ht_count + ep_total;
        let mut flagged = false;
        let mut effective_threshold = ddos_threshold;
        // Track which endpoint rule (if any) is the binding constraint, so
        // the threat description can name it.
        let mut binding_endpoint: Option<usize> = None;

        // Determine which threshold applies (normal vs HT bucket).
        if ht_count > normal_count && ht_threshold > 0 {
            effective_threshold = ht_threshold;
        }

        // Per-endpoint check: any (ip, rule) that exceeds rule.threshold flags the IP.
        // We pick the worst overage as the "binding" rule for the description.
        let mut worst_overage: f64 = 0.0;
        for ((ip, rule_idx), count) in &ip_endpoint_count {
            if ip != ip_str {
                continue;
            }
            let rule = match endpoint_rules.get(*rule_idx) {
                Some(r) => r,
                None => continue,
            };
            let rule_threshold = rule.threshold as u64;
            if rule_threshold == 0 {
                continue;
            }
            // RPM extrapolation if we have a meaningful window; else raw count.
            let exceeds_rpm = if let Some(timestamps) = ip_timestamps.get(ip_str) {
                if timestamps.len() >= 2 {
                    let min_ts = *timestamps.iter().min().unwrap();
                    let max_ts = *timestamps.iter().max().unwrap();
                    let duration_secs = max_ts - min_ts;
                    if duration_secs >= 10 {
                        let rpm = (*count as f64 / duration_secs as f64) * 60.0;
                        rpm >= rule_threshold as f64
                    } else {
                        false
                    }
                } else {
                    false
                }
            } else {
                false
            };
            let exceeds_raw = *count >= rule_threshold;
            if exceeds_rpm || exceeds_raw {
                let overage = *count as f64 / rule_threshold as f64;
                if overage > worst_overage {
                    worst_overage = overage;
                    binding_endpoint = Some(*rule_idx);
                    effective_threshold = rule_threshold;
                }
                flagged = true;
            }
        }

        // Normal-bucket check: only count traffic that DIDN'T match an
        // endpoint rule against the global threshold. Endpoint-bucket
        // traffic has already been checked against its own rule above.
        let uncovered_count = normal_count + ht_count;
        if let Some(timestamps) = ip_timestamps.get(ip_str) {
            if timestamps.len() >= 2 {
                let min_ts = *timestamps.iter().min().unwrap();
                let max_ts = *timestamps.iter().max().unwrap();
                let duration_secs = max_ts - min_ts;
                if duration_secs >= 10 {
                    let rpm = (uncovered_count as f64 / duration_secs as f64) * 60.0;
                    if rpm >= effective_threshold as f64 && uncovered_count > 0 {
                        flagged = true;
                    }
                }
            }
        }

        // Fallback: if uncovered (non-endpoint-rule) count alone exceeds
        // the global threshold, flag it.
        if !flagged && uncovered_count >= effective_threshold {
            flagged = true;
        }

        let count = &total_count;

        if flagged {
            let description = if let Some(rule_idx) = binding_endpoint {
                let rule = &endpoint_rules[rule_idx];
                let rule_count = ip_endpoint_count
                    .get(&(ip_str.clone(), rule_idx))
                    .copied()
                    .unwrap_or(0);
                format!(
                    "Potential DDoS: {} sent {} requests to {} (rule threshold: {}/min)",
                    ip_str, rule_count, rule.path, rule.threshold
                )
            } else {
                format!(
                    "Potential DDoS: {} sent {} requests (threshold: {}/min)",
                    ip_str, count, effective_threshold
                )
            };

            let mut event = ThreatEvent::new(ThreatType::WebDdos, "web", description)
                .with_detail("request_count", count.to_string())
                .with_detail("threshold", effective_threshold.to_string());

            if let Some(rule_idx) = binding_endpoint {
                let rule = &endpoint_rules[rule_idx];
                event = event
                    .with_detail("matched_endpoint", rule.path.clone())
                    .with_detail("endpoint_match_type", rule.match_type.clone());
            }

            // Enrich with top paths
            if let Some(paths) = ip_paths.get(ip_str) {
                let mut path_vec: Vec<(&String, &u32)> = paths.iter().collect();
                path_vec.sort_by(|a, b| b.1.cmp(a.1));
                let top_paths: Vec<String> = path_vec
                    .iter()
                    .take(5)
                    .map(|(p, c)| format!("{} ({})", p, c))
                    .collect();
                event = event.with_detail("top_paths", top_paths.join(", "));
            }

            // Enrich with unique user agents
            if let Some(agents) = ip_user_agents.get(ip_str) {
                let ua_list: Vec<&String> = agents.iter().take(5).collect();
                let ua_str: Vec<&str> = ua_list.iter().map(|s| s.as_str()).collect();
                event = event.with_detail("user_agents", ua_str.join(", "));
            }

            // Enrich with time window and RPM
            if let Some(timestamps) = ip_timestamps.get(ip_str) {
                if timestamps.len() >= 2 {
                    let min_ts = *timestamps.iter().min().unwrap();
                    let max_ts = *timestamps.iter().max().unwrap();
                    let window_secs = max_ts - min_ts;
                    event = event.with_detail("time_window", format!("{}s", window_secs));
                    if window_secs > 0 {
                        let rpm = (total_count as f64 / window_secs as f64) * 60.0;
                        event = event.with_detail("requests_per_minute", format!("{:.1}", rpm));
                    }
                }
            }

            if let Ok(ip) = ip_str.parse::<IpAddr>() {
                event = event.with_source_ip(ip);
            }

            threats.push(event);
        }
    }
    threats
}

#[async_trait]
impl ScanModule for WebModule {
    fn name(&self) -> &str {
        "web"
    }

    async fn scan(&self) -> Result<Vec<ThreatEvent>> {
        tracing::debug!(
            "Running web scan (ddos_threshold={} req/min)",
            self.config.ddos_threshold
        );

        // Load log cursor for incremental reading (only new lines since last scan)
        let cursor_path = LogCursors::path_for_module("web", &self.data_dir);
        let mut cursors = LogCursors::load(&cursor_path);

        let mut analyzer = match self.analyzer.lock() {
            Ok(a) => a,
            Err(poisoned) => poisoned.into_inner(),
        };

        // Collect all parsed entries from all log files
        let mut all_entries: Vec<AccessLogEntry> = Vec::new();

        for log_path_str in &self.config.access_log_paths {
            let log_path = Path::new(log_path_str);
            if !log_path.exists() {
                tracing::debug!(path = %log_path_str, "Access log file not found, skipping");
                continue;
            }

            let lines = match cursors.read_lines(log_path, 10_000) {
                Ok(lines) => lines,
                Err(e) => {
                    tracing::warn!(path = %log_path_str, error = %e, "Failed to read access log");
                    continue;
                }
            };

            for line in &lines {
                if let Some(entry) = analyzer.patterns.parse_line(line) {
                    all_entries.push(entry);
                }
            }
        }

        let threats = analyzer.analyze(&all_entries);
        drop(analyzer);

        // Save cursor so next scan only reads new lines
        if let Err(e) = cursors.save(&cursor_path) {
            tracing::warn!(error = %e, "Failed to save web log cursor");
        }

        super::log_scan_complete("web", threats.len());
        Ok(threats)
    }

    fn supports_watch(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config(log_path: &str) -> WebConfig {
        WebConfig {
            enabled: true,
            access_log_paths: vec![log_path.to_string()],
            ddos_threshold: 100,
            detect_sqli: true,
            detect_path_traversal: true,
            detect_scanners: true,
            detect_sensitive_files: true,
            scanner_agents: vec!["nikto".into(), "sqlmap".into(), "nmap".into()],
            ddos_high_traffic_paths: Vec::new(),
            ddos_high_traffic_threshold: 2000,
            ddos_static_paths: Vec::new(),
            endpoint_thresholds: Vec::new(),
        }
    }

    fn sample_log_line(ip: &str, request: &str, ua: &str) -> String {
        sample_log_line_status(ip, request, 200, ua)
    }

    fn sample_log_line_status(ip: &str, request: &str, status: u16, ua: &str) -> String {
        format!(
            r#"{} - - [10/Oct/2023:13:55:36 +0000] "{}" {} 512 "-" "{}""#,
            ip, request, status, ua
        )
    }

    #[test]
    fn test_parse_nginx_log_line() {
        let patterns = WebPatterns::compile();
        let line = r#"203.0.113.1 - frank [10/Oct/2023:13:55:36 +0000] "GET /index.html HTTP/1.1" 200 2326 "http://example.com" "Mozilla/5.0""#;
        let entry = patterns.parse_line(line).unwrap();
        assert_eq!(entry.ip, "203.0.113.1");
        assert_eq!(entry.request, "GET /index.html HTTP/1.1");
        assert_eq!(entry.status, 200);
        assert_eq!(entry.user_agent, "Mozilla/5.0");
    }

    #[test]
    fn test_sqli_detection_union_select() {
        let patterns = WebPatterns::compile();
        assert!(patterns.is_sqli("get /search?q=1 union select * from users"));
        assert!(patterns.is_sqli("get /search?q=1 union all select * from users"));
    }

    #[test]
    fn test_sqli_detection_or_1_1() {
        let patterns = WebPatterns::compile();
        assert!(patterns.is_sqli("get /login?user=' or 1=1--"));
    }

    #[test]
    fn test_sqli_detection_sleep() {
        let patterns = WebPatterns::compile();
        assert!(patterns.is_sqli("get /id=1 and sleep(5)"));
    }

    #[test]
    fn test_sqli_detection_information_schema() {
        let patterns = WebPatterns::compile();
        assert!(
            patterns.is_sqli("get /id=1 union select table_name from information_schema.tables")
        );
    }

    #[test]
    fn test_no_sqli_for_normal_request() {
        let patterns = WebPatterns::compile();
        assert!(!patterns.is_sqli("get /index.html http/1.1"));
        assert!(!patterns.is_sqli("get /search?q=hello+world http/1.1"));
    }

    #[test]
    fn test_path_traversal_detection() {
        let patterns = WebPatterns::compile();
        // Matching runs on the normalized URL (v4 WP-C).
        let t = |u: &str| patterns.is_path_traversal(&normalize_url(u));
        assert!(t("/../../etc/passwd"));
        assert!(t("/files?name=%2e%2e/secret"));
        assert!(t("/image%00.jpg"));
        assert!(t("/proc/self/environ"));
    }

    #[test]
    fn test_no_path_traversal_for_normal_request() {
        let patterns = WebPatterns::compile();
        assert!(!patterns.is_path_traversal(&normalize_url("/index.html")));
        assert!(!patterns.is_path_traversal(&normalize_url("/api/users/123")));
    }

    #[test]
    fn test_scanner_detection_by_user_agent() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("access.log");
        std::fs::write(
            &log_path,
            sample_log_line("203.0.113.5", "GET / HTTP/1.1", "Nikto/2.1.6"),
        )
        .unwrap();

        let config = test_config(log_path.to_str().unwrap());
        let module = WebModule::new(config, dir.path().to_path_buf());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let threats = rt.block_on(module.scan()).unwrap();
        assert!(threats
            .iter()
            .any(|t| t.threat_type == ThreatType::ScannerProbe));
    }

    #[test]
    fn test_scanner_detection_by_path() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("access.log");
        std::fs::write(
            &log_path,
            // v4 WP-C: a probe path counts only when the server refused it.
            sample_log_line_status(
                "203.0.113.5",
                "GET /phpmyadmin/ HTTP/1.1",
                404,
                "Mozilla/5.0",
            ),
        )
        .unwrap();

        let config = test_config(log_path.to_str().unwrap());
        let module = WebModule::new(config, dir.path().to_path_buf());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let threats = rt.block_on(module.scan()).unwrap();
        let probe = threats
            .iter()
            .find(|t| t.threat_type == ThreatType::ScannerProbe)
            .expect("probe");
        assert_eq!(probe.details["evidence"], "probe_path");
        assert_eq!(probe.details["signal_count"], "1");
        assert!(!probe.details.contains_key("signal"));
    }

    #[test]
    fn test_sqli_in_log() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("access.log");
        std::fs::write(
            &log_path,
            sample_log_line(
                "203.0.113.5",
                "GET /search?q=1'+UNION+SELECT+*+FROM+users HTTP/1.1",
                "Mozilla/5.0",
            ),
        )
        .unwrap();

        let config = test_config(log_path.to_str().unwrap());
        let module = WebModule::new(config, dir.path().to_path_buf());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let threats = rt.block_on(module.scan()).unwrap();
        assert!(threats
            .iter()
            .any(|t| t.threat_type == ThreatType::SqlInjection));
    }

    #[test]
    fn test_path_traversal_in_log() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("access.log");
        std::fs::write(
            &log_path,
            sample_log_line(
                "203.0.113.5",
                "GET /../../etc/passwd HTTP/1.1",
                "Mozilla/5.0",
            ),
        )
        .unwrap();

        let config = test_config(log_path.to_str().unwrap());
        let module = WebModule::new(config, dir.path().to_path_buf());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let threats = rt.block_on(module.scan()).unwrap();
        assert!(threats
            .iter()
            .any(|t| t.threat_type == ThreatType::PathTraversal));
    }

    #[test]
    fn test_ddos_detection() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("access.log");
        let mut content = String::new();
        // Generate 150 requests from the same IP at the same second to trigger DDoS
        for _ in 0..150 {
            content.push_str(&sample_log_line(
                "203.0.113.99",
                "GET / HTTP/1.1",
                "Mozilla/5.0",
            ));
            content.push('\n');
        }
        std::fs::write(&log_path, content).unwrap();

        let config = test_config(log_path.to_str().unwrap());
        let module = WebModule::new(config, dir.path().to_path_buf());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let threats = rt.block_on(module.scan()).unwrap();
        assert!(threats.iter().any(|t| t.threat_type == ThreatType::WebDdos));
    }

    #[test]
    fn test_no_ddos_below_threshold() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("access.log");
        // Generate 10 requests spread over 10 minutes (1/min, well below 100/min threshold)
        let mut content = String::new();
        for i in 0..10 {
            content.push_str(&format!(
                r#"203.0.113.99 - - [10/Oct/2023:13:{:02}:00 +0000] "GET / HTTP/1.1" 200 512 "-" "Mozilla/5.0""#,
                i
            ));
            content.push('\n');
        }
        std::fs::write(&log_path, content).unwrap();

        let config = test_config(log_path.to_str().unwrap());
        let module = WebModule::new(config, dir.path().to_path_buf());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let threats = rt.block_on(module.scan()).unwrap();
        assert!(!threats.iter().any(|t| t.threat_type == ThreatType::WebDdos));
    }

    #[test]
    fn test_missing_log_file_is_handled() {
        let dir = tempfile::tempdir().unwrap();
        let config = test_config("/nonexistent/path/access.log");
        let module = WebModule::new(config, dir.path().to_path_buf());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let threats = rt.block_on(module.scan()).unwrap();
        assert!(threats.is_empty());
    }

    #[test]
    fn test_extract_request_path() {
        assert_eq!(
            extract_request_path("GET /index.html HTTP/1.1"),
            "/index.html"
        );
        assert_eq!(
            extract_request_path("POST /api/login HTTP/1.1"),
            "/api/login"
        );
        assert_eq!(extract_request_path("/raw-path"), "/raw-path");
    }

    #[test]
    fn test_parse_nginx_timestamp() {
        let ts = parse_nginx_timestamp("10/Oct/2023:13:55:36 +0000");
        assert!(ts.is_some());
        // 2023-10-10 13:55:36 UTC = 1696946136
        assert_eq!(ts.unwrap(), 1696946136);
    }

    #[test]
    fn test_extract_request_method() {
        assert_eq!(extract_request_method("GET /index.html HTTP/1.1"), "GET");
        assert_eq!(extract_request_method("POST /api/login HTTP/1.1"), "POST");
        assert_eq!(extract_request_method(""), "-");
    }

    #[test]
    fn test_format_bytes() {
        assert_eq!(format_bytes(0), "0");
        assert_eq!(format_bytes(512), "512");
        assert_eq!(format_bytes(1024), "1024");
        assert_eq!(format_bytes(1025), "1.0 KB");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(1_048_576), "1.0 MB");
        assert_eq!(format_bytes(1_073_741_824), "1.0 GB");
    }

    /// Generate a log line with a specific second offset (0-59) within the
    /// same minute, so that RPM calculations produce a meaningful rate.
    fn sample_log_line_at_sec(ip: &str, request: &str, status: u16, ua: &str, sec: u32) -> String {
        format!(
            r#"{} - - [10/Oct/2023:13:55:{:02} +0000] "{}" {} 512 "-" "{}""#,
            ip, sec, request, status, ua
        )
    }

    #[test]
    fn test_websocket_101_uses_high_traffic_threshold() {
        // 150 WebSocket upgrade (status 101) requests spread over 60 s → 150 RPM.
        // Normal threshold is 100, but these should count as high-traffic
        // (threshold 2000), so no DDoS is flagged.
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("access.log");
        let mut content = String::new();
        for i in 0..150u32 {
            content.push_str(&sample_log_line_at_sec(
                "203.0.113.50",
                "GET /chat HTTP/1.1",
                101,
                "Mozilla/5.0",
                i % 60,
            ));
            content.push('\n');
        }
        std::fs::write(&log_path, content).unwrap();

        let config = test_config(log_path.to_str().unwrap());
        let module = WebModule::new(config, dir.path().to_path_buf());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let threats = rt.block_on(module.scan()).unwrap();
        assert!(
            !threats.iter().any(|t| t.threat_type == ThreatType::WebDdos),
            "WebSocket 101 traffic should not trigger DDoS at normal threshold"
        );
    }

    #[test]
    fn test_websocket_path_uses_high_traffic_threshold() {
        // 150 requests to /ws/ path (status 200, e.g. polling fallback) spread
        // over 60 s → 150 RPM. Auto-detected as high-traffic by path prefix.
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("access.log");
        let mut content = String::new();
        for i in 0..150u32 {
            content.push_str(&sample_log_line_at_sec(
                "203.0.113.51",
                "GET /ws/updates HTTP/1.1",
                200,
                "Mozilla/5.0",
                i % 60,
            ));
            content.push('\n');
        }
        std::fs::write(&log_path, content).unwrap();

        let config = test_config(log_path.to_str().unwrap());
        let module = WebModule::new(config, dir.path().to_path_buf());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let threats = rt.block_on(module.scan()).unwrap();
        assert!(
            !threats.iter().any(|t| t.threat_type == ThreatType::WebDdos),
            "WebSocket path traffic should not trigger DDoS at normal threshold"
        );
    }

    #[test]
    fn test_is_static_asset_path_classifier() {
        let no_extra: Vec<String> = Vec::new();
        // Built-in path prefixes
        assert!(is_static_asset_path(
            "/_next/static/chunks/foo.js",
            &no_extra
        ));
        assert!(is_static_asset_path("/static/app.css", &no_extra));
        assert!(is_static_asset_path("/assets/logo.svg", &no_extra));
        // Built-in extensions
        assert!(is_static_asset_path("/favicon.ico", &no_extra));
        assert!(is_static_asset_path("/anything.css", &no_extra));
        assert!(is_static_asset_path("/fonts/sans.woff2", &no_extra));
        assert!(is_static_asset_path("/img/photo.JPG", &no_extra)); // case-insensitive
                                                                    // Non-asset paths
        assert!(!is_static_asset_path("/", &no_extra));
        assert!(!is_static_asset_path("/api/data", &no_extra));
        assert!(!is_static_asset_path("/login", &no_extra));
        // User-supplied extra prefix
        let extra = vec!["/cdn/".to_string()];
        assert!(is_static_asset_path("/cdn/anything", &extra));
        assert!(!is_static_asset_path("/cdn/anything", &no_extra));
    }

    #[test]
    fn test_favicon_flood_does_not_trigger_ddos() {
        // The user-reported false positive: a Next.js page repeatedly
        // requesting /favicon.ico must NOT trigger a DDoS alert.
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("access.log");
        let mut content = String::new();
        for i in 0..300u32 {
            content.push_str(&sample_log_line_at_sec(
                "198.51.100.175",
                "GET /favicon.ico HTTP/1.1",
                200,
                "Mozilla/5.0 (Linux; Android 16) Mobile Safari/537.36",
                i % 60,
            ));
            content.push('\n');
        }
        std::fs::write(&log_path, content).unwrap();

        let config = test_config(log_path.to_str().unwrap());
        let module = WebModule::new(config, dir.path().to_path_buf());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let threats = rt.block_on(module.scan()).unwrap();
        assert!(
            !threats.iter().any(|t| t.threat_type == ThreatType::WebDdos),
            "Repeated favicon.ico requests must not trigger DDoS"
        );
    }

    #[test]
    fn test_next_static_chunks_do_not_trigger_ddos() {
        // SPAs (Next.js, Webpack) emit dozens of /_next/static/* requests per
        // page load. These must be excluded from DDoS counting.
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("access.log");
        let mut content = String::new();
        for i in 0..300u32 {
            content.push_str(&sample_log_line_at_sec(
                "198.51.100.175",
                "GET /_next/static/chunks/foo.js HTTP/1.1",
                200,
                "Mozilla/5.0",
                i % 60,
            ));
            content.push('\n');
        }
        std::fs::write(&log_path, content).unwrap();

        let config = test_config(log_path.to_str().unwrap());
        let module = WebModule::new(config, dir.path().to_path_buf());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let threats = rt.block_on(module.scan()).unwrap();
        assert!(
            !threats.iter().any(|t| t.threat_type == ThreatType::WebDdos),
            "/_next/static/* requests must not trigger DDoS"
        );
    }

    #[test]
    fn test_real_world_mixed_page_load_does_not_trigger_ddos() {
        // Reproduce the user-reported event:
        // 165 favicon.ico + 50 /api/data interleaved over 46 s.
        // The static favicon hits are excluded; the 50 /api/data hits
        // (~65 RPM over 46 s) stay under the 100/min test threshold → no DDoS.
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("access.log");
        let mut content = String::new();
        for i in 0..165u32 {
            content.push_str(&sample_log_line_at_sec(
                "198.51.100.175",
                "GET /favicon.ico HTTP/1.1",
                200,
                "Mozilla/5.0",
                i % 46,
            ));
            content.push('\n');
        }
        for i in 0..50u32 {
            content.push_str(&sample_log_line_at_sec(
                "198.51.100.175",
                "GET /api/data HTTP/1.1",
                200,
                "Mozilla/5.0",
                i % 46,
            ));
            content.push('\n');
        }
        std::fs::write(&log_path, content).unwrap();

        let config = test_config(log_path.to_str().unwrap());
        let module = WebModule::new(config, dir.path().to_path_buf());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let threats = rt.block_on(module.scan()).unwrap();
        assert!(
            !threats.iter().any(|t| t.threat_type == ThreatType::WebDdos),
            "Mixed page load (favicon + light API) must not trigger DDoS"
        );
    }

    #[test]
    fn test_sse_path_uses_high_traffic_threshold() {
        // 300 requests to /v1/chat/completions over 60 s → 300 RPM.
        // Auto-detected as SSE/streaming → uses high-traffic threshold (2000),
        // so no DDoS at this rate.
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("access.log");
        let mut content = String::new();
        for i in 0..300u32 {
            content.push_str(&sample_log_line_at_sec(
                "203.0.113.60",
                "POST /v1/chat/completions HTTP/1.1",
                200,
                "Mozilla/5.0",
                i % 60,
            ));
            content.push('\n');
        }
        std::fs::write(&log_path, content).unwrap();

        let config = test_config(log_path.to_str().unwrap());
        let module = WebModule::new(config, dir.path().to_path_buf());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let threats = rt.block_on(module.scan()).unwrap();
        assert!(
            !threats.iter().any(|t| t.threat_type == ThreatType::WebDdos),
            "SSE/chat completions path must not trigger DDoS at normal threshold"
        );
    }

    #[test]
    fn test_static_query_string_stripped() {
        // Cache-busted asset like /app.css?v=1.2.3 must still be classified
        // as static (the query string is stripped before extension match).
        let no_extra: Vec<String> = Vec::new();
        // The classifier sees the path after query stripping happens in the
        // detection loop, so confirm both forms here.
        assert!(is_static_asset_path("/app.css", &no_extra));
        // Bare path with query-string-like extension portion would not match
        // — but the loop strips the query before calling, so this is a
        // documentation test, not a regression check.
    }

    #[test]
    fn test_user_configured_static_path_excluded() {
        // User adds /cdn/ to ddos_static_paths in aegis.toml. 300 requests
        // there over 60 s should not flag, even though they're high-volume.
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("access.log");
        let mut content = String::new();
        for i in 0..300u32 {
            content.push_str(&sample_log_line_at_sec(
                "203.0.113.61",
                "GET /cdn/image-no-extension HTTP/1.1",
                200,
                "Mozilla/5.0",
                i % 60,
            ));
            content.push('\n');
        }
        std::fs::write(&log_path, content).unwrap();

        let mut config = test_config(log_path.to_str().unwrap());
        config.ddos_static_paths = vec!["/cdn/".to_string()];
        let module = WebModule::new(config, dir.path().to_path_buf());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let threats = rt.block_on(module.scan()).unwrap();
        assert!(
            !threats.iter().any(|t| t.threat_type == ThreatType::WebDdos),
            "User-configured static paths must be excluded from DDoS counting"
        );
    }

    #[test]
    fn test_normal_path_still_triggers_ddos() {
        // 150 normal requests (status 200, non-WS path) spread over 60 s →
        // 150 RPM, which exceeds the 100/min threshold → DDoS flagged.
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("access.log");
        let mut content = String::new();
        for i in 0..150u32 {
            content.push_str(&sample_log_line_at_sec(
                "203.0.113.52",
                "GET /api/data HTTP/1.1",
                200,
                "Mozilla/5.0",
                i % 60,
            ));
            content.push('\n');
        }
        std::fs::write(&log_path, content).unwrap();

        let config = test_config(log_path.to_str().unwrap());
        let module = WebModule::new(config, dir.path().to_path_buf());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let threats = rt.block_on(module.scan()).unwrap();
        assert!(
            threats.iter().any(|t| t.threat_type == ThreatType::WebDdos),
            "Normal path traffic should still trigger DDoS above threshold"
        );
    }

    // ─── Per-endpoint threshold matcher tests ─────────────────────────────
    // These lock the longest-match / exact-beats-prefix semantics of
    // pick_endpoint_rule(). Behavior here defines the security policy:
    // if a test fails, fix the matcher, not the test.

    fn ep(
        path: &str,
        threshold: u32,
        match_type: &str,
    ) -> crate::config::schema::EndpointThreshold {
        crate::config::schema::EndpointThreshold {
            path: path.into(),
            threshold,
            match_type: match_type.into(),
        }
    }

    #[test]
    fn test_pick_endpoint_rule_empty_returns_none() {
        assert_eq!(pick_endpoint_rule("/api/anything", &[]), None);
    }

    #[test]
    fn test_pick_endpoint_rule_no_match_returns_none() {
        let rules = vec![
            ep("/api/admin/", 30, "prefix"),
            ep("/api/login", 10, "exact"),
        ];
        assert_eq!(pick_endpoint_rule("/health", &rules), None);
    }

    #[test]
    fn test_pick_endpoint_rule_longest_prefix_wins() {
        // Operator-trap case: a broad /api/ rule shouldn't shield /api/admin/.
        let rules = vec![ep("/api/", 500, "prefix"), ep("/api/admin/", 30, "prefix")];
        let idx = pick_endpoint_rule("/api/admin/users", &rules).unwrap();
        assert_eq!(rules[idx].path, "/api/admin/");
        assert_eq!(rules[idx].threshold, 30);
    }

    #[test]
    fn test_pick_endpoint_rule_exact_beats_prefix_same_length() {
        // /api/login as exact AND prefix — exact must win on equal length so
        // an operator can pin a tight ceiling on a path covered by a broader rule.
        let rules = vec![
            ep("/api/login", 100, "prefix"),
            ep("/api/login", 10, "exact"),
        ];
        let idx = pick_endpoint_rule("/api/login", &rules).unwrap();
        assert_eq!(rules[idx].match_type, "exact");
        assert_eq!(rules[idx].threshold, 10);
    }

    #[test]
    fn test_pick_endpoint_rule_exact_does_not_match_subpath() {
        // /api/login (exact) must NOT match /api/login/foo — exact means exact.
        let rules = vec![ep("/api/login", 10, "exact")];
        assert_eq!(pick_endpoint_rule("/api/login/foo", &rules), None);
    }

    #[test]
    fn test_pick_endpoint_rule_prefix_matches_subpath() {
        let rules = vec![ep("/api/admin/", 30, "prefix")];
        let idx = pick_endpoint_rule("/api/admin/users/42", &rules).unwrap();
        assert_eq!(rules[idx].path, "/api/admin/");
    }

    #[test]
    fn test_pick_endpoint_rule_no_substring_attack() {
        // Without a leading slash a rule should never silently match — the
        // request path always starts with `/`. (Validation rejects this at
        // startup, but defense in depth.)
        let rules = vec![ep("api/admin/", 30, "prefix")];
        // "api/admin/" is not a prefix of "/api/admin/..." (the leading slash differs).
        assert_eq!(pick_endpoint_rule("/api/admin/users", &rules), None);
    }

    #[test]
    fn test_pick_endpoint_rule_unknown_match_type_ignored() {
        // Validation rejects this, but the matcher must be safe regardless.
        let rules = vec![ep("/api/", 10, "regex")];
        assert_eq!(pick_endpoint_rule("/api/anything", &rules), None);
    }

    #[test]
    fn test_pick_endpoint_rule_stable_on_tie() {
        // Two identical rules → earlier index wins (deterministic).
        let rules = vec![
            ep("/api/foo/", 100, "prefix"),
            ep("/api/foo/", 50, "prefix"),
        ];
        assert_eq!(pick_endpoint_rule("/api/foo/x", &rules), Some(0));
    }

    #[test]
    fn test_pick_endpoint_rule_trailing_slash_matters_for_prefix() {
        // "/api/admin" (no trailing /) is a prefix of "/api/administrator"
        // — operators must use "/api/admin/" if they want directory semantics.
        // This locks in the literal-prefix behavior; documented in the WebUI.
        let rules = vec![ep("/api/admin", 30, "prefix")];
        assert!(pick_endpoint_rule("/api/administrator", &rules).is_some());
        let rules_slash = vec![ep("/api/admin/", 30, "prefix")];
        assert!(pick_endpoint_rule("/api/administrator", &rules_slash).is_none());
    }

    #[test]
    fn test_endpoint_rule_integration_polling_no_false_positive() {
        // The actual scenario from chris's mobile: 368 reqs to a single
        // polling endpoint over a 60s window. Without a rule it trips at
        // 200/min; with a rule of 500/min it must not flag.
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("access.log");
        let mut lines = Vec::new();
        for i in 0..380 {
            lines.push(sample_log_line_at_sec(
                "198.51.100.116",
                "GET /api/positions/integrity HTTP/1.1",
                200,
                "Mozilla/5.0 (Mobile)",
                (i % 60) as u32,
            ));
        }
        std::fs::write(&log_path, lines.join("\n")).unwrap();

        let mut config = test_config(&log_path.to_string_lossy());
        config.endpoint_thresholds = vec![ep("/api/positions/integrity", 500, "exact")];

        let module = WebModule::new(config, dir.path().to_path_buf());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let threats = rt.block_on(module.scan()).unwrap();
        assert!(
            !threats.iter().any(|t| t.threat_type == ThreatType::WebDdos),
            "Endpoint rule with high threshold must prevent the false positive"
        );
    }

    #[test]
    fn test_endpoint_rule_integration_attack_still_flagged() {
        // Same path but >500 rpm → must still fire, and the binding rule
        // must be named in the threat detail.
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("access.log");
        let mut lines = Vec::new();
        // 600 requests inside 30 seconds → ~1200 rpm against a 500/min rule.
        for i in 0..600 {
            lines.push(sample_log_line_at_sec(
                "203.0.113.99",
                "GET /api/positions/integrity HTTP/1.1",
                200,
                "curl/8",
                (i % 30) as u32,
            ));
        }
        std::fs::write(&log_path, lines.join("\n")).unwrap();

        let mut config = test_config(&log_path.to_string_lossy());
        config.endpoint_thresholds = vec![ep("/api/positions/integrity", 500, "exact")];

        let module = WebModule::new(config, dir.path().to_path_buf());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let threats = rt.block_on(module.scan()).unwrap();
        let ddos = threats
            .iter()
            .find(|t| t.threat_type == ThreatType::WebDdos)
            .expect("attack above rule threshold must flag");
        assert_eq!(
            ddos.details.get("matched_endpoint").map(String::as_str),
            Some("/api/positions/integrity")
        );
    }

    // ─── v4 WP-C ──────────────────────────────────────────────────────────

    fn analyzer() -> WebAnalyzer {
        WebAnalyzer::new(test_config("/nonexistent"))
    }

    fn entries(lines: &[String]) -> Vec<AccessLogEntry> {
        let p = WebPatterns::compile();
        lines.iter().map(|l| p.parse_line(l).expect(l)).collect()
    }

    fn line_at(ip: &str, req: &str, status: u16, ua: &str, min: u32, sec: u32) -> String {
        format!(
            r#"{} - - [20/Dec/2026:10:{:02}:{:02} +0000] "{}" {} 0 "-" "{}""#,
            ip, min, sec, req, status, ua
        )
    }

    fn of_type(ev: &[ThreatEvent], tt: ThreatType) -> Vec<&ThreatEvent> {
        ev.iter().filter(|e| e.threat_type == tt).collect()
    }

    fn signal<'a>(ev: &'a [ThreatEvent], sig: &str) -> Vec<&'a ThreatEvent> {
        ev.iter()
            .filter(|e| e.details.get("signal").map(String::as_str) == Some(sig))
            .collect()
    }

    #[test]
    fn normalize_url_adversarial() {
        for (raw, want) in [
            ("/a/%2e%2e%2fetc", "/a/../etc"),
            ("/a/..%2f..%2fetc", "/a/../../etc"),
            ("/a/%252e%252e%252fetc", "/a/../etc"),
            ("/a/%25252e%25252e%25252f", "/a/../"),
            ("/a/%5c..%5cwin.ini", "/a/../win.ini"),
            ("/a/.%2e/b", "/a/../b"),
            ("/A/%2E%2e%2F/B", "/a/../b"),
            ("//foo///bar", "/foo/bar"),
            ("/%2f%2eenv", "/.env"),
            ("/%2fbackend%2f%2eenv", "/backend/.env"),
            ("/s?q=a+b%2bc", "/s?q=a b+c"),
            (
                "/x?u=http://169.254.169.254/",
                "/x?u=http://169.254.169.254/",
            ),
            ("/x?f=..%5c..%5c", "/x?f=../../"),
            ("/bad%zz%", "/bad%zz%"),
            ("/nul%00.jpg", "/nul\0.jpg"),
        ] {
            assert_eq!(normalize_url(raw), want, "{}", raw);
        }
        // Never panics on odd input.
        for raw in ["", "%", "%%%%", "?", "??%3f", "\u{fffd}%ff%fe", "%c3%28"] {
            let _ = normalize_url(raw);
        }
    }

    #[test]
    fn traversal_catches_encoded_variants() {
        let p = WebPatterns::compile();
        let t = |u: &str| p.is_path_traversal(&normalize_url(u));
        for u in [
            "/static/%2e%2e%2f%2e%2e%2fetc/hosts",
            "/static/..%2f..%2fapp.py",
            "/static/%252e%252e%252fsecret",
            "/static/%5c..%5cwin.ini",
            "/static/.%2e/.%2e/x",
            "/@fs/etc/passwd",
            "/?file=../../../../var/www/html/.env",
            "/dl?file_name=../../../../../../~/.aws/credentials",
            "/Static/%2E%2E%2Fx",
            "/manager/..;/html",
        ] {
            assert!(t(u), "{}", u);
        }
        for u in ["/", "/a/b.c/d", "/v1.2..3", "/files/report..pdf"] {
            assert!(!t(u), "{}", u);
        }
    }

    #[test]
    fn sensitive_file_patterns() {
        let p = WebPatterns::compile();
        let m = |u: &str| p.sensitive_match(&normalize_url(u)).map(|(l, _)| l);
        for (u, label) in [
            ("/.env", "dotenv"),
            ("/api/.env.production", "dotenv"),
            ("/%2f%2eenv", "dotenv"),
            ("/%2fbackend%2f%2eenv", "dotenv"),
            ("/?file=../../../../var/www/html/.env", "dotenv"),
            ("/.git/config", "git_config"),
            ("/.git/HEAD", "git_config"),
            ("/dl?f=~/.aws/credentials", "aws_credentials"),
            ("/@fs/etc/passwd", "vite_fs"),
            ("/wp-config.php.bak", "config_backup"),
            ("/wp-config.php~", "config_backup"),
            ("/config.php.save", "config_backup"),
            ("/wp-config.old", "config_backup"),
            ("/home/.ssh/authorized_keys", "ssh_dir"),
            ("/id_rsa", "ssh_private_key"),
            ("/backup/id_ed25519", "ssh_private_key"),
            ("/proc/self/environ", "proc_environ"),
            (
                "/_next/image?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/",
                "cloud_metadata",
            ),
            ("/?u=http://metadata.google.internal/computeMetadata/v1/", "cloud_metadata"),
            ("/proxy/169.254.169.254/latest/meta-data/", "cloud_metadata"),
            ("/fetch?url=gopher://169.254.169.254:80/_GET", "cloud_metadata"),
        ] {
            assert_eq!(m(u), Some(label), "{}", u);
        }
        for u in [
            "/environment",
            "/docs/env",
            "/config.php",
            "/wp-config.php",
            "/valid_rsa",
            "/.well-known/security.txt",
            // Free-text mentions are not SSRF attempts.
            "/search?q=what%20is%20169.254.169.254",
            "/blog/aws-169.254.169.254-explained",
            "/docs?topic=metadata.google.internalization",
        ] {
            assert_eq!(m(u), None, "{}", u);
        }
    }

    #[test]
    fn sensitive_probe_status_rules() {
        let mut a = analyzer();
        let ev = a.analyze(&entries(&[
            line_at("203.0.113.60", "GET /.env HTTP/1.1", 404, "curl/8", 0, 1),
            line_at("203.0.113.61", "GET /.env HTTP/1.1", 200, "curl/8", 0, 1),
            line_at(
                "203.0.113.62",
                "GET /.git/config HTTP/1.1",
                304,
                "curl/8",
                0,
                1,
            ),
            line_at(
                "203.0.113.63",
                "GET /icon.svg?x=http://169.254.169.254/latest/meta-data/ HTTP/1.1",
                200,
                "curl/8",
                0,
                1,
            ),
        ]));
        let s = of_type(&ev, ThreatType::SensitiveFileProbe);
        let ips: Vec<String> = s.iter().map(|e| e.source_ip.unwrap().to_string()).collect();
        assert_eq!(ips, vec!["203.0.113.60", "203.0.113.63"]);
        assert_eq!(s[0].severity, crate::core::threat::ThreatSeverity::High);
        assert_eq!(s[0].details["reason"], "dotenv");
        // /.env is no longer a mere scanner probe.
        assert!(of_type(&ev, ThreatType::ScannerProbe).is_empty());
    }

    #[test]
    fn benign_and_static_paths_never_probe() {
        let mut a = analyzer();
        let mut lines = Vec::new();
        for (i, path) in [
            "/.well-known/acme-challenge/abc123",
            "/.well-known/security.txt",
            "/.well-known/",
            "/robots.txt",
            "/sitemap.xml",
            "/favicon.ico",
            "/ads.txt",
            "/humans.txt",
            "/apple-app-site-association",
            "/admin/app.js",
            "/console/assets/index-abc.js.map",
            "/admin/logo.png",
        ]
        .iter()
        .enumerate()
        {
            lines.push(line_at(
                "203.0.113.70",
                &format!("GET {} HTTP/1.1", path),
                404,
                "Mozilla/5.0",
                0,
                i as u32,
            ));
        }
        let ev = a.analyze(&entries(&lines));
        assert!(
            of_type(&ev, ThreatType::ScannerProbe).is_empty(),
            "{:?}",
            ev
        );
        assert!(of_type(&ev, ThreatType::HttpAnomaly).is_empty(), "{:?}", ev);
    }

    #[test]
    fn probe_path_counts_only_when_refused() {
        let mut a = analyzer();
        let mut lines = Vec::new();
        // A real app under /console: 200s are never probes.
        for (i, p) in [
            "/console",
            "/console/sign-up",
            "/console/boot.js",
            "/admin/",
        ]
        .iter()
        .enumerate()
        {
            lines.push(line_at(
                "198.51.100.80",
                &format!("GET {} HTTP/1.1", p),
                200,
                "Mozilla/5.0",
                0,
                i as u32,
            ));
        }
        for (i, st) in [301u16, 302, 401, 500].iter().enumerate() {
            lines.push(line_at(
                "198.51.100.80",
                "GET /admin HTTP/1.1",
                *st,
                "Mozilla/5.0",
                0,
                10 + i as u32,
            ));
        }
        let ev = a.analyze(&entries(&lines));
        assert!(of_type(&ev, ThreatType::ScannerProbe).is_empty());

        // Refused statuses count, one event per IP with the total.
        let mut lines = Vec::new();
        for (i, st) in [400u16, 403, 404, 405, 410, 444].iter().enumerate() {
            lines.push(line_at(
                "203.0.113.81",
                "GET /phpmyadmin/index.php HTTP/1.1",
                *st,
                "Mozilla/5.0",
                1,
                i as u32,
            ));
        }
        let ev = a.analyze(&entries(&lines));
        let p = of_type(&ev, ThreatType::ScannerProbe);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].details["signal_count"], "6");
    }

    #[test]
    fn scanner_ua_product_token_rules() {
        let agents = WebConfig::default().scanner_agents;
        for ua in [
            "python-httpx/0.27.0",
            "Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0",
            "aiohttp-httpx-bridge",
        ] {
            assert_eq!(scanner_ua_match(ua, &agents), None, "{}", ua);
        }
        for ua in [
            "httpx/1.6.0",
            "Mozilla/5.0 (compatible; projectdiscovery httpx)",
            "Mozilla/5.00 (Nikto/2.1.6) (Evasions:None)",
            "Mozilla/5.0 zgrab/0.x",
            "sqlmap/1.7#stable (https://sqlmap.org)",
            "Mozilla/5.0 (compatible; Nmap Scripting Engine)",
        ] {
            assert!(scanner_ua_match(ua, &agents).is_some(), "{}", ua);
        }
    }

    #[test]
    fn scanner_ua_event_blocks_via_reputation() {
        let mut a = analyzer();
        let ev = a.analyze(&entries(&[line_at(
            "203.0.113.82",
            "GET / HTTP/1.1",
            200,
            "Mozilla/5.00 (Nikto/2.1.6)",
            0,
            0,
        )]));
        let p = of_type(&ev, ThreatType::ScannerProbe);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].details["evidence"], "user_agent");
        assert_eq!(p[0].details["signal"], "scanner_ua");
        let mut rep = crate::core::reputation::ReputationEngine::default();
        assert!(rep
            .evaluate(p[0], chrono::Utc::now(), false, false)
            .is_some());
    }

    #[test]
    fn sqli_real_payloads_and_generic_tokens() {
        let p = WebPatterns::compile();
        let q = |u: &str| p.is_sqli(&normalize_url(u));
        for u in [
            "/item?id=1 AND 1234=1234",
            "/item?id=1%27%20AND%20%271234%27%3D%271234",
            "/item?id=1 AND SLEEP(5)",
            "/item?id=1' AND (SELECT 1234 FROM (SELECT(SLEEP(5)))abc)-- -",
            "/item?id=-1 UNION ALL SELECT NULL,NULL,CONCAT(0x71,0x7a)-- -",
            "/item?id=1 AND EXTRACTVALUE(1234,CONCAT(0x5c,0x71))",
            "/item?id=1;WAITFOR DELAY '0:0:5'--",
            "/item?id=1 ORDER BY 1-- -",
            "/login?u=admin'+OR+'1'='1",
            "/item?id=1+UNION/**/SELECT+1,2",
            "/item?id=1;SELECT PG_SLEEP(5)--",
            "/item?id=1 AND 1234=CONVERT(INT,(SELECT CHAR(113)))",
            "/q?x=1 union select table_name from information_schema.tables",
            "/q?x=%2531%2527%2520OR%25201%253D1",
            "/q?c=column_name/**/from/**/x union",
        ] {
            assert!(q(u), "{}", u);
        }
        for u in [
            "/search?q=hello+world",
            "/api/items?fields=table_name",
            "/docs/sql/column_name-reference",
            "/files/*/list",
            "/blog/how-to-select-a-database",
            "/rest/v1/items?select=id,name",
            "/search?q=rock+and+roll",
            "/page?q=it's+a+test",
            "/api/sleep-tracker",
            "/wiki/Union_select",
            "/blog/some-post--",
        ] {
            assert!(!q(u), "{}", u);
        }
    }

    #[test]
    fn http_444_capped_per_window() {
        let mut a = analyzer();
        let lines: Vec<String> = (0..15)
            .map(|i| line_at("198.51.100.90", "GET / HTTP/1.1", 444, "-", 0, i))
            .collect();
        let ev = a.analyze(&entries(&lines));
        let s = signal(&ev, "http_444");
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].threat_type, ThreatType::HttpAnomaly);
        assert_eq!(s[0].severity, crate::core::threat::ThreatSeverity::Low);
        assert_eq!(s[0].details["signal_count"], "10");
        // Same window, next scan: cap already used.
        let ev = a.analyze(&entries(&[line_at(
            "198.51.100.90",
            "GET / HTTP/1.1",
            444,
            "-",
            2,
            0,
        )]));
        assert!(signal(&ev, "http_444").is_empty());
        // Next window: counts again.
        let ev = a.analyze(&entries(&[line_at(
            "198.51.100.90",
            "GET / HTTP/1.1",
            444,
            "-",
            6,
            0,
        )]));
        assert_eq!(signal(&ev, "http_444")[0].details["signal_count"], "1");
    }

    #[test]
    fn http_404_burst_and_flood() {
        // Webshell hunter: 30 random .php names, all 404, within 30 s.
        let mut a = analyzer();
        let lines: Vec<String> = (0..30)
            .map(|i| {
                line_at(
                    "203.0.113.91",
                    &format!("GET /x{}z.php HTTP/1.1", i),
                    404,
                    "Mozilla/5.0",
                    0,
                    i,
                )
            })
            .collect();
        let ev = a.analyze(&entries(&lines));
        let burst = signal(&ev, "http_404_burst");
        let flood = signal(&ev, "http_404_flood");
        assert_eq!(burst.len(), 1);
        assert_eq!(flood.len(), 1);
        assert_eq!(burst[0].details["count_404"], "10");
        assert_eq!(flood[0].details["count_404"], "25");

        // Below the 70% ratio (a real user with many 200s): nothing.
        let mut a = analyzer();
        let mut lines = Vec::new();
        for i in 0..15u32 {
            lines.push(line_at(
                "198.51.100.92",
                &format!("GET /missing{} HTTP/1.1", i),
                404,
                "Mozilla/5.0",
                0,
                i,
            ));
            lines.push(line_at(
                "198.51.100.92",
                "GET /console/sign-up HTTP/1.1",
                200,
                "Mozilla/5.0",
                0,
                i,
            ));
        }
        let ev = a.analyze(&entries(&lines));
        assert!(of_type(&ev, ThreatType::HttpAnomaly).is_empty());
    }

    #[test]
    fn http_404_window_spans_scans() {
        let mut a = analyzer();
        let mk = |range: std::ops::Range<u32>| -> Vec<String> {
            range
                .map(|i| {
                    line_at(
                        "203.0.113.93",
                        &format!("GET /a{} HTTP/1.1", i),
                        404,
                        "-",
                        0,
                        i,
                    )
                })
                .collect()
        };
        assert!(of_type(&a.analyze(&entries(&mk(0..6))), ThreatType::HttpAnomaly).is_empty());
        let ev = a.analyze(&entries(&mk(6..12)));
        assert_eq!(signal(&ev, "http_404_burst").len(), 1);
    }

    #[test]
    fn log_format_autodetect_and_vhost() {
        let p = WebPatterns::compile();
        let combined =
            r#"203.0.113.5 - - [20/Dec/2026:10:00:00 +0200] "GET / HTTP/1.1" 200 12 "-" "UA""#;
        let e = p.parse_line(combined).unwrap();
        assert_eq!(e.ip, "203.0.113.5");
        assert_eq!(e.vhost, None);
        assert_eq!(e.ts, Some(1_797_753_600)); // 2026-12-20T08:00:00Z

        let leading = r#"app.example.com 203.0.113.5 - - [20/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 12 "-" "UA""#;
        let e = p.parse_line(leading).unwrap();
        assert_eq!(e.ip, "203.0.113.5");
        assert_eq!(e.vhost.as_deref(), Some("app.example.com"));

        let leading_port = r#"App.Example.com:443 2001:db8::7 - bob [20/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 404 - "-" "UA""#;
        let e = p.parse_line(leading_port).unwrap();
        assert_eq!(e.ip, "2001:db8::7");
        assert_eq!(e.vhost.as_deref(), Some("app.example.com"));
        assert_eq!(e.status, 404);

        // Default-deny vhost: host is an IP literal.
        let ip_host = r#"198.51.100.1 203.0.113.5 - - [20/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 444 0 "-" "-""#;
        let e = p.parse_line(ip_host).unwrap();
        assert_eq!(e.ip, "203.0.113.5");
        assert_eq!(e.vhost.as_deref(), Some("198.51.100.1"));

        let trailing = r#"203.0.113.5 - - [20/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 12 "-" "UA" shop.example.org"#;
        assert_eq!(
            p.parse_line(trailing).unwrap().vhost.as_deref(),
            Some("shop.example.org")
        );
        let trailing_q = r#"203.0.113.5 - - [20/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 12 "-" "UA" "shop.example.org""#;
        assert_eq!(
            p.parse_line(trailing_q).unwrap().vhost.as_deref(),
            Some("shop.example.org")
        );
        // Trailing numbers ($request_time) or several fields are not a host.
        for l in [
            r#"203.0.113.5 - - [20/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 12 "-" "UA" 0.123"#,
            r#"203.0.113.5 - - [20/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 12 "-" "UA" "-""#,
            r#"203.0.113.5 - - [20/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 12 "-" "UA" a.example b.example"#,
        ] {
            assert_eq!(p.parse_line(l).unwrap().vhost, None, "{}", l);
        }
        assert!(p.parse_line("garbage line").is_none());

        // vhost reaches event details.
        let mut a = analyzer();
        let ev = a.analyze(&entries(&[
            r#"app.example.com 203.0.113.5 - - [20/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 0 "-" "UA""#.to_string(),
        ]));
        assert_eq!(
            of_type(&ev, ThreatType::SensitiveFileProbe)[0].details["vhost"],
            "app.example.com"
        );
    }

    /// Replay a real access log (combined format) through the web analyzer
    /// and the reputation engine. Prints how many IPs would be blocked and
    /// by which signal.
    ///
    /// `AEGIS_REPLAY_NGINX=/path/access.log cargo test --features web-dashboard replay_nginx_week -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn replay_nginx_week() {
        use std::collections::{BTreeMap, BTreeSet};
        let Ok(path) = std::env::var("AEGIS_REPLAY_NGINX") else {
            return;
        };
        let text = std::fs::read_to_string(path).expect("read replay file");
        let patterns = WebPatterns::compile();
        let mut all: Vec<AccessLogEntry> = text
            .lines()
            .filter_map(|l| patterns.parse_line(l))
            .collect();
        // Rotated logs may be concatenated out of order.
        all.sort_by_key(|e| e.ts.unwrap_or(0));
        let mut a = WebAnalyzer::new(WebConfig::default());
        let mut rep = crate::core::reputation::ReplayBlocker::default();

        // Per-IP stats for the legit-client check.
        let mut ok200: HashMap<String, u32> = HashMap::new();
        let mut n404: HashMap<String, u32> = HashMap::new();
        let mut total: HashMap<String, u32> = HashMap::new();
        let mut console200: HashMap<String, u32> = HashMap::new();
        for e in &all {
            *total.entry(e.ip.clone()).or_default() += 1;
            if e.status == 200 {
                *ok200.entry(e.ip.clone()).or_default() += 1;
                if extract_request_path(&e.request).starts_with("/console") {
                    *console200.entry(e.ip.clone()).or_default() += 1;
                }
            }
            if e.status == 404 {
                *n404.entry(e.ip.clone()).or_default() += 1;
            }
        }

        // 60 s batches of log time, as the daemon scans.
        let mut by_type: BTreeMap<String, usize> = BTreeMap::new();
        let mut i = 0;
        while i < all.len() {
            let start = all[i].ts.unwrap_or(0);
            let mut j = i;
            while j < all.len() && all[j].ts.unwrap_or(0) < start + 60 {
                j += 1;
            }
            let now =
                chrono::DateTime::from_timestamp(all[j - 1].ts.unwrap_or(0), 0).unwrap_or_default();
            for ev in a.analyze(&all[i..j]) {
                *by_type
                    .entry(crate::core::reputation::reputation_key(&ev))
                    .or_default() += 1;
                rep.feed(&ev, now);
            }
            i = j;
        }

        let ips: BTreeSet<&String> = total.keys().collect();
        println!(
            "entries={} ips={} events={:?}",
            all.len(),
            ips.len(),
            by_type
        );
        println!("blocked IPs={} by={:?}", rep.blocked.len(), rep.summary());
        let mut legit = 0;
        let mut legit_blocked = Vec::new();
        for ip in &ips {
            let ok = ok200.get(*ip).copied().unwrap_or(0);
            let nf = n404.get(*ip).copied().unwrap_or(0);
            let t = total[*ip];
            if ok >= 20 && nf * 3 < t {
                legit += 1;
                if let Ok(addr) = ip.parse::<IpAddr>() {
                    if let Some(why) = rep.blocked.get(&addr) {
                        legit_blocked.push(format!("{} ({})", ip, why.0));
                    }
                }
            }
        }
        println!(
            "legit-looking clients (>=20x200, <1/3 404)={} blocked={:?}",
            legit, legit_blocked
        );
        // Scanner-looking IPs that stay unblocked (for calibration).
        let mut near: Vec<(u32, &String)> = ips
            .iter()
            .filter(|ip| {
                let nf = n404.get(**ip).copied().unwrap_or(0);
                nf >= 5
                    && ip
                        .parse::<IpAddr>()
                        .map(|a| !rep.blocked.contains_key(&a))
                        .unwrap_or(false)
            })
            .map(|ip| (n404[*ip], *ip))
            .collect();
        near.sort_by(|a, b| b.0.cmp(&a.0));
        println!(
            "unblocked IPs with >=5 404s/week={} top={:?}",
            near.len(),
            near.iter().take(15).collect::<Vec<_>>()
        );
        let mut console_blocked = Vec::new();
        for (ip, n) in &console200 {
            if let Ok(addr) = ip.parse::<IpAddr>() {
                if let Some(why) = rep.blocked.get(&addr) {
                    console_blocked.push(format!("{} ({}x200, {})", ip, n, why.0));
                }
            }
        }
        println!(
            "/console 200 clients={} blocked={:?}",
            console200.len(),
            console_blocked
        );
        assert!(
            console200.iter().filter(|(_, n)| **n >= 5).all(|(ip, _)| ip
                .parse::<IpAddr>()
                .map(|a| !rep.blocked.contains_key(&a))
                .unwrap_or(true)),
            "clients with many /console 200s must not be blocked"
        );
    }
}
