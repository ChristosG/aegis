use std::net::IpAddr;
use std::path::Path;

use crate::config::defaults::resolve_path;
use crate::config::schema::AegisConfig;
use crate::core::scheduler::Scheduler;
use crate::core::threat::{ThreatSeverity, ThreatType};

/// Result of validating an Aegis configuration.
#[derive(Debug, Default)]
pub struct ValidationResult {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

impl ValidationResult {
    pub fn is_ok(&self) -> bool {
        self.errors.is_empty()
    }
}

/// Validate the full Aegis configuration, returning errors and warnings.
pub fn validate_config(config: &AegisConfig) -> ValidationResult {
    let mut result = ValidationResult::default();

    // General
    validate_general(config, &mut result);
    // Network
    validate_network(config, &mut result);
    // Process
    validate_process(config, &mut result);
    // File integrity
    validate_file_integrity(config, &mut result);
    // Auth
    validate_auth(config, &mut result);
    // Web
    validate_web(config, &mut result);
    // Threat intel
    validate_threat_intel(config, &mut result);
    // Response
    validate_response(config, &mut result);
    // Alerting
    validate_alerting(config, &mut result);
    // Anomaly (if present in config)
    validate_anomaly(config, &mut result);
    // Honeypot (if present in config)
    validate_honeypot(config, &mut result);
    // Dashboard (if present in config)
    validate_dashboard(config, &mut result);
    // AbuseIPDB reporting (opt-in)
    validate_abuseipdb(config, &mut result);
    // Cloudflare edge sync (opt-in)
    validate_cloudflare(config, &mut result);
    // nginx config audit
    validate_nginx_audit(config, &mut result);

    result
}

fn validate_nginx_audit(config: &AegisConfig, result: &mut ValidationResult) {
    let cfg = &config.nginx_audit;
    if cfg.enabled && cfg.interval_secs < 60 {
        result.warnings.push(format!(
            "[nginx_audit] interval_secs = {} is below the minimum; 60 is used",
            cfg.interval_secs
        ));
    }
}

/// Lenient AbuseIPDB key format check: real keys are 80 hex chars, but we
/// accept 20..=128 ASCII alphanumerics so a future format change does not
/// lock users out.
pub fn is_plausible_abuseipdb_key(key: &str) -> bool {
    (20..=128).contains(&key.len()) && key.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn validate_cloudflare(config: &AegisConfig, result: &mut ValidationResult) {
    let cfg = &config.cloudflare;
    if !cfg.enabled {
        return;
    }
    let p = "[cloudflare]";
    if !crate::response::cloudflare::valid_list_name(&cfg.list_name) {
        result.errors.push(format!(
            "{p} list_name '{}' must be 1-50 lowercase letters, digits or '_'",
            cfg.list_name
        ));
    }
    if !crate::response::cloudflare::RULE_ACTIONS.contains(&cfg.rule_action.as_str()) {
        result.errors.push(format!(
            "{p} rule_action '{}' must be one of {:?}",
            cfg.rule_action,
            crate::response::cloudflare::RULE_ACTIONS
        ));
    }
    if cfg.max_items == 0 || cfg.max_items > 500_000 {
        result
            .errors
            .push(format!("{p} max_items must be 1..=500000"));
    } else if cfg.max_items > 10_000 {
        result.warnings.push(format!(
            "{p} max_items = {} exceeds the Free/Pro/Business limit of 10,000 list items per account",
            cfg.max_items
        ));
    }
    if cfg.interval_secs < 10 {
        result
            .errors
            .push(format!("{p} interval_secs must be at least 10"));
    }
    let active: Vec<_> = cfg.accounts.iter().filter(|a| a.enabled).collect();
    if active.is_empty() {
        result.errors.push(format!(
            "{p} enabled but no [[cloudflare.accounts]] entry is enabled"
        ));
    }
    let mut seen_names = std::collections::HashSet::new();
    let mut seen_ids = std::collections::HashSet::new();
    for a in &active {
        if !seen_names.insert(a.name.as_str()) {
            result
                .errors
                .push(format!("{p} duplicate account name '{}'", a.name));
        }
        if !crate::response::cloudflare::valid_account_id(&a.account_id) {
            result.errors.push(format!(
                "{p} account '{}': account_id must be 32 hex digits",
                a.name
            ));
        } else if !seen_ids.insert(a.account_id.to_ascii_lowercase()) {
            result.errors.push(format!(
                "{p} account '{}': account_id is listed twice",
                a.name
            ));
        }
        if a.token_file.trim().is_empty() {
            result
                .errors
                .push(format!("{p} account '{}': token_file is empty", a.name));
        }
        if a.zones.is_empty() && cfg.manage_rules {
            result.warnings.push(format!(
                "{p} account '{}': zones is empty, so no zone gets the blocking rule",
                a.name
            ));
        }
    }
}

fn validate_abuseipdb(config: &AegisConfig, result: &mut ValidationResult) {
    let cfg = &config.abuseipdb;
    if !cfg.enabled {
        return;
    }
    let env_key = std::env::var("AEGIS_ABUSEIPDB_KEY")
        .ok()
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty());
    let key = env_key.unwrap_or_else(|| cfg.api_key.trim().to_string());
    if key.is_empty() {
        result.errors.push(
            "[abuseipdb] Reporting enabled but api_key is empty (set it or AEGIS_ABUSEIPDB_KEY)"
                .to_string(),
        );
    } else if !is_plausible_abuseipdb_key(&key) {
        // Never echo the key itself.
        result.errors.push(format!(
            "[abuseipdb] api_key does not look valid (expected 20-128 alphanumeric characters, got {})",
            key.len()
        ));
    }
    if ThreatSeverity::from_str_loose(&cfg.min_severity).is_none() {
        result.errors.push(format!(
            "[abuseipdb] Invalid min_severity: '{}'",
            cfg.min_severity
        ));
    }
    if cfg.daily_limit == 0 {
        result
            .errors
            .push("[abuseipdb] daily_limit must be greater than 0".to_string());
    }
    if cfg.cooldown_minutes < 15 {
        result.warnings.push(format!(
            "[abuseipdb] cooldown_minutes = {} is below AbuseIPDB's 15-minute per-IP limit; duplicates will be rejected",
            cfg.cooldown_minutes
        ));
    }
    const SPOOFABLE_OR_INDIRECT: &[&str] = &[
        "port_scan",
        "syn_flood",
        "threat_intel_match",
        "tor_exit",
        "c2_beacon",
        "suspicious_connection",
        "new_outbound_destination",
    ];
    for t in &cfg.report_threat_types {
        if SPOOFABLE_OR_INDIRECT.contains(&t.trim()) {
            result.warnings.push(format!(
                "[abuseipdb] report_threat_types includes '{}', which may be spoofed or not an observed inbound attack; reports could hit innocent IPs",
                t
            ));
        }
    }
    if cfg.report_threat_types.is_empty() {
        result.warnings.push(
            "[abuseipdb] report_threat_types is empty, so nothing will be reported".to_string(),
        );
    }
    for (key, cats) in &cfg.categories {
        if cats.is_empty() || cats.iter().any(|c| !(1..=23).contains(c)) {
            result.errors.push(format!(
                "[abuseipdb] categories.{} must be a non-empty list of ids 1-23",
                key
            ));
        }
    }
}

fn validate_general(config: &AegisConfig, result: &mut ValidationResult) {
    let valid_modules = [
        "network",
        "process",
        "file_integrity",
        "auth",
        "web",
        "threat_intel",
        "anomaly",
        "honeypot",
        "cert",
        "dns",
        "rootkit",
        "ssh_session",
        "tls_fingerprint",
        "yara_scan",
        "nginx_audit",
    ];
    for module in &config.general.modules {
        if !valid_modules.contains(&module.as_str()) {
            result.errors.push(format!(
                "[general] Unknown module name: '{}'. Valid modules: {}",
                module,
                valid_modules.join(", ")
            ));
        }
    }

    let mut intervals: Vec<_> = config.general.scan_intervals.iter().collect();
    intervals.sort();
    for (module, secs) in intervals {
        if *secs < 1 {
            result.errors.push(format!(
                "[general.scan_intervals] '{}' = {}: minimum is 1 second",
                module, secs
            ));
        }
        if module != "default" && !valid_modules.contains(&module.as_str()) {
            result.warnings.push(format!(
                "[general.scan_intervals] Unknown module '{}' (ignored)",
                module
            ));
        }
    }

    if config.general.config_version < crate::config::schema::CURRENT_CONFIG_VERSION {
        result.warnings.push(format!(
            "[general] config_version {} is older than {}: run 'sudo aegis config-upgrade'",
            config.general.config_version,
            crate::config::schema::CURRENT_CONFIG_VERSION
        ));
    }

    let valid_levels = ["trace", "debug", "info", "warn", "error"];
    if !valid_levels.contains(&config.general.log_level.as_str()) {
        result.errors.push(format!(
            "[general] Invalid log_level: '{}'. Valid levels: {}",
            config.general.log_level,
            valid_levels.join(", ")
        ));
    }

    if Scheduler::parse_duration(&config.general.dedup_ttl).is_err() {
        result.errors.push(format!(
            "[general] Invalid dedup_ttl: '{}'. Use format like '1h', '30m', '0s'",
            config.general.dedup_ttl
        ));
    }

    // Warning: check if data_dir is writable
    let data_dir = resolve_path(&config.general.data_dir);
    if data_dir.exists()
        && data_dir
            .metadata()
            .map(|m| m.permissions().readonly())
            .unwrap_or(false)
    {
        result.warnings.push(format!(
            "[general] data_dir '{}' is not writable",
            data_dir.display()
        ));
    }
}

fn validate_network(config: &AegisConfig, result: &mut ValidationResult) {
    if !config.network.enabled {
        return;
    }
    if config.network.syn_flood_threshold == 0 {
        result.warnings.push(
            "[network] syn_flood_threshold is 0, SYN flood detection effectively disabled"
                .to_string(),
        );
    }
    if config.network.port_scan_threshold == 0 {
        result.warnings.push(
            "[network] port_scan_threshold is 0, port scan detection effectively disabled"
                .to_string(),
        );
    }
    for port in &config.network.known_outbound_ports {
        if *port == 0 {
            result.errors.push(
                "[network] known_outbound_ports contains port 0, which is invalid".to_string(),
            );
        }
    }
    // v4 WP-D: new_outbound_alert_severity must be a known severity.
    if ThreatSeverity::from_str_loose(&config.network.new_outbound_alert_severity).is_none() {
        result.errors.push(format!(
            "[network] new_outbound_alert_severity '{}' is invalid; expected one of \
             info, low, medium, high, critical",
            config.network.new_outbound_alert_severity
        ));
    }
    // v2.6.1: validate excluded_destinations CIDRs and refuse public ranges.
    // This list is meant for "obviously not a remote attacker" address space
    // (loopback, link-local, optionally an internal management VLAN). Letting
    // it cover public CIDRs would silently disable threat detection for those
    // IPs — exactly the failure mode the safety pin exists to prevent.
    for cidr_str in &config.network.excluded_destinations {
        let parsed: Result<ipnet::IpNet, _> = cidr_str.parse();
        let parsed = match parsed {
            Ok(n) => n,
            Err(_) => match cidr_str.parse::<IpAddr>() {
                Ok(ip) => ipnet::IpNet::new(ip, if ip.is_ipv4() { 32 } else { 128 }).unwrap(),
                Err(_) => {
                    result.errors.push(format!(
                        "[network] Invalid excluded_destinations CIDR: '{}'",
                        cidr_str
                    ));
                    continue;
                }
            },
        };
        // Refuse any entry whose network address is not in a private/loopback
        // /link-local/ULA range. Reuses util::ip::is_private which already
        // covers RFC1918 + loopback + link-local + ULA. A public CIDR here
        // is almost certainly a misconfiguration: it would disable network
        // detection AND block_ip() against that range entirely.
        if !crate::util::ip::is_private(&parsed.network()) {
            result.errors.push(format!(
                "[network] excluded_destinations entry '{}' is not loopback/link-local/private; \
                 refusing to disable detection for a public range. Use [response] whitelist \
                 (user-curated never-block) or [response] well_known_destinations (CDN ranges) \
                 for public IPs.",
                cidr_str
            ));
        }
    }
}

fn validate_process(config: &AegisConfig, result: &mut ValidationResult) {
    if !config.process.enabled {
        return;
    }
    if config.process.miner_cpu_threshold <= 0.0 || config.process.miner_cpu_threshold > 100.0 {
        result.errors.push(format!(
            "[process] miner_cpu_threshold must be between 0 and 100, got {}",
            config.process.miner_cpu_threshold
        ));
    }
    for dir in &config.process.suspicious_dirs {
        let path = Path::new(dir);
        if !path.is_absolute() {
            result.warnings.push(format!(
                "[process] suspicious_dirs entry '{}' is not an absolute path",
                dir
            ));
        }
    }
    // v4 WP-D: benign_exec_patterns must be valid regexes. An invalid entry
    // is skipped at runtime, which would silently re-enable kills of the
    // binaries it was meant to exempt.
    for pat in &config.process.benign_exec_patterns {
        if let Err(e) = regex::Regex::new(pat) {
            result.errors.push(format!(
                "[process] benign_exec_patterns entry '{}' is not a valid regex: {}",
                pat, e
            ));
        }
    }
    // v2.6.2: dev_parent_allowlist must be process basenames, not paths.
    // A path-like entry would never match `parent_name` (which comes from
    // /proc/[pid]/comm and is a basename) and would silently disable the
    // demotion for that name.
    for entry in &config.process.dev_parent_allowlist {
        let trimmed = entry.trim();
        if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains('\\') || trimmed != entry
        {
            result.warnings.push(format!(
                "[process] dev_parent_allowlist entry '{}' is path-like or has whitespace; \
                 expected a bare process basename (e.g. 'claude', 'code', 'nvim'). Ignored.",
                entry
            ));
        }
    }
}

fn validate_file_integrity(config: &AegisConfig, result: &mut ValidationResult) {
    if !config.file_integrity.enabled {
        return;
    }
    let mode = config.file_integrity.mode.as_str();
    if !matches!(mode, "smart" | "classic") {
        result.errors.push(format!(
            "[file_integrity] mode = '{mode}' is not valid; use \"smart\" or \"classic\""
        ));
    }
    if mode == "smart" {
        for p in &config.file_integrity.extra_paths {
            if !resolve_path(p).exists() {
                result
                    .warnings
                    .push(format!("[file_integrity] extra_path '{p}' does not exist"));
            }
        }
        return;
    }
    for wp in &config.file_integrity.watch_paths {
        let path = resolve_path(wp);
        if !path.exists() {
            result.warnings.push(format!(
                "[file_integrity] watch_path '{}' does not exist",
                wp
            ));
        }
    }
}

fn validate_auth(config: &AegisConfig, result: &mut ValidationResult) {
    if !config.auth.enabled {
        return;
    }
    if config.auth.brute_force_threshold == 0 {
        result.warnings.push(
            "[auth] brute_force_threshold is 0, brute force detection effectively disabled"
                .to_string(),
        );
    }
    if !matches!(
        config.auth.journald.trim().to_ascii_lowercase().as_str(),
        "auto" | "on" | "off" | "true" | "false" | "yes" | "no" | "always" | "never" | ""
    ) {
        result.warnings.push(format!(
            "[auth] journald = '{}' is not one of auto|on|off; using auto",
            config.auth.journald
        ));
    }
    for lp in &config.auth.log_paths {
        let path = Path::new(lp);
        if !path.exists() {
            result.warnings.push(format!(
                "[auth] log_path '{}' does not exist (may be normal on some distros)",
                lp
            ));
        }
    }
}

fn validate_web(config: &AegisConfig, result: &mut ValidationResult) {
    if !config.web.enabled {
        return;
    }
    for lp in &config.web.access_log_paths {
        let path = Path::new(lp);
        if !path.exists() {
            result
                .warnings
                .push(format!("[web] access_log_path '{}' does not exist", lp));
        }
    }
    if config.web.ddos_threshold == 0 {
        result
            .warnings
            .push("[web] ddos_threshold is 0, DDoS detection effectively disabled".to_string());
    }
    if config.web.ddos_high_traffic_paths.is_empty() {
        result.warnings.push(
            "[web] ddos_high_traffic_paths is empty — WebSocket/streaming paths will use auto-detection. \
             Set explicitly for better control (e.g. [\"/ws/\", \"/api/chat\"])"
                .to_string(),
        );
    }

    // Per-endpoint thresholds: validate path, threshold, match_type, and duplicates.
    let mut seen: std::collections::HashSet<(&str, &str)> = std::collections::HashSet::new();
    for (i, ep) in config.web.endpoint_thresholds.iter().enumerate() {
        if ep.path.trim().is_empty() {
            result
                .errors
                .push(format!("[web.endpoint_thresholds[{}]] path is empty", i));
            continue;
        }
        if !ep.path.starts_with('/') {
            result.errors.push(format!(
                "[web.endpoint_thresholds[{}]] path '{}' must start with '/'",
                i, ep.path
            ));
        }
        if ep.threshold == 0 {
            result.errors.push(format!(
                "[web.endpoint_thresholds[{}]] threshold for '{}' must be > 0",
                i, ep.path
            ));
        }
        if ep.match_type != "exact" && ep.match_type != "prefix" {
            result.errors.push(format!(
                "[web.endpoint_thresholds[{}]] match_type for '{}' must be \"exact\" or \"prefix\", got \"{}\"",
                i, ep.path, ep.match_type
            ));
        }
        if !seen.insert((ep.path.as_str(), ep.match_type.as_str())) {
            result.errors.push(format!(
                "[web.endpoint_thresholds[{}]] duplicate rule for path '{}' (match_type={})",
                i, ep.path, ep.match_type
            ));
        }
    }
}

fn validate_threat_intel(config: &AegisConfig, result: &mut ValidationResult) {
    if !config.threat_intel.enabled {
        return;
    }
    if Scheduler::parse_duration(&config.threat_intel.update_interval).is_err() {
        result.errors.push(format!(
            "[threat_intel] Invalid update_interval: '{}'. Use format like '6h', '30m'",
            config.threat_intel.update_interval
        ));
    }
    for (name, feed) in &config.threat_intel.feeds {
        if feed.enabled && feed.url.is_empty() {
            result.errors.push(format!(
                "[threat_intel.feeds.{}] Feed is enabled but URL is empty",
                name
            ));
        }
        if feed.enabled && !feed.url.starts_with("http://") && !feed.url.starts_with("https://") {
            result.errors.push(format!(
                "[threat_intel.feeds.{}] Feed URL does not start with http:// or https://",
                name
            ));
        }
        if feed.weight > 100 {
            result.errors.push(format!(
                "[threat_intel.feeds.{}] Weight {} exceeds maximum of 100",
                name, feed.weight
            ));
        }
    }
}

fn validate_response(config: &AegisConfig, result: &mut ValidationResult) {
    if !config.response.enabled {
        return;
    }
    let valid_backends = ["auto", "nftset", "iptables", "nftables", "ufw"];
    if !valid_backends.contains(&config.response.firewall_backend.as_str()) {
        result.errors.push(format!(
            "[response] Invalid firewall_backend: '{}'. Valid: {}",
            config.response.firewall_backend,
            valid_backends.join(", ")
        ));
    }
    if !matches!(
        config.response.port_scan_kernel_action.as_str(),
        "alert" | "block"
    ) {
        result.errors.push(format!(
            "[response] Invalid port_scan_kernel_action: '{}'. Valid: alert, block",
            config.response.port_scan_kernel_action
        ));
    }

    let nb = &config.response.nginx_blocklist;
    if nb.enabled {
        use crate::response::nginx_blocklist as nbl;
        if !nbl::blocklist_path_allowed(&nb.path) {
            result.errors.push(format!(
                "[response.nginx_blocklist] path '{}' not allowed: must be an absolute .conf file under {}",
                nb.path,
                nbl::ALLOWED_PATH_DIRS.join(" or ")
            ));
        }
        if !nbl::reload_command_allowed(&nb.reload_command) {
            result.errors.push(format!(
                "[response.nginx_blocklist] reload_command {:?} not allowed. Allowed: {}",
                nb.reload_command,
                nbl::ALLOWED_RELOAD_COMMANDS
                    .iter()
                    .map(|c| format!("{:?}", c))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }

    if Scheduler::parse_duration(&config.response.default_block_duration).is_err() {
        result.errors.push(format!(
            "[response] Invalid default_block_duration: '{}'",
            config.response.default_block_duration
        ));
    }

    for cidr_str in &config.response.whitelist {
        if cidr_str.parse::<ipnet::IpNet>().is_err() && cidr_str.parse::<IpAddr>().is_err() {
            result
                .errors
                .push(format!("[response] Invalid whitelist CIDR: '{}'", cidr_str));
        }
    }

    let valid_actions = ["log", "alert", "block", "kill", "block+kill", "quarantine"];
    for (key, action) in &config.response.overrides {
        if ThreatType::from_config_key(key).is_none() {
            result.warnings.push(format!(
                "[response.overrides] Unknown threat type key: '{}'",
                key
            ));
        }
        if !valid_actions.contains(&action.to_lowercase().as_str()) {
            result.errors.push(format!(
                "[response.overrides] Invalid action '{}' for key '{}'. Valid: {}",
                action,
                key,
                valid_actions.join(", ")
            ));
        }
    }

    // Repeat offender validation
    if config.response.repeat_offender_threshold > 0 {
        if Scheduler::parse_duration(&config.response.repeat_offender_window).is_err() {
            result.errors.push(format!(
                "[response] Invalid repeat_offender_window: '{}'. Use format like '30d', '7d'",
                config.response.repeat_offender_window
            ));
        }
    } else {
        result.warnings.push(
            "[response] repeat_offender_threshold is 0, auto-escalation to permanent ban is disabled"
                .to_string(),
        );
    }
    if config.response.max_strike_records == 0 {
        result.warnings.push(
            "[response] max_strike_records is 0, strike history will not be retained".to_string(),
        );
    }

    // GeoIP validation
    if config.response.geoip.enabled {
        let db_path = resolve_path(&config.response.geoip.database_path);
        if !db_path.exists() {
            result.errors.push(format!(
                "[response.geoip] Database file not found: '{}'",
                db_path.display()
            ));
        }
        if config.response.geoip.blocked_countries.is_empty()
            && config.response.geoip.allowed_countries.is_empty()
        {
            result.warnings.push(
                "[response.geoip] GeoIP enabled but no blocked or allowed countries configured"
                    .to_string(),
            );
        }
    }
}

fn validate_alerting(config: &AegisConfig, result: &mut ValidationResult) {
    // Email
    if config.alerting.email.enabled {
        if config.alerting.email.smtp_host.is_empty()
            || config.alerting.email.smtp_host == "smtp.example.com"
        {
            result
                .errors
                .push("[alerting.email] Email enabled but smtp_host is not configured".to_string());
        }
        if config.alerting.email.to.is_empty() {
            result.errors.push(
                "[alerting.email] Email enabled but no recipients (to) configured".to_string(),
            );
        }
        if config.alerting.email.from.is_empty()
            || config.alerting.email.from == "aegis@yourdomain.com"
        {
            result.warnings.push(
                "[alerting.email] Email 'from' address appears to be the default placeholder"
                    .to_string(),
            );
        }
        if ThreatSeverity::from_str_loose(&config.alerting.email.min_severity).is_none() {
            result.errors.push(format!(
                "[alerting.email] Invalid min_severity: '{}'",
                config.alerting.email.min_severity
            ));
        }
        if Scheduler::parse_duration(&config.alerting.email.cooldown).is_err() {
            result.errors.push(format!(
                "[alerting.email] Invalid cooldown duration: '{}'",
                config.alerting.email.cooldown
            ));
        }
        // Warning if no password env var is set
        if std::env::var("AEGIS_SMTP_PASSWORD").is_err()
            && std::env::var("SMTP_PASSWORD").is_err()
            && config.alerting.email.smtp_password.is_empty()
        {
            result.warnings.push(
                "[alerting.email] No SMTP password set (AEGIS_SMTP_PASSWORD env var or config)"
                    .to_string(),
            );
        }
    }

    // Webhook
    if config.alerting.webhook.enabled {
        if config.alerting.webhook.url.is_empty() {
            result
                .errors
                .push("[alerting.webhook] Webhook enabled but URL is empty".to_string());
        } else if !config.alerting.webhook.url.starts_with("http://")
            && !config.alerting.webhook.url.starts_with("https://")
        {
            result.errors.push(
                "[alerting.webhook] Webhook URL does not start with http:// or https://"
                    .to_string(),
            );
        }
        if ThreatSeverity::from_str_loose(&config.alerting.webhook.min_severity).is_none() {
            result.errors.push(format!(
                "[alerting.webhook] Invalid min_severity: '{}'",
                config.alerting.webhook.min_severity
            ));
        }
    }

    // Slack
    if config.alerting.slack.enabled {
        if config.alerting.slack.webhook_url.is_empty() {
            result
                .errors
                .push("[alerting.slack] Slack enabled but webhook_url is empty".to_string());
        }
        if ThreatSeverity::from_str_loose(&config.alerting.slack.min_severity).is_none() {
            result.errors.push(format!(
                "[alerting.slack] Invalid min_severity: '{}'",
                config.alerting.slack.min_severity
            ));
        }
    }

    // Telegram
    if config.alerting.telegram.enabled {
        let token = std::env::var("AEGIS_TELEGRAM_BOT_TOKEN")
            .unwrap_or_else(|_| config.alerting.telegram.bot_token.clone());
        if token.is_empty() {
            result.errors.push(
                "[alerting.telegram] Telegram enabled but bot_token is empty (set AEGIS_TELEGRAM_BOT_TOKEN env var)"
                    .to_string(),
            );
        }
        if config.alerting.telegram.chat_id.is_empty() {
            result
                .errors
                .push("[alerting.telegram] Telegram enabled but chat_id is empty".to_string());
        }
        if ThreatSeverity::from_str_loose(&config.alerting.telegram.min_severity).is_none() {
            result.errors.push(format!(
                "[alerting.telegram] Invalid min_severity: '{}'",
                config.alerting.telegram.min_severity
            ));
        }
    }
}

fn validate_anomaly(config: &AegisConfig, result: &mut ValidationResult) {
    if !config.anomaly.enabled {
        return;
    }
    if config.anomaly.normal_login_hours.len() != 2 {
        result.errors.push(
            "[anomaly] normal_login_hours must have exactly 2 elements [start, end]".to_string(),
        );
    } else {
        let start = config.anomaly.normal_login_hours[0];
        let end = config.anomaly.normal_login_hours[1];
        if start > 23 || end > 23 {
            result.errors.push(format!(
                "[anomaly] normal_login_hours values must be 0-23, got [{}, {}]",
                start, end
            ));
        }
    }
}

fn validate_honeypot(config: &AegisConfig, result: &mut ValidationResult) {
    if !config.honeypot.enabled {
        return;
    }
    if config.honeypot.ports.is_empty() {
        result
            .warnings
            .push("[honeypot] Honeypot enabled but no ports configured".to_string());
    }
    for port in &config.honeypot.ports {
        if *port == 0 || *port == 22 {
            result.errors.push(format!(
                "[honeypot] Port {} is invalid or conflicts with real SSH",
                port
            ));
        }
        if *port < 1024 {
            result.warnings.push(format!(
                "[honeypot] Port {} requires root/CAP_NET_BIND_SERVICE",
                port
            ));
        }
    }
}

fn validate_dashboard(config: &AegisConfig, result: &mut ValidationResult) {
    if !config.dashboard.enabled {
        return;
    }
    if config.dashboard.port == 0 {
        result
            .errors
            .push("[dashboard] Port 0 is invalid".to_string());
    }
    if config.dashboard.bind != "127.0.0.1" && config.dashboard.bind != "::1" {
        result.warnings.push(format!(
            "[dashboard] bind address '{}' is not localhost - dashboard will be network accessible",
            config.dashboard.bind
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::schema::AegisConfig;

    #[test]
    fn test_cloudflare_validation() {
        use crate::config::schema::CloudflareAccountConfig;
        let mut c = AegisConfig::default();
        c.cloudflare.enabled = true;
        let r = validate_config(&c);
        assert!(r
            .errors
            .iter()
            .any(|e| e.contains("no [[cloudflare.accounts]]")));

        c.cloudflare.accounts = vec![CloudflareAccountConfig {
            account_id: "0123456789abcdef0123456789abcdef".into(),
            ..Default::default()
        }];
        let r = validate_config(&c);
        assert!(
            !r.errors.iter().any(|e| e.contains("[cloudflare]")),
            "{:?}",
            r.errors
        );

        c.cloudflare.list_name = "Bad-Name".into();
        c.cloudflare.rule_action = "drop".into();
        c.cloudflare.accounts.push(c.cloudflare.accounts[0].clone());
        c.cloudflare.accounts[0].account_id = "nothex".into();
        let r = validate_config(&c);
        let joined = r.errors.join("\n");
        for needle in [
            "list_name",
            "rule_action",
            "32 hex digits",
            "duplicate account name",
        ] {
            assert!(joined.contains(needle), "missing {needle}: {joined}");
        }
    }

    #[test]
    fn test_default_config_validates() {
        let config = AegisConfig::default();
        let result = validate_config(&config);
        // Default config should have no errors (may have warnings for missing files)
        assert!(result.errors.is_empty(), "Errors: {:?}", result.errors);
    }

    #[test]
    fn test_shipped_toml_matches_wpd_defaults() {
        let shipped: AegisConfig = toml::from_str(include_str!("../../aegis.toml")).unwrap();
        let d = AegisConfig::default();
        assert_eq!(
            shipped.process.benign_exec_patterns,
            d.process.benign_exec_patterns
        );
        assert!(shipped.process.protect_user_sessions);
        assert_eq!(
            shipped.network.new_outbound_ignore_processes,
            d.network.new_outbound_ignore_processes
        );
        assert_eq!(shipped.network.new_outbound_alert_severity, "info");
        assert_eq!(
            shipped
                .response
                .overrides
                .get("hidden_process")
                .map(String::as_str),
            Some("alert")
        );
        assert!(validate_config(&shipped).errors.is_empty());
    }

    #[test]
    fn test_wpd_invalid_benign_pattern_and_severity() {
        let mut config = AegisConfig::default();
        config.process.benign_exec_patterns.push("([".into());
        config.network.new_outbound_alert_severity = "loud".into();
        let result = validate_config(&config);
        assert!(result
            .errors
            .iter()
            .any(|e| e.contains("benign_exec_patterns")));
        assert!(result
            .errors
            .iter()
            .any(|e| e.contains("new_outbound_alert_severity")));
    }

    #[test]
    fn test_invalid_module_name() {
        let mut config = AegisConfig::default();
        config
            .general
            .modules
            .push("nonexistent_module".to_string());
        let result = validate_config(&config);
        assert!(result
            .errors
            .iter()
            .any(|e| e.contains("nonexistent_module")));
    }

    #[test]
    fn test_invalid_log_level() {
        let mut config = AegisConfig::default();
        config.general.log_level = "verbose".to_string();
        let result = validate_config(&config);
        assert!(result.errors.iter().any(|e| e.contains("log_level")));
    }

    #[test]
    fn test_scan_intervals_validation() {
        let mut config = AegisConfig::default();
        assert!(validate_config(&config).errors.is_empty());
        config.general.scan_intervals.insert("web".into(), 0);
        config.general.scan_intervals.insert("bogus".into(), 5);
        let result = validate_config(&config);
        assert!(result
            .errors
            .iter()
            .any(|e| e.contains("scan_intervals") && e.contains("'web'")));
        assert!(result.warnings.iter().any(|w| w.contains("'bogus'")));
        // The engine never sees a zero period even when validation fails.
        assert_eq!(
            config.general.scan_interval_for("web"),
            std::time::Duration::from_secs(1)
        );
    }

    #[test]
    fn test_scan_interval_defaults_and_fallbacks() {
        use std::time::Duration;
        let d = AegisConfig::default();
        let g = &d.general;
        assert_eq!(g.scan_interval_for("auth"), Duration::from_secs(2));
        assert_eq!(g.scan_interval_for("web"), Duration::from_secs(2));
        assert_eq!(g.scan_interval_for("network"), Duration::from_secs(15));
        assert_eq!(g.scan_interval_for("process"), Duration::from_secs(15));
        assert_eq!(g.scan_interval_for("threat_intel"), Duration::from_secs(30));
        assert_eq!(g.scan_interval_for("anomaly"), Duration::from_secs(60));
        assert_eq!(g.scan_interval_for("cert"), Duration::from_secs(60));

        // A partial table overrides only what it lists.
        let partial: AegisConfig =
            toml::from_str("[general.scan_intervals]\nweb = 5\ndefault = 120\n").unwrap();
        let g = &partial.general;
        assert_eq!(g.scan_interval_for("web"), Duration::from_secs(5));
        assert_eq!(g.scan_interval_for("auth"), Duration::from_secs(2));
        assert_eq!(g.scan_interval_for("cert"), Duration::from_secs(120));

        // Shipped file and Default agree.
        let shipped: AegisConfig = toml::from_str(include_str!("../../aegis.toml")).unwrap();
        assert_eq!(shipped.general.scan_intervals, d.general.scan_intervals);
        assert_eq!(
            shipped.general.config_version,
            crate::config::schema::CURRENT_CONFIG_VERSION
        );
    }

    #[test]
    fn test_config_version_absent_is_legacy() {
        let legacy: AegisConfig = toml::from_str("[general]\nlog_level = \"info\"\n").unwrap();
        assert_eq!(legacy.general.config_version, 0);
        assert!(validate_config(&legacy)
            .warnings
            .iter()
            .any(|w| w.contains("config-upgrade")));
        assert_eq!(
            AegisConfig::default().general.config_version,
            crate::config::schema::CURRENT_CONFIG_VERSION
        );
    }

    #[test]
    fn test_invalid_firewall_backend() {
        let mut config = AegisConfig::default();
        config.response.firewall_backend = "pf".to_string();
        let result = validate_config(&config);
        assert!(result.errors.iter().any(|e| e.contains("firewall_backend")));
    }

    #[test]
    fn test_port_scan_kernel_action_values() {
        for (v, ok) in [("alert", true), ("block", true), ("kill", false)] {
            let mut config = AegisConfig::default();
            config.response.port_scan_kernel_action = v.to_string();
            let bad = validate_config(&config)
                .errors
                .iter()
                .any(|e| e.contains("port_scan_kernel_action"));
            assert_eq!(!bad, ok, "{v}");
        }
    }

    #[test]
    fn test_v4_firewall_backends_are_valid() {
        for backend in ["auto", "nftset", "iptables", "nftables", "ufw"] {
            let mut config = AegisConfig::default();
            config.response.firewall_backend = backend.to_string();
            let result = validate_config(&config);
            assert!(
                !result.errors.iter().any(|e| e.contains("firewall_backend")),
                "{backend} rejected"
            );
        }
    }

    #[test]
    fn test_shipped_config_parses_with_v4_response_keys() {
        let config: AegisConfig = toml::from_str(include_str!("../../aegis.toml")).unwrap();
        assert_eq!(config.response.firewall_backend, "auto");
        assert!(config.response.preemptive_feed_block);
        assert_eq!(config.response.preemptive_min_weight, 90);
        assert_eq!(config.response.port_scan_distinct_ports, 15);
        assert!(config
            .response
            .inbound_never_block
            .iter()
            .any(|c| c == "2606:4700::/32"));
    }

    #[test]
    fn test_invalid_whitelist_cidr() {
        let mut config = AegisConfig::default();
        config.response.whitelist.push("not-a-cidr".to_string());
        let result = validate_config(&config);
        assert!(result.errors.iter().any(|e| e.contains("whitelist CIDR")));
    }

    #[test]
    fn test_invalid_repeat_offender_window() {
        let mut config = AegisConfig::default();
        config.response.repeat_offender_threshold = 3;
        config.response.repeat_offender_window = "invalid".to_string();
        let result = validate_config(&config);
        assert!(result
            .errors
            .iter()
            .any(|e| e.contains("repeat_offender_window")));
    }

    #[test]
    fn test_zero_threshold_warning() {
        let mut config = AegisConfig::default();
        config.response.repeat_offender_threshold = 0;
        let result = validate_config(&config);
        assert!(result
            .warnings
            .iter()
            .any(|w| w.contains("auto-escalation")));
    }

    #[test]
    fn test_email_enabled_no_host() {
        let mut config = AegisConfig::default();
        config.alerting.email.enabled = true;
        let result = validate_config(&config);
        assert!(result.errors.iter().any(|e| e.contains("smtp_host")));
    }

    #[test]
    fn test_webhook_enabled_no_url() {
        let mut config = AegisConfig::default();
        config.alerting.webhook.enabled = true;
        let result = validate_config(&config);
        assert!(result
            .errors
            .iter()
            .any(|e| e.contains("Webhook enabled but URL")));
    }

    #[test]
    fn test_abuseipdb_disabled_never_errors() {
        let mut config = AegisConfig::default();
        config.abuseipdb.api_key = "bad key!".into();
        config.abuseipdb.min_severity = "bogus".into();
        let result = validate_config(&config);
        assert!(!result.errors.iter().any(|e| e.contains("[abuseipdb]")));
    }

    #[test]
    fn test_abuseipdb_key_format() {
        assert!(is_plausible_abuseipdb_key(&"a1".repeat(40)));
        assert!(is_plausible_abuseipdb_key(&"x".repeat(20)));
        assert!(!is_plausible_abuseipdb_key(&"x".repeat(19)));
        assert!(!is_plausible_abuseipdb_key(&"x".repeat(129)));
        assert!(!is_plausible_abuseipdb_key("abcdefghijklmnopqrst-uvw"));
        assert!(!is_plausible_abuseipdb_key(""));
    }

    #[test]
    fn test_abuseipdb_enabled_validation() {
        // Only meaningful when the env override is absent.
        if std::env::var("AEGIS_ABUSEIPDB_KEY").is_ok() {
            return;
        }
        let mut config = AegisConfig::default();
        config.abuseipdb.enabled = true;
        let result = validate_config(&config);
        assert!(result
            .errors
            .iter()
            .any(|e| e.contains("[abuseipdb]") && e.contains("api_key is empty")));

        config.abuseipdb.api_key = "short".into();
        let result = validate_config(&config);
        assert!(result
            .errors
            .iter()
            .any(|e| e.contains("does not look valid") && !e.contains("short")));

        config.abuseipdb.api_key = "0123456789abcdef".repeat(5);
        config
            .abuseipdb
            .categories
            .insert("port_scan".into(), vec![99]);
        config.abuseipdb.cooldown_minutes = 5;
        let result = validate_config(&config);
        assert!(result
            .errors
            .iter()
            .any(|e| e.contains("categories.port_scan")));
        assert!(result
            .warnings
            .iter()
            .any(|w| w.contains("cooldown_minutes")));

        config
            .abuseipdb
            .categories
            .insert("port_scan".into(), vec![14]);
        let result = validate_config(&config);
        assert!(!result.errors.iter().any(|e| e.contains("[abuseipdb]")));
    }
}
