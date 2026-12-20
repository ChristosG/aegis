//! /defense: AbuseIPDB reporting controls plus firewall & reputation stats.
//!
//! The AbuseIPDB API key is write-only from the UI: `GET` endpoints return
//! only `key_set` and a last-4 hint. Updates go through the on-disk config
//! (toml_edit, comments preserved), are validated before anything is written,
//! written atomically (temp file + rename), and mirrored into the live
//! `AppState` config, which the daemon reads at report time. So a toggle
//! applies immediately, and the file keeps it across restarts.

use std::path::Path;

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{Html, Json},
};
use chrono::Utc;
use serde::Deserialize;

use crate::alerting::abuseipdb;
use crate::config::defaults::{find_system_config_path, resolve_path};
use crate::config::schema::AegisConfig;
use crate::config::validate::{is_plausible_abuseipdb_key, validate_config};
use crate::core::state::AppState;
use crate::core::threat::ThreatSeverity;
use crate::web::server::AppContext;
use crate::web::templates;

type ApiResult = Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)>;

fn api_error(
    code: StatusCode,
    message: impl Into<String>,
) -> (StatusCode, Json<serde_json::Value>) {
    (
        code,
        Json(serde_json::json!({ "status": "error", "message": message.into() })),
    )
}

// ─── HTML page ────────────────────────────────────────────────────────────

pub async fn defense_page(State(ctx): State<AppContext>) -> Html<String> {
    let token = if ctx.auth_required {
        &ctx.api_token
    } else {
        ""
    };
    Html(templates::render_defense_page(DEFENSE_PAGE_CONTENT, token))
}

/// Static skeleton only; all dynamic values are filled in by app.js via
/// textContent (never innerHTML) from /api/defense.
const DEFENSE_PAGE_CONTENT: &str = r##"
        <div class="section defense-card" id="defense-abuseipdb">
            <h3>AbuseIPDB reporting</h3>
            <p class="muted" style="font-size:13px;margin-bottom:12px">
                Optionally report attackers whose firewall block was installed to
                <a href="https://www.abuseipdb.com" target="_blank" rel="noopener noreferrer">AbuseIPDB</a>.
                Off by default. Only public, non-whitelisted IPs are reported; comments contain the
                threat type and the attacker's request path, never your hostnames, paths or IPs.
            </p>
            <div class="config-row">
                <span class="config-key">Reporting enabled</span>
                <label class="toggle-switch">
                    <input type="checkbox" id="abuse-enabled" aria-label="Enable AbuseIPDB reporting"/>
                    <span class="toggle-slider"></span>
                </label>
            </div>
            <div class="config-row">
                <span class="config-key">API key</span>
                <span class="config-value">
                    <span id="abuse-key-status">Loading...</span>
                    <input type="password" id="abuse-key-input" class="fw-input fw-input-wide"
                           autocomplete="off" spellcheck="false" placeholder="Paste a new API key"/>
                    <button onclick="abuseSaveKey()">Save key</button>
                    <button class="btn-sm" onclick="abuseClearKey()">Remove key</button>
                </span>
            </div>
            <div class="config-row">
                <span class="config-key">Minimum severity</span>
                <span class="config-value">
                    <select id="abuse-min-severity" class="fw-input">
                        <option value="low">low</option>
                        <option value="medium">medium</option>
                        <option value="high">high</option>
                        <option value="critical">critical</option>
                    </select>
                </span>
            </div>
            <div class="config-row">
                <span class="config-key">Reports today (UTC)</span>
                <span class="config-value" id="abuse-today">-</span>
            </div>
            <div id="abuse-msg" style="margin-top:8px;font-size:13px"></div>
            <h4 style="margin-top:16px">Last 20 reports</h4>
            <div id="abuse-recent">Loading...</div>
        </div>

        <div class="section defense-card" id="defense-firewall">
            <h3>Firewall &amp; Reputation</h3>
            <div class="cards" id="defense-stats"></div>
            <h4>Firewall sets</h4>
            <div id="defense-firewall-sets" class="muted">n/a</div>
            <h4 style="margin-top:12px">Top reputation scores</h4>
            <div id="defense-reputation" class="muted">n/a</div>
        </div>
    "##;

// ─── JSON builders (pure) ─────────────────────────────────────────────────

fn data_dir(config: &AegisConfig) -> std::path::PathBuf {
    resolve_path(&config.general.data_dir)
}

fn abuseipdb_status(config: &AegisConfig) -> serde_json::Value {
    let st = abuseipdb::load_state(&data_dir(config));
    abuseipdb::status_json(
        &config.abuseipdb,
        std::env::var(abuseipdb::KEY_ENV).ok(),
        &st,
        Utc::now(),
    )
}

/// Defense page payload. `firewall` is the live per-set element counts from
/// the active backend (null when unavailable); `reputation` is the top 20
/// scored IPs.
pub fn defense_json(
    state: &AppState,
    abuse: serde_json::Value,
    firewall: serde_json::Value,
) -> serde_json::Value {
    let now = Utc::now();
    let active: Vec<_> = state
        .blocked_ips
        .values()
        .filter(|b| b.expires_at.is_none_or(|e| e > now))
        .collect();
    let permanent = active.iter().filter(|b| b.expires_at.is_none()).count();
    let auto = active.iter().filter(|b| b.auto).count();
    let escalated = state
        .strike_history
        .values()
        .filter(|r| r.escalated)
        .count();
    let total_strikes: usize = state.strike_history.values().map(|r| r.strikes.len()).sum();
    serde_json::json!({
        "abuseipdb": abuse,
        "blocked": {
            "active": active.len(),
            "permanent": permanent,
            "temporary": active.len() - permanent,
            "auto": auto,
            "manual": active.len() - auto,
        },
        "strikes": {
            "tracked_ips": state.strike_history.len(),
            "escalated": escalated,
            "total_strikes": total_strikes,
            "threshold": state.config.response.repeat_offender_threshold,
        },
        "firewall_backend": state.config.response.firewall_backend,
        // { "backend": "nftset", "sets": { "block4": n, "feed4": n, ... } }
        "firewall": firewall,
        // WP-C: { "top": [ { "ip", "score", "signals": [{ "signal", "points" }] } ],
        //   "tracked_ips", "block_threshold", "half_life_minutes" }.
        "reputation": state.reputation.top_json(20, now),
    })
}

// ─── API: read ────────────────────────────────────────────────────────────

/// GET /api/abuseipdb: reporting status. Never includes the API key.
pub async fn api_abuseipdb_get(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let config = ctx.state.read().await.config.clone();
    Json(abuseipdb_status(&config))
}

/// GET /api/defense: everything the /defense page renders.
pub async fn api_defense(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let firewall = cached_firewall_stats(&ctx).await;
    let state = ctx.state.read().await;
    let abuse = abuseipdb_status(&state.config);
    Json(defense_json(&state, abuse, firewall))
}

/// How long one firewall stats snapshot is reused. Listing the nft table
/// (feed sets can hold thousands of CIDRs) on every dashboard poll would be
/// wasteful; 30 s is plenty for counters.
const FIREWALL_STATS_TTL: std::time::Duration = std::time::Duration::from_secs(30);

static FIREWALL_STATS_CACHE: std::sync::Mutex<Option<(std::time::Instant, serde_json::Value)>> =
    std::sync::Mutex::new(None);

/// Firewall stats from the response engine, cached for `FIREWALL_STATS_TTL`.
/// The backend shells out (`nft -j list table`), so it runs on the blocking
/// pool. Returns null if the backend reports nothing.
async fn cached_firewall_stats(ctx: &AppContext) -> serde_json::Value {
    if let Ok(guard) = FIREWALL_STATS_CACHE.lock() {
        if let Some((at, v)) = guard.as_ref() {
            if at.elapsed() < FIREWALL_STATS_TTL {
                return v.clone();
            }
        }
    }
    let engine = std::sync::Arc::clone(&ctx.response_engine);
    let stats = tokio::task::spawn_blocking(move || engine.firewall_stats())
        .await
        .ok();
    let v = match stats {
        Some(s) if !s.backend.is_empty() => {
            serde_json::to_value(&s).unwrap_or(serde_json::Value::Null)
        }
        _ => serde_json::Value::Null,
    };
    if let Ok(mut guard) = FIREWALL_STATS_CACHE.lock() {
        *guard = Some((std::time::Instant::now(), v.clone()));
    }
    v
}

// ─── API: update ──────────────────────────────────────────────────────────

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbuseIpdbUpdate {
    pub enabled: Option<bool>,
    /// New key (write-only). Empty or absent = unchanged.
    pub api_key: Option<String>,
    /// Remove the stored key.
    #[serde(default)]
    pub clear_api_key: bool,
    pub min_severity: Option<String>,
}

/// Normalized, validated update.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ValidatedUpdate {
    pub enabled: Option<bool>,
    /// `Some("")` clears the key.
    pub api_key: Option<String>,
    pub min_severity: Option<String>,
}

pub fn validate_update(req: &AbuseIpdbUpdate) -> Result<ValidatedUpdate, String> {
    let key = req
        .api_key
        .as_deref()
        .map(str::trim)
        // A masked placeholder ("***") means "unchanged".
        .filter(|k| !k.is_empty() && !crate::config::redact::is_mask(k));
    if req.clear_api_key && key.is_some() {
        return Err("Send either api_key or clear_api_key, not both".into());
    }
    let api_key = match key {
        Some(k) if !is_plausible_abuseipdb_key(k) => {
            return Err(
                "API key format looks wrong (expected 20-128 letters and digits)".to_string(),
            );
        }
        Some(k) => Some(k.to_string()),
        None if req.clear_api_key => Some(String::new()),
        None => None,
    };
    let min_severity = match req.min_severity.as_deref() {
        None => None,
        Some(s) => match ThreatSeverity::from_str_loose(s.trim()) {
            Some(sev) => Some(sev.to_string()),
            None => return Err(format!("Invalid min_severity: {}", s.trim())),
        },
    };
    if req.enabled.is_none() && api_key.is_none() && min_severity.is_none() {
        return Err("Nothing to update".into());
    }
    Ok(ValidatedUpdate {
        enabled: req.enabled,
        api_key,
        min_severity,
    })
}

/// Apply an update to the config text (comments preserved) and validate the
/// result. Returns the new text, or the `[abuseipdb]` validation errors.
pub fn apply_update_to_toml(content: &str, upd: &ValidatedUpdate) -> Result<String, String> {
    let mut doc = content
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| format!("Failed to parse config: {}", e))?;
    if !doc.contains_key("abuseipdb") {
        doc["abuseipdb"] = toml_edit::Item::Table(toml_edit::Table::new());
    }
    let table = doc["abuseipdb"]
        .as_table_mut()
        .ok_or_else(|| "[abuseipdb] is not a table".to_string())?;
    if let Some(enabled) = upd.enabled {
        table["enabled"] = toml_edit::value(enabled);
    }
    if let Some(ref key) = upd.api_key {
        table["api_key"] = toml_edit::value(key.as_str());
    }
    if let Some(ref sev) = upd.min_severity {
        table["min_severity"] = toml_edit::value(sev.as_str());
    }
    let new_text = doc.to_string();

    let cfg: AegisConfig =
        toml::from_str(&new_text).map_err(|e| format!("Resulting config is invalid: {}", e))?;
    let errors: Vec<String> = validate_config(&cfg)
        .errors
        .into_iter()
        .filter(|e| e.starts_with("[abuseipdb]"))
        .collect();
    if errors.is_empty() {
        Ok(new_text)
    } else {
        Err(errors.join("; "))
    }
}

/// Write `content` to `path` atomically, keeping owner and mode. When the
/// file holds a secret, group/other permissions are removed.
pub fn atomic_write_config(path: &Path, content: &str, holds_secret: bool) -> std::io::Result<()> {
    use std::io::Write;
    let dir = path.parent().unwrap_or(Path::new("."));
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "aegis.toml".into());
    let tmp = dir.join(format!(".{}.tmp.{}", file_name, std::process::id()));
    let meta = std::fs::metadata(path).ok();
    // Remove a stale temp file from a crashed earlier write, then create the
    // new one exclusively with 0600 *before* any byte is written, so a secret
    // is never readable by others even transiently. The final mode is
    // widened afterwards only when the content holds no secret.
    let _ = std::fs::remove_file(&tmp);
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mut mode = meta.as_ref().map(|m| m.mode() & 0o7777).unwrap_or(0o600);
        if holds_secret {
            mode &= 0o700;
        }
        if let Err(e) = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode)) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        if let Some(m) = meta.as_ref() {
            // Best effort: keep the original owner when running as root.
            let _ = std::os::unix::fs::chown(&tmp, Some(m.uid()), Some(m.gid()));
        }
    }
    #[cfg(not(unix))]
    let _ = (meta, holds_secret);
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// True if the `Host` header names a loopback host (`localhost`,
/// `127.0.0.0/8`, `[::1]`), with or without a port.
pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim();
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return ip.is_loopback();
    }
    let name = if let Some(rest) = h.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        h.rsplit_once(':').map(|(n, _)| n).unwrap_or(h)
    };
    if name.eq_ignore_ascii_case("localhost") {
        return true;
    }
    name.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

/// Classify the configured dashboard bind address (an address, never a
/// `host:port`). Returns `false` only when the bind is a parseable
/// non-loopback address (e.g. `0.0.0.0`, a LAN IP) — the reverse-proxy case.
/// Loopback binds and anything unparseable fail CLOSED (Host check enforced).
pub fn bind_requires_loopback_host(bind: &str) -> bool {
    let b = bind.trim();
    let b = b
        .strip_prefix('[')
        .and_then(|r| r.strip_suffix(']'))
        .unwrap_or(b);
    if b.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match b.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => true,
    }
}

/// Defense in depth against DNS rebinding: when the dashboard is bound to a
/// loopback address, a state-changing request must carry a loopback `Host`
/// (a rebinding page would send its own domain). Non-loopback binds (e.g.
/// behind a reverse proxy) rely on token auth + the same-origin check.
pub fn host_allowed(headers: &HeaderMap, bind: &str) -> bool {
    if !bind_requires_loopback_host(bind) {
        return true;
    }
    headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .is_some_and(is_loopback_host)
}

/// Reject cross-site browser requests: if the browser sent an Origin, its
/// host must match the Host header; `Sec-Fetch-Site: cross-site` is refused.
pub fn is_same_origin(headers: &HeaderMap) -> bool {
    let get = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    if get("sec-fetch-site").is_some_and(|v| v.eq_ignore_ascii_case("cross-site")) {
        return false;
    }
    match get("origin") {
        None => true, // non-browser client (token auth still applies)
        Some(origin) => {
            let origin_host = origin
                .split_once("://")
                .map(|(_, rest)| rest)
                .unwrap_or("")
                .trim_end_matches('/');
            match get("host") {
                Some(host) => !origin_host.is_empty() && origin_host.eq_ignore_ascii_case(host),
                None => false,
            }
        }
    }
}

/// POST /api/abuseipdb: update enabled / api_key / min_severity.
pub async fn api_abuseipdb_update(
    State(ctx): State<AppContext>,
    headers: HeaderMap,
    Json(req): Json<AbuseIpdbUpdate>,
) -> ApiResult {
    if !is_same_origin(&headers) || !host_allowed(&headers, &ctx.config.dashboard.bind) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "Cross-origin request refused",
        ));
    }
    let upd = validate_update(&req).map_err(|m| api_error(StatusCode::BAD_REQUEST, m))?;

    let config_path = find_system_config_path()
        .ok_or_else(|| api_error(StatusCode::INTERNAL_SERVER_ERROR, "No config file found."))?;
    let content = std::fs::read_to_string(&config_path).map_err(|e| {
        tracing::warn!(error = %e, "Failed to read config file");
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to read config: {}", e),
        )
    })?;
    let new_text = apply_update_to_toml(&content, &upd)
        .map_err(|m| api_error(StatusCode::UNPROCESSABLE_ENTITY, m))?;
    let new_cfg: AegisConfig = toml::from_str(&new_text).map_err(|e| {
        api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("Resulting config is invalid: {}", e),
        )
    })?;
    let holds_secret = !new_cfg.abuseipdb.api_key.trim().is_empty();
    let write_path = config_path.clone();
    let write = tokio::task::spawn_blocking(move || {
        atomic_write_config(&write_path, &new_text, holds_secret)
    })
    .await;
    match write {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "Failed to write config file");
            return Err(api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to write config: {}", e),
            ));
        }
        Err(_) => {
            return Err(api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Config write task failed",
            ))
        }
    }

    // Mirror into the live config; the daemon reads it at report time.
    let config_snapshot = {
        let mut state = ctx.state.write().await;
        let live = &mut state.config.abuseipdb;
        if let Some(enabled) = upd.enabled {
            live.enabled = enabled;
        }
        if let Some(ref key) = upd.api_key {
            live.api_key = key.clone();
        }
        if let Some(ref sev) = upd.min_severity {
            live.min_severity = sev.clone();
        }
        state.config.clone()
    };
    // Log what changed, never the key.
    tracing::info!(
        enabled = ?upd.enabled,
        key_changed = upd.api_key.is_some(),
        min_severity = ?upd.min_severity,
        "AbuseIPDB settings updated via WebUI"
    );

    let status = abuseipdb_status(&config_snapshot);
    let env_override = status["key_source"] == "env";
    Ok(Json(serde_json::json!({
        "status": "ok",
        "applied_live": true,
        "requires_restart": false,
        "message": if env_override {
            "Saved. Note: AEGIS_ABUSEIPDB_KEY is set and overrides the stored key."
        } else {
            "Saved and applied."
        },
        "abuseipdb": status,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn validate_update_rules() {
        let ok = validate_update(&AbuseIpdbUpdate {
            enabled: Some(true),
            min_severity: Some("CRIT".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(ok.min_severity.as_deref(), Some("critical"));
        assert!(validate_update(&AbuseIpdbUpdate::default()).is_err());
        assert!(validate_update(&AbuseIpdbUpdate {
            api_key: Some("short".into()),
            ..Default::default()
        })
        .is_err());
        assert!(validate_update(&AbuseIpdbUpdate {
            api_key: Some(format!("{}<script>", KEY)),
            ..Default::default()
        })
        .is_err());
        assert!(validate_update(&AbuseIpdbUpdate {
            api_key: Some(KEY.into()),
            clear_api_key: true,
            ..Default::default()
        })
        .is_err());
        let clear = validate_update(&AbuseIpdbUpdate {
            clear_api_key: true,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(clear.api_key.as_deref(), Some(""));
        assert!(validate_update(&AbuseIpdbUpdate {
            min_severity: Some("extreme".into()),
            ..Default::default()
        })
        .is_err());
        // The mask placeholder is "unchanged", not a new key.
        assert!(validate_update(&AbuseIpdbUpdate {
            api_key: Some("***".into()),
            ..Default::default()
        })
        .is_err()); // nothing else to update
        let keep = validate_update(&AbuseIpdbUpdate {
            enabled: Some(false),
            api_key: Some("***".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(keep.api_key, None);
        // Unknown fields are rejected outright.
        assert!(serde_json::from_str::<AbuseIpdbUpdate>(r#"{"daily_limit": 5}"#).is_err());
    }

    #[test]
    fn apply_update_preserves_comments_and_validates() {
        let original = "# my comment\n[general]\nlog_level = \"info\"\n\n[abuseipdb]\n# keep me\nenabled = false\napi_key = \"\"\n";
        let upd = ValidatedUpdate {
            enabled: Some(true),
            api_key: Some(KEY.into()),
            min_severity: Some("critical".into()),
        };
        let out = apply_update_to_toml(original, &upd).unwrap();
        assert!(out.contains("# my comment"));
        assert!(out.contains("# keep me"));
        let cfg: AegisConfig = toml::from_str(&out).unwrap();
        assert!(cfg.abuseipdb.enabled);
        assert_eq!(cfg.abuseipdb.api_key, KEY);
        assert_eq!(cfg.abuseipdb.min_severity, "critical");

        // Missing section gets created.
        let out = apply_update_to_toml(
            "[general]\nlog_level = \"info\"\n",
            &ValidatedUpdate {
                min_severity: Some("medium".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(out.contains("[abuseipdb]"));

        // Enabling without a key is rejected (unless the env override is set).
        if std::env::var(abuseipdb::KEY_ENV).is_err() {
            let err = apply_update_to_toml(
                original,
                &ValidatedUpdate {
                    enabled: Some(true),
                    ..Default::default()
                },
            )
            .unwrap_err();
            assert!(err.contains("api_key is empty"));
        }
    }

    #[test]
    fn atomic_write_keeps_content_and_tightens_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("aegis.toml");
        std::fs::write(&path, "old").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        atomic_write_config(&path, "new", false).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o644);
            atomic_write_config(&path, "secret", true).unwrap();
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // No temp files left behind.
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 1);
    }

    #[test]
    fn page_has_nav_and_no_secrets() {
        let html = templates::render_defense_page("<p>x</p>", "");
        assert!(html.contains(r#"href="/defense?token=" class="nav-link active">Defense</a>"#));
        assert!(html.contains("<title>Defense - Aegis Dashboard</title>"));
        // The page is rendered without any config access: the key input is
        // never pre-filled (write-only).
        let input_start = DEFENSE_PAGE_CONTENT
            .find(r#"id="abuse-key-input""#)
            .unwrap();
        let input_end = input_start + DEFENSE_PAGE_CONTENT[input_start..].find('>').unwrap();
        assert!(!DEFENSE_PAGE_CONTENT[input_start..input_end].contains("value="));
        assert!(DEFENSE_PAGE_CONTENT.contains(r#"type="password""#));
    }

    #[test]
    fn host_allowlist_for_loopback_bind() {
        let mut h = HeaderMap::new();
        h.insert("host", "127.0.0.1:9443".parse().unwrap());
        assert!(host_allowed(&h, "127.0.0.1"));
        h.insert("host", "localhost:9443".parse().unwrap());
        assert!(host_allowed(&h, "127.0.0.1"));
        h.insert("host", "[::1]:9443".parse().unwrap());
        assert!(host_allowed(&h, "::1"));
        // DNS rebinding: attacker domain resolving to 127.0.0.1.
        h.insert("host", "evil.example:9443".parse().unwrap());
        assert!(!host_allowed(&h, "127.0.0.1"));
        // No Host header at all on a loopback bind -> refused.
        assert!(!host_allowed(&HeaderMap::new(), "127.0.0.1"));
        // IPv6 loopback bind must also enforce (regression: rsplit on ':').
        assert!(!host_allowed(&h, "::1"));
        assert!(!host_allowed(&h, "[::1]"));
        assert!(!host_allowed(&h, "localhost"));
        // Unparseable bind fails closed.
        assert!(!host_allowed(&h, "not-an-address"));
        // Non-loopback bind (reverse proxy) -> not enforced here.
        assert!(host_allowed(&h, "0.0.0.0"));
        assert!(host_allowed(&h, "::"));
        assert!(host_allowed(&h, "192.168.0.47"));
    }

    #[test]
    fn same_origin_checks() {
        let mut h = HeaderMap::new();
        assert!(is_same_origin(&h));
        h.insert("host", "127.0.0.1:9443".parse().unwrap());
        h.insert("origin", "http://127.0.0.1:9443".parse().unwrap());
        assert!(is_same_origin(&h));
        h.insert("origin", "http://evil.example".parse().unwrap());
        assert!(!is_same_origin(&h));
        h.insert("origin", "null".parse().unwrap());
        assert!(!is_same_origin(&h));
        let mut h = HeaderMap::new();
        h.insert("sec-fetch-site", "cross-site".parse().unwrap());
        assert!(!is_same_origin(&h));
    }

    #[test]
    fn defense_json_shape_and_hooks() {
        let mut state = AppState::default();
        let now = Utc::now();
        for (i, exp) in [
            None,
            Some(now + chrono::Duration::hours(1)),
            Some(now - chrono::Duration::hours(1)),
        ]
        .into_iter()
        .enumerate()
        {
            let ip: std::net::IpAddr = format!("45.33.32.{}", i + 1).parse().unwrap();
            state.blocked_ips.insert(
                ip,
                crate::core::state::BlockEntry {
                    ip,
                    blocked_at: now,
                    expires_at: exp,
                    reason: "x".into(),
                    auto: i != 1,
                },
            );
        }
        let v = defense_json(
            &state,
            serde_json::json!({"enabled": false}),
            serde_json::Value::Null,
        );
        assert_eq!(v["blocked"]["active"], 2);
        assert_eq!(v["blocked"]["permanent"], 1);
        assert_eq!(v["blocked"]["temporary"], 1);
        assert_eq!(v["blocked"]["manual"], 1);
        assert!(v["firewall"].is_null());
        assert_eq!(v["reputation"]["top"].as_array().unwrap().len(), 0);

        let ip: std::net::IpAddr = "203.0.113.40".parse().unwrap();
        state.reputation.add(ip, "scanner_probe", 70.0, now);
        let v = defense_json(
            &state,
            serde_json::json!({"enabled": false}),
            serde_json::Value::Null,
        );
        assert_eq!(v["reputation"]["top"][0]["ip"], "203.0.113.40");
        assert_eq!(v["reputation"]["top"][0]["score"], 70.0);
        assert_eq!(
            v["reputation"]["top"][0]["signals"][0]["signal"],
            "scanner_probe"
        );
        assert_eq!(v["abuseipdb"]["enabled"], false);
        assert!(v["firewall_backend"].is_string());
    }
}
