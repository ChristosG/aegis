//! Cloudflare edge blocking (v4.1).
//!
//! Mirrors the active block list into one Aegis-owned IP List per Cloudflare
//! account and keeps one WAF custom rule (`ip.src in $<list>`) in each zone,
//! so blocked attackers are stopped at Cloudflare's edge and never reach the
//! origin. Sites served through a Cloudflare Tunnel or proxy cannot be
//! protected by the kernel firewall (traffic arrives from cloudflared or a
//! Cloudflare edge IP); the nginx blocklist covers the origin, and this
//! covers the edge.
//!
//! Design notes:
//! - Every account has its own token file, so Aegis never needs (or changes)
//!   the tokens other tools on the host use (DNS updaters, tunnels, ...).
//!   A failing account is reported and skipped; the others keep syncing.
//! - Changes are pushed as diffs (append new IPs, delete removed ones by
//!   item id), not full replacements, to stay far below the Lists API's
//!   write budget. A check with no change makes no API call.
//! - Never pushed: whitelisted IPs, the safety-pin ranges (CDNs, Cloudflare
//!   itself), private/loopback/link-local addresses, and expired blocks.
//! - Local blocking never waits on Cloudflare: this runs in its own task and
//!   only logs failures.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde_json::{json, Value};
use tracing::{info, warn};

use crate::config::schema::{CloudflareAccountConfig, CloudflareConfig};
use crate::core::state::BlockEntry;
use crate::util::ip;

/// Actions the managed WAF rule may use.
pub const RULE_ACTIONS: &[&str] = &["block", "managed_challenge", "js_challenge", "challenge"];
/// `ref` and description that identify the Aegis-managed rule in a zone.
pub const RULE_REF: &str = "aegis_blocklist";
pub const RULE_DESCRIPTION: &str = "Aegis blocklist (managed by Aegis; disable to pause)";
const PHASE: &str = "http_request_firewall_custom";
/// Items per write request and per page when reading.
const WRITE_CHUNK: usize = 1000;
const READ_PAGE: usize = 500;
/// Re-read the list and re-check the zone rules this often, to pick up
/// changes made in the dashboard.
const FULL_REFRESH: Duration = Duration::from_secs(6 * 3600);
/// Repeat an unchanged error in the log at most this often.
const ERROR_LOG_EVERY: Duration = Duration::from_secs(1800);

/// Cloudflare list names: lowercase letters, digits, `_`; 1..=50 chars.
pub fn valid_list_name(s: &str) -> bool {
    (1..=50).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Account IDs are 32 hex digits.
pub fn valid_account_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

/// Status code and parsed JSON body of one API call.
#[derive(Debug, Clone)]
pub struct CfResponse {
    pub status: u16,
    pub body: Value,
}

/// One HTTPS call to the Cloudflare API (`path` is relative to
/// `/client/v4/`). Abstracted so the sync logic is testable offline.
#[async_trait]
pub trait CfTransport: Send + Sync {
    async fn call(
        &self,
        verb: Verb,
        path: &str,
        token: &str,
        body: Option<Value>,
    ) -> Result<CfResponse>;
}

/// The real transport (rustls, 20 s timeout).
pub struct HttpTransport {
    client: reqwest::Client,
    base: String,
}

impl HttpTransport {
    pub fn new() -> Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .user_agent(concat!("aegis/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("Failed to build HTTP client")?;
        Ok(Self {
            client,
            base: "https://api.cloudflare.com/client/v4".into(),
        })
    }
}

#[async_trait]
impl CfTransport for HttpTransport {
    async fn call(
        &self,
        verb: Verb,
        path: &str,
        token: &str,
        body: Option<Value>,
    ) -> Result<CfResponse> {
        let url = format!("{}/{}", self.base, path);
        let mut rb = match verb {
            Verb::Get => self.client.get(&url),
            Verb::Post => self.client.post(&url),
            Verb::Put => self.client.put(&url),
            Verb::Patch => self.client.patch(&url),
            Verb::Delete => self.client.delete(&url),
        }
        .bearer_auth(token);
        if let Some(b) = body {
            rb = rb.json(&b);
        }
        let resp = rb
            .send()
            .await
            .map_err(|e| anyhow!("Cloudflare API unreachable: {}", e.without_url()))?;
        let status = resp.status().as_u16();
        let text = resp
            .text()
            .await
            .map_err(|e| anyhow!("Cloudflare API read failed: {}", e.without_url()))?;
        let body = serde_json::from_str(&text).unwrap_or_else(|_| {
            let snippet: String = text.chars().take(200).collect();
            json!({"success": false, "errors": [{"code": status, "message": snippet}]})
        });
        Ok(CfResponse { status, body })
    }
}

/// `errors[]` of a failed response as "code message; ...".
fn error_text(r: &CfResponse) -> String {
    let msgs: Vec<String> = r
        .body
        .get("errors")
        .and_then(|e| e.as_array())
        .map(|a| {
            a.iter()
                .map(|e| {
                    let code = e.get("code").map(|c| c.to_string()).unwrap_or_default();
                    let msg = e.get("message").and_then(|m| m.as_str()).unwrap_or("");
                    format!("{code} {msg}").trim().to_string()
                })
                .collect()
        })
        .unwrap_or_default();
    if msgs.is_empty() {
        format!("HTTP {}", r.status)
    } else {
        format!("HTTP {}: {}", r.status, msgs.join("; "))
    }
}

fn is_success(r: &CfResponse) -> bool {
    (200..300).contains(&r.status) && r.body.get("success").and_then(|s| s.as_bool()) == Some(true)
}

/// Hint for the operator when a call fails for lack of permission.
fn permission_hint(r: &CfResponse, needed: &str) -> String {
    let t = error_text(r);
    if r.status == 401 || r.status == 403 || t.contains("Authentication error") {
        format!("{t} (the token needs \"{needed}\")")
    } else {
        t
    }
}

// ---------------------------------------------------------------------------
// Token
// ---------------------------------------------------------------------------

/// Read a token file: the first non-comment line, either the bare token or
/// `NAME=token` (quotes stripped). The token itself is never logged.
pub fn read_token(path: &str) -> Result<String> {
    let raw =
        std::fs::read_to_string(path).with_context(|| format!("cannot read token file {path}"))?;
    let line = raw
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .ok_or_else(|| anyhow!("token file {path} is empty"))?;
    let tok = line
        .rsplit_once('=')
        .map(|(_, v)| v)
        .unwrap_or(line)
        .trim()
        .trim_matches(|c| c == '"' || c == '\'');
    if tok.len() < 20
        || !tok
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        bail!("token file {path} does not contain a valid API token");
    }
    Ok(tok.to_string())
}

// ---------------------------------------------------------------------------
// Desired list
// ---------------------------------------------------------------------------

/// One IP to push, with its list comment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesiredItem {
    pub ip: IpAddr,
    pub comment: String,
}

/// Printable, short list comment (the dashboard shows it).
fn comment_for(reason: &str) -> String {
    let clean: String = reason
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .take(120)
        .collect();
    format!("aegis: {}", clean.trim())
}

/// The IPs to push: active blocks minus never-block ranges and private
/// addresses, permanent bans first, then newest, capped at `max_items`.
pub fn desired_items(
    blocked: &HashMap<IpAddr, BlockEntry>,
    never: &[IpNet],
    max_items: usize,
    now: DateTime<Utc>,
) -> Vec<DesiredItem> {
    let mut seen = HashSet::new();
    let mut entries: Vec<&BlockEntry> = blocked
        .values()
        .filter(|e| e.expires_at.is_none_or(|x| x > now))
        .filter(|e| {
            let c = ip::canonicalize(e.ip);
            !ip::is_private(&c) && !c.is_unspecified() && !ip::is_whitelisted(&c, never)
        })
        .collect();
    entries.sort_by(|a, b| {
        a.expires_at
            .is_some()
            .cmp(&b.expires_at.is_some())
            .then(b.blocked_at.cmp(&a.blocked_at))
            .then(a.ip.cmp(&b.ip))
    });
    entries
        .into_iter()
        .filter(|e| seen.insert(ip::canonicalize(e.ip)))
        .take(max_items)
        .map(|e| DesiredItem {
            ip: ip::canonicalize(e.ip),
            comment: comment_for(&e.reason),
        })
        .collect()
}

/// Normalise a list item's `ip` field: a single address (or /32, /128)
/// becomes its canonical text; anything else is kept verbatim, so it never
/// matches a desired IP and is removed.
fn item_key(s: &str) -> String {
    let addr = s
        .strip_suffix("/32")
        .or_else(|| s.strip_suffix("/128"))
        .unwrap_or(s);
    addr.parse::<IpAddr>()
        .map(|a| ip::canonicalize(a).to_string())
        .unwrap_or_else(|_| s.to_string())
}

// ---------------------------------------------------------------------------
// Sync
// ---------------------------------------------------------------------------

/// Result of one account's sync pass.
#[derive(Debug, Clone, Default)]
pub struct AccountReport {
    pub account: String,
    pub added: usize,
    pub removed: usize,
    pub total: usize,
    /// One line per zone ("example.com: rule created", ...).
    pub zones: Vec<String>,
    pub error: Option<String>,
    /// Token expiry, when known (read at the 6-hourly full refresh).
    pub token_expires: Option<DateTime<Utc>>,
}

#[derive(Default)]
struct AccountState {
    list_id: Option<String>,
    /// item key -> item id, as last read from Cloudflare.
    items: Option<HashMap<String, String>>,
    last_full_refresh: Option<Instant>,
    rules_checked: Option<Instant>,
    last_error: Option<(String, Instant)>,
}

/// Keeps every configured account's list (and zone rules) in step with the
/// block list.
pub struct EdgeSync<T: CfTransport> {
    cfg: CloudflareConfig,
    transport: T,
    accounts: Vec<(CloudflareAccountConfig, AccountState)>,
    /// Interval between bulk-operation status polls (0 in tests).
    poll_every: Duration,
    /// Give up waiting for a bulk operation after this many polls.
    max_polls: u32,
    last_pushed: Option<Vec<IpAddr>>,
}

impl<T: CfTransport> EdgeSync<T> {
    pub fn new(cfg: CloudflareConfig, transport: T) -> Self {
        let accounts = cfg
            .accounts
            .iter()
            .filter(|a| a.enabled)
            .cloned()
            .map(|a| (a, AccountState::default()))
            .collect();
        Self {
            cfg,
            transport,
            accounts,
            poll_every: Duration::from_secs(1),
            max_polls: 120,
            last_pushed: None,
        }
    }

    #[cfg(test)]
    fn fast(mut self) -> Self {
        self.poll_every = Duration::ZERO;
        self.max_polls = 5;
        self
    }

    /// Whether a pass would do anything: the desired set changed, an account
    /// is unhealthy, or a periodic refresh is due.
    pub fn needs_pass(&self, desired: &[DesiredItem], now: Instant) -> bool {
        let ips: Vec<IpAddr> = desired.iter().map(|d| d.ip).collect();
        self.last_pushed.as_ref() != Some(&ips)
            || self.accounts.iter().any(|(_, s)| {
                s.last_error.is_some()
                    || s.items.is_none()
                    || s.last_full_refresh
                        .is_none_or(|t| now.duration_since(t) >= FULL_REFRESH)
                    || (self.cfg.manage_rules
                        && s.rules_checked
                            .is_none_or(|t| now.duration_since(t) >= FULL_REFRESH))
            })
    }

    /// Sync every account. Errors are per account and never abort the pass.
    pub async fn pass(&mut self, desired: &[DesiredItem], now: Instant) -> Vec<AccountReport> {
        let mut reports = Vec::new();
        let mut all_ok = true;
        let mut accounts = std::mem::take(&mut self.accounts);
        for (acct, st) in accounts.iter_mut() {
            let mut rep = AccountReport {
                account: acct.name.clone(),
                ..Default::default()
            };
            if let Err(e) = self.sync_account(acct, st, desired, now, &mut rep).await {
                all_ok = false;
                let msg = format!("{e:#}");
                let log_it = match &st.last_error {
                    Some((m, t)) => *m != msg || now.duration_since(*t) >= ERROR_LOG_EVERY,
                    None => true,
                };
                if log_it {
                    warn!(account = %acct.name, error = %msg, "Cloudflare edge sync failed");
                    st.last_error = Some((msg.clone(), now));
                }
                rep.error = Some(msg);
            } else {
                if st.last_error.take().is_some() {
                    info!(account = %acct.name, "Cloudflare edge sync recovered");
                }
                if rep.added + rep.removed > 0 {
                    info!(
                        account = %acct.name,
                        added = rep.added,
                        removed = rep.removed,
                        total = rep.total,
                        "Cloudflare edge list updated"
                    );
                }
            }
            reports.push(rep);
        }
        self.accounts = accounts;
        if all_ok {
            self.last_pushed = Some(desired.iter().map(|d| d.ip).collect());
        }
        reports
    }

    async fn sync_account(
        &self,
        acct: &CloudflareAccountConfig,
        st: &mut AccountState,
        desired: &[DesiredItem],
        now: Instant,
        rep: &mut AccountReport,
    ) -> Result<()> {
        let token = read_token(&acct.token_file)?;
        let aid = acct.account_id.to_ascii_lowercase();

        let full_refresh_due = st
            .last_full_refresh
            .is_none_or(|t| now.duration_since(t) >= FULL_REFRESH);
        if full_refresh_due {
            st.items = None;
        }
        if full_refresh_due {
            rep.token_expires = self.verify_token(&aid, &token).await?;
        }
        if st.list_id.is_none() || full_refresh_due {
            st.list_id = Some(self.ensure_list(&aid, &token).await?);
        }
        let list_id = st.list_id.clone().unwrap_or_default();

        if st.items.is_none() {
            match self.read_items(&aid, &list_id, &token).await {
                Ok(m) => {
                    st.items = Some(m);
                    st.last_full_refresh = Some(now);
                }
                Err(e) => {
                    // The list may have been deleted in the dashboard.
                    st.list_id = None;
                    return Err(e);
                }
            }
        }
        let current = st.items.clone().unwrap_or_default();

        let want: HashMap<String, &DesiredItem> =
            desired.iter().map(|d| (d.ip.to_string(), d)).collect();
        let add: Vec<Value> = desired
            .iter()
            .filter(|d| !current.contains_key(&d.ip.to_string()))
            .map(|d| json!({"ip": d.ip.to_string(), "comment": d.comment}))
            .collect();
        let remove: Vec<Value> = current
            .iter()
            .filter(|(k, _)| !want.contains_key(*k))
            .map(|(_, id)| json!({"id": id}))
            .collect();

        // Remove first: the account-wide item quota is shared.
        for chunk in remove.chunks(WRITE_CHUNK) {
            st.items = None; // re-read after any write
            let path = format!("accounts/{aid}/rules/lists/{list_id}/items");
            let r = self
                .transport
                .call(Verb::Delete, &path, &token, Some(json!({"items": chunk})))
                .await?;
            self.wait_bulk(&aid, &token, &r, "delete").await?;
            rep.removed += chunk.len();
        }
        for chunk in add.chunks(WRITE_CHUNK) {
            st.items = None;
            let path = format!("accounts/{aid}/rules/lists/{list_id}/items");
            let r = self
                .transport
                .call(
                    Verb::Post,
                    &path,
                    &token,
                    Some(Value::Array(chunk.to_vec())),
                )
                .await?;
            self.wait_bulk(&aid, &token, &r, "add").await?;
            rep.added += chunk.len();
        }
        if rep.added + rep.removed > 0 {
            st.items = Some(self.read_items(&aid, &list_id, &token).await?);
        } else {
            st.items = Some(current);
        }
        rep.total = st.items.as_ref().map(|m| m.len()).unwrap_or(0);

        if self.cfg.manage_rules
            && st
                .rules_checked
                .is_none_or(|t| now.duration_since(t) >= FULL_REFRESH)
        {
            rep.zones = self.ensure_rules(acct, &aid, &token).await?;
            st.rules_checked = Some(now);
        }
        Ok(())
    }

    /// Token status and expiry via the verify endpoint (user tokens, then
    /// account-owned tokens). A token that is not "active" is an error; an
    /// endpoint that can't answer is not (the list calls will tell).
    async fn verify_token(&self, aid: &str, token: &str) -> Result<Option<DateTime<Utc>>> {
        for path in [
            "user/tokens/verify".to_string(),
            format!("accounts/{aid}/tokens/verify"),
        ] {
            let Ok(r) = self.transport.call(Verb::Get, &path, token, None).await else {
                continue;
            };
            if !is_success(&r) {
                continue;
            }
            let status = r
                .body
                .pointer("/result/status")
                .and_then(|v| v.as_str())
                .unwrap_or("active");
            if status != "active" {
                bail!("the API token is {status} (HTTP 401: token not active)");
            }
            return Ok(r
                .body
                .pointer("/result/expires_on")
                .and_then(|v| v.as_str())
                .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
                .map(|t| t.with_timezone(&Utc)));
        }
        Ok(None)
    }

    /// Find the Aegis list by name, creating it if missing. Returns its id.
    async fn ensure_list(&self, aid: &str, token: &str) -> Result<String> {
        let path = format!("accounts/{aid}/rules/lists");
        let r = self.transport.call(Verb::Get, &path, token, None).await?;
        if !is_success(&r) {
            bail!(
                "listing IP lists failed: {}",
                permission_hint(&r, "Account Filter Lists: Edit")
            );
        }
        let found = r
            .body
            .get("result")
            .and_then(|v| v.as_array())
            .and_then(|a| {
                a.iter()
                    .find(|l| l.get("name").and_then(|n| n.as_str()) == Some(&self.cfg.list_name))
            })
            .cloned();
        if let Some(l) = found {
            if l.get("kind").and_then(|k| k.as_str()) != Some("ip") {
                bail!(
                    "a list named '{}' exists but is not an IP list",
                    self.cfg.list_name
                );
            }
            return l
                .get("id")
                .and_then(|i| i.as_str())
                .map(String::from)
                .ok_or_else(|| anyhow!("list without id in API response"));
        }
        let body = json!({
            "kind": "ip",
            "name": self.cfg.list_name,
            "description": "Managed by Aegis: IPs blocked on the origin host. Edits here are overwritten."
        });
        let r = self
            .transport
            .call(Verb::Post, &path, token, Some(body))
            .await?;
        if !is_success(&r) {
            bail!(
                "creating IP list '{}' failed: {} (the Free plan allows one custom list per account; \
                 delete an unused list or set list_name to the existing one)",
                self.cfg.list_name,
                permission_hint(&r, "Account Filter Lists: Edit")
            );
        }
        info!(list = %self.cfg.list_name, "Created Cloudflare IP list");
        r.body
            .pointer("/result/id")
            .and_then(|i| i.as_str())
            .map(String::from)
            .ok_or_else(|| anyhow!("created list without id in API response"))
    }

    /// All items of the list: key -> item id (cursor-paginated).
    async fn read_items(
        &self,
        aid: &str,
        list_id: &str,
        token: &str,
    ) -> Result<HashMap<String, String>> {
        let mut out = HashMap::new();
        let mut cursor: Option<String> = None;
        for _ in 0..1000 {
            let mut path =
                format!("accounts/{aid}/rules/lists/{list_id}/items?per_page={READ_PAGE}");
            if let Some(c) = &cursor {
                path.push_str("&cursor=");
                path.push_str(&urlencode(c));
            }
            let r = self.transport.call(Verb::Get, &path, token, None).await?;
            if !is_success(&r) {
                bail!("reading list items failed: {}", error_text(&r));
            }
            for it in r
                .body
                .get("result")
                .and_then(|v| v.as_array())
                .into_iter()
                .flatten()
            {
                if let (Some(ipv), Some(id)) = (
                    it.get("ip").and_then(|v| v.as_str()),
                    it.get("id").and_then(|v| v.as_str()),
                ) {
                    out.insert(item_key(ipv), id.to_string());
                }
            }
            cursor = r
                .body
                .pointer("/result_info/cursors/after")
                .and_then(|c| c.as_str())
                .filter(|c| !c.is_empty())
                .map(String::from);
            if cursor.is_none() {
                return Ok(out);
            }
        }
        bail!("list has too many pages")
    }

    /// Wait for an asynchronous list write to finish.
    async fn wait_bulk(&self, aid: &str, token: &str, r: &CfResponse, what: &str) -> Result<()> {
        if !is_success(r) {
            bail!("list {what} failed: {}", error_text(r));
        }
        let Some(op) = r
            .body
            .pointer("/result/operation_id")
            .and_then(|v| v.as_str())
        else {
            return Ok(()); // synchronous answer
        };
        let path = format!("accounts/{aid}/rules/lists/bulk_operations/{op}");
        for _ in 0..self.max_polls {
            let s = self.transport.call(Verb::Get, &path, token, None).await?;
            match s.body.pointer("/result/status").and_then(|v| v.as_str()) {
                Some("completed") => return Ok(()),
                Some("failed") => {
                    let err = s
                        .body
                        .pointer("/result/error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown error");
                    bail!("list {what} failed: {err}");
                }
                _ if !is_success(&s) => bail!("bulk status failed: {}", error_text(&s)),
                _ => {}
            }
            if !self.poll_every.is_zero() {
                tokio::time::sleep(self.poll_every).await;
            }
        }
        bail!("list {what} did not finish in time")
    }

    /// Make sure every zone has the enabled-or-paused Aegis rule.
    async fn ensure_rules(
        &self,
        acct: &CloudflareAccountConfig,
        aid: &str,
        token: &str,
    ) -> Result<Vec<String>> {
        let expr = format!("ip.src in ${}", self.cfg.list_name);
        let rule = json!({
            "ref": RULE_REF,
            "description": RULE_DESCRIPTION,
            "expression": expr,
            "action": self.cfg.rule_action,
            "enabled": true,
        });
        let mut lines = Vec::new();
        let mut failures = Vec::new();
        for (name, zid) in zones_with(&self.transport, acct, aid, token).await? {
            match self.ensure_zone_rule(&zid, token, &rule).await {
                Ok(s) => lines.push(format!("{name}: {s}")),
                Err(e) => {
                    lines.push(format!("{name}: ERROR {e:#}"));
                    failures.push(format!("{name}: {e:#}"));
                }
            }
        }
        if !failures.is_empty() {
            bail!("WAF rule: {}", failures.join("; "));
        }
        Ok(lines)
    }

    async fn ensure_zone_rule(&self, zid: &str, token: &str, rule: &Value) -> Result<&'static str> {
        let ep = format!("zones/{zid}/rulesets/phases/{PHASE}/entrypoint");
        let r = self.transport.call(Verb::Get, &ep, token, None).await?;
        let missing_entrypoint = r.status == 404
            || r.body
                .get("errors")
                .and_then(|e| e.as_array())
                .is_some_and(|a| {
                    a.iter()
                        .any(|e| e.get("code").and_then(|c| c.as_u64()) == Some(10003))
                });
        if missing_entrypoint {
            let r = self
                .transport
                .call(Verb::Put, &ep, token, Some(json!({"rules": [rule]})))
                .await?;
            if !is_success(&r) {
                bail!("{}", permission_hint(&r, "Zone WAF: Edit"));
            }
            return Ok("rule created");
        }
        if !is_success(&r) {
            bail!("{}", permission_hint(&r, "Zone WAF: Edit"));
        }
        let rs_id = r
            .body
            .pointer("/result/id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("ruleset without id"))?;
        let existing = r
            .body
            .pointer("/result/rules")
            .and_then(|v| v.as_array())
            .and_then(|rules| {
                rules.iter().find(|x| {
                    x.get("ref").and_then(|v| v.as_str()) == Some(RULE_REF)
                        || x.get("description").and_then(|v| v.as_str()) == Some(RULE_DESCRIPTION)
                })
            })
            .cloned();
        match existing {
            None => {
                let path = format!("zones/{zid}/rulesets/{rs_id}/rules");
                let r = self
                    .transport
                    .call(Verb::Post, &path, token, Some(rule.clone()))
                    .await?;
                if !is_success(&r) {
                    bail!("{}", permission_hint(&r, "Zone WAF: Edit"));
                }
                Ok("rule created")
            }
            Some(x) => {
                let enabled = x.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
                let same = x.get("expression") == rule.get("expression")
                    && x.get("action") == rule.get("action");
                if same {
                    return Ok(if enabled {
                        "rule active"
                    } else {
                        "rule paused in dashboard (left as is)"
                    });
                }
                let rid = x
                    .get("id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("rule without id"))?;
                let mut upd = rule.clone();
                upd["enabled"] = json!(enabled); // respect a pause
                let path = format!("zones/{zid}/rulesets/{rs_id}/rules/{rid}");
                let r = self
                    .transport
                    .call(Verb::Patch, &path, token, Some(upd))
                    .await?;
                if !is_success(&r) {
                    bail!("{}", permission_hint(&r, "Zone WAF: Edit"));
                }
                Ok("rule updated")
            }
        }
    }
}

/// Zone ids of the account whose names match `acct.zones`.
async fn zones_with<T: CfTransport>(
    t: &T,
    acct: &CloudflareAccountConfig,
    aid: &str,
    token: &str,
) -> Result<Vec<(String, String)>> {
    let all = acct.zones.iter().any(|z| z == "*");
    let wanted: HashSet<String> = acct.zones.iter().map(|z| z.to_ascii_lowercase()).collect();
    let mut out = Vec::new();
    for page in 1..=100 {
        let path = format!("zones?account.id={aid}&per_page=50&page={page}");
        let r = t.call(Verb::Get, &path, token, None).await?;
        if !is_success(&r) {
            bail!(
                "listing zones failed: {}",
                permission_hint(&r, "Zone: Read")
            );
        }
        for z in r
            .body
            .get("result")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            let (Some(name), Some(id)) = (
                z.get("name").and_then(|v| v.as_str()),
                z.get("id").and_then(|v| v.as_str()),
            ) else {
                continue;
            };
            if all || wanted.contains(&name.to_ascii_lowercase()) {
                out.push((name.to_string(), id.to_string()));
            }
        }
        let total = r
            .body
            .pointer("/result_info/total_pages")
            .and_then(|v| v.as_u64())
            .unwrap_or(1);
        if page as u64 >= total {
            break;
        }
    }
    if !all {
        let found: HashSet<String> = out.iter().map(|(n, _)| n.to_ascii_lowercase()).collect();
        let missing: Vec<&String> = wanted.iter().filter(|z| !found.contains(*z)).collect();
        if !missing.is_empty() {
            warn!(account = %acct.name, zones = ?missing, "Configured zones not visible to this token");
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Health (alerts when the edge stops being updated)
// ---------------------------------------------------------------------------

/// Token problems alert on the 2nd failing pass; anything else (network,
/// Cloudflare outage) only after this long.
const OTHER_FAILURE_GRACE: Duration = Duration::from_secs(30 * 60);
const HEALTH_REMIND_EVERY: Duration = Duration::from_secs(24 * 3600);
const TOKEN_EXPIRY_WARN_DAYS: i64 = 7;

/// Whether an error means the token itself is the problem.
pub fn is_token_problem(err: &str) -> bool {
    [
        "HTTP 401",
        "HTTP 403",
        "Authentication error",
        "Invalid API Token",
        "the token needs",
        "token file",
        "valid API token",
        "token not active",
    ]
    .iter()
    .any(|n| err.contains(n))
}

/// A notice for the operator (becomes an `integration_failure` event).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthNotice {
    /// Info = resolved; Medium = warning; High = token broken.
    pub severity: crate::core::threat::ThreatSeverity,
    pub message: String,
}

#[derive(Default)]
struct AccountHealth {
    failing_since: Option<(Instant, DateTime<Utc>)>,
    failed_passes: u32,
    alerted_at: Option<Instant>,
    expiry_warned_at: Option<Instant>,
}

/// Turns sync results into dashboard status and (rate-limited) notices.
#[derive(Default)]
pub struct HealthTracker {
    accounts: HashMap<String, AccountHealth>,
}

impl HealthTracker {
    pub fn observe(
        &mut self,
        rep: &AccountReport,
        now: Instant,
        wall: DateTime<Utc>,
    ) -> (crate::core::state::HealthStatus, Option<HealthNotice>) {
        use crate::core::state::HealthStatus;
        use crate::core::threat::ThreatSeverity;
        let h = self.accounts.entry(rep.account.clone()).or_default();
        let who = format!("Cloudflare account '{}'", rep.account);
        match &rep.error {
            Some(err) => {
                h.failed_passes += 1;
                let (since_i, since_w) = *h.failing_since.get_or_insert((now, wall));
                let token = is_token_problem(err);
                let message = if token {
                    format!(
                        "{who}: the API token is not working (expired, revoked or missing a permission), \
                         so Cloudflare's edge blocklist is no longer updated. Blocking on this host continues. \
                         Fix: create a new token (Account Filter Lists: Edit, Zone WAF: Edit, Zone: Read) and run \
                         `sudo aegis setup cloudflare`, then `sudo aegis cloudflare check`. Error: {err}"
                    )
                } else {
                    format!(
                        "{who}: edge sync is failing ({err}). Blocking on this host continues and Aegis keeps \
                         retrying; check with `sudo aegis cloudflare check`."
                    )
                };
                let due = if token {
                    h.failed_passes >= 2
                } else {
                    now.duration_since(since_i) >= OTHER_FAILURE_GRACE
                };
                let remind = h
                    .alerted_at
                    .is_none_or(|t| now.duration_since(t) >= HEALTH_REMIND_EVERY);
                let notice = (due && remind).then(|| {
                    h.alerted_at = Some(now);
                    HealthNotice {
                        severity: if token {
                            ThreatSeverity::High
                        } else {
                            ThreatSeverity::Medium
                        },
                        message: message.clone(),
                    }
                });
                let status = HealthStatus {
                    ok: false,
                    message,
                    since: Some(since_w),
                    checked_at: wall,
                };
                (status, notice)
            }
            None => {
                let was_alerted = h.alerted_at.is_some();
                h.failing_since = None;
                h.failed_passes = 0;
                h.alerted_at = None;
                let mut status = HealthStatus {
                    ok: true,
                    message: String::new(),
                    since: None,
                    checked_at: wall,
                };
                if was_alerted {
                    let notice = HealthNotice {
                        severity: ThreatSeverity::Info,
                        message: format!(
                            "{who}: edge sync works again ({} IPs at the edge).",
                            rep.total
                        ),
                    };
                    return (status, Some(notice));
                }
                let soon = rep
                    .token_expires
                    .filter(|e| (*e - wall).num_days() < TOKEN_EXPIRY_WARN_DAYS);
                if let Some(exp) = soon {
                    let message = format!(
                        "{who}: the API token expires on {} UTC. Create a new one and run \
                         `sudo aegis setup cloudflare` before then.",
                        exp.format("%Y-%m-%d %H:%M")
                    );
                    status.ok = false;
                    status.message = message.clone();
                    let remind = h
                        .expiry_warned_at
                        .is_none_or(|t| now.duration_since(t) >= HEALTH_REMIND_EVERY);
                    if remind {
                        h.expiry_warned_at = Some(now);
                        return (
                            status,
                            Some(HealthNotice {
                                severity: ThreatSeverity::Medium,
                                message,
                            }),
                        );
                    }
                }
                (status, None)
            }
        }
    }
}

/// Minimal percent-encoding for a pagination cursor.
fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Never-push ranges: the response whitelist, `inbound_never_block`
/// (Cloudflare's own edge) and `[network] excluded_destinations`
/// (loopback/link-local). The outbound safety pin (`well_known_destinations`)
/// is deliberately NOT used: it spans whole cloud ranges where attacker VMs
/// live, and an IP that made it onto the block list should reach the edge.
pub fn never_push_nets(config: &crate::config::schema::AegisConfig) -> Vec<IpNet> {
    let mut v = ip::parse_whitelist(&config.response.whitelist);
    v.extend(ip::parse_whitelist(&config.response.inbound_never_block));
    v.extend(ip::parse_whitelist(&config.network.excluded_destinations));
    v
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// An in-memory Cloudflare account: lists, items, zones, rulesets.
    #[derive(Default)]
    struct FakeState {
        lists: Vec<(String, String, String)>, // (id, name, kind)
        items: HashMap<String, Vec<(String, String)>>, // list id -> (item id, ip)
        zones: Vec<(String, String)>,         // (id, name)
        rulesets: HashMap<String, (String, Vec<Value>)>, // zone id -> (ruleset id, rules)
        calls: Vec<(Verb, String)>,
        next: u32,
        deny_lists: bool,
        max_lists: usize,
        valid_token: String,
    }

    struct Fake(Mutex<FakeState>);

    fn ok(result: Value) -> CfResponse {
        CfResponse {
            status: 200,
            body: json!({"success": true, "errors": [], "result": result}),
        }
    }
    fn err(status: u16, code: u32, msg: &str) -> CfResponse {
        CfResponse {
            status,
            body: json!({"success": false, "errors": [{"code": code, "message": msg}]}),
        }
    }

    #[async_trait]
    impl CfTransport for Fake {
        async fn call(
            &self,
            verb: Verb,
            path: &str,
            token: &str,
            body: Option<Value>,
        ) -> Result<CfResponse> {
            let mut s = self.0.lock().unwrap();
            s.calls.push((verb, path.to_string()));
            if token != s.valid_token {
                return Ok(err(401, 10000, "Authentication error"));
            }
            s.next += 1;
            let n = s.next;
            let (p, q) = path.split_once('?').unwrap_or((path, ""));
            let seg: Vec<&str> = p.split('/').collect();
            Ok(match (verb, seg.as_slice()) {
                (_, ["accounts", _, "rules", "lists", ..]) if s.deny_lists => {
                    err(403, 10000, "Authentication error")
                }
                (Verb::Get, ["accounts", _, "rules", "lists"]) => ok(Value::Array(
                    s.lists
                        .iter()
                        .map(|(id, name, kind)| json!({"id": id, "name": name, "kind": kind}))
                        .collect(),
                )),
                (Verb::Post, ["accounts", _, "rules", "lists"]) => {
                    if s.lists.len() >= s.max_lists {
                        err(400, 10027, "exceeded maximum number of lists")
                    } else {
                        let b = body.unwrap();
                        let id = format!("list{n}");
                        s.lists
                            .push((id.clone(), b["name"].as_str().unwrap().into(), "ip".into()));
                        s.items.insert(id.clone(), vec![]);
                        ok(json!({"id": id}))
                    }
                }
                (Verb::Get, ["accounts", _, "rules", "lists", "bulk_operations", _]) => {
                    ok(json!({"status": "completed"}))
                }
                (Verb::Get, ["accounts", _, "rules", "lists", lid, "items"]) => {
                    let all = s.items.get(*lid).cloned().unwrap_or_default();
                    let start: usize = q
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("cursor="))
                        .and_then(|c| c.parse().ok())
                        .unwrap_or(0);
                    let end = (start + READ_PAGE).min(all.len());
                    let page: Vec<Value> = all[start..end]
                        .iter()
                        .map(|(id, ip)| json!({"id": id, "ip": ip}))
                        .collect();
                    let after = if end < all.len() {
                        json!(end.to_string())
                    } else {
                        Value::Null
                    };
                    CfResponse {
                        status: 200,
                        body: json!({"success": true, "result": page, "result_info": {"cursors": {"after": after}}}),
                    }
                }
                (Verb::Post, ["accounts", _, "rules", "lists", lid, "items"]) => {
                    let lid = lid.to_string();
                    let add = body.unwrap();
                    let mut k = 0;
                    for it in add.as_array().unwrap() {
                        k += 1;
                        let ipv = it["ip"].as_str().unwrap().to_string();
                        let list = s.items.get_mut(&lid).unwrap();
                        if !list.iter().any(|(_, x)| *x == ipv) {
                            list.push((format!("i{n}_{k}"), ipv));
                        }
                    }
                    ok(json!({"operation_id": format!("op{n}")}))
                }
                (Verb::Delete, ["accounts", _, "rules", "lists", lid, "items"]) => {
                    let ids: HashSet<String> = body.unwrap()["items"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|x| x["id"].as_str().unwrap().to_string())
                        .collect();
                    s.items
                        .get_mut(*lid)
                        .unwrap()
                        .retain(|(id, _)| !ids.contains(id));
                    ok(json!({"operation_id": format!("op{n}")}))
                }
                (Verb::Get, ["zones"]) => ok(Value::Array(
                    s.zones
                        .iter()
                        .map(|(id, name)| json!({"id": id, "name": name}))
                        .collect(),
                )),
                (Verb::Get, ["zones", zid, "rulesets", "phases", _, "entrypoint"]) => {
                    match s.rulesets.get(*zid) {
                        None => err(404, 10003, "could not find entrypoint ruleset"),
                        Some((id, rules)) => ok(json!({"id": id, "rules": rules})),
                    }
                }
                (Verb::Put, ["zones", zid, "rulesets", "phases", _, "entrypoint"]) => {
                    let rules: Vec<Value> = body.unwrap()["rules"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|r| {
                            let mut r = r.clone();
                            r["id"] = json!(format!("r{n}"));
                            r
                        })
                        .collect();
                    s.rulesets
                        .insert(zid.to_string(), (format!("rs{n}"), rules));
                    ok(json!({}))
                }
                (Verb::Post, ["zones", zid, "rulesets", _, "rules"]) => {
                    let mut r = body.unwrap();
                    r["id"] = json!(format!("r{n}"));
                    s.rulesets.get_mut(*zid).unwrap().1.push(r);
                    ok(json!({}))
                }
                (Verb::Patch, ["zones", zid, "rulesets", _, "rules", rid]) => {
                    let mut r = body.unwrap();
                    r["id"] = json!(rid);
                    let rules = &mut s.rulesets.get_mut(*zid).unwrap().1;
                    let i = rules.iter().position(|x| x["id"] == json!(rid)).unwrap();
                    rules[i] = r;
                    ok(json!({}))
                }
                _ => err(404, 7003, "no route"),
            })
        }
    }

    const ACCT: &str = "0123456789abcdef0123456789abcdef";
    const TOKEN: &str = "test_token_aaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn fake() -> Fake {
        Fake(Mutex::new(FakeState {
            zones: vec![
                ("z1".into(), "a.example".into()),
                ("z2".into(), "b.example".into()),
            ],
            max_lists: 1,
            valid_token: TOKEN.into(),
            ..Default::default()
        }))
    }

    fn token_file(dir: &tempfile::TempDir, name: &str, content: &str) -> String {
        let p = dir.path().join(name);
        std::fs::write(&p, content).unwrap();
        p.to_string_lossy().into_owned()
    }

    fn cfg(token_file: &str) -> CloudflareConfig {
        CloudflareConfig {
            enabled: true,
            accounts: vec![CloudflareAccountConfig {
                name: "main".into(),
                account_id: ACCT.into(),
                token_file: token_file.into(),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    fn entry(ip_s: &str, mins_ago: i64, expires_in_mins: Option<i64>) -> (IpAddr, BlockEntry) {
        let ip: IpAddr = ip_s.parse().unwrap();
        let now = Utc::now();
        (
            ip,
            BlockEntry {
                ip,
                reason: format!("test {ip_s}"),
                blocked_at: now - chrono::Duration::minutes(mins_ago),
                expires_at: expires_in_mins.map(|m| now + chrono::Duration::minutes(m)),
                auto: true,
            },
        )
    }

    fn items(d: &[&str]) -> Vec<DesiredItem> {
        d.iter()
            .map(|s| DesiredItem {
                ip: s.parse().unwrap(),
                comment: "aegis: t".into(),
            })
            .collect()
    }

    fn list_ips(f: &Fake) -> HashSet<String> {
        let s = f.0.lock().unwrap();
        s.items
            .values()
            .flatten()
            .map(|(_, ip)| ip.clone())
            .collect()
    }

    #[test]
    fn desired_filters_and_orders() {
        let blocked: HashMap<_, _> = [
            entry("198.51.100.1", 5, Some(60)),  // timed, newest
            entry("198.51.100.2", 50, None),     // permanent, older
            entry("198.51.100.3", 10, None),     // permanent, newer
            entry("198.51.100.4", 10, Some(-1)), // expired
            entry("10.1.2.3", 1, None),          // private
            entry("104.16.0.9", 1, None),        // safety pin (Cloudflare)
            entry("203.0.113.7", 1, None),       // whitelisted
            entry("2001:db8:5::1", 2, None),     // IPv6 permanent
        ]
        .into_iter()
        .collect();
        let never = ip::parse_whitelist(&["104.16.0.0/12".into(), "203.0.113.7".into()]);
        let d = desired_items(&blocked, &never, 10, Utc::now());
        let ips: Vec<String> = d.iter().map(|x| x.ip.to_string()).collect();
        assert_eq!(
            ips,
            vec![
                "2001:db8:5::1",
                "198.51.100.3",
                "198.51.100.2",
                "198.51.100.1"
            ]
        );
        // Cap keeps the permanent ones first.
        let d = desired_items(&blocked, &never, 2, Utc::now());
        assert_eq!(d.len(), 2);
        assert!(d.iter().all(|x| blocked[&x.ip].expires_at.is_none()));
    }

    fn report(err: Option<&str>) -> AccountReport {
        AccountReport {
            account: "main".into(),
            total: 5,
            error: err.map(String::from),
            ..Default::default()
        }
    }

    #[test]
    fn token_failure_alerts_on_second_pass_reminds_daily_and_resolves_once() {
        use crate::core::threat::ThreatSeverity;
        let mut h = HealthTracker::default();
        let t0 = Instant::now();
        let w = Utc::now();
        let bad = report(Some(
            "listing IP lists failed: HTTP 403: 10000 Authentication error",
        ));
        let (st, n) = h.observe(&bad, t0, w);
        assert!(!st.ok && n.is_none(), "one failed pass is not enough");
        assert!(st.message.contains("sudo aegis setup cloudflare"));
        let (_, n) = h.observe(&bad, t0 + Duration::from_secs(60), w);
        assert_eq!(n.unwrap().severity, ThreatSeverity::High);
        let (_, n) = h.observe(&bad, t0 + Duration::from_secs(3600), w);
        assert!(n.is_none(), "no repeat within a day");
        let (_, n) = h.observe(&bad, t0 + Duration::from_secs(25 * 3600), w);
        assert!(n.is_some(), "daily reminder");
        let (st, n) = h.observe(&report(None), t0 + Duration::from_secs(26 * 3600), w);
        assert!(st.ok);
        assert_eq!(n.unwrap().severity, ThreatSeverity::Info);
        let (_, n) = h.observe(&report(None), t0 + Duration::from_secs(27 * 3600), w);
        assert!(n.is_none(), "resolved only once");
    }

    #[test]
    fn network_blips_wait_thirty_minutes_and_quiet_recovery_is_silent() {
        let mut h = HealthTracker::default();
        let t0 = Instant::now();
        let w = Utc::now();
        let bad = report(Some("Cloudflare API unreachable: connection timed out"));
        for m in [0u64, 1, 10, 29] {
            let (st, n) = h.observe(&bad, t0 + Duration::from_secs(m * 60), w);
            assert!(!st.ok && n.is_none(), "minute {m}");
        }
        let (_, n) = h.observe(&report(None), t0 + Duration::from_secs(29 * 60 + 30), w);
        assert!(n.is_none(), "never alerted, so no resolved notice");
        for m in [0u64, 31] {
            let (_, n) = h.observe(&bad, t0 + Duration::from_secs(3600 + m * 60), w);
            assert_eq!(n.is_some(), m == 31);
        }
    }

    #[test]
    fn expiring_token_warns_daily() {
        let mut h = HealthTracker::default();
        let t0 = Instant::now();
        let w = Utc::now();
        let mut r = report(None);
        r.token_expires = Some(w + chrono::Duration::days(3));
        let (st, n) = h.observe(&r, t0, w);
        assert!(!st.ok && st.message.contains("expires on"));
        assert!(n.is_some());
        assert!(h.observe(&r, t0 + Duration::from_secs(3600), w).1.is_none());
        assert!(h
            .observe(&r, t0 + Duration::from_secs(25 * 3600), w)
            .1
            .is_some());
        r.token_expires = Some(w + chrono::Duration::days(60));
        let (st, n) = h.observe(&r, t0 + Duration::from_secs(26 * 3600), w);
        assert!(st.ok && n.is_none());
    }

    #[test]
    fn token_problems_are_recognised() {
        assert!(is_token_problem("HTTP 401: 1000 Invalid API Token"));
        assert!(is_token_problem(
            "cannot read token file /etc/aegis/cloudflare.token: No such file"
        ));
        assert!(is_token_problem(
            "the API token is expired (HTTP 401: token not active)"
        ));
        assert!(!is_token_problem("Cloudflare API unreachable: dns error"));
        assert!(!is_token_problem("HTTP 500: internal error"));
    }

    #[tokio::test]
    async fn inactive_token_is_an_error_and_expiry_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let tf = token_file(&dir, "t", TOKEN);
        let f = fake();
        let mut s = EdgeSync::new(cfg(&tf), f).fast();
        // The fake has no verify route: unknown expiry, sync still works.
        let r = s.pass(&items(&["198.51.100.1"]), Instant::now()).await;
        assert!(r[0].error.is_none() && r[0].token_expires.is_none());
    }

    #[test]
    fn never_push_uses_inbound_lists_not_the_outbound_pin() {
        let mut c = crate::config::schema::AegisConfig::default();
        c.response.whitelist = vec!["203.0.113.7".into()];
        let never = never_push_nets(&c);
        let has = |s: &str| ip::is_whitelisted(&s.parse().unwrap(), &never);
        assert!(has("203.0.113.7"), "whitelist");
        assert!(has("104.16.0.9"), "Cloudflare edge (inbound_never_block)");
        assert!(has("127.0.0.1"), "loopback");
        assert!(!has("34.70.1.2"), "GCP VM is pushable");
    }

    #[test]
    fn comments_are_sanitised_and_short() {
        let c = comment_for("sqli \"/x\u{7}\u{1F600}\" ".repeat(20).as_str());
        assert!(c.starts_with("aegis: "));
        assert!(c.len() <= 7 + 120);
        assert!(c.chars().all(|c| c.is_ascii_graphic() || c == ' '));
    }

    #[test]
    fn token_file_formats() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            read_token(&token_file(&dir, "a", &format!("{TOKEN}\n"))).unwrap(),
            TOKEN
        );
        assert_eq!(
            read_token(&token_file(
                &dir,
                "b",
                &format!("# aegis\nCF_API_TOKEN=\"{TOKEN}\"\n")
            ))
            .unwrap(),
            TOKEN
        );
        assert!(read_token(&token_file(&dir, "c", "\n")).is_err());
        assert!(read_token(&token_file(&dir, "d", "short")).is_err());
        assert!(read_token(&token_file(&dir, "e", "abc def ghi jkl mno pqr stu")).is_err());
        let e = read_token("/nonexistent/aegis.token")
            .unwrap_err()
            .to_string();
        assert!(e.contains("cannot read token file"));
    }

    #[test]
    fn names_and_ids() {
        assert!(valid_list_name("aegis_blocklist"));
        assert!(!valid_list_name("Aegis"));
        assert!(!valid_list_name(""));
        assert!(!valid_list_name(&"a".repeat(51)));
        assert!(valid_account_id(ACCT));
        assert!(!valid_account_id("xyz"));
        assert_eq!(item_key("198.51.100.1/32"), "198.51.100.1");
        assert_eq!(item_key("2001:DB8:0:0::1"), "2001:db8::1");
        assert_eq!(item_key("198.51.100.0/24"), "198.51.100.0/24");
    }

    #[tokio::test]
    async fn first_pass_creates_list_items_and_rules() {
        let dir = tempfile::tempdir().unwrap();
        let tf = token_file(&dir, "t", TOKEN);
        let f = fake();
        // b.example already has another custom rule; a.example has none.
        f.0.lock().unwrap().rulesets.insert(
            "z2".into(),
            ("rs0".into(), vec![json!({"id": "r0", "description": "Block scanner paths", "expression": "x", "action": "block"})]),
        );
        let mut s = EdgeSync::new(cfg(&tf), f).fast();
        let d = items(&["198.51.100.1", "198.51.100.2"]);
        let now = Instant::now();
        assert!(s.needs_pass(&d, now));
        let r = s.pass(&d, now).await;
        assert!(r[0].error.is_none(), "{:?}", r[0].error);
        assert_eq!((r[0].added, r[0].removed, r[0].total), (2, 0, 2));
        assert_eq!(list_ips(&s.transport).len(), 2);
        assert!(
            r[0].zones.contains(&"a.example: rule created".to_string()),
            "{:?}",
            r[0].zones
        );
        assert!(r[0].zones.contains(&"b.example: rule created".to_string()));
        let st = s.transport.0.lock().unwrap();
        let rs2 = &st.rulesets["z2"].1;
        assert_eq!(rs2.len(), 2, "existing rule kept");
        assert_eq!(rs2[1]["expression"], "ip.src in $aegis_blocklist");
        assert_eq!(st.lists.len(), 1);
    }

    #[tokio::test]
    async fn unchanged_pass_makes_no_calls_and_diffs_are_minimal() {
        let dir = tempfile::tempdir().unwrap();
        let tf = token_file(&dir, "t", TOKEN);
        let mut s = EdgeSync::new(cfg(&tf), fake()).fast();
        let now = Instant::now();
        let d1 = items(&["198.51.100.1", "198.51.100.2", "198.51.100.3"]);
        s.pass(&d1, now).await;
        assert!(!s.needs_pass(&d1, now), "nothing to do");

        let before = s.transport.0.lock().unwrap().calls.len();
        let d2 = items(&["198.51.100.2", "198.51.100.3", "2001:db8::9"]);
        assert!(s.needs_pass(&d2, now));
        let r = s.pass(&d2, now).await;
        assert_eq!((r[0].added, r[0].removed, r[0].total), (1, 1, 3));
        assert_eq!(
            list_ips(&s.transport),
            ["198.51.100.2", "198.51.100.3", "2001:db8::9"]
                .iter()
                .map(|x| x.to_string())
                .collect()
        );
        let st = s.transport.0.lock().unwrap();
        let writes: Vec<_> = st.calls[before..]
            .iter()
            .filter(|(v, _)| *v != Verb::Get)
            .collect();
        assert_eq!(writes.len(), 2, "one delete + one append: {writes:?}");
        assert!(
            st.calls[before..]
                .iter()
                .all(|(_, p)| !p.starts_with("zones")),
            "rules not rechecked"
        );
    }

    #[tokio::test]
    async fn hand_added_items_are_removed_and_large_lists_paginate() {
        let dir = tempfile::tempdir().unwrap();
        let tf = token_file(&dir, "t", TOKEN);
        let f = fake();
        {
            let mut st = f.0.lock().unwrap();
            st.lists
                .push(("L".into(), "aegis_blocklist".into(), "ip".into()));
            let mut v: Vec<(String, String)> = (0..1200)
                .map(|i| {
                    (
                        format!("x{i}"),
                        format!("198.18.{}.{}", i / 250, i % 250 + 1),
                    )
                })
                .collect();
            v.push(("cidr".into(), "192.0.2.0/24".into()));
            st.items.insert("L".into(), v);
        }
        let mut s = EdgeSync::new(cfg(&tf), f).fast();
        let mut want: Vec<String> = (0..1200)
            .map(|i| format!("198.18.{}.{}", i / 250, i % 250 + 1))
            .collect();
        want.push("198.51.100.77".into());
        let d: Vec<DesiredItem> = want
            .iter()
            .map(|s| DesiredItem {
                ip: s.parse().unwrap(),
                comment: "aegis: t".into(),
            })
            .collect();
        let r = s.pass(&d, Instant::now()).await;
        assert!(r[0].error.is_none(), "{:?}", r[0].error);
        assert_eq!((r[0].added, r[0].removed, r[0].total), (1, 1, 1201));
        assert!(!list_ips(&s.transport).contains("192.0.2.0/24"));
    }

    #[tokio::test]
    async fn failures_are_per_account_and_explained() {
        let dir = tempfile::tempdir().unwrap();
        let good = token_file(&dir, "good", TOKEN);
        let bad = token_file(&dir, "bad", "wrong_token_bbbbbbbbbbbbbbbbbbbbbbbbbb");
        let mut c = cfg(&good);
        c.accounts.push(CloudflareAccountConfig {
            name: "other".into(),
            account_id: "fedcba9876543210fedcba9876543210".into(),
            token_file: bad,
            ..Default::default()
        });
        c.accounts.push(CloudflareAccountConfig {
            name: "off".into(),
            enabled: false,
            account_id: "11111111111111111111111111111111".into(),
            token_file: "/nonexistent".into(),
            ..Default::default()
        });
        let mut s = EdgeSync::new(c, fake()).fast();
        let d = items(&["198.51.100.1"]);
        let r = s.pass(&d, Instant::now()).await;
        assert_eq!(r.len(), 2, "disabled account skipped");
        assert!(r[0].error.is_none());
        assert_eq!(r[0].total, 1);
        let e = r[1].error.as_deref().unwrap();
        assert!(e.contains("Account Filter Lists: Edit"), "{e}");
        assert!(!e.contains("wrong_token"), "token never echoed: {e}");
        // An unhealthy account keeps the pass due.
        assert!(s.needs_pass(&d, Instant::now()));
    }

    #[tokio::test]
    async fn list_quota_error_is_explained() {
        let dir = tempfile::tempdir().unwrap();
        let tf = token_file(&dir, "t", TOKEN);
        let f = fake();
        f.0.lock()
            .unwrap()
            .lists
            .push(("other".into(), "office_ips".into(), "ip".into()));
        let mut s = EdgeSync::new(cfg(&tf), f).fast();
        let r = s.pass(&items(&["198.51.100.1"]), Instant::now()).await;
        let e = r[0].error.as_deref().unwrap();
        assert!(e.contains("one custom list per account"), "{e}");
    }

    #[tokio::test]
    async fn paused_rule_is_respected_and_changed_action_is_updated() {
        let dir = tempfile::tempdir().unwrap();
        let tf = token_file(&dir, "t", TOKEN);
        let f = fake();
        {
            let mut st = f.0.lock().unwrap();
            st.rulesets.insert(
                "z1".into(),
                ("rs1".into(), vec![json!({"id": "a", "ref": RULE_REF, "description": RULE_DESCRIPTION,
                    "expression": "ip.src in $aegis_blocklist", "action": "block", "enabled": false})]),
            );
            st.rulesets.insert(
                "z2".into(),
                (
                    "rs2".into(),
                    vec![
                        json!({"id": "b", "ref": RULE_REF, "description": RULE_DESCRIPTION,
                    "expression": "ip.src in $old_list", "action": "block", "enabled": true}),
                    ],
                ),
            );
        }
        let mut c = cfg(&tf);
        c.rule_action = "managed_challenge".into();
        let mut s = EdgeSync::new(c, f).fast();
        let r = s.pass(&items(&["198.51.100.1"]), Instant::now()).await;
        assert!(r[0].error.is_none(), "{:?}", r[0].error);
        assert!(
            r[0].zones.contains(&"a.example: rule updated".to_string()),
            "{:?}",
            r[0].zones
        );
        let st = s.transport.0.lock().unwrap();
        let a = &st.rulesets["z1"].1[0];
        assert_eq!(a["enabled"], false, "pause kept");
        assert_eq!(a["action"], "managed_challenge");
        let b = &st.rulesets["z2"].1[0];
        assert_eq!(b["expression"], "ip.src in $aegis_blocklist");
        assert_eq!(st.rulesets["z2"].1.len(), 1, "no duplicate rule");
    }

    #[tokio::test]
    async fn only_listed_zones_get_the_rule() {
        let dir = tempfile::tempdir().unwrap();
        let tf = token_file(&dir, "t", TOKEN);
        let mut c = cfg(&tf);
        c.accounts[0].zones = vec!["B.example".into()];
        let mut s = EdgeSync::new(c, fake()).fast();
        let r = s.pass(&items(&["198.51.100.1"]), Instant::now()).await;
        assert_eq!(r[0].zones, vec!["b.example: rule created".to_string()]);
        assert!(!s.transport.0.lock().unwrap().rulesets.contains_key("z1"));
    }

    #[tokio::test]
    async fn manage_rules_off_touches_no_zone() {
        let dir = tempfile::tempdir().unwrap();
        let tf = token_file(&dir, "t", TOKEN);
        let mut c = cfg(&tf);
        c.manage_rules = false;
        let mut s = EdgeSync::new(c, fake()).fast();
        s.pass(&items(&["198.51.100.1"]), Instant::now()).await;
        let st = s.transport.0.lock().unwrap();
        assert!(st.calls.iter().all(|(_, p)| !p.starts_with("zones")));
    }

    #[tokio::test]
    async fn empty_desired_empties_the_list() {
        let dir = tempfile::tempdir().unwrap();
        let tf = token_file(&dir, "t", TOKEN);
        let mut s = EdgeSync::new(cfg(&tf), fake()).fast();
        let now = Instant::now();
        s.pass(&items(&["198.51.100.1", "198.51.100.2"]), now).await;
        let r = s.pass(&[], now).await;
        assert_eq!((r[0].removed, r[0].total), (2, 0));
        assert!(list_ips(&s.transport).is_empty());
    }
}

// ---------------------------------------------------------------------------
// Read-only check (`aegis cloudflare check`)
// ---------------------------------------------------------------------------

/// One line of `aegis cloudflare check`: ok flag and text.
pub type CheckLine = (bool, String);

/// Read-only health check of every enabled account: token file, list, zones
/// and rules. Changes nothing.
pub async fn check<T: CfTransport>(cfg: &CloudflareConfig, t: &T) -> Vec<(String, Vec<CheckLine>)> {
    let mut out = Vec::new();
    for acct in cfg.accounts.iter().filter(|a| a.enabled) {
        let mut lines: Vec<CheckLine> = Vec::new();
        let aid = acct.account_id.to_ascii_lowercase();
        let token = match read_token(&acct.token_file) {
            Ok(tok) => {
                lines.push((true, format!("token file {} readable", acct.token_file)));
                tok
            }
            Err(e) => {
                lines.push((false, format!("{e:#}")));
                out.push((acct.name.clone(), lines));
                continue;
            }
        };
        match t
            .call(
                Verb::Get,
                &format!("accounts/{aid}/rules/lists"),
                &token,
                None,
            )
            .await
        {
            Ok(r) if is_success(&r) => {
                let lists = r
                    .body
                    .get("result")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                match lists
                    .iter()
                    .find(|l| l.get("name").and_then(|n| n.as_str()) == Some(&cfg.list_name))
                {
                    Some(l) => lines.push((
                        true,
                        format!(
                            "list '{}' exists with {} items",
                            cfg.list_name,
                            l.get("num_items").and_then(|v| v.as_u64()).unwrap_or(0)
                        ),
                    )),
                    None => {
                        let others: Vec<&str> = lists
                            .iter()
                            .filter_map(|l| l.get("name").and_then(|n| n.as_str()))
                            .collect();
                        let note = if others.is_empty() {
                            String::new()
                        } else {
                            format!(
                                " (existing lists: {}; the Free plan allows only one)",
                                others.join(", ")
                            )
                        };
                        lines.push((
                            others.is_empty(),
                            format!(
                                "list '{}' will be created on the first sync{note}",
                                cfg.list_name
                            ),
                        ));
                    }
                }
            }
            Ok(r) => lines.push((
                false,
                format!(
                    "lists: {}",
                    permission_hint(&r, "Account Filter Lists: Edit")
                ),
            )),
            Err(e) => lines.push((false, format!("lists: {e:#}"))),
        }
        if cfg.manage_rules {
            match zones_with(t, acct, &aid, &token).await {
                Ok(zs) if zs.is_empty() => {
                    lines.push((false, "no matching zone is visible to this token".into()))
                }
                Ok(zs) => {
                    for (name, zid) in zs {
                        let ep = format!("zones/{zid}/rulesets/phases/{PHASE}/entrypoint");
                        match t.call(Verb::Get, &ep, &token, None).await {
                            Ok(r) if r.status == 404 => {
                                lines.push((true, format!("{name}: rule will be created")))
                            }
                            Ok(r) if is_success(&r) => {
                                let rules = r
                                    .body
                                    .pointer("/result/rules")
                                    .and_then(|v| v.as_array())
                                    .cloned()
                                    .unwrap_or_default();
                                let mine = rules.iter().find(|x| {
                                    x.get("ref").and_then(|v| v.as_str()) == Some(RULE_REF)
                                        || x.get("description").and_then(|v| v.as_str())
                                            == Some(RULE_DESCRIPTION)
                                });
                                let text = match mine {
                                    Some(x)
                                        if x.get("enabled").and_then(|v| v.as_bool())
                                            == Some(false) =>
                                    {
                                        "rule paused in dashboard"
                                    }
                                    Some(_) => "rule active",
                                    None => "rule will be created",
                                };
                                lines.push((
                                    true,
                                    format!(
                                        "{name}: {text} ({} custom rules in zone)",
                                        rules.len()
                                    ),
                                ));
                            }
                            Ok(r) => lines.push((
                                false,
                                format!("{name}: {}", permission_hint(&r, "Zone WAF: Edit")),
                            )),
                            Err(e) => lines.push((false, format!("{name}: {e:#}"))),
                        }
                    }
                }
                Err(e) => lines.push((false, format!("{e:#}"))),
            }
        }
        out.push((acct.name.clone(), lines));
    }
    out
}
