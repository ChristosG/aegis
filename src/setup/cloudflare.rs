//! `aegis setup cloudflare`: turn on Cloudflare edge blocking with a
//! dedicated API token, in one command.
//!
//! Asks for (or takes as flags) the account name, account ID, zones and the
//! token (never echoed, never printed or logged), writes the token to its
//! own 0600 file, adds or updates the `[[cloudflare.accounts]]` entry and
//! sets `[cloudflare] enabled = true` (comments kept, backup first), then
//! runs the read-only `check`. A failing check restores aegis.toml and
//! says which permission is missing. A passing one is followed by one sync
//! pass with the current block list and a restart of the service.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{anyhow, bail, Context, Result};
use toml_edit::{Array, ArrayOfTables, DocumentMut, InlineTable, Item, Table, TableLike, Value};

use super::{
    check_edited, load_text, parse_doc, set_value, table_at, write_atomic, Env, FileChange, Txn,
};
use crate::config::defaults::resolve_path;
use crate::config::schema::{AegisConfig, CloudflareConfig};
use crate::response::cloudflare::{
    check, desired_items, never_push_nets, read_token, valid_account_id, CfTransport, EdgeSync,
};

/// Printed before asking for the token.
pub const TOKEN_HELP: &str = "\
Create a DEDICATED Cloudflare API token for Aegis (do not reuse the token of a
DNS updater, tunnel or certbot):
  Cloudflare dashboard > My Profile > API Tokens > Create Token > Custom token
  Permissions:
    Account | Account Filter Lists | Edit
    Zone    | Zone WAF             | Edit
    Zone    | Zone                 | Read
  Account resources: this account. Zone resources: all zones of it, or the
  ones you list below.";

/// Options of `aegis setup cloudflare`.
#[derive(Debug, Clone, Default)]
pub struct CloudflareOpts {
    pub config_path: PathBuf,
    pub name: Option<String>,
    pub account_id: Option<String>,
    pub zones: Option<Vec<String>>,
    /// Read the token from this file instead of prompting.
    pub token_file: Option<PathBuf>,
    pub dry_run: bool,
}

/// Source of interactive answers (a terminal, or a script in tests).
pub trait Prompter {
    /// One line; empty input means `default`.
    fn ask(&mut self, prompt: &str, default: Option<&str>) -> Result<String>;
    /// A secret, read without echo.
    fn ask_secret(&mut self, prompt: &str) -> Result<String>;
}

/// Prompts on the terminal; the token is read with echo off (rpassword
/// restores the terminal on every path).
pub struct TtyPrompter;

impl Prompter for TtyPrompter {
    fn ask(&mut self, prompt: &str, default: Option<&str>) -> Result<String> {
        match default {
            Some(d) => print!("{prompt} [{d}]: "),
            None => print!("{prompt}: "),
        }
        std::io::stdout().flush()?;
        let mut line = String::new();
        if std::io::stdin().lock().read_line(&mut line)? == 0 {
            bail!("no input (use the --name/--account-id/--zones/--token-file flags to run without a terminal)");
        }
        let line = line.trim();
        Ok(match (line.is_empty(), default) {
            (true, Some(d)) => d.to_string(),
            _ => line.to_string(),
        })
    }

    fn ask_secret(&mut self, prompt: &str) -> Result<String> {
        rpassword::prompt_password(format!("{prompt}: "))
            .map(|s| s.trim().to_string())
            .map_err(|e| {
                anyhow!("cannot read the token from the terminal ({e}); use --token-file <path>")
            })
    }
}

/// Account names end up in a file name: keep them simple.
pub fn valid_name(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Same rule as `read_token`: 20+ of `[A-Za-z0-9_-]`.
pub fn valid_token(s: &str) -> bool {
    s.len() >= 20
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// `*` or zone (domain) names.
pub fn parse_zones(raw: &[String]) -> Result<Vec<String>> {
    let zones: Vec<String> = raw
        .iter()
        .flat_map(|z| z.split([',', ' ']))
        .map(|z| z.trim().to_ascii_lowercase())
        .filter(|z| !z.is_empty())
        .collect();
    if zones.is_empty() {
        bail!("no zone given (use * for every zone of the account)");
    }
    if zones.iter().any(|z| z == "*") {
        return Ok(vec!["*".to_string()]);
    }
    for z in &zones {
        let ok = z.len() <= 253
            && z.contains('.')
            && z.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
        if !ok {
            bail!("'{z}' is not a zone name (e.g. example.com, or * for all)");
        }
    }
    Ok(zones)
}

/// Where the token is stored: the account's existing token file, else
/// `cloudflare.token` for "main" if that file does not exist yet, else
/// `cloudflare-<name>.token`, all next to the config file. A file used by
/// another account is never reused.
pub fn token_path(config: &AegisConfig, dir: &Path, name: &str) -> PathBuf {
    let used_by_other = |p: &Path| {
        config
            .cloudflare
            .accounts
            .iter()
            .any(|a| a.name != name && Path::new(&a.token_file) == p)
    };
    if let Some(a) = config.cloudflare.accounts.iter().find(|a| a.name == name) {
        let p = PathBuf::from(&a.token_file);
        if !a.token_file.is_empty() && p.is_absolute() && !used_by_other(&p) {
            return p;
        }
    }
    let main = dir.join("cloudflare.token");
    if name == "main" && !main.exists() && !used_by_other(&main) {
        return main;
    }
    dir.join(format!("cloudflare-{name}.token"))
}

/// The edited config text: `[cloudflare] enabled = true` and the account
/// entry added, or updated in place when one with that name exists.
pub fn edit_config(
    text: &str,
    path: &Path,
    name: &str,
    account_id: &str,
    token_file: &Path,
    zones: &[String],
) -> Result<String> {
    let mut doc: DocumentMut = parse_doc(text, path)?;
    set_value(table_at(&mut doc, &["cloudflare"])?, "enabled", true);

    let zones_val = || {
        let mut a = Array::new();
        for z in zones {
            a.push(z.as_str());
        }
        Value::Array(a)
    };
    let token = token_file.display().to_string();
    let fill = |t: &mut dyn TableLike| {
        set_value(t, "name", name);
        if t.get("enabled").and_then(Item::as_bool) == Some(false) {
            set_value(t, "enabled", true);
        }
        set_value(t, "account_id", account_id);
        set_value(t, "token_file", token.as_str());
        set_value(t, "zones", zones_val());
    };

    let cf = doc
        .get_mut("cloudflare")
        .and_then(Item::as_table_like_mut)
        .context("[cloudflare] is not a table")?;
    match cf.get_mut("accounts") {
        None => {
            let mut t = Table::new();
            fill(&mut t);
            let mut aot = ArrayOfTables::new();
            aot.push(t);
            cf.insert("accounts", Item::ArrayOfTables(aot));
        }
        Some(Item::ArrayOfTables(aot)) => {
            let existing = aot
                .iter_mut()
                .find(|t| t.get("name").and_then(Item::as_str) == Some(name));
            match existing {
                Some(t) => fill(t),
                None => {
                    let mut t = Table::new();
                    fill(&mut t);
                    aot.push(t);
                }
            }
        }
        Some(Item::Value(Value::Array(arr))) => {
            let existing = arr.iter_mut().find_map(|v| match v {
                Value::InlineTable(t) if t.get("name").and_then(Value::as_str) == Some(name) => {
                    Some(t)
                }
                _ => None,
            });
            match existing {
                Some(t) => fill(t),
                None => {
                    let mut t = InlineTable::new();
                    fill(&mut t);
                    arr.push(t);
                }
            }
        }
        Some(_) => bail!(
            "cloudflare.accounts in {} has an unexpected form",
            path.display()
        ),
    }
    Ok(doc.to_string())
}

/// Run the whole command. `transport` serves the check and the first sync.
pub async fn setup_cloudflare<T: CfTransport>(
    env: &Env,
    opts: &CloudflareOpts,
    prompter: &mut dyn Prompter,
    transport: T,
    out: &mut dyn Write,
) -> Result<()> {
    env.require_root(opts.dry_run)?;
    let path = &opts.config_path;
    writeln!(out, "Config: {}", path.display())?;
    let text =
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    let config = load_text(&text, path)?;
    let config_dir = path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("/etc/aegis"));

    // -- Answers -----------------------------------------------------------
    let interactive = opts.account_id.is_none() || opts.token_file.is_none();
    if interactive {
        writeln!(out, "\n{TOKEN_HELP}\n")?;
    }
    let name = match &opts.name {
        Some(n) => n.clone(),
        None if interactive => prompter.ask("Account name (a label for logs)", Some("main"))?,
        None => "main".to_string(),
    };
    if !valid_name(&name) {
        bail!("account name '{name}' must be 1-32 letters, digits, '-' or '_'");
    }
    let existing = config.cloudflare.accounts.iter().find(|a| a.name == name);
    let account_id = match &opts.account_id {
        Some(a) => a.clone(),
        None => prompter.ask(
            "Cloudflare account ID (32 hex digits, from the dashboard URL)",
            existing
                .map(|a| a.account_id.as_str())
                .filter(|a| !a.is_empty()),
        )?,
    };
    let account_id = account_id.trim().to_ascii_lowercase();
    if !valid_account_id(&account_id) {
        bail!("'{account_id}' is not a Cloudflare account ID (32 hex digits)");
    }
    let zones = match &opts.zones {
        Some(z) => parse_zones(z)?,
        None if interactive => {
            let default = existing
                .map(|a| a.zones.join(","))
                .filter(|z| !z.is_empty())
                .unwrap_or_else(|| "*".to_string());
            parse_zones(&[prompter.ask(
                "Zones that get the WAF rule (comma-separated, * = all)",
                Some(&default),
            )?])?
        }
        None => existing
            .map(|a| a.zones.clone())
            .filter(|z| !z.is_empty())
            .unwrap_or_else(|| vec!["*".to_string()]),
    };
    let token = match &opts.token_file {
        Some(p) => read_token(&p.to_string_lossy())?,
        None => {
            let t = prompter.ask_secret("Paste the Aegis API token (input hidden), then Enter")?;
            if !valid_token(&t) {
                bail!("that does not look like a Cloudflare API token (20+ letters, digits, '-' or '_')");
            }
            t
        }
    };

    // -- Plan --------------------------------------------------------------
    let token_file = token_path(&config, &config_dir, &name);
    let new_text = edit_config(&text, path, &name, &account_id, &token_file, &zones)?;
    let edited = check_edited(&config, &new_text, path, &|_| {})?;
    let mut cf_cfg = only_account(&edited.cloudflare, &name);
    writeln!(
        out,
        "\nAccount '{name}': {account_id}, zones {}, token file {}",
        zones.join(", "),
        token_file.display()
    )?;

    if opts.dry_run {
        // Check with the token where it is now: the --token-file, or a
        // private temp copy of the typed one (removed right after).
        let mut tmp = None;
        let check_token = match &opts.token_file {
            Some(p) => p.clone(),
            None => {
                let dir = tmp.insert(TempTokenDir::new()?);
                let p = dir.path.join("token");
                write_atomic(&p, format!("{token}\n").as_bytes(), 0o600, None)?;
                p
            }
        };
        for a in &mut cf_cfg.accounts {
            a.token_file = check_token.display().to_string();
        }
        let ok = run_check(&cf_cfg, &transport, out).await?;
        drop(tmp);
        let change = FileChange {
            path: path.clone(),
            old: Some(text),
            new: new_text,
            mode: 0o600,
            backup: true,
        };
        writeln!(out, "\nPlanned changes:")?;
        writeln!(
            out,
            "  write {} (mode 0600, root:root)",
            token_file.display()
        )?;
        write!(out, "{}", change.diff())?;
        writeln!(out, "\nDry run: nothing written.")?;
        if !ok {
            print_fix_help(out)?;
            bail!("the read-only check failed");
        }
        return Ok(());
    }

    // -- Apply -------------------------------------------------------------
    let previous_token = std::fs::read(&token_file).ok();
    let owner = env.file_owner;
    write_atomic(&token_file, format!("{token}\n").as_bytes(), 0o600, owner)?;
    drop(token);
    writeln!(out, "  wrote {} (0600)", token_file.display())?;

    let mut txn = Txn::default();
    if new_text == text {
        writeln!(out, "  {} already up to date", path.display())?;
    } else {
        let change = FileChange {
            path: path.clone(),
            old: Some(text),
            new: new_text,
            mode: 0o600,
            backup: true,
        };
        if let Err(e) = txn.apply(&change) {
            txn.rollback();
            return Err(e);
        }
        writeln!(out, "  updated {}", path.display())?;
        for b in &txn.backups {
            writeln!(out, "  backup: {}", b.display())?;
        }
    }

    let ok = run_check(&cf_cfg, &transport, out).await?;
    if !ok {
        rollback(
            &mut txn,
            &token_file,
            previous_token.as_deref(),
            owner,
            path,
            out,
        )?;
        print_fix_help(out)?;
        bail!(
            "the read-only check failed; {} was restored",
            path.display()
        );
    }

    // -- First push ----------------------------------------------------------
    let data_dir = resolve_path(&edited.general.data_dir);
    let blocked = crate::storage::Storage::new(&data_dir)
        .load_block_list()
        .context("cannot read the block list")?;
    let desired = desired_items(
        &blocked,
        &never_push_nets(&edited),
        cf_cfg.max_items,
        chrono::Utc::now(),
    );
    writeln!(
        out,
        "\nFirst push: {} active blocks, {} to push (whitelisted, safety-pinned and private IPs are never pushed)",
        blocked.len(),
        desired.len()
    )?;
    let mut sync = EdgeSync::new(cf_cfg, transport);
    let mut failed = false;
    for r in sync.pass(&desired, Instant::now()).await {
        match &r.error {
            None => writeln!(
                out,
                "  account '{}': +{} -{} -> {} IPs at the edge",
                r.account, r.added, r.removed, r.total
            )?,
            Some(e) => {
                failed = true;
                writeln!(out, "  account '{}': FAILED: {e}", r.account)?;
            }
        }
        for z in &r.zones {
            writeln!(out, "    {z}")?;
        }
    }
    if failed {
        rollback(
            &mut txn,
            &token_file,
            previous_token.as_deref(),
            owner,
            path,
            out,
        )?;
        print_fix_help(out)?;
        bail!("the first push failed; {} was restored", path.display());
    }

    let restarted = env.systemctl("restart", "aegis", out)?;
    writeln!(
        out,
        "\nOK: edge blocking is on for account '{name}'. The daemon keeps Cloudflare in sync every \
         {} s.\nCheck any time:  sudo aegis cloudflare check\nPause:  Cloudflare dashboard > zone > \
         Security > WAF > Custom rules > 'Aegis blocklist' > disable (Aegis leaves it paused),\n        \
         or set [cloudflare] enabled = false and restart aegis.",
        edited.cloudflare.interval_secs
    )?;
    if !restarted {
        bail!("configured, but `systemctl restart aegis` failed: restart it by hand");
    }
    Ok(())
}

/// `cfg` with only the account `name` (the others are not this run's
/// business and must not fail it).
fn only_account(cfg: &CloudflareConfig, name: &str) -> CloudflareConfig {
    let mut c = cfg.clone();
    c.accounts.retain(|a| a.name == name);
    c
}

/// Print the read-only check; true when every line passed.
async fn run_check<T: CfTransport>(
    cfg: &CloudflareConfig,
    transport: &T,
    out: &mut dyn Write,
) -> Result<bool> {
    writeln!(out, "\nRead-only check against Cloudflare:")?;
    let mut all_ok = true;
    for (_, lines) in check(cfg, transport).await {
        for (ok, text) in lines {
            all_ok &= ok;
            writeln!(out, "  {} {text}", if ok { "OK  " } else { "FAIL" })?;
        }
    }
    Ok(all_ok)
}

/// Undo the config change. A token file that existed before gets its old
/// content back (the restored config still points at it); a new one is
/// kept so the next run can use `--token-file`.
fn rollback(
    txn: &mut Txn,
    token_file: &Path,
    previous_token: Option<&[u8]>,
    owner: Option<(u32, u32)>,
    path: &Path,
    out: &mut dyn Write,
) -> Result<()> {
    for p in txn.rollback() {
        writeln!(out, "  ROLLBACK PROBLEM: {p}")?;
    }
    writeln!(out, "\nRestored {}.", path.display())?;
    match previous_token {
        Some(old) => {
            write_atomic(token_file, old, 0o600, owner)?;
            writeln!(
                out,
                "The previous token in {} was put back.",
                token_file.display()
            )?;
        }
        None => writeln!(
            out,
            "The new token was kept in {}; after fixing it, re-run with --token-file {}.",
            token_file.display(),
            token_file.display()
        )?,
    }
    Ok(())
}

fn print_fix_help(out: &mut dyn Write) -> Result<()> {
    writeln!(
        out,
        "\nHow to fix:\n  - \"needs ...\": edit the token in the dashboard (My Profile > API Tokens > \
         Edit) and add that permission:\n      Account Filter Lists: Edit, Zone WAF: Edit, Zone: Read\n  \
         - \"Authentication error\" on every call: the token or the account ID is wrong.\n  - \"no \
         matching zone\": the token's zone resources do not include the zones given.\n  - \"existing \
         lists ... Free plan allows only one\": set [cloudflare] list_name to that list, or delete \
         it in the dashboard."
    )?;
    Ok(())
}

/// A private (0700) temp dir for the dry-run token copy, removed on drop.
struct TempTokenDir {
    path: PathBuf,
}

impl TempTokenDir {
    fn new() -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let path = std::env::temp_dir().join(format!(
            "aegis-setup-{}-{:x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .with_context(|| format!("cannot create {}", path.display()))?;
        Ok(Self { path })
    }
}

impl Drop for TempTokenDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
mod tests;
