//! `aegis config-upgrade`: bring an existing aegis.toml up to the current
//! schema without losing anything the user wrote.
//!
//! Two passes over a `toml_edit` document (comments and layout survive):
//!
//! 1. **Recursive merge.** Every key of the shipped default config that is
//!    missing from the user file, at any depth (including inside existing
//!    tables such as `[response.overrides]`), is added with its shipped
//!    value and comments. Existing values are never changed by the merge;
//!    arrays are leaves (a user `whitelist` is never extended or reordered)
//!    and secret fields ([`SECRET_PATHS`]) are never written.
//! 2. **Versioned migrations.** `[general] config_version` (absent = legacy,
//!    i.e. 0) selects migrations. A migration rewrites a value only when it
//!    still equals the legacy default, so a deliberate user choice is kept.
//!    [`LIST_ADDITIONS`] adds new default entries to an existing list once,
//!    on the schema bump that introduced them.
//!
//! The upgraded text must deserialize into [`AegisConfig`] before anything
//! is written. A write first copies the original to a timestamped backup
//! next to it, then replaces the file atomically with the same mode.
//! Running the upgrade twice changes nothing the second time.

use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use toml_edit::{ArrayOfTables, DocumentMut, Item, Table, TableLike, Value};

use super::redact::SECRET_PATHS;
use super::schema::{AegisConfig, CURRENT_CONFIG_VERSION};

/// Default `[general] modules` of the legacy (pre-v4) shipped config.
/// Modules in today's shipped list but not in this one are new and get
/// appended to a legacy config; modules a user removed are never re-added.
const LEGACY_DEFAULT_MODULES: &[&str] = &[
    "network",
    "process",
    "file_integrity",
    "auth",
    "web",
    "threat_intel",
];

/// A value rewrite applied when upgrading from a legacy config.
struct Migration {
    path: &'static [&'static str],
    legacy: &'static str,
    new: &'static str,
    reason: &'static str,
}

/// New default entries for a list the user already has. The merge treats
/// arrays as leaves, so without this a new entry would reach fresh installs
/// only. Applied once, while `config_version` is below `since`: an entry the
/// admin deletes afterwards stays deleted, and nothing is ever removed.
struct ListAddition {
    since: u32,
    path: &'static [&'static str],
    entries: &'static [&'static str],
    reason: &'static str,
}

const LIST_ADDITIONS: &[ListAddition] = &[ListAddition {
    since: 5,
    path: &["process", "benign_exec_patterns"],
    entries: &[r"^/tmp/.+/target/(debug|release)/"],
    reason: "cargo builds anywhere under /tmp; still needs a verified cargo ancestor",
}];

/// An integer rewrite applied once, while `config_version` is below `since`
/// and the value still equals the old default.
struct IntMigration {
    since: u32,
    path: &'static [&'static str],
    legacy: i64,
    new: i64,
    reason: &'static str,
}

const INT_MIGRATIONS: &[IntMigration] = &[IntMigration {
    since: 6,
    path: &["network", "c2_beacon_window"],
    legacy: 300,
    new: 3600,
    reason: "a 5 min window could never see a beacon slower than 75 s",
}];

/// Legacy (absent / < 4) -> 4. Applied only while the value still equals
/// the legacy default.
const MIGRATIONS_TO_V4: &[Migration] = &[
    Migration {
        path: &["response", "overrides", "c2_beacon"],
        legacy: "block",
        new: "alert",
        reason: "count-based beacon hits on CDNs blocked GitHub/CloudFront",
    },
    Migration {
        path: &["response", "overrides", "scanner_probe"],
        legacy: "block",
        new: "alert",
        reason: "single probes on real app paths (/console) blocked real users; \
                 the reputation engine now blocks repeat probers",
    },
    Migration {
        path: &["response", "overrides", "syn_flood"],
        legacy: "block",
        new: "alert",
        reason: "flood sources are half-open connections and trivially spoofed; \
                 blocking them lets an attacker choose who gets blocked",
    },
    Migration {
        path: &["response", "overrides", "port_scan"],
        legacy: "block",
        new: "alert",
        reason: "SYN-only evidence is spoofable; handshake-verified scans still add reputation",
    },
    Migration {
        path: &["response", "firewall_backend"],
        legacy: "iptables",
        new: "auto",
        reason: "nftset when available (IPv4+IPv6, Docker ports, kernel-side expiry); \
                 the legacy AEGIS_BLOCK chain is migrated automatically",
    },
];

/// Legacy values that are deliberately kept, reported so the admin knows
/// they were reviewed.
const KEPT_IN_V4: &[(&[&str], &str, &str)] = &[(
    &["response", "overrides", "suspicious_binary"],
    "kill",
    "the process module now exempts verified build artefacts and protects user sessions",
)];

/// What happened to one key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeKind {
    /// Missing key or table filled from the shipped default.
    Added,
    /// Legacy value rewritten by a versioned migration.
    Migrated,
    /// Legacy value reviewed and deliberately left alone (not a change).
    Kept,
}

/// One line of the upgrade report.
#[derive(Debug, Clone)]
pub struct Change {
    pub kind: ChangeKind,
    /// Dotted key path, e.g. `response.overrides.c2_beacon`.
    pub key: String,
    /// Previous value as TOML, `None` when the key was absent.
    pub old: Option<String>,
    /// New value as TOML (or a summary for a whole table).
    pub new: String,
    pub reason: String,
}

impl fmt::Display for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let old = self.old.as_deref().unwrap_or("(absent)");
        match self.kind {
            ChangeKind::Added => write!(f, "+ {} = {}  ({})", self.key, self.new, self.reason),
            ChangeKind::Migrated => write!(
                f,
                "~ {}: {} -> {}  ({})",
                self.key, old, self.new, self.reason
            ),
            ChangeKind::Kept => write!(f, "= {} = {} kept  ({})", self.key, old, self.reason),
        }
    }
}

/// Result of upgrading a config text in memory.
#[derive(Debug, Clone)]
pub struct UpgradeOutcome {
    pub text: String,
    /// `config_version` found in the file (0 = absent/legacy).
    pub from_version: u32,
    pub to_version: u32,
    pub changes: Vec<Change>,
}

impl UpgradeOutcome {
    /// True when the text differs from the input (Kept notes don't count).
    pub fn changed(&self) -> bool {
        self.changes.iter().any(|c| c.kind != ChangeKind::Kept)
    }

    pub fn count(&self, kind: ChangeKind) -> usize {
        self.changes.iter().filter(|c| c.kind == kind).count()
    }
}

/// Result of [`upgrade_file`].
#[derive(Debug, Clone)]
pub struct UpgradeReport {
    pub path: PathBuf,
    pub outcome: UpgradeOutcome,
    pub dry_run: bool,
    /// Backup written before the file was replaced (None if nothing written).
    pub backup: Option<PathBuf>,
    /// Validation errors of the upgraded config (informational: the file
    /// still loads, but the admin should fix these).
    pub validation_errors: Vec<String>,
}

impl UpgradeReport {
    /// One-line summary, also printed by the .deb postinst.
    pub fn summary(&self) -> String {
        let o = &self.outcome;
        if !o.changed() {
            return format!(
                "Config upgrade summary: up to date (config_version {})",
                o.to_version
            );
        }
        let migrated: Vec<String> = o
            .changes
            .iter()
            .filter(|c| c.kind == ChangeKind::Migrated && c.key != "general.config_version")
            .map(|c| {
                let leaf = c.key.rsplit('.').next().unwrap_or(&c.key);
                format!("{leaf} {}", c.new.trim_matches('"'))
            })
            .collect();
        let migrated = if migrated.is_empty() {
            "none".to_string()
        } else {
            migrated.join(", ")
        };
        let tail = match (&self.backup, self.dry_run) {
            (_, true) => "dry run, nothing written".to_string(),
            (Some(b), false) => format!("backup {}", b.display()),
            (None, false) => "no backup".to_string(),
        };
        format!(
            "Config upgrade summary: config_version {} -> {}; migrated: {}; {} key(s) added; {}",
            o.from_version,
            o.to_version,
            migrated,
            o.count(ChangeKind::Added),
            tail
        )
    }
}

/// Upgrade `user` (an aegis.toml text) against the shipped `default` text.
pub fn upgrade_str(user: &str, default: &str) -> Result<UpgradeOutcome> {
    let mut doc: DocumentMut = user
        .parse()
        .context("Failed to parse user config as TOML")?;
    let default_doc: DocumentMut = default
        .parse()
        .context("Failed to parse default config as TOML")?;

    let from_version = read_version(&doc)?;
    let mut changes = Vec::new();

    // 1. Recursive merge of missing keys.
    let mut path = Vec::new();
    merge_table(
        doc.as_table_mut(),
        false,
        default_doc.as_table(),
        &mut path,
        &mut changes,
    );

    // 2. Versioned migrations.
    let to_version = from_version.max(CURRENT_CONFIG_VERSION);
    if from_version < 4 {
        migrate_to_v4(&mut doc, &default_doc, &mut changes);
    }
    add_list_entries(&mut doc, from_version, &mut changes);
    migrate_ints(&mut doc, from_version, &mut changes);
    if from_version < CURRENT_CONFIG_VERSION {
        set_version(&mut doc, &default_doc, from_version, &mut changes);
    }

    Ok(UpgradeOutcome {
        text: doc.to_string(),
        from_version,
        to_version,
        changes,
    })
}

/// Upgrade the file at `path` in place (unless `dry_run`).
pub fn upgrade_file(path: &Path, dry_run: bool) -> Result<UpgradeReport> {
    let original = std::fs::read_to_string(path) // nosemgrep: rust.actix.path-traversal.tainted-path.tainted-path
        .with_context(|| format!("Failed to read {}", path.display()))?;
    let outcome = upgrade_str(&original, &super::defaults::generate_default_toml())?;

    // Never write something the daemon cannot load.
    let config: AegisConfig = toml::from_str(&outcome.text)
        .context("Upgraded config does not deserialize; nothing was written")?;
    let validation_errors = super::validate::validate_config(&config).errors;

    let mut backup = None;
    if outcome.changed() && !dry_run {
        let b = backup_path(path, chrono::Local::now());
        std::fs::copy(path, &b)
            .with_context(|| format!("Failed to write backup {}", b.display()))?;
        write_atomic(path, &outcome.text)?;
        backup = Some(b);
    }

    Ok(UpgradeReport {
        path: path.to_path_buf(),
        outcome,
        dry_run,
        backup,
        validation_errors,
    })
}

/// `<file>.bak-YYYYMMDDHHMMSS` next to `path`; a numeric suffix is added
/// if that name is taken (two runs within one second).
pub fn backup_path(path: &Path, now: chrono::DateTime<chrono::Local>) -> PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "aegis.toml".into());
    let stamp = now.format("%Y%m%d%H%M%S");
    let base = path.with_file_name(format!("{name}.bak-{stamp}"));
    if !base.exists() {
        return base;
    }
    (1..)
        .map(|i| path.with_file_name(format!("{name}.bak-{stamp}-{i}")))
        .find(|p| !p.exists())
        .unwrap_or(base)
}

/// Replace `path` with `content` via a temp file + rename, keeping the
/// original file's permission bits (the config can hold SMTP/API secrets)
/// and, where permitted, its owner.
fn write_atomic(path: &Path, content: &str) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    let meta = std::fs::metadata(path)?;
    let mode = meta.permissions().mode() & 0o7777;
    let tmp = path.with_extension("toml.upgrade-tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .with_context(|| format!("Failed to create {}", tmp.display()))?;
    let res = (|| -> Result<()> {
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        // `mode` above is filtered by the umask; set it exactly.
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
        let _ = std::os::unix::fs::chown(&tmp, Some(meta.uid()), Some(meta.gid()));
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res.with_context(|| format!("Failed to replace {}", path.display()))
}

// ---------------------------------------------------------------------------
// Merge
// ---------------------------------------------------------------------------

fn path_matches(path: &[String], pattern: &[&str]) -> bool {
    path.len() == pattern.len() && path.iter().zip(pattern).all(|(p, q)| *q == "*" || p == q)
}

/// Keys the merge must not add: secrets (an empty default is what serde
/// gives anyway) and `config_version` (owned by the migration step).
fn skip_path(path: &[String]) -> bool {
    SECRET_PATHS.iter().any(|p| path_matches(path, p))
        || path_matches(path, &["general", "config_version"])
}

fn merge_table(
    user: &mut dyn TableLike,
    user_inline: bool,
    default: &dyn TableLike,
    path: &mut Vec<String>,
    changes: &mut Vec<Change>,
) {
    for (key, d_item) in default.iter() {
        path.push(key.to_string());
        if !skip_path(path) {
            match user.get_mut(key) {
                Some(u_item) => {
                    let inline = user_inline || u_item.is_inline_table();
                    if let (Some(u_tbl), Some(d_tbl)) =
                        (u_item.as_table_like_mut(), d_item.as_table_like())
                    {
                        merge_table(u_tbl, inline, d_tbl, path, changes);
                    }
                    // Otherwise a leaf (or a type the user chose): user wins.
                }
                None => insert_default(user, user_inline, default, key, d_item, path, changes),
            }
        }
        path.pop();
    }
}

fn insert_default(
    user: &mut dyn TableLike,
    user_inline: bool,
    default: &dyn TableLike,
    key: &str,
    d_item: &Item,
    path: &[String],
    changes: &mut Vec<Change>,
) {
    let summary = describe(d_item);
    if user_inline {
        // An inline table (`overrides = { ... }`) only holds plain values
        // and cannot carry comments.
        let Ok(mut v) = d_item.clone().into_value() else {
            return; // an array of tables cannot live in an inline table
        };
        v.decor_mut().clear();
        if let Some(t) = v.as_inline_table_mut() {
            t.fmt();
        }
        user.insert(key, Item::Value(v));
    } else {
        let item = detached(d_item);
        match default.key(key) {
            // Keep the shipped key's leading comment block.
            Some(formatted_key) => {
                user.entry_format(formatted_key).or_insert(item);
            }
            None => {
                user.insert(key, item);
            }
        }
    }
    changes.push(Change {
        kind: ChangeKind::Added,
        key: path.join("."),
        old: None,
        new: summary,
        reason: "new default".into(),
    });
}

/// Deep copy of a default item with document positions cleared, so new
/// tables render next to their parent instead of at the position they had
/// in the shipped file.
fn detached(item: &Item) -> Item {
    match item {
        Item::Table(t) => Item::Table(detach_table(t)),
        Item::ArrayOfTables(a) => {
            let mut n = ArrayOfTables::new();
            for t in a.iter() {
                n.push(detach_table(t));
            }
            Item::ArrayOfTables(n)
        }
        other => other.clone(),
    }
}

fn detach_table(t: &Table) -> Table {
    let mut n = Table::new();
    *n.decor_mut() = t.decor().clone();
    n.set_implicit(t.is_implicit());
    n.set_dotted(t.is_dotted());
    for (k, item) in t.iter() {
        match t.key(k) {
            Some(key) => {
                n.insert_formatted(key, detached(item));
            }
            None => {
                n.insert(k, detached(item));
            }
        }
    }
    n
}

/// Compact single-line rendering of a value for the report.
fn render_value(v: &Value) -> String {
    let mut v = v.clone();
    v.decor_mut().clear();
    let s = v.to_string();
    let s: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.chars().count() > 72 {
        let cut: String = s.chars().take(69).collect();
        format!("{cut}...")
    } else {
        s
    }
}

fn describe(item: &Item) -> String {
    match item {
        Item::Value(Value::InlineTable(t)) => format!("{{ {} key(s) }}", t.len()),
        Item::Value(v) => render_value(v),
        Item::Table(t) => format!("[new section, {} key(s)]", t.len()),
        Item::ArrayOfTables(a) => format!("[[new list of {} table(s)]]", a.len()),
        Item::None => String::new(),
    }
}

// ---------------------------------------------------------------------------
// Migrations
// ---------------------------------------------------------------------------

fn read_version(doc: &DocumentMut) -> Result<u32> {
    let Some(item) = doc
        .get("general")
        .and_then(Item::as_table_like)
        .and_then(|g| g.get("config_version"))
    else {
        return Ok(0);
    };
    match item.as_integer() {
        Some(v) if (0..=i64::from(u32::MAX)).contains(&v) => Ok(v as u32),
        _ => bail!("[general] config_version must be a non-negative integer"),
    }
}

fn get_mut<'a>(doc: &'a mut DocumentMut, path: &[&str]) -> Option<&'a mut Item> {
    let (last, parents) = path.split_last()?;
    let mut t: &mut dyn TableLike = doc.as_table_mut();
    for p in parents {
        t = t.get_mut(p)?.as_table_like_mut()?;
    }
    t.get_mut(last)
}

/// True if any table on `path` (excluding the leaf) is an inline table.
fn inside_inline(doc: &DocumentMut, path: &[&str]) -> bool {
    let Some((_, parents)) = path.split_last() else {
        return false;
    };
    let mut t: &dyn TableLike = doc.as_table();
    for p in parents {
        let Some(item) = t.get(p) else {
            return false;
        };
        if item.is_inline_table() {
            return true;
        }
        let Some(next) = item.as_table_like() else {
            return false;
        };
        t = next;
    }
    false
}

fn migrate_to_v4(doc: &mut DocumentMut, default_doc: &DocumentMut, changes: &mut Vec<Change>) {
    for m in MIGRATIONS_TO_V4 {
        let doc_ro: &DocumentMut = doc;
        let inline = inside_inline(doc_ro, m.path);
        let Some(item) = get_mut(doc, m.path) else {
            continue;
        };
        let Some(old) = item.as_value() else {
            continue;
        };
        if old.as_str() != Some(m.legacy) {
            continue; // the user chose something else: keep it
        }
        let old_rendered = render_value(old);
        let mut new = Value::from(m.new);
        *new.decor_mut() = old.decor().clone();
        let has_comment = old
            .decor()
            .suffix()
            .and_then(|s| s.as_str())
            .is_some_and(|s| s.contains('#'));
        // Inline tables cannot hold comments.
        if !has_comment && !inline {
            new.decor_mut()
                .set_suffix(format!(" # config-upgrade v4: was \"{}\"", m.legacy));
        }
        *item = Item::Value(new);
        changes.push(Change {
            kind: ChangeKind::Migrated,
            key: m.path.join("."),
            old: Some(old_rendered),
            new: format!("\"{}\"", m.new),
            reason: m.reason.into(),
        });
    }

    for (path, value, reason) in KEPT_IN_V4 {
        if let Some(v) = get_mut(doc, path).and_then(|i| i.as_value()) {
            if v.as_str() == Some(value) {
                changes.push(Change {
                    kind: ChangeKind::Kept,
                    key: path.join("."),
                    old: Some(format!("\"{value}\"")),
                    new: format!("\"{value}\""),
                    reason: (*reason).into(),
                });
            }
        }
    }

    append_new_modules(doc, default_doc, changes);
}

/// Append modules that are new in the shipped list (not in the legacy
/// default list) and absent from the user's list.
fn append_new_modules(doc: &mut DocumentMut, default_doc: &DocumentMut, changes: &mut Vec<Change>) {
    let shipped: Vec<String> = default_doc
        .get("general")
        .and_then(|g| g.get("modules"))
        .and_then(Item::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let Some(arr) = get_mut(doc, &["general", "modules"]).and_then(Item::as_array_mut) else {
        return;
    };
    let old = render_value(&Value::Array(arr.clone()));
    let mut added = Vec::new();
    for m in shipped {
        let present = arr.iter().any(|v| v.as_str() == Some(m.as_str()));
        if !present && !LEGACY_DEFAULT_MODULES.contains(&m.as_str()) {
            arr.push(m.as_str());
            added.push(m);
        }
    }
    if !added.is_empty() {
        changes.push(Change {
            kind: ChangeKind::Migrated,
            key: "general.modules".into(),
            old: Some(old),
            new: render_value(&Value::Array(arr.clone())),
            reason: format!("new module(s) {}", added.join(", ")),
        });
    }
}

fn migrate_ints(doc: &mut DocumentMut, from: u32, changes: &mut Vec<Change>) {
    for m in INT_MIGRATIONS.iter().filter(|m| from < m.since) {
        let doc_ro: &DocumentMut = doc;
        let inline = inside_inline(doc_ro, m.path);
        let Some(item) = get_mut(doc, m.path) else {
            continue;
        };
        let Some(old) = item.as_value() else {
            continue;
        };
        if old.as_integer() != Some(m.legacy) {
            continue; // the user chose something else: keep it
        }
        let mut new = Value::from(m.new);
        *new.decor_mut() = old.decor().clone();
        let has_comment = old
            .decor()
            .suffix()
            .and_then(|s| s.as_str())
            .is_some_and(|s| s.contains('#'));
        if !has_comment && !inline {
            new.decor_mut()
                .set_suffix(format!(" # config-upgrade v{}: was {}", m.since, m.legacy));
        }
        *item = Item::Value(new);
        changes.push(Change {
            kind: ChangeKind::Migrated,
            key: m.path.join("."),
            old: Some(m.legacy.to_string()),
            new: m.new.to_string(),
            reason: m.reason.into(),
        });
    }
}

fn add_list_entries(doc: &mut DocumentMut, from: u32, changes: &mut Vec<Change>) {
    for a in LIST_ADDITIONS.iter().filter(|a| from < a.since) {
        // Absent list: the merge already wrote the shipped one, or serde's
        // default (which has the entries) applies.
        let Some(arr) = get_mut(doc, a.path).and_then(Item::as_array_mut) else {
            continue;
        };
        let before = arr.len();
        let mut added = Vec::new();
        for e in a.entries {
            if arr.iter().any(|v| v.as_str() == Some(e)) {
                continue;
            }
            // Same line layout as the last entry, without copying a comment.
            let prefix = match arr.iter().last().and_then(|v| v.decor().prefix()?.as_str()) {
                Some(p) if p.contains('\n') => {
                    format!("\n{}", p.rsplit('\n').next().unwrap_or(""))
                }
                Some(_) => " ".to_string(),
                None => String::new(),
            };
            let mut v = Value::from(*e);
            v.decor_mut().set_prefix(prefix);
            arr.push_formatted(v);
            added.push(*e);
        }
        if !added.is_empty() {
            changes.push(Change {
                kind: ChangeKind::Migrated,
                key: a.path.join("."),
                old: Some(format!("{before} entries")),
                new: format!("{} entries, added {}", arr.len(), added.join(", ")),
                reason: a.reason.into(),
            });
        }
    }
}

fn set_version(
    doc: &mut DocumentMut,
    default_doc: &DocumentMut,
    from: u32,
    changes: &mut Vec<Change>,
) {
    let new = Value::from(i64::from(CURRENT_CONFIG_VERSION));
    let general = doc
        .as_table_mut()
        .entry("general")
        .or_insert_with(|| Item::Table(Table::new()));
    let Some(general) = general.as_table_like_mut() else {
        return;
    };
    match general.get_mut("config_version") {
        Some(item) => {
            let decor = item.as_value().map(|v| v.decor().clone());
            let mut v = new;
            if let Some(d) = decor {
                *v.decor_mut() = d;
            }
            *item = Item::Value(v);
        }
        None => {
            let key = default_doc
                .get("general")
                .and_then(Item::as_table_like)
                .and_then(|g| g.key("config_version").cloned());
            match key {
                Some(k) => {
                    general.entry_format(&k).or_insert(Item::Value(new));
                }
                None => {
                    general.insert("config_version", Item::Value(new));
                }
            }
        }
    }
    changes.push(Change {
        kind: ChangeKind::Migrated,
        key: "general.config_version".into(),
        old: (from > 0).then(|| from.to_string()),
        new: CURRENT_CONFIG_VERSION.to_string(),
        reason: "schema version".into(),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::defaults::generate_default_toml;

    const LEGACY: &str = include_str!("../../tests/fixtures/legacy_v0_config.toml");

    fn upgrade(text: &str) -> UpgradeOutcome {
        upgrade_str(text, &generate_default_toml()).unwrap()
    }

    fn change<'a>(o: &'a UpgradeOutcome, key: &str) -> Option<&'a Change> {
        o.changes.iter().find(|c| c.key == key)
    }

    #[test]
    fn legacy_fixture_migrates_and_validates() {
        let before: AegisConfig = toml::from_str(LEGACY).unwrap();
        assert_eq!(before.general.config_version, 0);

        let o = upgrade(LEGACY);
        assert_eq!((o.from_version, o.to_version), (0, CURRENT_CONFIG_VERSION));

        let cfg: AegisConfig = toml::from_str(&o.text).unwrap();
        let v = crate::config::validate::validate_config(&cfg);
        assert!(v.errors.is_empty(), "{:?}", v.errors);
        assert!(!v.warnings.iter().any(|w| w.contains("config_version")));

        let ov = &cfg.response.overrides;
        assert_eq!(ov["c2_beacon"], "alert");
        assert_eq!(ov["scanner_probe"], "alert");
        assert_eq!(ov["port_scan"], "alert");
        assert_eq!(ov["syn_flood"], "alert");
        assert_eq!(ov["ssh_invalid_user"], "log");
        assert_eq!(ov["ssh_failed_auth"], "log");
        assert_eq!(ov["brute_force"], "block");
        assert_eq!(ov["suspicious_binary"], "kill");
        assert_eq!(ov["hidden_process"], "alert");
        assert_eq!(ov["crypto_miner"], "kill");
        assert_eq!(ov["path_traversal"], "block");
        assert_eq!(cfg.response.firewall_backend, "auto");
        assert_eq!(cfg.general.config_version, CURRENT_CONFIG_VERSION);
        assert_eq!(cfg.general.scan_intervals["web"], 2);

        // Every migration is reported with old and new values.
        for key in [
            "response.overrides.c2_beacon",
            "response.overrides.scanner_probe",
            "response.overrides.port_scan",
            "response.overrides.syn_flood",
            "response.firewall_backend",
            "general.config_version",
        ] {
            let c = change(&o, key).unwrap_or_else(|| panic!("{key} not reported"));
            assert_eq!(c.kind, ChangeKind::Migrated, "{key}");
            assert!(!c.reason.is_empty());
        }
        assert_eq!(
            change(&o, "response.overrides.c2_beacon")
                .unwrap()
                .old
                .as_deref(),
            Some("\"block\"")
        );
        assert_eq!(
            change(&o, "response.overrides.suspicious_binary")
                .unwrap()
                .kind,
            ChangeKind::Kept
        );
        assert_eq!(
            change(&o, "response.overrides.hidden_process")
                .unwrap()
                .kind,
            ChangeKind::Added
        );
        for key in [
            "general.scan_intervals",
            "abuseipdb",
            "reputation",
            "response.nginx_blocklist",
            "response.overrides.ssh_invalid_user",
            "response.overrides.ssh_failed_auth",
            "response.overrides.nginx_config_issue",
            "response.overrides.integration_failure",
            "response.overrides.package_file_tampered",
            "response.overrides.persistence_change",
            "nginx_audit",
        ] {
            assert_eq!(
                change(&o, key).map(|c| &c.kind),
                Some(&ChangeKind::Added),
                "{key}"
            );
        }
        // The merged sections deserialize to the shipped values.
        let shipped: AegisConfig = toml::from_str(&generate_default_toml()).unwrap();
        assert_eq!(
            serde_json::to_value(&cfg.reputation).unwrap(),
            serde_json::to_value(&shipped.reputation).unwrap()
        );
        assert_eq!(
            serde_json::to_value(&cfg.response.nginx_blocklist).unwrap(),
            serde_json::to_value(&shipped.response.nginx_blocklist).unwrap()
        );
    }

    #[test]
    fn v4_config_gains_nginx_audit_without_version_bump() {
        // A 4.0.x install: explicit modules list, no [nginx_audit] section.
        let user = "[general]\nmodules = [\"network\", \"web\"]\nconfig_version = 4\n\n\
                    [response.overrides]\nbrute_force = \"block\"\n";
        let o = upgrade(user);
        assert_eq!((o.from_version, o.to_version), (4, CURRENT_CONFIG_VERSION));
        assert_eq!(
            change(&o, "nginx_audit").map(|c| &c.kind),
            Some(&ChangeKind::Added)
        );
        let cfg: AegisConfig = toml::from_str(&o.text).unwrap();
        assert!(cfg.nginx_audit.enabled);
        assert_eq!(cfg.nginx_audit.config_path, "/etc/nginx/nginx.conf");
        assert_eq!(cfg.nginx_audit.interval_secs, 3600);
        assert_eq!(cfg.nginx_audit.remind_after_hours, 24);
        assert_eq!(cfg.response.overrides["nginx_config_issue"], "alert");
        // The module list is left alone: the audit does not need it.
        assert_eq!(cfg.general.modules, vec!["network", "web"]);
        // A config without the section at all still gets the defaults.
        let bare: AegisConfig = toml::from_str("[general]\nconfig_version = 4\n").unwrap();
        assert!(bare.nginx_audit.enabled);
    }

    const CARGO_TMP: &str = r"^/tmp/.+/target/(debug|release)/";

    fn patterns(text: &str) -> Vec<String> {
        let cfg: AegisConfig = toml::from_str(text).unwrap();
        cfg.process.benign_exec_patterns
    }

    #[test]
    fn v4_list_gains_new_default_entry_once() {
        // A 4.3.x file: multi-line, single-quoted, a comment above the last
        // entry and one custom pattern.
        let user = "[general]\nconfig_version = 4\n\n[process]\nbenign_exec_patterns = [\n  \
                    '^/tmp/go-build\\d+/',\n  # my builds\n  '^/srv/ci/',\n]\n";
        let o = upgrade(user);
        let c = change(&o, "process.benign_exec_patterns").expect("reported");
        assert_eq!(c.kind, ChangeKind::Migrated);
        assert_eq!(c.old.as_deref(), Some("2 entries"));
        assert!(
            c.new.starts_with("3 entries, added ^/tmp/.+/target/"),
            "{}",
            c.new
        );
        assert_eq!(
            patterns(&o.text),
            vec![r"^/tmp/go-build\d+/", "^/srv/ci/", CARGO_TMP]
        );
        // Layout kept: own line, same indent, the comment not duplicated.
        assert!(
            o.text
                .contains("  '^/srv/ci/',\n  \"^/tmp/.+/target/(debug|release)/\",\n]"),
            "{}",
            o.text
        );
        assert_eq!(o.text.matches("# my builds").count(), 1);
        let cfg: AegisConfig = toml::from_str(&o.text).unwrap();
        assert_eq!(cfg.general.config_version, CURRENT_CONFIG_VERSION);
        assert!(crate::config::validate::validate_config(&cfg)
            .errors
            .is_empty());
        // Second run: nothing.
        let again = upgrade(&o.text);
        assert!(again.changes.is_empty(), "{:?}", again.changes);
        assert_eq!(again.text, o.text);
    }

    #[test]
    fn list_addition_on_one_line_list() {
        let o =
            upgrade("[general]\nconfig_version = 4\n[process]\nbenign_exec_patterns = ['^/a/']\n");
        assert!(
            o.text
                .contains("benign_exec_patterns = ['^/a/', \"^/tmp/.+/target/(debug|release)/\"]"),
            "{}",
            o.text
        );
        assert_eq!(patterns(&o.text), vec!["^/a/", CARGO_TMP]);
    }

    #[test]
    fn list_addition_skips_present_and_deleted_entries() {
        // Already there (e.g. added by hand): only the version moves.
        let has = format!(
            "[general]\nconfig_version = 4\n[process]\nbenign_exec_patterns = ['^/a/', '{CARGO_TMP}']\n"
        );
        let o = upgrade(&has);
        assert!(change(&o, "process.benign_exec_patterns").is_none());
        assert_eq!(patterns(&o.text), vec!["^/a/", CARGO_TMP]);

        // Removed by the admin after the bump: never comes back.
        let removed = format!(
            "[general]\nconfig_version = {CURRENT_CONFIG_VERSION}\n\
             [process]\nbenign_exec_patterns = ['^/a/']\n"
        );
        let o = upgrade(&removed);
        assert!(change(&o, "process.benign_exec_patterns").is_none());
        assert_eq!(patterns(&o.text), vec!["^/a/"]);

        // An empty list is a choice too, but it predates the entry: add it.
        let o = upgrade("[general]\nconfig_version = 4\n[process]\nbenign_exec_patterns = []\n");
        assert_eq!(patterns(&o.text), vec![CARGO_TMP]);
    }

    #[test]
    fn list_additions_are_shipped_defaults() {
        // Every entry a migration adds must be in the shipped default, or a
        // fresh install and an upgraded one would differ.
        let shipped = patterns(&generate_default_toml());
        assert_eq!(
            shipped,
            crate::config::schema::default_benign_exec_patterns()
        );
        for a in LIST_ADDITIONS {
            assert!(a.since <= CURRENT_CONFIG_VERSION);
            assert_eq!(a.path, ["process", "benign_exec_patterns"]);
            for e in a.entries {
                assert!(shipped.iter().any(|s| s == e), "{e} not shipped");
            }
        }
    }

    #[test]
    fn beacon_window_default_migrates_once_and_choices_stay() {
        let user = "[general]\nconfig_version = 5\n\n[network]\nc2_beacon_window = 300\n";
        let o = upgrade(user);
        let c = change(&o, "network.c2_beacon_window").expect("reported");
        assert_eq!((c.old.as_deref(), c.new.as_str()), (Some("300"), "3600"));
        assert!(o
            .text
            .contains("c2_beacon_window = 3600 # config-upgrade v6: was 300"));
        let cfg: AegisConfig = toml::from_str(&o.text).unwrap();
        assert_eq!(cfg.network.c2_beacon_window, 3600);
        // Added by the merge: the new session switch, on.
        assert!(cfg.network.c2_beacon_protect_user_sessions);
        assert_eq!(
            change(&o, "network.c2_beacon_protect_user_sessions").map(|c| &c.kind),
            Some(&ChangeKind::Added)
        );
        assert!(upgrade(&o.text).changes.is_empty());

        // A deliberate value is kept.
        let o = upgrade("[general]\nconfig_version = 5\n[network]\nc2_beacon_window = 900\n");
        assert!(change(&o, "network.c2_beacon_window").is_none());
        let cfg: AegisConfig = toml::from_str(&o.text).unwrap();
        assert_eq!(cfg.network.c2_beacon_window, 900);

        // Set back to 300 after the bump: kept too.
        let o = upgrade(&format!(
            "[general]\nconfig_version = {CURRENT_CONFIG_VERSION}\n[network]\nc2_beacon_window = 300\n"
        ));
        assert!(change(&o, "network.c2_beacon_window").is_none());
    }

    #[test]
    fn legacy_upgrade_is_idempotent() {
        let first = upgrade(LEGACY);
        let second = upgrade(&first.text);
        assert!(second.changes.is_empty(), "{:?}", second.changes);
        assert_eq!(second.text, first.text);
        assert_eq!(second.from_version, CURRENT_CONFIG_VERSION);
    }

    #[test]
    fn shipped_default_needs_no_upgrade() {
        let o = upgrade(&generate_default_toml());
        assert!(o.changes.is_empty(), "{:?}", o.changes);
        assert_eq!(o.text, generate_default_toml());
    }

    #[test]
    fn shipped_overrides_match_programmatic_default() {
        let shipped: AegisConfig = toml::from_str(&generate_default_toml()).unwrap();
        assert_eq!(
            shipped.response.overrides,
            AegisConfig::default().response.overrides
        );
    }

    #[test]
    fn secrets_whitelist_modules_and_comments_untouched() {
        let o = upgrade(LEGACY);
        let before: AegisConfig = toml::from_str(LEGACY).unwrap();
        let after: AegisConfig = toml::from_str(&o.text).unwrap();
        assert_eq!(
            after.alerting.email.smtp_password,
            "PLACEHOLDER-smtp-password"
        );
        assert_eq!(
            after.alerting.telegram.bot_token,
            "PLACEHOLDER-telegram-token"
        );
        assert_eq!(after.response.whitelist, before.response.whitelist);
        assert!(o.text.contains(
            r#"whitelist = ["127.0.0.0/8","::1/128","10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"]"#
        ));
        assert_eq!(after.general.modules, before.general.modules);
        // Arrays are leaves: v2.6.1's extra ports are not pushed into a
        // user-curated list.
        assert_eq!(
            after.network.known_outbound_ports,
            before.network.known_outbound_ports
        );
        assert_eq!(after.anomaly.normal_login_hours, vec![10, 5]);
        // User comments survive.
        assert!(o.text.contains("# Fixture: a v0.4-era (March 2026)"));
        assert!(o
            .text
            .contains("# Firewall backend: \"iptables\", \"nftables\", \"ufw\""));
        // No secret key is ever reported as changed.
        for c in &o.changes {
            let path: Vec<String> = c.key.split('.').map(str::to_string).collect();
            assert!(
                !SECRET_PATHS.iter().any(|p| path_matches(&path, p)),
                "secret touched: {}",
                c.key
            );
        }
    }

    #[test]
    fn user_choices_are_not_migrated() {
        let text = "[response]\nfirewall_backend = \"nftables\"\n\
                    [response.overrides]\nc2_beacon = \"kill\"\nscanner_probe = \"log\"\n";
        let o = upgrade(text);
        let cfg: AegisConfig = toml::from_str(&o.text).unwrap();
        assert_eq!(cfg.response.firewall_backend, "nftables");
        assert_eq!(cfg.response.overrides["c2_beacon"], "kill");
        assert_eq!(cfg.response.overrides["scanner_probe"], "log");
        // Missing keys inside the existing table are filled in.
        assert_eq!(cfg.response.overrides["port_scan"], "alert");
        assert_eq!(cfg.response.overrides["hidden_process"], "alert");
    }

    #[test]
    fn current_version_values_are_left_alone() {
        // A current file where the admin deliberately chose "block" again.
        let text = format!(
            "[general]\nconfig_version = {CURRENT_CONFIG_VERSION}\n\
             [response]\nfirewall_backend = \"iptables\"\n\
             [response.overrides]\nscanner_probe = \"block\"\n"
        );
        let o = upgrade(&text);
        assert!(o.changes.iter().all(|c| c.kind == ChangeKind::Added));
        let cfg: AegisConfig = toml::from_str(&o.text).unwrap();
        assert_eq!(cfg.response.firewall_backend, "iptables");
        assert_eq!(cfg.response.overrides["scanner_probe"], "block");
    }

    #[test]
    fn newer_version_is_not_downgraded() {
        let o = upgrade("[general]\nconfig_version = 99\n");
        let cfg: AegisConfig = toml::from_str(&o.text).unwrap();
        assert_eq!(cfg.general.config_version, 99);
        assert!(change(&o, "general.config_version").is_none());
    }

    #[test]
    fn inline_overrides_table_is_merged() {
        let text = "[response]\noverrides = { c2_beacon = \"block\", crypto_miner = \"kill\" }\n";
        let o = upgrade(text);
        let cfg: AegisConfig = toml::from_str(&o.text).unwrap();
        assert_eq!(cfg.response.overrides["c2_beacon"], "alert");
        assert_eq!(cfg.response.overrides["hidden_process"], "alert");
        assert!(upgrade(&o.text).changes.is_empty());
    }

    #[test]
    fn invalid_version_is_an_error() {
        assert!(upgrade_str(
            "[general]\nconfig_version = \"4\"\n",
            &generate_default_toml()
        )
        .is_err());
        assert!(upgrade_str("[general]\nconfig_version = -1\n", &generate_default_toml()).is_err());
    }

    #[test]
    fn upgrade_file_backup_dry_run_and_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("aegis.toml");
        std::fs::write(&path, LEGACY).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let backups = |d: &Path| {
            std::fs::read_dir(d)
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| e.file_name().to_string_lossy().contains(".bak-"))
                .count()
        };

        // Dry run: report only.
        let r = upgrade_file(&path, true).unwrap();
        assert!(r.outcome.changed());
        assert!(r.backup.is_none());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), LEGACY);
        assert_eq!(backups(dir.path()), 0);
        assert!(r.summary().contains("dry run"));

        // Real run: backup holds the original, file is upgraded, mode kept.
        let r = upgrade_file(&path, false).unwrap();
        let backup = r.backup.clone().unwrap();
        let name = backup.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with("aegis.toml.bak-"), "{name}");
        let stamp = name.trim_start_matches("aegis.toml.bak-");
        assert_eq!(stamp.len(), 14);
        assert!(stamp.chars().all(|c| c.is_ascii_digit()));
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), LEGACY);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), r.outcome.text);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(r.validation_errors.is_empty(), "{:?}", r.validation_errors);
        let s = r.summary();
        assert!(s.starts_with(&format!(
            "Config upgrade summary: config_version 0 -> {CURRENT_CONFIG_VERSION}"
        )));
        assert!(s.contains("c2_beacon alert"), "{s}");
        assert!(s.contains("syn_flood alert"), "{s}");
        assert!(s.contains("firewall_backend auto"), "{s}");
        assert!(!dir.path().join("aegis.toml.upgrade-tmp").exists());

        // Second run: nothing to do, no new backup.
        let r = upgrade_file(&path, false).unwrap();
        assert!(!r.outcome.changed());
        assert!(r.backup.is_none());
        assert_eq!(backups(dir.path()), 1);
        assert!(r.summary().contains("up to date"));
    }

    #[test]
    fn unparseable_result_is_never_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("aegis.toml");
        // Valid TOML, wrong type for the schema: the upgrade must refuse.
        let text = "[general]\nlog_level = 5\n";
        std::fs::write(&path, text).unwrap();
        assert!(upgrade_file(&path, false).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    }

    #[test]
    fn backup_path_avoids_collisions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("aegis.toml");
        let now = chrono::Local::now();
        let a = backup_path(&path, now);
        std::fs::write(&a, "x").unwrap();
        let b = backup_path(&path, now);
        assert_ne!(a, b);
        assert!(b.to_string_lossy().ends_with("-1"));
    }
}
