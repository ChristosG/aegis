//! `aegis setup ...`: one-command, host-specific setup of the protection
//! layers that need edits outside Aegis itself.
//!
//! * [`cloudflare`]: store a dedicated API token, add the account to
//!   aegis.toml, check it read-only, push the block list once, restart.
//! * [`nginx_blocklist`]: turn on the nginx geo map, load it in `http {}`,
//!   and add the `$aegis_blocked` check to the shared real-IP snippet.
//!
//! Both follow the same rules: every file is backed up before it changes
//! and written atomically; a failed check restores every file byte for
//! byte; `--dry-run` shows the planned changes and writes nothing.
//! External programs run only through a [`CommandRunner`] with an explicit
//! argv (never a shell), so the tests drive everything with a mock runner
//! against temp dirs.

pub mod cloudflare;
mod diff;
pub mod nginx_blocklist;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use toml_edit::{DocumentMut, Item, Table, TableLike, Value};

use crate::cli::args::SetupAction;
use crate::config::schema::AegisConfig;
use crate::response::runner::{CmdOutput, CommandRunner};

pub use diff::unified_diff;

/// The system config edited when `-c` is not given.
pub const SYSTEM_CONFIG: &str = "/etc/aegis/aegis.toml";

/// What a setup command needs from the host (injectable for tests).
pub struct Env {
    pub runner: Arc<dyn CommandRunner>,
    /// Effective UID 0.
    pub is_root: bool,
    /// Enforce the daemon's path allowlists (e.g. the nginx blocklist map
    /// must live under /etc/aegis or /etc/nginx). Off only in tests, whose
    /// files live in temp dirs.
    pub strict_paths: bool,
    /// Owner (uid, gid) for secret files created by setup: root:root on
    /// the host, `None` (the caller) in tests.
    pub file_owner: Option<(u32, u32)>,
}

impl Env {
    /// The real host: system runner, real euid, strict paths.
    pub fn system() -> Self {
        let is_root = crate::util::privileges::check_root();
        Self {
            runner: crate::response::runner::system_runner(),
            is_root,
            strict_paths: true,
            file_owner: is_root.then_some((0, 0)),
        }
    }

    /// Fail unless running as root (dry runs are allowed without).
    fn require_root(&self, dry_run: bool) -> Result<()> {
        if !self.is_root && !dry_run {
            bail!("this command changes system files: run it with sudo (or try --dry-run)");
        }
        Ok(())
    }

    /// Run `program args...`; spawn failures become errors.
    fn run(&self, program: &str, args: &[&str]) -> Result<CmdOutput> {
        self.runner
            .run(program, args, None)
            .with_context(|| format!("cannot run {program}"))
    }

    /// `systemctl <verb> <unit>`, reported on `out`. Returns success.
    fn systemctl(&self, verb: &str, unit: &str, out: &mut dyn Write) -> Result<bool> {
        match self.run("systemctl", &[verb, unit]) {
            Ok(o) if o.success => {
                writeln!(out, "  systemctl {verb} {unit}: OK")?;
                Ok(true)
            }
            Ok(o) => {
                writeln!(
                    out,
                    "  WARN systemctl {verb} {unit} failed: {}",
                    o.stderr.trim()
                )?;
                Ok(false)
            }
            Err(e) => {
                writeln!(out, "  WARN systemctl {verb} {unit} failed: {e:#}")?;
                Ok(false)
            }
        }
    }
}

/// Entry point of `aegis setup <action>` on the real host.
pub async fn run(config: Option<&Path>, action: SetupAction) -> Result<()> {
    let env = Env::system();
    let mut out = std::io::stdout();
    match action {
        SetupAction::Cloudflare {
            name,
            account_id,
            zones,
            token_file,
            dry_run,
        } => {
            let opts = cloudflare::CloudflareOpts {
                config_path: system_config_path(config)?,
                name,
                account_id,
                zones,
                token_file,
                dry_run,
            };
            let transport = crate::response::cloudflare::HttpTransport::new()?;
            let mut prompter = cloudflare::TtyPrompter;
            cloudflare::setup_cloudflare(&env, &opts, &mut prompter, transport, &mut out).await
        }
        SetupAction::NginxBlocklist {
            nginx_conf,
            dry_run,
        } => {
            let opts = nginx_blocklist::NginxOpts {
                config_path: system_config_path(config)?,
                nginx_conf,
                dry_run,
            };
            nginx_blocklist::setup_nginx_blocklist(&env, &opts, &mut out)
        }
    }
}

/// The config file setup edits: `-c` if given, else the system config.
/// Never `./aegis.toml` or the per-user config: setup changes what the
/// service runs with.
pub fn system_config_path(explicit: Option<&Path>) -> Result<PathBuf> {
    let p = explicit
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(SYSTEM_CONFIG));
    if !p.is_file() {
        if explicit.is_some() {
            bail!("config file {} not found", p.display());
        }
        bail!(
            "{} not found: install the aegis package (or run `sudo aegis init`) first, \
             or pass -c <path>",
            p.display()
        );
    }
    Ok(p)
}

// ---------------------------------------------------------------------------
// Config text
// ---------------------------------------------------------------------------

/// Parse a config for editing; the message points at the usual fixes.
fn parse_doc(text: &str, path: &Path) -> Result<DocumentMut> {
    text.parse::<DocumentMut>()
        .with_context(|| format!("{} is not valid TOML; fix it first", path.display()))
}

/// Deserialize a config text the way the daemon does.
fn load_text(text: &str, path: &Path) -> Result<AegisConfig> {
    toml::from_str(text).with_context(|| {
        format!(
            "{} does not load; run `sudo aegis config-upgrade` or fix it first",
            path.display()
        )
    })
}

/// Check an edited config: it must load, and it must not add validation
/// errors to the ones the original already had (an unrelated pre-existing
/// error is not this command's business). `adjust` is applied to both
/// before validating (tests point allowlisted paths into temp dirs).
fn check_edited(
    original: &AegisConfig,
    edited_text: &str,
    path: &Path,
    adjust: &dyn Fn(&mut AegisConfig),
) -> Result<AegisConfig> {
    let edited: AegisConfig = toml::from_str(edited_text)
        .context("the edited config does not load; nothing was written")?;
    let (mut a, mut b) = (original.clone(), edited.clone());
    adjust(&mut a);
    adjust(&mut b);
    let before = crate::config::validate::validate_config(&a).errors;
    let new: Vec<String> = crate::config::validate::validate_config(&b)
        .errors
        .into_iter()
        .filter(|e| !before.contains(e))
        .collect();
    if !new.is_empty() {
        bail!(
            "the edited {} would be invalid, nothing was written:\n  {}",
            path.display(),
            new.join("\n  ")
        );
    }
    Ok(edited)
}

/// Set `key = value` in a table, keeping the key's position and any
/// comment after the old value. Returns whether anything changed.
fn set_value(t: &mut dyn TableLike, key: &str, value: impl Into<Value>) -> bool {
    let mut value: Value = value.into();
    match t.get_mut(key) {
        Some(Item::Value(old)) => {
            if same_value(old, &value) {
                return false;
            }
            *value.decor_mut() = old.decor().clone();
            *old = value;
            true
        }
        _ => {
            t.insert(key, Item::Value(value));
            true
        }
    }
}

/// Value equality ignoring formatting (only the types setup writes).
fn same_value(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::String(x), Value::String(y)) => x.value() == y.value(),
        (Value::Boolean(x), Value::Boolean(y)) => x.value() == y.value(),
        (Value::Integer(x), Value::Integer(y)) => x.value() == y.value(),
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y.iter()).all(|(p, q)| same_value(p, q))
        }
        _ => false,
    }
}

/// The table at `path`, created (as a normal `[a.b]` table) if missing.
fn table_at<'a>(doc: &'a mut DocumentMut, path: &[&str]) -> Result<&'a mut dyn TableLike> {
    let mut cur: &mut dyn TableLike = doc.as_table_mut();
    for (i, k) in path.iter().enumerate() {
        if cur.get(k).is_none() {
            let mut t = Table::new();
            t.set_implicit(false);
            cur.insert(k, Item::Table(t));
        }
        cur = cur
            .get_mut(k)
            .and_then(Item::as_table_like_mut)
            .with_context(|| format!("[{}] is not a table", path[..=i].join(".")))?;
    }
    Ok(cur)
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

/// One planned file change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileChange {
    pub path: PathBuf,
    /// Current content, `None` when the file is created.
    pub old: Option<String>,
    pub new: String,
    /// Mode for a new file (an existing file keeps its own).
    pub mode: u32,
    /// Keep a `<file>.bak-<timestamp>` copy before changing it.
    pub backup: bool,
}

impl FileChange {
    /// Unified diff of the change (all `+` lines for a new file).
    pub fn diff(&self) -> String {
        unified_diff(
            self.old.as_deref(),
            &self.new,
            &self.path.display().to_string(),
        )
    }
}

/// Write `content` to `path` atomically: a temp file next to it, created
/// with `mode` from the start (no window with wider permissions), then
/// renamed over. `owner` (uid, gid) is applied before the rename. A
/// symlinked `path` is written through to its target.
pub fn write_atomic(
    path: &Path,
    content: &[u8],
    mode: u32,
    owner: Option<(u32, u32)>,
) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let target = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let dir = target.parent().unwrap_or(Path::new("."));
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    // Hidden and without the original extension, so an nginx glob
    // (`conf.d/*.conf`, `sites-enabled/*`) never picks it up.
    let tmp = dir.join(format!(".{name}.aegis-setup-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let res = (|| -> Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)
            .with_context(|| format!("cannot create {}", tmp.display()))?;
        f.write_all(content)?;
        f.sync_all()?;
        // The open mode is filtered by the umask; set it exactly.
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
        if let Some((uid, gid)) = owner {
            std::os::unix::fs::chown(&tmp, Some(uid), Some(gid))
                .with_context(|| format!("cannot chown {}", tmp.display()))?;
        }
        std::fs::rename(&tmp, &target)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res.with_context(|| format!("cannot write {}", target.display()))
}

/// Mode bits and owner of an existing file.
fn file_meta(path: &Path) -> Option<(u32, (u32, u32))> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let m = std::fs::metadata(path).ok()?;
    Some((m.permissions().mode() & 0o7777, (m.uid(), m.gid())))
}

/// Files changed so far, so a failed check can put everything back.
#[derive(Default)]
pub struct Txn {
    /// (path, original bytes or `None` if the file was created).
    originals: Vec<(PathBuf, Option<Vec<u8>>)>,
    /// Backup copies made, for the final report.
    pub backups: Vec<PathBuf>,
}

impl Txn {
    /// Apply one planned change (backup first when asked).
    pub fn apply(&mut self, c: &FileChange) -> Result<()> {
        let original = match std::fs::read(&c.path) {
            Ok(b) => Some(b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e).with_context(|| format!("cannot read {}", c.path.display())),
        };
        if c.backup && original.is_some() {
            let b = crate::config::upgrade::backup_path(&c.path, chrono::Local::now());
            std::fs::copy(&c.path, &b)
                .with_context(|| format!("cannot write backup {}", b.display()))?;
            self.backups.push(b);
        }
        let (mode, owner) = match file_meta(&c.path) {
            Some((m, o)) => (m, Some(o)),
            None => (c.mode, None),
        };
        if !self.originals.iter().any(|(p, _)| p == &c.path) {
            self.originals.push((c.path.clone(), original));
        }
        write_atomic(&c.path, c.new.as_bytes(), mode, owner)
    }

    /// Put every changed file back (byte for byte) and remove created
    /// ones; after a clean restore the backup copies are removed too, so
    /// the host is exactly as before. Returns the problems met (normally
    /// none; then the backups are kept).
    pub fn rollback(&mut self) -> Vec<String> {
        let mut problems = Vec::new();
        for (path, original) in self.originals.drain(..).rev() {
            let res = match original {
                Some(bytes) => {
                    let (mode, owner) = file_meta(&path).unwrap_or((0o644, (0, 0)));
                    write_atomic(&path, &bytes, mode, Some(owner))
                        .or_else(|_| write_atomic(&path, &bytes, mode, None))
                }
                None => std::fs::remove_file(&path)
                    .or_else(|e| {
                        if e.kind() == std::io::ErrorKind::NotFound {
                            Ok(())
                        } else {
                            Err(e)
                        }
                    })
                    .with_context(|| format!("cannot remove {}", path.display())),
            };
            if let Err(e) = res {
                problems.push(format!("{e:#}"));
            }
        }
        if problems.is_empty() {
            for b in self.backups.drain(..) {
                let _ = std::fs::remove_file(b);
            }
        }
        problems
    }

    /// Whether any file was changed.
    pub fn is_empty(&self) -> bool {
        self.originals.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_value_keeps_comment_and_reports_change() {
        let mut doc: DocumentMut = "[a]\nenabled = false # keep me\nx = 1\n".parse().unwrap();
        let t = table_at(&mut doc, &["a"]).unwrap();
        assert!(set_value(t, "enabled", true));
        assert!(!set_value(t, "enabled", true));
        assert_eq!(doc.to_string(), "[a]\nenabled = true # keep me\nx = 1\n");
    }

    #[test]
    fn table_at_creates_missing_tables() {
        let mut doc: DocumentMut = "[response]\nx = 1\n".parse().unwrap();
        let t = table_at(&mut doc, &["response", "nginx_blocklist"]).unwrap();
        set_value(t, "enabled", true);
        let s = doc.to_string();
        assert!(
            s.contains("[response.nginx_blocklist]\nenabled = true"),
            "{s}"
        );
        let v: toml::Value = toml::from_str(&s).unwrap();
        assert_eq!(
            v["response"]["nginx_blocklist"]["enabled"].as_bool(),
            Some(true)
        );
    }

    #[test]
    fn txn_restores_bytes_and_removes_created_files() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.conf");
        std::fs::write(&a, b"original\n").unwrap();
        std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o640)).unwrap();
        let b = dir.path().join("b.conf");
        let mut txn = Txn::default();
        for (p, backup) in [(&a, true), (&b, false)] {
            txn.apply(&FileChange {
                path: p.clone(),
                old: None,
                new: "changed\n".into(),
                mode: 0o600,
                backup,
            })
            .unwrap();
        }
        assert_eq!(std::fs::read(&a).unwrap(), b"changed\n");
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&a), 0o640, "existing file keeps its mode");
        assert_eq!(mode(&b), 0o600, "new file gets the planned mode");
        assert_eq!(txn.backups.len(), 1);
        let backup = txn.backups[0].clone();
        assert_eq!(std::fs::read(&backup).unwrap(), b"original\n");
        assert!(txn.rollback().is_empty());
        assert!(!backup.exists(), "backup removed after a clean rollback");
        assert_eq!(std::fs::read(&a).unwrap(), b"original\n");
        assert_eq!(mode(&a), 0o640);
        assert!(!b.exists());
        // No temp files left behind.
        let names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            names.iter().all(|n| !n.contains("aegis-setup")),
            "{names:?}"
        );
    }

    #[test]
    fn system_config_path_rules() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("aegis.toml");
        assert!(system_config_path(Some(&p)).is_err());
        std::fs::write(&p, "").unwrap();
        assert_eq!(system_config_path(Some(&p)).unwrap(), p);
    }
}
