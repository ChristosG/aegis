//! `aegis setup cloudflare` against a fake Cloudflare API, a mock runner
//! and a temp-dir copy of the shipped aegis.toml.

use super::*;
use crate::response::cloudflare::{CfResponse, Verb};
use crate::response::runner::{CommandRunner, MockRunner};
use async_trait::async_trait;
use serde_json::{json, Value as Json};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

const SHIPPED_TOML: &str = include_str!("../../../aegis.toml");
const TOKEN: &str = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-xy";
const ACCOUNT: &str = "0123456789abcdef0123456789abcdef";

/// Just enough of the Cloudflare API for `check` and one sync pass.
#[derive(Default)]
struct FakeState {
    valid_token: String,
    deny_lists: bool,
    list_created: bool,
    calls: Vec<String>,
}

#[derive(Clone)]
struct Fake(Arc<Mutex<FakeState>>);

impl Fake {
    fn new(deny_lists: bool) -> Self {
        Fake(Arc::new(Mutex::new(FakeState {
            valid_token: TOKEN.into(),
            deny_lists,
            ..Default::default()
        })))
    }
    fn calls(&self) -> Vec<String> {
        self.0.lock().unwrap().calls.clone()
    }
}

fn ok(result: Json) -> CfResponse {
    CfResponse {
        status: 200,
        body: json!({"success": true, "errors": [], "result": result, "result_info": {"total_pages": 1, "cursors": {"after": null}}}),
    }
}

#[async_trait]
impl CfTransport for Fake {
    async fn call(
        &self,
        verb: Verb,
        path: &str,
        token: &str,
        _body: Option<Json>,
    ) -> Result<CfResponse> {
        let mut s = self.0.lock().unwrap();
        s.calls.push(format!("{verb:?} {path}"));
        if token != s.valid_token {
            return Ok(CfResponse {
                status: 401,
                body: json!({"success": false, "errors": [{"code": 10000, "message": "Authentication error"}]}),
            });
        }
        let p = path.split('?').next().unwrap_or(path);
        let seg: Vec<&str> = p.split('/').collect();
        Ok(match (verb, seg.as_slice()) {
            (_, ["accounts", _, "rules", "lists", ..]) if s.deny_lists => CfResponse {
                status: 403,
                body: json!({"success": false, "errors": [{"code": 10000, "message": "Authentication error"}]}),
            },
            (Verb::Get, ["accounts", _, "rules", "lists"]) => {
                if s.list_created {
                    ok(
                        json!([{"id": "l1", "name": "aegis_blocklist", "kind": "ip", "num_items": 0}]),
                    )
                } else {
                    ok(json!([]))
                }
            }
            (Verb::Post, ["accounts", _, "rules", "lists"]) => {
                s.list_created = true;
                ok(json!({"id": "l1"}))
            }
            (Verb::Get, ["accounts", _, "rules", "lists", "l1", "items"]) => ok(json!([])),
            (Verb::Get, ["zones"]) => ok(json!([{"id": "z1", "name": "example.com"}])),
            (Verb::Get, ["zones", "z1", "rulesets", ..]) => CfResponse {
                status: 404,
                body: json!({"success": false, "errors": [{"code": 10003, "message": "not found"}]}),
            },
            (Verb::Put, ["zones", "z1", "rulesets", ..]) => ok(json!({"id": "rs1"})),
            _ => CfResponse {
                status: 400,
                body: json!({"success": false, "errors": [{"code": 1, "message": format!("unexpected {path}")}]}),
            },
        })
    }
}

/// Scripted answers; records the prompts it was asked.
struct Script {
    answers: Vec<String>,
    secret: String,
    asked: Vec<String>,
}

impl Prompter for Script {
    fn ask(&mut self, prompt: &str, default: Option<&str>) -> Result<String> {
        self.asked.push(prompt.to_string());
        let a = if self.answers.is_empty() {
            String::new()
        } else {
            self.answers.remove(0)
        };
        Ok(if a.is_empty() {
            default.unwrap_or("").to_string()
        } else {
            a
        })
    }
    fn ask_secret(&mut self, prompt: &str) -> Result<String> {
        self.asked.push(prompt.to_string());
        Ok(self.secret.clone())
    }
}

/// A prompter that must not be used (non-interactive runs).
struct NoPrompts;

impl Prompter for NoPrompts {
    fn ask(&mut self, prompt: &str, _: Option<&str>) -> Result<String> {
        panic!("unexpected prompt: {prompt}")
    }
    fn ask_secret(&mut self, prompt: &str) -> Result<String> {
        panic!("unexpected secret prompt: {prompt}")
    }
}

struct Fx {
    tmp: tempfile::TempDir,
}

impl Fx {
    fn new() -> Self {
        let fx = Fx {
            tmp: tempfile::tempdir().unwrap(),
        };
        fs::create_dir_all(fx.root().join("etc")).unwrap();
        fs::create_dir_all(fx.root().join("data")).unwrap();
        let toml = SHIPPED_TOML.replace(
            "data_dir = \"~/.aegis\"",
            &format!("data_dir = \"{}/data\"", fx.root().display()),
        );
        fs::write(fx.toml(), toml).unwrap();
        fs::write(fx.root().join("src.token"), format!("{TOKEN}\n")).unwrap();
        fx
    }
    fn root(&self) -> &Path {
        self.tmp.path()
    }
    fn toml(&self) -> PathBuf {
        self.root().join("etc/aegis.toml")
    }
    fn token(&self, name: &str) -> PathBuf {
        self.root().join("etc").join(name)
    }
    fn flags(&self, dry_run: bool) -> CloudflareOpts {
        CloudflareOpts {
            config_path: self.toml(),
            name: None,
            account_id: Some(ACCOUNT.into()),
            zones: None,
            token_file: Some(self.root().join("src.token")),
            dry_run,
        }
    }
    fn snapshot(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut out = BTreeMap::new();
        for e in fs::read_dir(self.root().join("etc")).unwrap() {
            let p = e.unwrap().path();
            out.insert(p.clone(), fs::read(&p).unwrap());
        }
        out
    }
}

fn env(runner: Arc<dyn CommandRunner>, is_root: bool) -> Env {
    Env {
        runner,
        is_root,
        strict_paths: false,
        file_owner: None,
    }
}

async fn run(
    opts: &CloudflareOpts,
    prompter: &mut dyn Prompter,
    fake: Fake,
    runner: Arc<dyn CommandRunner>,
    is_root: bool,
) -> (Result<()>, String) {
    let mut out = Vec::new();
    let r = setup_cloudflare(&env(runner, is_root), opts, prompter, fake, &mut out).await;
    let out = String::from_utf8(out).unwrap();
    assert!(!out.contains(TOKEN), "the token must never be printed");
    (r, out)
}

fn accounts(text: &str) -> Vec<crate::config::schema::CloudflareAccountConfig> {
    let c: AegisConfig = toml::from_str(text).unwrap();
    c.cloudflare.accounts
}

// ---------------------------------------------------------------------------
// Config editing
// ---------------------------------------------------------------------------

#[test]
fn edit_config_adds_then_updates_idempotently_and_keeps_comments() {
    let p = Path::new("/etc/aegis/aegis.toml");
    let tf = Path::new("/etc/aegis/cloudflare.token");
    let star = vec!["*".to_string()];
    let once = edit_config(SHIPPED_TOML, p, "main", ACCOUNT, tf, &star).unwrap();
    let c: AegisConfig = toml::from_str(&once).unwrap();
    assert!(c.cloudflare.enabled);
    assert_eq!(c.cloudflare.accounts.len(), 1);
    let a = &c.cloudflare.accounts[0];
    assert_eq!((a.name.as_str(), a.account_id.as_str()), ("main", ACCOUNT));
    assert_eq!(a.token_file, tf.display().to_string());
    assert_eq!(a.zones, star);
    assert_eq!(
        once.lines()
            .filter(|l| *l == "[[cloudflare.accounts]]")
            .count(),
        1
    );
    // Comments survive: every comment line of the original is still there.
    for l in SHIPPED_TOML
        .lines()
        .filter(|l| l.trim_start().starts_with('#'))
    {
        assert!(once.contains(l), "lost comment: {l}");
    }
    // The other sections are untouched: only additions and the one value.
    let d = crate::setup::unified_diff(Some(SHIPPED_TOML), &once, "t");
    let removed: Vec<&str> = d
        .lines()
        .filter(|l| l.starts_with('-') && !l.starts_with("---"))
        .collect();
    assert_eq!(removed, vec!["-enabled = false"], "{d}");

    // The entry follows [cloudflare] as its own table (valid TOML in any
    // position, since every later section has its own header).
    let cf = once.find("\n[cloudflare]\n").unwrap();
    let acc_pos = once.find("\n[[cloudflare.accounts]]\n").unwrap();
    let next = once.find("\n[anomaly]\n").unwrap();
    assert!(cf < acc_pos && acc_pos < next, "{d}");

    // Same answers again: byte-identical.
    assert_eq!(
        edit_config(&once, p, "main", ACCOUNT, tf, &star).unwrap(),
        once
    );

    // New account id / zones for the same name: updated, not duplicated.
    let other_id = "fedcba9876543210fedcba9876543210";
    let zones = vec!["example.com".to_string(), "example.org".to_string()];
    let upd = edit_config(&once, p, "main", other_id, tf, &zones).unwrap();
    let acc = accounts(&upd);
    assert_eq!(acc.len(), 1);
    assert_eq!(acc[0].account_id, other_id);
    assert_eq!(acc[0].zones, zones);

    // Another name: a second entry.
    let two = edit_config(
        &upd,
        p,
        "client",
        ACCOUNT,
        Path::new("/etc/aegis/cloudflare-client.token"),
        &star,
    )
    .unwrap();
    let acc = accounts(&two);
    assert_eq!(
        acc.iter().map(|a| a.name.as_str()).collect::<Vec<_>>(),
        vec!["main", "client"]
    );
}

#[test]
fn edit_config_enables_a_disabled_entry_and_handles_inline_arrays() {
    let p = Path::new("/x/aegis.toml");
    let tf = Path::new("/x/t");
    let star = vec!["*".to_string()];
    let text = "[cloudflare]\nenabled = false # off for now\n\n[[cloudflare.accounts]]\nname = \"main\"\nenabled = false\naccount_id = \"\"\n";
    let out = edit_config(text, p, "main", ACCOUNT, tf, &star).unwrap();
    assert!(out.contains("enabled = true # off for now"), "{out}");
    let acc = accounts(&out);
    assert_eq!(acc.len(), 1);
    assert!(acc[0].enabled);
    assert_eq!(acc[0].account_id, ACCOUNT);

    let inline =
        "[cloudflare]\nenabled = false\naccounts = [{ name = \"main\", account_id = \"\" }]\n";
    let out = edit_config(inline, p, "main", ACCOUNT, tf, &star).unwrap();
    let acc = accounts(&out);
    assert_eq!(acc.len(), 1);
    assert_eq!(acc[0].account_id, ACCOUNT);

    // No [cloudflare] section at all (pre-4.1 config).
    let out = edit_config(
        "[general]\nlog_level = \"info\"\n",
        p,
        "main",
        ACCOUNT,
        tf,
        &star,
    )
    .unwrap();
    let c: AegisConfig = toml::from_str(&out).unwrap();
    assert!(c.cloudflare.enabled);
    assert_eq!(c.cloudflare.accounts.len(), 1);
}

#[test]
fn token_path_rules() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = AegisConfig::default();
    // Fresh: main gets cloudflare.token, others their own file.
    assert_eq!(
        token_path(&c, dir.path(), "main"),
        dir.path().join("cloudflare.token")
    );
    assert_eq!(
        token_path(&c, dir.path(), "acme"),
        dir.path().join("cloudflare-acme.token")
    );
    // cloudflare.token exists (another tool's?): main does not take it.
    fs::write(dir.path().join("cloudflare.token"), "x").unwrap();
    assert_eq!(
        token_path(&c, dir.path(), "main"),
        dir.path().join("cloudflare-main.token")
    );
    // An existing entry keeps its file.
    c.cloudflare
        .accounts
        .push(crate::config::schema::CloudflareAccountConfig {
            name: "main".into(),
            token_file: dir.path().join("cloudflare.token").display().to_string(),
            ..Default::default()
        });
    assert_eq!(
        token_path(&c, dir.path(), "main"),
        dir.path().join("cloudflare.token")
    );
    // ...but a file used by another account is never shared.
    c.cloudflare
        .accounts
        .push(crate::config::schema::CloudflareAccountConfig {
            name: "acme".into(),
            token_file: dir.path().join("cloudflare.token").display().to_string(),
            ..Default::default()
        });
    assert_eq!(
        token_path(&c, dir.path(), "main"),
        dir.path().join("cloudflare-main.token")
    );
}

#[test]
fn input_validation() {
    assert!(valid_name("main") && valid_name("client-2_b"));
    assert!(!valid_name("") && !valid_name("../x") && !valid_name("a b"));
    assert!(valid_token(TOKEN) && !valid_token("short") && !valid_token(&format!("{TOKEN} x")));
    assert_eq!(parse_zones(&["*".into()]).unwrap(), vec!["*"]);
    assert_eq!(
        parse_zones(&["Example.com, example.org".into()]).unwrap(),
        vec!["example.com", "example.org"]
    );
    assert!(parse_zones(&["".into()]).is_err());
    assert!(parse_zones(&["exa$mple.com".into()]).is_err());
    assert!(parse_zones(&["localhost".into()]).is_err());
}

// ---------------------------------------------------------------------------
// The command
// ---------------------------------------------------------------------------

#[tokio::test]
async fn non_interactive_setup_writes_token_and_config_then_syncs_and_restarts() {
    let fx = Fx::new();
    let original = fs::read_to_string(fx.toml()).unwrap();
    let fake = Fake::new(false);
    let runner = MockRunner::all_ok();
    let (r, out) = run(
        &fx.flags(false),
        &mut NoPrompts,
        fake.clone(),
        runner.clone(),
        true,
    )
    .await;
    r.unwrap_or_else(|e| panic!("{e:#}\n{out}"));

    let tf = fx.token("cloudflare.token");
    assert_eq!(fs::read_to_string(&tf).unwrap(), format!("{TOKEN}\n"));
    assert_eq!(
        fs::metadata(&tf).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let text = fs::read_to_string(fx.toml()).unwrap();
    let c: AegisConfig = toml::from_str(&text).unwrap();
    assert!(c.cloudflare.enabled);
    assert_eq!(c.cloudflare.accounts.len(), 1);
    assert_eq!(
        c.cloudflare.accounts[0].token_file,
        tf.display().to_string()
    );
    assert_eq!(c.cloudflare.accounts[0].zones, vec!["*"]);
    // Backup holds the original.
    let bak: Vec<PathBuf> = fx
        .snapshot()
        .into_keys()
        .filter(|p| p.to_string_lossy().contains("aegis.toml.bak-"))
        .collect();
    assert_eq!(bak.len(), 1);
    assert_eq!(fs::read_to_string(&bak[0]).unwrap(), original);

    // Check, then the push created the list and the zone rule.
    let calls = fake.calls();
    assert!(
        calls.contains(&format!("Post accounts/{ACCOUNT}/rules/lists")),
        "{calls:?}"
    );
    assert!(
        calls.iter().any(|c| c.starts_with("Put zones/z1/rulesets")),
        "{calls:?}"
    );
    assert!(out.contains("example.com: rule created"), "{out}");
    assert_eq!(
        runner.cmdlines(),
        vec!["systemctl restart aegis".to_string()]
    );

    // Re-run with the same answers: config untouched (no new backup).
    let before = fx.snapshot();
    let fake2 = Fake::new(false);
    fake2.0.lock().unwrap().list_created = true;
    let (r, out) = run(
        &fx.flags(false),
        &mut NoPrompts,
        fake2,
        MockRunner::all_ok(),
        true,
    )
    .await;
    r.unwrap_or_else(|e| panic!("{e:#}\n{out}"));
    assert!(out.contains("already up to date"), "{out}");
    assert_eq!(fx.snapshot(), before);
}

#[tokio::test]
async fn interactive_setup_prompts_and_never_echoes_the_token() {
    let fx = Fx::new();
    let mut script = Script {
        // name (default), account id, zones
        answers: vec!["".into(), ACCOUNT.to_uppercase(), "example.com".into()],
        secret: TOKEN.into(),
        asked: Vec::new(),
    };
    let opts = CloudflareOpts {
        config_path: fx.toml(),
        ..Default::default()
    };
    let (r, out) = run(
        &opts,
        &mut script,
        Fake::new(false),
        MockRunner::all_ok(),
        true,
    )
    .await;
    r.unwrap_or_else(|e| panic!("{e:#}\n{out}"));
    assert_eq!(script.asked.len(), 4, "{:?}", script.asked);
    assert!(out.contains("Account Filter Lists | Edit"), "{out}");
    assert!(
        out.contains("My Profile > API Tokens > Create Token > Custom token"),
        "{out}"
    );
    let acc = accounts(&fs::read_to_string(fx.toml()).unwrap());
    assert_eq!(acc[0].name, "main");
    assert_eq!(acc[0].account_id, ACCOUNT, "normalised to lowercase");
    assert_eq!(acc[0].zones, vec!["example.com"]);
}

#[tokio::test]
async fn dry_run_checks_but_writes_nothing() {
    let fx = Fx::new();
    let before = fx.snapshot();
    let fake = Fake::new(false);
    let runner = MockRunner::all_ok();
    // Typed token (temp copy) and no root needed for a dry run.
    let mut script = Script {
        answers: vec![],
        secret: TOKEN.into(),
        asked: Vec::new(),
    };
    let mut opts = fx.flags(true);
    opts.token_file = None;
    let (r, out) = run(&opts, &mut script, fake.clone(), runner.clone(), false).await;
    r.unwrap_or_else(|e| panic!("{e:#}\n{out}"));
    assert_eq!(fx.snapshot(), before);
    assert!(runner.cmdlines().is_empty());
    assert!(out.contains("Dry run: nothing written."), "{out}");
    assert!(out.contains("+[[cloudflare.accounts]]"), "{out}");
    assert!(
        out.contains("OK   list 'aegis_blocklist' will be created"),
        "{out}"
    );
    // Read-only calls only.
    assert!(
        fake.calls().iter().all(|c| c.starts_with("Get ")),
        "{:?}",
        fake.calls()
    );

    // Not root and not a dry run: refused before anything.
    let (r, _) = run(
        &fx.flags(false),
        &mut NoPrompts,
        Fake::new(false),
        runner.clone(),
        false,
    )
    .await;
    assert!(r.is_err());
    assert_eq!(fx.snapshot(), before);
}

#[tokio::test]
async fn failed_check_restores_the_config_and_keeps_a_new_token() {
    let fx = Fx::new();
    let original = fs::read(fx.toml()).unwrap();
    let fake = Fake::new(true); // token lacks Account Filter Lists
    let runner = MockRunner::all_ok();
    let (r, out) = run(
        &fx.flags(false),
        &mut NoPrompts,
        fake.clone(),
        runner.clone(),
        true,
    )
    .await;
    assert!(r.is_err(), "{out}");
    assert_eq!(
        fs::read(fx.toml()).unwrap(),
        original,
        "config restored byte for byte"
    );
    assert!(out.contains("FAIL lists:"), "{out}");
    assert!(out.contains("Account Filter Lists: Edit"), "{out}");
    assert!(out.contains("How to fix"), "{out}");
    // Only the toml and the kept token remain (no backup left behind).
    let names: Vec<String> = fx
        .snapshot()
        .into_keys()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["aegis.toml", "cloudflare.token"]);
    let tf = fx.token("cloudflare.token");
    assert_eq!(
        fs::metadata(&tf).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(out.contains("--token-file"), "{out}");
    // Nothing pushed, nothing restarted.
    assert!(fake.calls().iter().all(|c| c.starts_with("Get ")));
    assert!(runner.cmdlines().is_empty());
}

#[tokio::test]
async fn failed_check_puts_back_the_previous_token() {
    let fx = Fx::new();
    let tf = fx.token("cloudflare.token");
    let old_token = "OldTokenOldTokenOldToken_1234\n";
    fs::write(&tf, old_token).unwrap();
    // An existing, working setup for "main".
    let text = edit_config(
        &fs::read_to_string(fx.toml()).unwrap(),
        &fx.toml(),
        "main",
        ACCOUNT,
        &tf,
        &["*".to_string()],
    )
    .unwrap();
    fs::write(fx.toml(), &text).unwrap();
    let (r, out) = run(
        &fx.flags(false),
        &mut NoPrompts,
        Fake::new(true),
        MockRunner::all_ok(),
        true,
    )
    .await;
    assert!(r.is_err(), "{out}");
    assert_eq!(fs::read_to_string(&tf).unwrap(), old_token);
    assert_eq!(fs::read_to_string(fx.toml()).unwrap(), text);
    assert!(out.contains("previous token"), "{out}");
}

#[tokio::test]
async fn bad_inputs_are_refused_before_any_write() {
    let fx = Fx::new();
    let before = fx.snapshot();
    let mut o = fx.flags(false);
    o.account_id = Some("not-an-id".into());
    let (r, _) = run(
        &o,
        &mut NoPrompts,
        Fake::new(false),
        MockRunner::all_ok(),
        true,
    )
    .await;
    assert!(format!("{:#}", r.unwrap_err()).contains("account ID"));
    let mut o = fx.flags(false);
    o.name = Some("../../etc/passwd".into());
    let (r, _) = run(
        &o,
        &mut NoPrompts,
        Fake::new(false),
        MockRunner::all_ok(),
        true,
    )
    .await;
    assert!(r.is_err());
    let mut script = Script {
        answers: vec![],
        secret: "not a token".into(),
        asked: vec![],
    };
    let mut o = fx.flags(false);
    o.token_file = None;
    let (r, _) = run(
        &o,
        &mut script,
        Fake::new(false),
        MockRunner::all_ok(),
        true,
    )
    .await;
    assert!(r.is_err());
    assert_eq!(fx.snapshot(), before);
}
