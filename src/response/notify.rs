//! v2.6.2 desktop notification surface.
//!
//! When the response engine takes a destructive action (kill or block) with
//! `auto_responded=true`, Aegis surfaces a desktop notification via
//! `notify-send` (libnotify). The notification body lists the threat type,
//! target (pid+name or ip), action taken, and the threat ID — the latter is
//! the canonical correlation handle the user can grep `journalctl` /
//! `threats.jsonl` against.
//!
//! Background: incident `20260509004453373-1434` killed a benign Python
//! loopback test from Claude Code and the only signal the user got was
//! their shell silently dying. They had to dig through journalctl to find
//! the cause. A best-effort desktop notification closes that UX gap
//! without affecting headless deployments — failure to deliver is silently
//! swallowed.
//!
//! Implementation note: we shell out to `notify-send` instead of linking
//! `notify-rust` to avoid a transitive dbus/zbus dependency on a binary
//! that runs as root. The cost is one fork+exec per notification, paid
//! only on kill/block (typically <1/min). If `notify-send` is missing the
//! call returns Err and the caller logs a debug line — never an error.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::core::threat::{ThreatEvent, ThreatSeverity, ThreatType};

use super::ResponseAction;

/// Where logged-in users' session buses live (`/run/user/<uid>/bus`).
const RUN_USER: &str = "/run/user";

/// A desktop session to deliver to when running as root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTarget {
    pub uid: u32,
    pub gid: u32,
    pub bus: PathBuf,
}

/// Desktop sessions with a D-Bus session bus: `<run_user>/<uid>/bus` for
/// regular users (uid >= 1000). uid/gid come from the directory's owner.
pub fn session_targets(run_user: &Path) -> Vec<SessionTarget> {
    let Ok(rd) = std::fs::read_dir(run_user) else {
        return Vec::new();
    };
    let mut out: Vec<SessionTarget> = rd
        .flatten()
        .filter_map(|e| {
            let uid: u32 = e.file_name().to_str()?.parse().ok()?;
            let meta = e.metadata().ok()?;
            let bus = e.path().join("bus");
            (uid >= 1000 && meta.uid() == uid && bus.exists()).then(|| SessionTarget {
                uid,
                gid: meta.gid(),
                bus,
            })
        })
        .collect();
    out.sort_by_key(|t| t.uid);
    out
}

/// The `notify-send` invocation. As root, a daemon cannot talk to a user's
/// session bus (D-Bus only accepts the session's owner), so it switches to
/// that user with `setpriv` (dropping privileges is allowed under
/// NoNewPrivileges) and points `DBUS_SESSION_BUS_ADDRESS` at the bus.
pub fn notify_command(target: Option<&SessionTarget>, args: &[String]) -> Command {
    let mut cmd = match target {
        Some(t) => {
            let mut c = Command::new("setpriv");
            c.arg(format!("--reuid={}", t.uid))
                .arg(format!("--regid={}", t.gid))
                .arg("--clear-groups")
                .arg("--")
                .arg("notify-send")
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env(
                    "DBUS_SESSION_BUS_ADDRESS",
                    format!("unix:path={}", t.bus.display()),
                )
                .env(
                    "XDG_RUNTIME_DIR",
                    t.bus.parent().unwrap_or(Path::new("/")).as_os_str(),
                );
            c
        }
        None => Command::new("notify-send"),
    };
    cmd.args(args).stdout(Stdio::null()).stderr(Stdio::piped());
    cmd
}

/// Run one notify-send, bounded to ~2 s (a hung bus must not stall us).
/// Err carries why, with the tool's own error message.
fn run_bounded(mut cmd: Command) -> Result<(), String> {
    use std::io::Read;
    let program = cmd.get_program().to_string_lossy().into_owned();
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("cannot run {program}: {e} (apt install libnotify-bin util-linux)"))?;
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return Ok(());
                }
                let mut err = String::new();
                if let Some(mut e) = child.stderr.take() {
                    let _ = e.read_to_string(&mut err);
                }
                let err: String = err.trim().chars().take(200).collect();
                return Err(format!(
                    "{program} failed ({status}){}",
                    if err.is_empty() {
                        String::new()
                    } else {
                        format!(": {err}")
                    }
                ));
            }
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("timed out after 2s (desktop session bus not answering)".into());
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => return Err(format!("wait failed: {e}")),
        }
    }
}

/// Root needs CAP_SETUID to switch into a user's session (setpriv).
/// systemd 255 drops it from a sandboxed root service unless it is listed
/// in AmbientCapabilities.
pub fn missing_setuid_hint() -> Option<&'static str> {
    (crate::util::privileges::check_root()
        && !crate::util::privileges::has_capability("CAP_SETUID"))
    .then_some(
        "the aegis service lacks CAP_SETUID, so it cannot switch into your desktop session: \
         add `AmbientCapabilities=CAP_SETUID CAP_SETGID` to the aegis unit \
         (shipped in aegis >= 4.3; see README, Desktop notifications)",
    )
}

/// Groups whose members count as administrators.
const ADMIN_GROUPS: [&str; 3] = ["sudo", "admin", "wheel"];

/// Who may receive alerts: the named users, or (none named) administrators.
pub fn may_receive(
    user: &str,
    primary_gid: u32,
    allowed: &[String],
    groups: &[(u32, Vec<String>)],
) -> bool {
    if !allowed.is_empty() {
        return allowed.iter().any(|a| a == user);
    }
    groups
        .iter()
        .any(|(gid, members)| *gid == primary_gid || members.iter().any(|m| m == user))
}

fn admin_groups() -> Vec<(u32, Vec<String>)> {
    ADMIN_GROUPS
        .iter()
        .filter_map(|g| nix::unistd::Group::from_name(g).ok().flatten())
        .map(|g| (g.gid.as_raw(), g.mem))
        .collect()
}

static RECIPIENTS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();

/// Set the `desktop_notify_users` list (once, at engine start).
pub fn set_recipients(users: Vec<String>) {
    let _ = RECIPIENTS.set(users);
}

/// The outcome of one notification: how many sessions got it, and why the
/// others did not.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Delivery {
    pub delivered: usize,
    pub problems: Vec<String>,
}

impl Delivery {
    /// One line for a person: why nothing arrived.
    pub fn explain(&self) -> String {
        if self.problems.is_empty() {
            "no desktop session is logged in (no /run/user/<uid>/bus)".into()
        } else {
            self.problems.join("; ")
        }
    }
}

/// Deliver a notification and say why it failed. Returns true if at least
/// one session got it; failures are logged (at most every 10 minutes).
pub fn send(summary: &str, body: &str, urgency: &str, category: &str) -> bool {
    let d = deliver(summary, body, urgency, category);
    if d.delivered == 0 && !cfg!(test) {
        static LAST: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
        let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_none_or(|t| t.elapsed() >= Duration::from_secs(600)) {
            *last = Some(std::time::Instant::now());
            tracing::warn!(reason = %d.explain(), "desktop notification not delivered");
        }
    }
    d.delivered > 0
}

/// Deliver a notification to the administrators' desktop sessions (as
/// root) or to our own session (as a normal user).
pub fn deliver(summary: &str, body: &str, urgency: &str, category: &str) -> Delivery {
    let mut out = Delivery::default();
    if cfg!(test) {
        return out; // never pop real notifications from `cargo test`
    }
    let args = vec![
        "--app-name=aegis".to_string(),
        format!("--urgency={urgency}"),
        "--icon=security-high".to_string(),
        format!("--category={category}"),
        summary.to_string(),
        body.to_string(),
    ];
    if !crate::util::privileges::check_root() {
        match run_bounded(notify_command(None, &args)) {
            Ok(()) => out.delivered += 1,
            Err(e) => out.problems.push(e),
        }
        return out;
    }
    let allowed = RECIPIENTS.get().map(Vec::as_slice).unwrap_or(&[]);
    let groups = admin_groups();
    for t in session_targets(Path::new(RUN_USER)) {
        let user = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(t.uid))
            .ok()
            .flatten();
        let Some(user) = user else { continue };
        if !may_receive(&user.name, user.gid.as_raw(), allowed, &groups) {
            out.problems.push(format!(
                "{}: not an administrator (sudo/admin/wheel) or not in desktop_notify_users",
                user.name
            ));
            continue;
        }
        match run_bounded(notify_command(Some(&t), &args)) {
            Ok(()) => out.delivered += 1,
            Err(e) => out.problems.push(format!("{}: {e}", user.name)),
        }
    }
    if out.delivered == 0 {
        if let Some(hint) = missing_setuid_hint() {
            out.problems.push(hint.into());
        }
    }
    out
}

/// Best-effort notification for a response action. Kills always notify;
/// blocks only with `notify_blocks` (a busy server blocks ~100 IPs a day,
/// which Aegis has already handled). Never panics or returns Err.
pub fn notify_action_taken(
    event: &ThreatEvent,
    action: &ResponseAction,
    notify_blocks: bool,
) -> bool {
    let notable = match action {
        ResponseAction::Kill | ResponseAction::BlockAndKill => true,
        ResponseAction::Block => notify_blocks,
        _ => false,
    };
    if !notable {
        return false;
    }
    let summary = format!("Aegis: {} {}", action, event.threat_type);
    let body = build_body(event, action);
    let urgency = match event.severity {
        ThreatSeverity::Critical => "critical",
        ThreatSeverity::High => "normal",
        _ => "low",
    };
    send(&summary, &body, urgency, &event.threat_type.to_string())
}

/// Health events: something that stops Aegis from protecting you (a failing
/// integration, a site it cannot see). These need a human, so they always
/// notify (when desktop notifications are on), including the "resolved" one.
pub fn is_health_event(event: &ThreatEvent) -> bool {
    matches!(
        event.threat_type,
        ThreatType::IntegrationFailure | ThreatType::NginxConfigIssue
    )
}

/// v4.3: a file integrity finding serious enough to interrupt someone
/// (a replaced binary, a new SSH key, a uid-0 account, ...).
pub fn is_integrity_alert(event: &ThreatEvent) -> bool {
    matches!(
        event.threat_type,
        ThreatType::PackageFileTampered | ThreatType::PersistenceChange
    ) && event.severity >= ThreatSeverity::High
}

/// Events that need a human: health problems and serious integrity findings.
pub fn needs_attention(event: &ThreatEvent) -> bool {
    is_health_event(event) || is_integrity_alert(event)
}

pub fn notify_attention(event: &ThreatEvent) -> bool {
    if is_health_event(event) {
        return notify_health(event);
    }
    if !is_integrity_alert(event) {
        return false;
    }
    let urgency = if event.severity == ThreatSeverity::Critical {
        "critical"
    } else {
        "normal"
    };
    let mut body: String = event.description.chars().take(400).collect();
    body.push_str("\nNot you or apt? Investigate: sudo aegis integrity");
    send(
        &format!("Aegis: {} ({})", event.threat_type, event.severity),
        &body,
        urgency,
        &event.threat_type.to_string(),
    )
}

pub fn notify_health(event: &ThreatEvent) -> bool {
    if !is_health_event(event) {
        return false;
    }
    let resolved = event.severity == ThreatSeverity::Info;
    let urgency = if resolved { "low" } else { "critical" };
    let summary = if resolved {
        format!("Aegis: {} resolved", event.threat_type)
    } else {
        format!("Aegis: {}", event.threat_type)
    };
    let mut body: String = event.description.chars().take(400).collect();
    if !resolved {
        body.push_str("\nDetails: dashboard, or `sudo aegis check`.");
    }
    send(&summary, &body, urgency, &event.threat_type.to_string())
}

/// Build the notification body. Pulls (pid, name) and (source_ip) from
/// the event details so the user gets enough context to identify the
/// target without consulting journalctl. Always ends with the threat ID
/// for journalctl correlation.
fn build_body(event: &ThreatEvent, action: &ResponseAction) -> String {
    let mut parts: Vec<String> = Vec::new();
    parts.push(format!("action: {}", action));

    // Process target
    let pid = event.details.get("pid").map(String::as_str);
    let name = event
        .details
        .get("name")
        .map(String::as_str)
        .or(event.target.as_deref());
    if let (Some(pid), Some(name)) = (pid, name) {
        parts.push(format!("target: {} (pid {})", name, pid));
    } else if let Some(name) = name {
        parts.push(format!("target: {}", name));
    } else if let Some(ip) = event.source_ip {
        parts.push(format!("target: {}", ip));
    }

    // Parent (helps the user spot dev-tool false positives even when not
    // in the allowlist)
    if let Some(parent) = event.details.get("parent_name") {
        parts.push(format!("parent: {}", parent));
    }

    parts.push(format!("id: {}", event.id));
    parts.join("\n")
}

#[cfg(test)]
mod session_tests {
    use super::*;

    #[test]
    fn root_switches_user_and_targets_the_session_bus() {
        let t = SessionTarget {
            uid: 1000,
            gid: 1000,
            bus: PathBuf::from("/run/user/1000/bus"),
        };
        let c = notify_command(Some(&t), &["s".into(), "b".into()]);
        assert_eq!(c.get_program(), "setpriv");
        let args: Vec<_> = c
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            [
                "--reuid=1000",
                "--regid=1000",
                "--clear-groups",
                "--",
                "notify-send",
                "s",
                "b"
            ]
        );
        let env: std::collections::HashMap<_, _> = c
            .get_envs()
            .filter_map(|(k, v)| {
                Some((
                    k.to_string_lossy().into_owned(),
                    v?.to_string_lossy().into_owned(),
                ))
            })
            .collect();
        assert_eq!(
            env["DBUS_SESSION_BUS_ADDRESS"],
            "unix:path=/run/user/1000/bus"
        );
        assert_eq!(env["XDG_RUNTIME_DIR"], "/run/user/1000");
        let plain = notify_command(None, &["s".into()]);
        assert_eq!(plain.get_program(), "notify-send");
    }

    #[test]
    fn session_targets_need_a_bus_and_a_matching_owner() {
        let dir = tempfile::tempdir().unwrap();
        let me = std::fs::metadata(dir.path()).unwrap().uid();
        // Our own uid with a bus: found only if >= 1000 (CI runners may be root).
        let mine = dir.path().join(me.to_string());
        std::fs::create_dir(&mine).unwrap();
        std::fs::write(mine.join("bus"), "").unwrap();
        // Wrong owner (dir owned by us, named for another uid): ignored.
        let other = dir.path().join((me + 1).to_string());
        std::fs::create_dir(&other).unwrap();
        std::fs::write(other.join("bus"), "").unwrap();
        // No bus: ignored. Non-numeric: ignored.
        std::fs::create_dir(dir.path().join((me + 2).to_string())).unwrap();
        std::fs::create_dir(dir.path().join("x")).unwrap();
        let found = session_targets(dir.path());
        if me >= 1000 {
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].uid, me);
            assert_eq!(found[0].bus, mine.join("bus"));
        } else {
            assert!(found.is_empty());
        }
    }

    #[test]
    fn only_administrators_or_named_users_receive_alerts() {
        let groups = vec![(27u32, vec!["chris".to_string()]), (10, vec![])];
        assert!(may_receive("chris", 1000, &[], &groups), "sudo member");
        assert!(!may_receive("guest", 1001, &[], &groups), "not an admin");
        assert!(may_receive("ops", 10, &[], &groups), "primary group wheel");
        let named = vec!["guest".to_string()];
        assert!(
            may_receive("guest", 1001, &named, &groups),
            "explicitly named"
        );
        assert!(
            !may_receive("chris", 1000, &named, &groups),
            "the list replaces the default"
        );
    }

    #[test]
    fn blocks_are_quiet_unless_opted_in_and_health_events_are_recognised() {
        let ev = ThreatEvent::new(ThreatType::SqlInjection, "web", "x");
        // cfg(test) never spawns, so these all return false; the point is
        // the filter: a block without opt-in must not even try.
        assert!(!notify_action_taken(&ev, &ResponseAction::Block, false));
        assert!(!notify_action_taken(&ev, &ResponseAction::Alert, true));
        assert!(is_health_event(&ThreatEvent::new(
            ThreatType::IntegrationFailure,
            "cloudflare",
            "x"
        )));
        assert!(is_health_event(&ThreatEvent::new(
            ThreatType::NginxConfigIssue,
            "nginx_audit",
            "x"
        )));
        assert!(!is_health_event(&ev));
    }
}
