mod beacon_history;

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use anyhow::Result;
use async_trait::async_trait;
use tracing::{debug, info, warn};

use crate::config::schema::NetworkConfig;
use crate::core::threat::{ThreatEvent, ThreatSeverity, ThreatType};
use crate::modules::ScanModule;
use crate::util::ip::{is_private, is_whitelisted, parse_whitelist};
use crate::util::proc_parse::{parse_tcp_line, tcp_state};
use ipnet::IpNet;

use beacon_history::{exe_path_for_pid, history_file_path, BeaconHistory, BeaconKey};

/// A parsed TCP connection entry from /proc/net/tcp{,6}.
#[derive(Debug, Clone)]
#[allow(dead_code)]
struct TcpConnection {
    local_ip: IpAddr,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
    state: u8,
    inode: u64,
}

/// Network scanning module: detects SYN floods, port scans, suspicious outbound
/// connections, and C2 beacons by analyzing /proc/net/tcp and related data.
///
/// v2.6.0: now holds per-module beacon history state for the time-series
/// detector (Bucket E). The history is loaded from disk on module
/// construction and persisted at scan time, so short-cycle beacons aren't
/// lost between scans or across daemon restarts.
pub struct NetworkModule {
    config: NetworkConfig,
    /// v2.6.0 Bucket E: data directory for beacon_history.json persistence.
    data_dir: PathBuf,
    /// v2.6.0 Bucket E: per-key beacon timing history. Wrapped in Mutex
    /// because scan() takes &self but needs to mutate the history.
    beacon_history: Mutex<BeaconHistory>,
    /// v2.6.0 Bucket E: set of BeaconKeys observed in the previous scan
    /// cycle. Used to compute the diff (NEW connections since last scan)
    /// that feeds into beacon_history. Without this, we'd mistake
    /// persistent connections for periodic beacons.
    last_seen_keys: Mutex<HashSet<BeaconKey>>,
    /// 4.3.6: per-key series state (start time, session origin of its
    /// samples). Dropped with the key when it leaves the history.
    beacon_tracks: Mutex<HashMap<BeaconKey, BeaconTrack>>,
    /// 4.3.6: severity last reported per beacon key. A key is reported when
    /// it first qualifies and again only if its severity rises, not on every
    /// scan tick.
    beacon_reported: Mutex<HashMap<BeaconKey, ThreatSeverity>>,
    /// v2.6.1: parsed `excluded_destinations` CIDRs. Connections to a
    /// destination matching any of these ranges are skipped by every
    /// network detector (suspicious-outbound, C2 beacon, etc.) BEFORE
    /// they can increment any counter. Defense-in-depth complement to
    /// `is_private`: explicit, configurable, and mirrored at the
    /// response-engine layer so a future detector that forgets to call
    /// us still can't get a loopback IP into iptables.
    excluded_destinations: Vec<IpNet>,
}

/// Look up the exe path and full command line for a given PID.
fn get_process_details(pid: u32) -> (Option<String>, String) {
    let exe = std::fs::read_link(format!("/proc/{}/exe", pid))
        .ok()
        .map(|p| p.to_string_lossy().to_string());
    let cmdline = std::fs::read_to_string(format!("/proc/{}/cmdline", pid))
        .unwrap_or_default()
        .replace('\0', " ")
        .trim()
        .to_string();
    (exe, cmdline)
}

/// Truncate a string to `max` bytes on a valid UTF-8 boundary, appending "..." if truncated.
fn truncate_cmdline(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    // Walk backwards from max to find a char boundary
    let mut end = max;
    while !s.is_char_boundary(end) && end > 0 {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

/// v4 WP-D: whether `comm` is in `new_outbound_ignore_processes`.
/// Case-insensitive; an entry ending in `*` is a prefix match.
fn is_new_outbound_ignored(comm: &str, ignore: &[String]) -> bool {
    let comm = comm.trim().to_lowercase();
    if comm.is_empty() {
        return false;
    }
    ignore.iter().any(|entry| {
        let e = entry.trim().to_lowercase();
        match e.strip_suffix('*') {
            Some(prefix) => !prefix.is_empty() && comm.starts_with(prefix),
            None => comm == e,
        }
    })
}

/// Interpreters and loaders: a trusted exe of this kind says nothing about
/// which program it runs, so it never qualifies for the ignore list.
fn is_interpreter_or_loader(basename: &str) -> bool {
    let b = basename.to_lowercase();
    ["ld-linux", "ld.so", "python", "perl", "ruby", "node"]
        .iter()
        .any(|p| b.starts_with(p))
        || matches!(
            b.as_str(),
            "java" | "bash" | "sh" | "dash" | "zsh" | "fish" | "busybox"
        )
}

/// v4 WP-D: should a new-outbound event from `comm` be suppressed?
/// comm is chosen by the process, so the ignore list only applies when
/// (a) the exe is a trusted system binary, (b) the exe basename backs up
/// the name (starts with the 15-char comm, or itself matches an ignore
/// entry), and (c) the exe is not an interpreter or loader.
fn new_outbound_ignore_applies(comm: &str, ignore: &[String], exe: Option<(String, bool)>) -> bool {
    let Some((path, trusted)) = exe else {
        return false;
    };
    if !trusted || !is_new_outbound_ignored(comm, ignore) {
        return false;
    }
    let base = path.rsplit('/').next().unwrap_or(&path).to_lowercase();
    let c = comm.trim().to_lowercase();
    !is_interpreter_or_loader(&base)
        && (base.starts_with(&c) || is_new_outbound_ignored(&base, ignore))
}

/// Map well-known ports to service names.
fn port_to_service(port: u16) -> Option<&'static str> {
    match port {
        20 => Some("ftp-data"),
        21 => Some("ftp"),
        22 => Some("ssh"),
        23 => Some("telnet"),
        25 => Some("smtp"),
        53 => Some("dns"),
        80 => Some("http"),
        110 => Some("pop3"),
        143 => Some("imap"),
        443 => Some("https"),
        465 => Some("smtps"),
        587 => Some("submission"),
        993 => Some("imaps"),
        995 => Some("pop3s"),
        3306 => Some("mysql"),
        3389 => Some("rdp"),
        5432 => Some("postgresql"),
        5900 => Some("vnc"),
        6379 => Some("redis"),
        8080 => Some("http-alt"),
        8443 => Some("https-alt"),
        27017 => Some("mongodb"),
        _ => None,
    }
}

/// A beacon is High once it is sustained (this many samples over at least
/// this long) and Critical once it is long-running. A short burst of
/// regular connections is common for API clients and stays Medium.
const BEACON_HIGH_SAMPLES: usize = 8;
const BEACON_HIGH_SPAN_SECS: f64 = 600.0;
const BEACON_CRITICAL_SAMPLES: usize = 12;
const BEACON_CRITICAL_SPAN_SECS: f64 = 1800.0;

/// Severity from the strength of the timing evidence alone: how many
/// samples, over how long the series has been running.
fn beacon_severity(sample_count: usize, span_secs: f64) -> ThreatSeverity {
    if sample_count >= BEACON_CRITICAL_SAMPLES && span_secs >= BEACON_CRITICAL_SPAN_SECS {
        ThreatSeverity::Critical
    } else if sample_count >= BEACON_HIGH_SAMPLES && span_secs >= BEACON_HIGH_SPAN_SECS {
        ThreatSeverity::High
    } else {
        ThreatSeverity::Medium
    }
}

/// Executables that never get session protection, wherever they run:
/// world-writable drop directories, deleted images, unresolved exes.
fn exe_never_protected(exe: &str) -> bool {
    const DROP_DIRS: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/"];
    exe.starts_with("unknown:")
        || exe.ends_with(" (deleted)")
        || exe.split('/').any(|c| c == "..")
        || DROP_DIRS.iter().any(|d| exe.starts_with(d))
}

/// Per-key state that outlives the sample cap. Saved next to the history so
/// a restart neither forgets the session origin of samples nor how long a
/// series has been running.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct BeaconTrack {
    /// First sample of the current series: no gap longer than the maximum
    /// beacon interval since. The sample deque is capped, so its own span
    /// understates long-running fast beacons.
    since: chrono::DateTime<chrono::Utc>,
    /// Latest sample.
    last_sample: chrono::DateTime<chrono::Utc>,
    /// Session of the latest sample that came from a local session.
    session: Option<String>,
    /// Latest sample NOT from a local session (or of unknown origin).
    last_nonlocal: Option<chrono::DateTime<chrono::Utc>>,
}

impl BeaconTrack {
    fn new(now: chrono::DateTime<chrono::Utc>) -> Self {
        Self {
            since: now,
            last_sample: now,
            session: None,
            last_nonlocal: None,
        }
    }

    /// A track for samples of unknown origin (loaded from an older history
    /// file): the series is the last run of samples without a gap longer
    /// than `max_gap_secs`, and none of them is vouched for.
    fn from_samples(
        samples: &std::collections::VecDeque<chrono::DateTime<chrono::Utc>>,
        max_gap_secs: f64,
    ) -> Option<Self> {
        let last = *samples.back()?;
        let mut since = last;
        for pair in samples.iter().rev().collect::<Vec<_>>().windows(2) {
            let gap = (*pair[0] - *pair[1]).num_milliseconds() as f64 / 1000.0;
            if gap > max_gap_secs {
                break;
            }
            since = *pair[1];
        }
        Some(Self {
            since,
            last_sample: last,
            session: None,
            last_nonlocal: Some(last),
        })
    }

    fn record(
        &mut self,
        now: chrono::DateTime<chrono::Utc>,
        session: Option<String>,
        max_gap_secs: f64,
    ) {
        let gap = (now - self.last_sample).num_milliseconds() as f64 / 1000.0;
        if gap > max_gap_secs {
            self.since = now; // a pause longer than any beacon: new series
        }
        self.last_sample = now;
        match session {
            Some(s) => self.session = Some(s),
            None => self.last_nonlocal = Some(now),
        }
    }

    /// The session vouching for every sample still in the window, if any.
    fn protected_by(&self, now: chrono::DateTime<chrono::Utc>, window_secs: u64) -> Option<&str> {
        let cutoff = now - chrono::Duration::seconds(window_secs.min(i64::MAX as u64) as i64);
        match self.last_nonlocal {
            Some(t) if t >= cutoff => None,
            _ => self.session.as_deref(),
        }
    }
}

fn tracks_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join("beacon_tracks.json")
}

fn load_tracks(path: &Path) -> HashMap<BeaconKey, BeaconTrack> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<(BeaconKey, BeaconTrack)>>(&s).ok())
        .map(|v| v.into_iter().collect())
        .unwrap_or_default()
}

/// Best-effort atomic save (temp file + rename), like the history.
fn save_tracks(path: &Path, tracks: &HashMap<BeaconKey, BeaconTrack>) {
    let v: Vec<(&BeaconKey, &BeaconTrack)> = tracks.iter().collect();
    let Ok(json) = serde_json::to_string(&v) else {
        return;
    };
    let tmp = path.with_extension("json.tmp");
    // nosemgrep: rust.actix.path-traversal.tainted-path.tainted-path
    if std::fs::write(&tmp, json).is_ok() && std::fs::rename(&tmp, path).is_err() {
        // nosemgrep: rust.actix.path-traversal.tainted-path.tainted-path
        let _ = std::fs::remove_file(&tmp);
    }
}

const DROP_DIRS: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/"];

fn in_drop_dir(p: &Path) -> bool {
    let s = p.to_string_lossy();
    DROP_DIRS
        .iter()
        .any(|d| s.starts_with(d) || s == d.trim_end_matches('/'))
}

/// Resolve `path` (absolute) the way the process sees it: `.` and `..`
/// applied as walked, and each existing symlink followed via `read_link`
/// (which maps a logical path to the link target, or None). The target need
/// not exist. Never expands `/proc/<pid>/root` itself: the daemon runs with
/// PrivateTmp, so its own `/tmp` is not the process's.
fn resolve_like_process<L>(path: &Path, read_link: L) -> PathBuf
where
    L: Fn(&Path) -> Option<PathBuf>,
{
    use std::path::Component;
    let mut todo: Vec<std::ffi::OsString> = path
        .components()
        .rev()
        .filter_map(|c| match c {
            Component::Normal(x) => Some(x.to_os_string()),
            Component::ParentDir => Some("..".into()),
            _ => None,
        })
        .collect();
    let mut out = PathBuf::from("/");
    let mut hops = 0;
    while let Some(c) = todo.pop() {
        if c == ".." {
            out.pop();
            continue;
        }
        let candidate = out.join(&c);
        if unjudgeable(&candidate) {
            // Links under /proc (self, fd/N) would be read as the daemon's.
            return candidate;
        }
        match read_link(&candidate) {
            Some(target) if hops < 40 => {
                hops += 1;
                if target.is_absolute() {
                    out = PathBuf::from("/");
                }
                for t in target.components().rev() {
                    match t {
                        Component::Normal(x) => todo.push(x.to_os_string()),
                        Component::ParentDir => todo.push("..".into()),
                        _ => {}
                    }
                }
            }
            _ => out = candidate,
        }
    }
    out
}

/// A `data:` URL (code in the argument itself). URL schemes are
/// case-insensitive and URL parsers drop tabs and newlines.
fn carries_data_url(a: &str) -> bool {
    let n: String = a
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .flat_map(char::to_lowercase)
        .collect();
    n.contains("data:")
}

/// Shells, which also read their script from stdin with `-s`.
fn is_shell(exe: &str, cmdline: &[String]) -> bool {
    let shell = |p: &str| {
        matches!(
            p.rsplit('/').next().unwrap_or(p),
            "sh" | "bash" | "dash" | "zsh" | "fish" | "ksh"
        )
    };
    shell(exe) || cmdline.first().is_some_and(|a| shell(a))
}

/// Interpreters whose inline code (`-c`, `-e`, `--eval`) cannot be checked.
fn is_interpreter(exe: &str) -> bool {
    let base = exe.rsplit('/').next().unwrap_or(exe).to_lowercase();
    [
        "python", "node", "deno", "bun", "perl", "ruby", "php", "lua", "pwsh",
    ]
    .iter()
    .any(|p| base.starts_with(p))
        || matches!(
            base.as_str(),
            "sh" | "bash" | "dash" | "zsh" | "fish" | "ksh" | "nodejs"
        )
}

/// Paths that cannot be judged from outside the process: file descriptors
/// and other procfs links (`/proc/self` would even resolve to the daemon).
fn unjudgeable(p: &Path) -> bool {
    let s = p.to_string_lossy();
    s == "/proc" || s.starts_with("/proc/") || s.starts_with("/dev/fd") || s.starts_with("/dev/std")
}

/// Most argument tokens examined; more than this is not judged (fail closed).
const MAX_ARG_TOKENS: usize = 512;

/// Inline-code options of interpreters, in any spelling we can name.
fn is_inline_code_option(a: &str) -> bool {
    // Arguments are attacker-controlled text: no byte-offset slicing here.
    let Some(rest) = a.strip_prefix('-') else {
        return false;
    };
    let l = a.to_lowercase();
    let long = l.split_once('=').map_or(l.as_str(), |(k, _)| k);
    matches!(
        long,
        "--eval" | "--print" | "--command" | "-command" | "--exec" | "-encodedcommand"
    ) || (!rest.starts_with('-')
        && rest
            .chars()
            .any(|c| matches!(c.to_ascii_lowercase(), 'c' | 'e' | 'p' | 'r')))
}

/// True if the process's payload is untrusted: its working directory, or any
/// path in its arguments, resolves into a world-writable drop directory
/// (`python3 /tmp/x.py`, `../../tmp/x.py`, a symlink into /tmp, `sh -c 'cd
/// //tmp && ./x'`, `-I/dev/shm/m`) or into procfs / fd links; an interpreter
/// runs inline code or has no script operand (stdin, `-`); or the arguments
/// are too many to examine. argv[0] is the exe check's job.
fn payload_untrusted<L>(exe: &str, cmdline: &[String], cwd: Option<&str>, read_link: L) -> bool
where
    L: Fn(&Path) -> Option<PathBuf>,
{
    let cwd_path = cwd.map(|c| resolve_like_process(Path::new(c), &read_link));
    if cwd_path
        .as_deref()
        .is_some_and(|c| in_drop_dir(c) || unjudgeable(c))
    {
        return true;
    }
    let args = cmdline.get(1..).unwrap_or_default();

    if is_interpreter(exe) || cmdline.first().is_some_and(|a0| is_interpreter(a0)) {
        // Options before the operand; `-m module` / `-x value` pairs are
        // skipped as best we can, and anything inline is untrusted.
        let mut operand = None;
        let mut it = args.iter();
        while let Some(a) = it.next() {
            if a == "--" {
                operand = it.next();
                break;
            }
            if !a.starts_with('-') || a == "-" {
                operand = Some(a);
                break;
            }
            let shell_stdin = is_shell(exe, cmdline)
                && a.strip_prefix('-')
                    .is_some_and(|f| !f.starts_with('-') && f.contains('s'));
            if is_inline_code_option(a) || shell_stdin {
                return true;
            }
            if a == "-m" {
                operand = it.next();
                break;
            }
        }
        match operand.map(String::as_str) {
            // REPL, script on stdin, or an eval subcommand (deno/bun eval).
            None | Some("-" | "eval" | "repl") => return true,
            Some(_) => {}
        }
        if args
            .iter()
            .any(|a| (a.starts_with("--") && is_inline_code_option(a)) || carries_data_url(a))
        {
            return true;
        }
    }

    let path_char = |c: char| c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '~');
    let sep = |c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '\'' | '"' | '=' | ':' | ';' | '&' | '|' | '(' | ')' | ',' | '`' | '<' | '>'
            )
    };
    let mut candidates: Vec<&str> = Vec::new();
    for a in args {
        candidates.push(a);
        if let Some((_, v)) = a.split_once('=') {
            candidates.push(v);
        }
        for t in a.split(sep).filter(|t| !t.is_empty()) {
            candidates.push(t);
            // Attached option values: -I/tmp/x, -o./out.
            if t.starts_with('-') {
                if let Some(i) = t.find(['/', '.']) {
                    candidates.push(&t[i..]);
                }
            }
        }
        // Every '/' that starts a path inside the text ("x//tmp/y" excluded,
        // "x=//tmp/y", "a;/tmp/y", "-I/tmp/y" included).
        for (i, _) in a.match_indices('/') {
            let prev = a[..i].chars().next_back();
            if prev.is_none_or(|c| !path_char(c) && c != '/') {
                let rest = &a[i..];
                let end = rest.find(sep).unwrap_or(rest.len());
                candidates.push(&rest[..end]);
            }
        }
        if candidates.len() > MAX_ARG_TOKENS {
            return true;
        }
    }
    candidates.iter().any(|t| {
        let path = match (&cwd_path, t.starts_with('/')) {
            (_, true) => PathBuf::from(t),
            (Some(c), false) if !t.starts_with('-') => c.join(t),
            _ => return false,
        };
        let r = resolve_like_process(&path, &read_link);
        in_drop_dir(&r) || unjudgeable(&r)
    })
}

/// Session the process `pid` (running `exe`) vouches with, or None.
fn sample_session(pid: u32, exe: &str) -> Option<String> {
    if exe_never_protected(exe) {
        return None;
    }
    let cmdline: Vec<String> = std::fs::read(format!("/proc/{pid}/cmdline"))
        .ok()?
        .split(|b| *b == 0)
        .filter(|a| !a.is_empty())
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect();
    let cwd = std::fs::read_link(format!("/proc/{pid}/cwd"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    // Links are read through the process's root, kept as a path prefix so
    // the kernel walks the process's mount namespace for every lookup.
    let root = PathBuf::from(format!("/proc/{pid}/root"));
    let read_link = |p: &Path| std::fs::read_link(root.join(p.strip_prefix("/").unwrap_or(p))).ok();
    if payload_untrusted(exe, &cmdline, cwd.as_deref(), read_link) {
        return None;
    }
    crate::modules::process::local_session_of(pid)
}

impl NetworkModule {
    pub fn new(config: NetworkConfig) -> Self {
        // Default to ~/.aegis if no explicit data_dir given at construction
        // time. The module factory (modules/mod.rs) calls new() without a
        // data_dir, consistent with the pre-v2.6.0 API. Beacon history
        // persistence is still best-effort — if the path isn't writable,
        // the detector still works (it just loses history across restarts).
        let data_dir = crate::config::defaults::resolve_path("~/.aegis");
        Self::new_with_data_dir(config, data_dir)
    }

    /// v2.6.0: construct a NetworkModule with an explicit data_dir. Used
    /// by tests and by future callers that want full control over where
    /// beacon history is persisted.
    pub fn new_with_data_dir(config: NetworkConfig, data_dir: PathBuf) -> Self {
        let beacon_history = BeaconHistory::load_or_default(
            &history_file_path(&data_dir),
            config.c2_beacon_max_keys,
            config.c2_beacon_max_samples_per_key,
            config.c2_beacon_window,
        );
        let excluded_destinations = parse_whitelist(&config.excluded_destinations);
        info!(
            count = excluded_destinations.len(),
            "Loaded network excluded_destinations CIDRs (loopback/link-local skip list)"
        );
        // Tracks saved with the history; keys without one (older file,
        // crash between saves) count as not from a session until their
        // samples leave the window.
        let mut saved = load_tracks(&tracks_file_path(&data_dir));
        let max_gap = config.c2_beacon_max_interval_secs;
        let tracks: HashMap<BeaconKey, BeaconTrack> = beacon_history
            .entries
            .iter()
            .filter_map(|(k, d)| {
                // A saved track counts only if it saw the newest sample;
                // otherwise (crash between the two saves) the samples are of
                // unknown origin.
                let newest = *d.back()?;
                let t = saved
                    .remove(k)
                    .filter(|t| (newest - t.last_sample).num_seconds().abs() <= 2)
                    .or_else(|| BeaconTrack::from_samples(d, max_gap))?;
                Some((k.clone(), t))
            })
            .collect();
        Self {
            config,
            data_dir,
            beacon_history: Mutex::new(beacon_history),
            last_seen_keys: Mutex::new(HashSet::new()),
            beacon_tracks: Mutex::new(tracks),
            beacon_reported: Mutex::new(HashMap::new()),
            excluded_destinations,
        }
    }

    /// Whether a remote IP belongs to a configured excluded destination
    /// CIDR (defaults: loopback + link-local). Detectors must consult this
    /// in addition to `is_private` so operators can extend the skip list
    /// (e.g. an internal management VLAN) without code changes.
    fn is_excluded(&self, ip: &IpAddr) -> bool {
        is_whitelisted(ip, &self.excluded_destinations)
    }

    /// Read and parse all TCP connections from /proc/net/tcp and /proc/net/tcp6.
    fn read_tcp_connections(&self) -> Vec<TcpConnection> {
        let mut connections = Vec::new();

        for path in &["/proc/net/tcp", "/proc/net/tcp6"] {
            let p = Path::new(path);
            if !p.exists() {
                debug!(path = %path, "TCP proc file does not exist, skipping");
                continue;
            }

            let content = match std::fs::read_to_string(p) {
                Ok(c) => c,
                Err(e) => {
                    warn!(path = %path, error = %e, "Failed to read TCP proc file");
                    continue;
                }
            };

            for line in content.lines().skip(1) {
                // Skip the header line
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }

                // Parse inode from field 9 (0-indexed) before the structured parse
                let inode = line
                    .split_whitespace()
                    .nth(9)
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);

                match parse_tcp_line(line) {
                    Ok((local_ip, local_port, remote_ip, remote_port, state)) => {
                        connections.push(TcpConnection {
                            local_ip,
                            local_port,
                            remote_ip,
                            remote_port,
                            state,
                            inode,
                        });
                    }
                    Err(e) => {
                        debug!(error = %e, line = %line, "Failed to parse TCP line");
                    }
                }
            }
        }

        connections
    }

    /// Detect SYN flood attacks by counting SYN_RECV state connections.
    fn detect_syn_flood(&self, connections: &[TcpConnection]) -> Vec<ThreatEvent> {
        let mut threats = Vec::new();

        // Count connections in SYN_RECV state and track source IPs + target ports
        let mut source_ip_counts: HashMap<IpAddr, u32> = HashMap::new();
        let mut syn_recv_count: u32 = 0;
        let mut target_ports: std::collections::HashSet<u16> = std::collections::HashSet::new();

        for conn in connections {
            if conn.state == tcp_state::SYN_RECV {
                syn_recv_count += 1;
                *source_ip_counts.entry(conn.remote_ip).or_insert(0) += 1;
                target_ports.insert(conn.local_port);
            }
        }

        if syn_recv_count > self.config.syn_flood_threshold {
            // Find top source IPs
            let mut top_sources: Vec<(IpAddr, u32)> = source_ip_counts.into_iter().collect();
            top_sources.sort_by_key(|a| std::cmp::Reverse(a.1));
            top_sources.truncate(10);

            let top_ips_str = top_sources
                .iter()
                .map(|(ip, count)| format!("{}({})", ip, count))
                .collect::<Vec<_>>()
                .join(", ");

            let description = format!(
                "SYN flood detected: {} SYN_RECV connections (threshold: {})",
                syn_recv_count, self.config.syn_flood_threshold
            );

            let mut sorted_ports: Vec<u16> = target_ports.into_iter().collect();
            sorted_ports.sort();
            let target_ports_str = sorted_ports
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(", ");

            let mut event = ThreatEvent::new(ThreatType::SynFlood, "network", &description)
                .with_detail("syn_recv_count", syn_recv_count.to_string())
                .with_detail("threshold", self.config.syn_flood_threshold.to_string())
                .with_detail("top_source_ips", &top_ips_str)
                .with_detail("target_ports", &target_ports_str);

            // Set source IP to the top offender if available
            if let Some((top_ip, _)) = top_sources.first() {
                event = event.with_source_ip(*top_ip);
            }

            warn!(
                syn_recv_count = syn_recv_count,
                threshold = self.config.syn_flood_threshold,
                top_sources = %top_ips_str,
                "SYN flood detected"
            );

            threats.push(event);
        } else {
            debug!(
                syn_recv_count = syn_recv_count,
                threshold = self.config.syn_flood_threshold,
                "SYN flood check passed"
            );
        }

        threats
    }

    /// Detect port scans by finding remote IPs connecting to many local ports.
    ///
    /// A port scan is an *inbound* event: one remote IP touches many distinct
    /// service ports on this host. We must therefore count only inbound
    /// connections. Outbound connections we initiate (e.g. a browser opening
    /// many parallel TLS streams to a single site) use a fresh ephemeral
    /// *local* source port each time — counting those mistakes our own egress
    /// fan-out for a scan and auto-blocks legitimate destinations.
    /// `listen_ports` carries the set of ports with a LISTEN socket so we can
    /// tell the two directions apart, mirroring `detect_suspicious_outbound`.
    fn detect_port_scan(
        &self,
        connections: &[TcpConnection],
        listen_ports: &HashSet<u16>,
    ) -> Vec<ThreatEvent> {
        let mut threats = Vec::new();

        // Group unique local ports per remote IP (only for inbound connections)
        let mut remote_ip_ports: HashMap<IpAddr, std::collections::HashSet<u16>> = HashMap::new();

        for conn in connections {
            // Skip loopback and private IPs
            if is_private(&conn.remote_ip) {
                continue;
            }
            // Skip connections where remote port is 0 (not a real connection)
            if conn.remote_port == 0 {
                continue;
            }
            // Only inbound connections count toward a port scan. A connection
            // is inbound when its local port is one we serve — a privileged
            // port (< 1024) or a port with a LISTEN socket. Otherwise the local
            // port is an ephemeral source port for a connection *we* opened, so
            // skip it (this is the alpaca.markets false-positive guard).
            let is_inbound = conn.local_port < 1024 || listen_ports.contains(&conn.local_port);
            if !is_inbound {
                continue;
            }
            // v4: half-open (SYN_RECV) entries can be created by forged SYNs
            // from any address, so they are not evidence against the source.
            // Only connections that completed the handshake count; SYN-only
            // scans are covered (alert-only) by the kernel_guard module.
            if conn.state == tcp_state::SYN_RECV {
                continue;
            }
            remote_ip_ports
                .entry(conn.remote_ip)
                .or_default()
                .insert(conn.local_port);
        }

        for (remote_ip, local_ports) in &remote_ip_ports {
            let port_count = local_ports.len() as u32;
            if port_count > self.config.port_scan_threshold {
                let mut ports_list: Vec<u16> = local_ports.iter().copied().collect();
                ports_list.sort();

                // Sample ports (first 20) for the sample field
                let ports_str = ports_list
                    .iter()
                    .take(20)
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");

                // Full ports list capped at 100
                let full_ports_str = ports_list
                    .iter()
                    .take(100)
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");

                // Map well-known ports to service names
                let services: Vec<String> = ports_list
                    .iter()
                    .filter_map(|p| port_to_service(*p).map(|s| format!("{}({})", s, p)))
                    .collect();
                let services_str = services.join(", ");

                let description = format!(
                    "Port scan detected from {}: {} unique ports probed (threshold: {})",
                    remote_ip, port_count, self.config.port_scan_threshold
                );

                let mut event = ThreatEvent::new(ThreatType::PortScan, "network", &description)
                    .with_source_ip(*remote_ip)
                    .with_detail("unique_ports", port_count.to_string())
                    .with_detail("threshold", self.config.port_scan_threshold.to_string())
                    .with_detail("sample_ports", &ports_str)
                    .with_detail("target_ports_full", &full_ports_str);

                if !services_str.is_empty() {
                    event = event.with_detail("target_services", &services_str);
                }

                warn!(
                    remote_ip = %remote_ip,
                    unique_ports = port_count,
                    "Port scan detected"
                );

                threats.push(event);
            }
        }

        threats
    }

    /// Detect suspicious outbound connections to non-standard ports on public IPs.
    fn detect_suspicious_outbound(
        &self,
        connections: &[TcpConnection],
        inode_map: &HashMap<u64, (u32, String)>,
        listen_ports: &HashSet<u16>,
    ) -> Vec<ThreatEvent> {
        let mut threats = Vec::new();

        for conn in connections {
            // Only look at ESTABLISHED connections
            if conn.state != tcp_state::ESTABLISHED {
                continue;
            }

            // Skip connections to private/loopback IPs
            if is_private(&conn.remote_ip) {
                continue;
            }

            // v2.6.1: also skip explicitly-excluded destinations (loopback +
            // link-local by default, operator-extensible). Belt-and-braces with
            // the is_private check above so a future expansion of this list
            // (e.g. management VLAN) takes effect without further code edits.
            if self.is_excluded(&conn.remote_ip) {
                continue;
            }

            // Skip inbound connections: if the local port has a LISTEN socket,
            // this is a server accepting a client — not an outbound connection.
            // Also skip privileged ports (< 1024) which are always server ports.
            if conn.local_port < 1024 || listen_ports.contains(&conn.local_port) {
                continue;
            }

            // Check if remote port is NOT in known outbound ports
            if self.config.known_outbound_ports.contains(&conn.remote_port) {
                continue;
            }

            let description = format!(
                "Suspicious outbound connection to {}:{} (port not in known list)",
                conn.remote_ip, conn.remote_port
            );

            let mut event =
                ThreatEvent::new(ThreatType::SuspiciousConnection, "network", &description)
                    .with_source_ip(conn.remote_ip)
                    .with_target(format!("{}:{}", conn.remote_ip, conn.remote_port))
                    .with_detail("local_port", conn.local_port.to_string())
                    .with_detail("remote_port", conn.remote_port.to_string());

            // Enrich with process details from the inode map
            if conn.inode != 0 {
                if let Some((pid, name)) = inode_map.get(&conn.inode) {
                    let (exe, cmdline) = get_process_details(*pid);
                    event = event
                        .with_detail("process_name", name.clone())
                        .with_detail("process_pid", pid.to_string());
                    if let Some(exe_path) = exe {
                        event = event.with_detail("process_exe", exe_path);
                    }
                    if !cmdline.is_empty() {
                        event =
                            event.with_detail("process_cmdline", truncate_cmdline(&cmdline, 500));
                    }
                }
            }

            debug!(
                remote_ip = %conn.remote_ip,
                remote_port = conn.remote_port,
                local_port = conn.local_port,
                "Suspicious outbound connection detected"
            );

            threats.push(event);
        }

        threats
    }

    /// v2.6.0 Bucket E: Time-series C2 beacon detection via coefficient-of-
    /// variation analysis of inter-arrival times.
    ///
    /// REPLACES the v2.5.0 count-based detector, which produced massive
    /// false positives against any HTTP/2 client (see
    /// docs/TRIAGE_PHASE_A0.md for the real-world impact).
    ///
    /// # Algorithm
    ///
    /// 1. Build the current set of BeaconKey(local_exe, remote_ip, remote_port)
    ///    for all ESTABLISHED outbound connections to non-private IPs.
    /// 2. Compute the diff: `new_keys = current - last_seen` — these are
    ///    connections that weren't here last scan, which is what we want to
    ///    time-stamp as a "beacon initiation" sample. Persistent connections
    ///    don't get counted on every scan, which is what distinguishes this
    ///    detector from the legacy count-based one.
    /// 3. Record samples for `new_keys` in `beacon_history` with the current
    ///    timestamp.
    /// 4. Prune stale history entries outside the window.
    /// 5. For every key in the history, compute stats and emit a beacon
    ///    event if the CoV is below threshold and the interval is in range.
    /// 6. Save history to disk (best-effort).
    ///
    /// # Why diff against last_seen?
    ///
    /// Without the diff, every persistent connection would get a sample
    /// recorded on every scan (every 60s), producing a perfectly periodic
    /// series with CoV ≈ 0 — a false positive on literally every
    /// long-lived TCP connection. The diff means we only capture *new
    /// connection establishments*, which is what real beacons look like.
    ///
    /// # Interaction with Bucket A's safety pin
    ///
    /// If the new detector DOES fire on a well-known-infrastructure IP
    /// (some CDN health-check that genuinely beacons every 60s), Bucket A's
    /// safety pin in the response engine will refuse to install a firewall
    /// rule for it — so false positives here are a dashboard-noise issue,
    /// not a service-outage issue.
    fn detect_c2_beacon(
        &self,
        connections: &[TcpConnection],
        inode_map: &HashMap<u64, (u32, String)>,
    ) -> Vec<ThreatEvent> {
        let mut threats = Vec::new();

        // -------------------------------------------------------------------
        // Step 1: build current BeaconKey set from ESTABLISHED outbound conns.
        // For each key, remember ONE representative (inode, local_ip, local_port)
        // so we can enrich the eventual threat event with local-endpoint info
        // (this is the Bug #1 fix from Bucket A, subsumed into Bucket E).
        // -------------------------------------------------------------------
        struct KeyMeta {
            local_ip: IpAddr,
            local_port: u16,
            inode: u64,
            /// Every socket of this key, so each process behind it is
            /// session-checked, not just the first one listed.
            inodes: Vec<u64>,
        }
        let mut current: HashMap<BeaconKey, KeyMeta> = HashMap::new();

        for conn in connections {
            if conn.state != tcp_state::ESTABLISHED {
                continue;
            }
            if is_private(&conn.remote_ip) {
                continue;
            }
            // v2.6.1: also skip explicit exclusions (loopback + link-local
            // by default). Without this, anything binding to 127.0.0.1 with
            // a fast poll loop (Gradle daemon, adb fork-server,
            // systemd-resolved) accumulates beacon samples and trips the
            // CoV detector — the original developer-tool outage.
            if self.is_excluded(&conn.remote_ip) {
                continue;
            }

            // Resolve local exe path for this connection's inode. If we can't,
            // fall back to "unknown:<inode>" so different unknown sockets
            // don't collapse into one key.
            let local_exe = if conn.inode != 0 {
                match inode_map.get(&conn.inode) {
                    Some((pid, _name)) => exe_path_for_pid(*pid),
                    None => format!("unknown:inode-{}", conn.inode),
                }
            } else {
                "unknown:no-inode".to_string()
            };

            let key = BeaconKey {
                local_exe,
                remote_ip: conn.remote_ip,
                remote_port: conn.remote_port,
            };
            current
                .entry(key)
                .or_insert(KeyMeta {
                    local_ip: conn.local_ip,
                    local_port: conn.local_port,
                    inode: conn.inode,
                    inodes: Vec::new(),
                })
                .inodes
                .push(conn.inode);
        }

        // -------------------------------------------------------------------
        // Step 2: diff against last_seen to find NEW connections.
        // -------------------------------------------------------------------
        let current_keys: HashSet<BeaconKey> = current.keys().cloned().collect();
        let new_keys: Vec<BeaconKey> = {
            let last_seen = self
                .last_seen_keys
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            current_keys
                .iter()
                .filter(|k| !last_seen.contains(*k))
                .cloned()
                .collect()
        };

        // -------------------------------------------------------------------
        // Step 3-4: record samples for new keys, prune stale entries.
        // -------------------------------------------------------------------
        {
            let mut history = self
                .beacon_history
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for key in &new_keys {
                history.record_sample(key.clone());
            }
            history.prune_stale();
        }
        {
            let now = chrono::Utc::now();
            let mut tracks = self
                .beacon_tracks
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for key in &new_keys {
                // Local only if EVERY socket of the key resolves to a process
                // that is in a local session.
                let session = if self.config.c2_beacon_protect_user_sessions {
                    current.get(key).and_then(|m| {
                        let mut found: Option<String> = None;
                        for inode in &m.inodes {
                            let (pid, _) = inode_map.get(inode)?;
                            let s = sample_session(*pid, &key.local_exe)?;
                            found.get_or_insert(s);
                        }
                        found
                    })
                } else {
                    None
                };
                tracks
                    .entry(key.clone())
                    .or_insert_with(|| BeaconTrack::new(now))
                    .record(now, session, self.config.c2_beacon_max_interval_secs);
            }
        }
        {
            // Forget per-key state for keys that left the history window.
            let history = self
                .beacon_history
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let live: HashSet<&BeaconKey> = history.keys().collect();
            self.beacon_tracks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .retain(|k, _| live.contains(k));
            self.beacon_reported
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .retain(|k, _| live.contains(k));
        }

        // -------------------------------------------------------------------
        // Step 5: analyze every key in history and emit beacon events.
        // Iterate with a clone of the keys to release the lock before
        // building events (which may allocate and is slower).
        // -------------------------------------------------------------------
        type Candidate = (
            BeaconKey,
            beacon_history::BeaconStats,
            chrono::DateTime<chrono::Utc>,
        );
        let candidates: Vec<Candidate> = {
            let history = self
                .beacon_history
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            history
                .keys()
                .filter_map(|k| {
                    let last = *history.entries.get(k)?.back()?;
                    history.analyze(k).map(|s| (k.clone(), s, last))
                })
                .collect()
        };

        for (key, stats, last_sample) in candidates {
            if !stats.is_beacon(
                self.config.c2_beacon_cov_threshold,
                self.config.c2_beacon_min_samples,
                self.config.c2_beacon_min_interval_secs,
                self.config.c2_beacon_max_interval_secs,
            ) {
                continue;
            }

            let (since, session) = {
                let tracks = self
                    .beacon_tracks
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let t = tracks.get(&key);
                let session = t
                    .filter(|_| self.config.c2_beacon_protect_user_sessions)
                    .and_then(|t| t.protected_by(chrono::Utc::now(), self.config.c2_beacon_window))
                    .map(str::to_string);
                (t.map(|t| t.since), session)
            };
            let span_secs = since
                .map(|s| (last_sample - s).num_milliseconds() as f64 / 1000.0)
                .unwrap_or(0.0)
                .max(stats.window_secs);
            let evidence = beacon_severity(stats.sample_count, span_secs);
            let severity = if session.is_some() {
                evidence.min(ThreatSeverity::Medium)
            } else {
                evidence
            };
            {
                let mut reported = self
                    .beacon_reported
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if reported.get(&key).is_some_and(|s| *s >= severity) {
                    continue; // already reported at this level
                }
                reported.insert(key.clone(), severity);
            }
            let pattern = match evidence {
                ThreatSeverity::Critical => "long-running",
                ThreatSeverity::High => "sustained",
                _ => "short burst",
            };

            let description = format!(
                "C2 beacon (time-series, {} over {:.0} min): {} sample(s) to {}:{} from '{}' \
                 with CoV {:.3} (mean {:.1}s, stddev {:.1}s)",
                pattern,
                span_secs / 60.0,
                stats.sample_count,
                key.remote_ip,
                key.remote_port,
                key.local_exe,
                stats.cov,
                stats.mean_interval_secs,
                stats.stddev_interval_secs,
            );

            let mut event = ThreatEvent::new(ThreatType::C2Beacon, "network", &description)
                .with_source_ip(key.remote_ip)
                .with_target(format!("{}:{}", key.remote_ip, key.remote_port))
                // Bucket A bug-fix: record local endpoint explicitly. The old
                // detector stored remote_ip in both source_ip AND target,
                // leaving operators with no way to see which local process
                // was talking.
                .with_detail("local_exe", key.local_exe.clone())
                .with_detail("sample_count", stats.sample_count.to_string())
                .with_detail("cov", format!("{:.4}", stats.cov))
                .with_detail(
                    "mean_interval_secs",
                    format!("{:.2}", stats.mean_interval_secs),
                )
                .with_detail(
                    "stddev_interval_secs",
                    format!("{:.2}", stats.stddev_interval_secs),
                )
                .with_detail("window_secs", format!("{:.0}", stats.window_secs))
                .with_detail(
                    "cov_threshold",
                    format!("{:.2}", self.config.c2_beacon_cov_threshold),
                )
                .with_detail("evidence", pattern)
                .with_detail("series_secs", format!("{span_secs:.0}"))
                .with_severity(severity);
            if let Some(session) = &session {
                if evidence > severity {
                    event = event.with_detail("severity_pre_demotion", evidence.to_string());
                }
                // Routed by severity (Medium -> alert), never by a per-type
                // block override.
                event = event
                    .with_detail("protected_user_session", session.clone())
                    .with_detail("degraded_by_dev_parent", "true")
                    .with_detail("response_hint", "alert")
                    .with_detail(
                        "demotion_reason",
                        format!("process runs in your local '{session}' session"),
                    );
            }

            // If the key is currently active, add the current local endpoint
            // + process info from the inode_map.
            if let Some(meta) = current.get(&key) {
                event = event
                    .with_detail("local_ip", meta.local_ip.to_string())
                    .with_detail("local_port", meta.local_port.to_string());
                if meta.inode != 0 {
                    if let Some((pid, name)) = inode_map.get(&meta.inode) {
                        let (exe, cmdline) = get_process_details(*pid);
                        event = event
                            .with_detail("process_name", name.clone())
                            .with_detail("process_pid", pid.to_string());
                        if let Some(exe_path) = exe {
                            event = event.with_detail("process_exe", exe_path);
                        }
                        if !cmdline.is_empty() {
                            event = event
                                .with_detail("process_cmdline", truncate_cmdline(&cmdline, 500));
                        }
                    }
                }
            }

            warn!(
                remote_ip = %key.remote_ip,
                remote_port = key.remote_port,
                local_exe = %key.local_exe,
                cov = stats.cov,
                mean_interval_secs = stats.mean_interval_secs,
                sample_count = stats.sample_count,
                severity = %severity,
                session = session.as_deref().unwrap_or("-"),
                "C2 beacon detected (time-series CoV analysis)"
            );

            threats.push(event);
        }

        // -------------------------------------------------------------------
        // Step 6: update last_seen and persist history.
        // -------------------------------------------------------------------
        {
            let mut last_seen = self
                .last_seen_keys
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *last_seen = current_keys;
        }
        {
            let history = self
                .beacon_history
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            history.save(&history_file_path(&self.data_dir));
        }
        save_tracks(
            &tracks_file_path(&self.data_dir),
            &self
                .beacon_tracks
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );

        threats
    }

    /// D1: Detect connection rate exceeded per source IP.
    fn detect_connection_rate(
        &self,
        connections: &[TcpConnection],
        inode_map: &HashMap<u64, (u32, String)>,
    ) -> Vec<ThreatEvent> {
        let mut threats = Vec::new();
        if self.config.connection_rate_threshold == 0 {
            return threats;
        }

        // Count all connections per remote IP (not just ESTABLISHED), with a representative inode
        let mut ip_counts: HashMap<IpAddr, (u32, u64)> = HashMap::new();
        for conn in connections {
            if is_private(&conn.remote_ip) {
                continue;
            }
            let entry = ip_counts.entry(conn.remote_ip).or_insert((0, 0));
            entry.0 += 1;
            // Store the inode from the first connection as the representative
            if entry.1 == 0 && conn.inode != 0 {
                entry.1 = conn.inode;
            }
        }

        for (ip, (count, repr_inode)) in &ip_counts {
            if *count > self.config.connection_rate_threshold {
                let description = format!(
                    "Connection rate exceeded from {}: {} connections (threshold: {})",
                    ip, count, self.config.connection_rate_threshold
                );
                let mut event =
                    ThreatEvent::new(ThreatType::ConnectionRateExceeded, "network", &description)
                        .with_source_ip(*ip)
                        .with_detail("connection_count", count.to_string())
                        .with_detail(
                            "threshold",
                            self.config.connection_rate_threshold.to_string(),
                        );

                // Enrich with process details from the representative inode
                if *repr_inode != 0 {
                    if let Some((pid, name)) = inode_map.get(repr_inode) {
                        let (exe, cmdline) = get_process_details(*pid);
                        event = event
                            .with_detail("process_name", name.clone())
                            .with_detail("process_pid", pid.to_string());
                        if let Some(exe_path) = exe {
                            event = event.with_detail("process_exe", exe_path);
                        }
                        if !cmdline.is_empty() {
                            event = event
                                .with_detail("process_cmdline", truncate_cmdline(&cmdline, 500));
                        }
                    }
                }

                warn!(
                    ip = %ip,
                    count = count,
                    "Connection rate threshold exceeded"
                );
                threats.push(event);
            }
        }

        threats
    }

    /// Build a map from socket inode → (pid, process_name) by scanning /proc/<pid>/fd/.
    fn build_inode_to_process_map(&self) -> HashMap<u64, (u32, String)> {
        let mut map = HashMap::new();
        let pids = crate::util::proc_parse::list_pids();
        for pid in pids {
            let fd_dir = format!("/proc/{}/fd", pid);
            let entries = match std::fs::read_dir(&fd_dir) {
                Ok(e) => e,
                Err(_) => continue,
            };
            for entry in entries.flatten() {
                if let Ok(target) = std::fs::read_link(entry.path()) {
                    let target_str = target.to_string_lossy();
                    if let Some(inode_str) = target_str
                        .strip_prefix("socket:[")
                        .and_then(|s| s.strip_suffix(']'))
                    {
                        if let Ok(inode) = inode_str.parse::<u64>() {
                            map.entry(inode).or_insert_with(|| {
                                let name = std::fs::read_to_string(format!("/proc/{}/comm", pid))
                                    .unwrap_or_default()
                                    .trim()
                                    .to_string();
                                (pid, name)
                            });
                        }
                    }
                }
            }
        }
        map
    }

    /// D4: Detect new outbound destinations not seen in baseline.
    fn detect_new_outbound_destinations(
        &self,
        connections: &[TcpConnection],
        inode_map: &HashMap<u64, (u32, String)>,
        listen_ports: &HashSet<u16>,
    ) -> Vec<ThreatEvent> {
        self.detect_new_outbound_destinations_with(
            connections,
            inode_map,
            listen_ports,
            &crate::util::proc_parse::pid_exe_trust,
        )
    }

    /// `exe_trust(pid)` gives the process's exe path and whether it is a
    /// root-owned system binary; injectable for tests.
    fn detect_new_outbound_destinations_with(
        &self,
        connections: &[TcpConnection],
        inode_map: &HashMap<u64, (u32, String)>,
        listen_ports: &HashSet<u16>,
        exe_trust: &dyn Fn(u32) -> Option<(String, bool)>,
    ) -> Vec<ThreatEvent> {
        let mut threats = Vec::new();

        let data_dir = self.data_dir.clone();
        let baseline_path = data_dir.join("outbound_baseline.json");
        let severity = ThreatSeverity::from_str_loose(&self.config.new_outbound_alert_severity)
            .unwrap_or(ThreatSeverity::Info);

        // Collect current outbound destinations and map dest → inode for process lookup
        let mut current_destinations: std::collections::HashSet<(String, u16)> =
            std::collections::HashSet::new();
        let mut dest_to_inode: HashMap<(String, u16), u64> = HashMap::new();
        for conn in connections {
            if conn.state != tcp_state::ESTABLISHED {
                continue;
            }
            if is_private(&conn.remote_ip) {
                continue;
            }
            if conn.local_port < 1024 || listen_ports.contains(&conn.local_port) {
                continue; // Not outbound — server port accepting inbound connections
            }
            let key = (conn.remote_ip.to_string(), conn.remote_port);
            current_destinations.insert(key.clone());
            if conn.inode != 0 {
                dest_to_inode.entry(key).or_insert(conn.inode);
            }
        }

        // Load baseline
        let baseline: std::collections::HashSet<(String, u16)> = if baseline_path.exists() {
            match std::fs::read_to_string(&baseline_path) {
                Ok(json) => serde_json::from_str(&json).unwrap_or_default(),
                Err(_) => std::collections::HashSet::new(),
            }
        } else {
            std::collections::HashSet::new()
        };

        if !baseline.is_empty() {
            let new_dests: Vec<_> = current_destinations
                .iter()
                .filter(|d| !baseline.contains(*d))
                .collect();

            for (dest_ip, dest_port) in &new_dests {
                // Resolve process info from inode using the shared inode map
                let proc_info = dest_to_inode
                    .get(&(dest_ip.clone(), *dest_port))
                    .and_then(|inode| inode_map.get(inode));

                let process_name = proc_info.map(|(_, name)| name.clone());

                // v4 WP-D: browsers, IDEs, chat apps etc. reach new hosts all
                // day long; they produce no event at all. comm is chosen by
                // the process itself, so the ignore only applies when a
                // trusted, non-interpreter system exe backs up the name (see
                // `new_outbound_ignore_applies`); a renamed implant still gets
                // an (info) event. The destination is recorded in the
                // baseline below either way.
                if let Some((pid, name)) = proc_info {
                    let ignore = &self.config.new_outbound_ignore_processes;
                    if is_new_outbound_ignored(name, ignore)
                        && new_outbound_ignore_applies(name, ignore, exe_trust(*pid))
                    {
                        continue;
                    }
                }

                let description = match &process_name {
                    Some(name) => format!(
                        "New outbound connection to {}:{} by process '{}'",
                        dest_ip, dest_port, name
                    ),
                    None => format!("New outbound connection to {}:{}", dest_ip, dest_port),
                };

                let mut event =
                    ThreatEvent::new(ThreatType::NewOutboundDestination, "network", &description)
                        .with_severity(severity)
                        .with_target(format!("{}:{}", dest_ip, dest_port))
                        .with_detail("dest_port", dest_port.to_string());

                if let Some((pid, name)) = proc_info {
                    event = event
                        .with_detail("process", name.clone())
                        .with_detail("process_pid", pid.to_string());
                    let (exe, cmdline) = get_process_details(*pid);
                    if let Some(exe_path) = exe {
                        event = event.with_detail("process_exe", exe_path);
                    }
                    if !cmdline.is_empty() {
                        event =
                            event.with_detail("process_cmdline", truncate_cmdline(&cmdline, 500));
                    }
                }

                if let Ok(ip) = dest_ip.parse() {
                    threats.push(event.with_source_ip(ip));
                } else {
                    threats.push(event);
                }
            }
        }

        // Save current snapshot as baseline (replaces previous, capped at 5000 entries)
        let mut baseline_vec: Vec<_> = current_destinations.into_iter().collect();
        if baseline_vec.len() > 5000 {
            baseline_vec.truncate(5000);
        }
        let capped: std::collections::HashSet<(String, u16)> = baseline_vec.into_iter().collect();
        if let Ok(json) = serde_json::to_string_pretty(&capped) {
            if let Err(e) = std::fs::create_dir_all(&data_dir) {
                warn!(error = %e, "Failed to create outbound baseline directory");
            }
            if let Err(e) = std::fs::write(&baseline_path, json) {
                warn!(path = %baseline_path.display(), error = %e, "Failed to write outbound baseline");
            }
        }

        threats
    }

    /// Collect the set of local ports that have a LISTEN socket.
    /// Connections *from* these ports are inbound (server accepted them),
    /// not outbound — so they must be excluded from outbound detectors.
    fn listening_ports(connections: &[TcpConnection]) -> HashSet<u16> {
        connections
            .iter()
            .filter(|c| c.state == tcp_state::LISTEN)
            .map(|c| c.local_port)
            .collect()
    }
}

#[async_trait]
impl ScanModule for NetworkModule {
    fn name(&self) -> &str {
        "network"
    }

    async fn scan(&self) -> Result<Vec<ThreatEvent>> {
        debug!(
            "Running network scan (syn_flood_threshold={}, port_scan_threshold={})",
            self.config.syn_flood_threshold, self.config.port_scan_threshold
        );

        let connections = self.read_tcp_connections();
        debug!(
            total_connections = connections.len(),
            "Parsed TCP connections from /proc/net/tcp"
        );

        let mut threats = Vec::new();

        // Build the inode→(pid, name) map once for all detectors that need process resolution
        let inode_map = self.build_inode_to_process_map();

        // Ports with LISTEN sockets — connections on these are inbound, not outbound
        let listen_ports = Self::listening_ports(&connections);

        // Run all detectors
        threats.extend(self.detect_syn_flood(&connections));
        threats.extend(self.detect_port_scan(&connections, &listen_ports));
        threats.extend(self.detect_suspicious_outbound(&connections, &inode_map, &listen_ports));
        threats.extend(self.detect_c2_beacon(&connections, &inode_map));
        threats.extend(self.detect_connection_rate(&connections, &inode_map));
        threats.extend(self.detect_new_outbound_destinations(
            &connections,
            &inode_map,
            &listen_ports,
        ));

        super::log_scan_complete("network", threats.len());
        Ok(threats)
    }

    fn supports_watch(&self) -> bool {
        false
    }
}

// ---------------------------------------------------------------------------
// v2.6.1 tests — pin the loopback / link-local exclusion behavior so a
// future detector refactor can't silently re-introduce the gradle / adb
// auto-block regression.
// ---------------------------------------------------------------------------
#[cfg(test)]
mod excluded_destinations_tests {
    use super::*;
    use std::collections::HashMap;
    use std::net::Ipv4Addr;

    fn module_with_defaults() -> NetworkModule {
        let mut cfg = NetworkConfig::default();
        // Make the time-series detector fire trivially: 1 sample is enough
        // to "be a beacon" for the purposes of this test if it gets recorded.
        cfg.c2_beacon_min_samples = 1;
        cfg.c2_beacon_cov_threshold = 1.0;
        cfg.c2_beacon_min_interval_secs = 0.0;
        cfg.c2_beacon_max_interval_secs = 1e9;
        NetworkModule::new_with_data_dir(cfg, std::env::temp_dir().join("aegis-net-test"))
    }

    fn loopback_conn(remote_port: u16) -> TcpConnection {
        TcpConnection {
            local_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            local_port: 54321,
            remote_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            remote_port,
            state: tcp_state::ESTABLISHED,
            inode: 0,
        }
    }

    #[test]
    fn loopback_destination_does_not_increment_c2_beacon_counter() {
        // Simulates the gradle / adb scenario: dozens of fast loopback
        // connections to a developer-tool fork-server. Pre-v2.6.1, the
        // is_private filter already covered this — but this test pins it
        // explicitly AND verifies the new excluded_destinations path runs
        // even if is_private were ever weakened.
        let module = module_with_defaults();
        let inode_map: HashMap<u64, (u32, String)> = HashMap::new();
        // 50 distinct ephemeral ports → would be 50 beacon samples without
        // the exclusion.
        let connections: Vec<TcpConnection> = (40000u16..40050).map(loopback_conn).collect();

        let threats = module.detect_c2_beacon(&connections, &inode_map);
        assert!(
            threats.is_empty(),
            "C2 beacon detector must not flag loopback destinations; got {} threats",
            threats.len()
        );

        // And the excluded helper itself agrees, so the response engine
        // (which mirrors this list via new_with_extra_safety_pin) will
        // also refuse to install a firewall rule.
        assert!(module.is_excluded(&IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(module.is_excluded(&"::1".parse().unwrap()));
        assert!(module.is_excluded(&"169.254.1.1".parse().unwrap()));
        assert!(module.is_excluded(&"fe80::1".parse().unwrap()));
        // Public IPs must NOT be excluded — protection against external
        // attackers is unchanged.
        assert!(!module.is_excluded(&IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!module.is_excluded(&IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    }

    #[test]
    fn loopback_destination_does_not_trigger_suspicious_outbound() {
        let module = module_with_defaults();
        let inode_map: HashMap<u64, (u32, String)> = HashMap::new();
        let listen_ports: HashSet<u16> = HashSet::new();
        // adb fork-server on 127.0.0.1:5037, gradle daemon on a random
        // ephemeral port — both must produce zero alerts.
        let connections = vec![loopback_conn(5037), loopback_conn(63919)];
        let threats = module.detect_suspicious_outbound(&connections, &inode_map, &listen_ports);
        assert!(threats.is_empty());
    }

    // -----------------------------------------------------------------------
    // Port-scan direction tests — pin the inbound-only behavior so a public
    // server we *connect to* (e.g. alpaca.markets streaming many parallel TLS
    // connections, each on a fresh ephemeral source port) can never be
    // mistaken for a remote scanning our ports.
    // -----------------------------------------------------------------------

    /// An OUTBOUND connection: our ephemeral source port → a remote service.
    fn outbound_conn(remote_ip: Ipv4Addr, remote_port: u16, local_port: u16) -> TcpConnection {
        TcpConnection {
            local_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            local_port,
            remote_ip: IpAddr::V4(remote_ip),
            remote_port,
            state: tcp_state::ESTABLISHED,
            inode: 0,
        }
    }

    /// An INBOUND connection: a remote ephemeral port → one of our service ports.
    fn inbound_conn(remote_ip: Ipv4Addr, remote_port: u16, local_port: u16) -> TcpConnection {
        TcpConnection {
            local_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            local_port,
            remote_ip: IpAddr::V4(remote_ip),
            remote_port,
            state: tcp_state::ESTABLISHED,
            inode: 0,
        }
    }

    #[test]
    fn outbound_connections_to_one_server_are_not_a_port_scan() {
        // Reproduces the alpaca.markets false positive: 19 parallel outbound
        // TLS connections to 35.221.23.121:443, each from a different ephemeral
        // source port. Pre-fix this counted 19 "unique ports probed" and
        // auto-blocked the site.
        let module = module_with_defaults();
        let alpaca = Ipv4Addr::new(35, 221, 23, 121);
        let ephemeral_ports = [
            35872u16, 35890, 35900, 35910, 35924, 35936, 35950, 35962, 43330, 45338, 47216, 47224,
            47234, 51082, 51096, 51102, 51110, 51122, 55752,
        ];
        let connections: Vec<TcpConnection> = ephemeral_ports
            .iter()
            .map(|&lp| outbound_conn(alpaca, 443, lp))
            .collect();
        // No service ports listening on the ephemeral range.
        let listen_ports: HashSet<u16> = HashSet::new();

        let threats = module.detect_port_scan(&connections, &listen_ports);
        assert!(
            threats.is_empty(),
            "outbound connections to a single public server must not be flagged as a \
             port scan; got {} threats",
            threats.len()
        );
    }

    #[test]
    fn inbound_probes_across_service_ports_still_flag_a_port_scan() {
        // A genuine scan: one remote IP hits many distinct service ports we
        // listen on. This must STILL fire after the direction fix.
        let module = module_with_defaults();
        let attacker = Ipv4Addr::new(203, 0, 113, 7);
        // Remote probes 20 of our listening ports from a fixed source port.
        let service_ports: Vec<u16> = (8000u16..8020).collect();
        let listen_ports: HashSet<u16> = service_ports.iter().copied().collect();
        let connections: Vec<TcpConnection> = service_ports
            .iter()
            .map(|&sp| inbound_conn(attacker, 44444, sp))
            .collect();

        let threats = module.detect_port_scan(&connections, &listen_ports);
        assert_eq!(
            threats.len(),
            1,
            "an inbound scan across our service ports must still be detected"
        );
    }

    // -----------------------------------------------------------------------
    // v4 WP-D: new-outbound noise controls
    // -----------------------------------------------------------------------

    #[test]
    fn new_outbound_ignore_list_matching() {
        let list = crate::config::schema::default_new_outbound_ignore_processes();
        for comm in [
            "chrome",
            "chrome-headless",
            "firefox",
            "claude",
            "code",
            "Viber",
            "dockerd",
            "snapd",
            "spotify",
            "guardian-2.10.8",
            "pm-bot",
            "pm-bot-single",
            "pm-dash",
        ] {
            assert!(
                is_new_outbound_ignored(comm, &list),
                "{comm} should be ignored"
            );
        }
        for comm in ["python3", "bash", "curl", "kworkerd", "guardian", ""] {
            assert!(
                !is_new_outbound_ignored(comm, &list),
                "{comm} must not be ignored"
            );
        }
        // A lone "*" is not a match-everything wildcard.
        assert!(!is_new_outbound_ignored("anything", &["*".to_string()]));
    }

    #[test]
    fn new_outbound_ignore_requires_bound_trusted_exe() {
        let list = crate::config::schema::default_new_outbound_ignore_processes();
        let sys = |p: &str| Some((p.to_string(), true));
        // Genuine apps.
        assert!(new_outbound_ignore_applies(
            "chrome",
            &list,
            sys("/opt/google/chrome/chrome")
        ));
        assert!(new_outbound_ignore_applies(
            "chrome-headless",
            &list,
            sys("/opt/chrome-headless-shell/chrome-headless-shell")
        ));
        assert!(new_outbound_ignore_applies(
            "code",
            &list,
            sys("/usr/share/code/code")
        ));
        assert!(new_outbound_ignore_applies(
            "dockerd",
            &list,
            sys("/usr/bin/dockerd")
        ));
        // comm not bound to exe basename.
        assert!(!new_outbound_ignore_applies(
            "chrome",
            &list,
            sys("/usr/bin/curl")
        ));
        // Interpreters / loaders, even when trusted and named like the app.
        for exe in [
            "/usr/bin/python3.12",
            "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
            "/usr/bin/perl",
            "/usr/bin/node",
            "/usr/bin/bash",
            "/usr/bin/busybox",
            "/usr/lib/jvm/java-21/bin/java",
        ] {
            assert!(
                !new_outbound_ignore_applies("chrome", &list, sys(exe)),
                "{exe}"
            );
        }
        // Untrusted or unknown exe.
        assert!(!new_outbound_ignore_applies(
            "chrome",
            &list,
            Some(("/home/u/chrome".into(), false))
        ));
        assert!(!new_outbound_ignore_applies("chrome", &list, None));
        // Not on the list at all.
        assert!(!new_outbound_ignore_applies(
            "curl",
            &list,
            sys("/usr/bin/curl")
        ));
    }

    fn new_outbound_module(dir: &std::path::Path) -> NetworkModule {
        NetworkModule::new_with_data_dir(NetworkConfig::default(), dir.to_path_buf())
    }

    #[test]
    fn new_outbound_ignored_process_emits_nothing_and_others_are_info() {
        let dir = std::env::temp_dir().join(format!(
            "aegis-wpd-newout-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Non-empty baseline so the detector compares against it.
        std::fs::write(
            dir.join("outbound_baseline.json"),
            r#"[["198.51.100.1", 443]]"#,
        )
        .unwrap();
        let module = new_outbound_module(&dir);

        let chrome_dst = Ipv4Addr::new(203, 0, 113, 10);
        let unknown_dst = Ipv4Addr::new(203, 0, 113, 11);
        let mut c1 = outbound_conn(chrome_dst, 443, 50001);
        c1.inode = 111;
        let mut c2 = outbound_conn(unknown_dst, 443, 50002);
        c2.inode = 222;
        let mut inode_map: HashMap<u64, (u32, String)> = HashMap::new();
        inode_map.insert(111, (u32::MAX - 5, "chrome".to_string()));
        inode_map.insert(222, (u32::MAX - 6, "kworkerd".to_string()));

        let conns = [c1, c2];
        let reset_baseline = || {
            std::fs::write(
                dir.join("outbound_baseline.json"),
                r#"[["198.51.100.1", 443]]"#,
            )
            .unwrap()
        };

        // chrome runs a root-owned system binary: ignored.
        let threats = module.detect_new_outbound_destinations_with(
            &conns,
            &inode_map,
            &HashSet::new(),
            &|_| Some(("/opt/google/chrome/chrome".to_string(), true)),
        );
        assert_eq!(threats.len(), 1, "system chrome must produce no event");
        assert_eq!(threats[0].details.get("process").unwrap(), "kworkerd");
        assert_eq!(threats[0].severity, ThreatSeverity::Info);

        // Same comm, but the exe is not a trusted system binary (an implant
        // renamed to "chrome"): the event is kept, at info severity.
        reset_baseline();
        let threats = module.detect_new_outbound_destinations_with(
            &conns,
            &inode_map,
            &HashSet::new(),
            &|_| Some(("/tmp/.x/chrome".to_string(), false)),
        );
        assert_eq!(threats.len(), 2, "spoofed chrome must not be ignored");
        assert!(threats.iter().all(|t| t.severity == ThreatSeverity::Info));

        // comm "chrome" but the exe is the (trusted) system python: a script
        // that renamed itself. Not suppressed.
        reset_baseline();
        let threats = module.detect_new_outbound_destinations_with(
            &conns,
            &inode_map,
            &HashSet::new(),
            &|_| Some(("/usr/bin/python3.12".to_string(), true)),
        );
        assert_eq!(
            threats.len(),
            2,
            "python renamed to chrome must not be ignored"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// ---------------------------------------------------------------------------
// 4.3.6: beacon severity tiers, local-session cap, report once per level.
// ---------------------------------------------------------------------------
#[cfg(test)]
mod beacon_tier_tests {
    use super::*;
    use chrono::{Duration as CDur, Utc};
    use std::collections::VecDeque;
    use std::net::Ipv4Addr;

    fn dir(tag: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("aegis-beacon-tier-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn module(tag: &str) -> NetworkModule {
        NetworkModule::new_with_data_dir(NetworkConfig::default(), dir(tag))
    }

    fn key(exe: &str) -> BeaconKey {
        BeaconKey {
            local_exe: exe.into(),
            remote_ip: IpAddr::V4(Ipv4Addr::new(66, 33, 60, 35)),
            remote_port: 443,
        }
    }

    /// `n` samples `every` seconds apart, the last one now; the track says
    /// the series started with the first of them (unless `since` is given).
    fn put(m: &NetworkModule, k: &BeaconKey, n: i64, every: i64, session: Option<&str>) {
        let now = Utc::now();
        let samples: VecDeque<_> = (0..n)
            .rev()
            .map(|i| now - CDur::seconds(i * every))
            .collect();
        let first = samples[0];
        m.beacon_history
            .lock()
            .unwrap()
            .entries
            .insert(k.clone(), samples);
        let mut tracks = m.beacon_tracks.lock().unwrap();
        let t = tracks
            .entry(k.clone())
            .or_insert_with(|| BeaconTrack::new(first));
        t.last_sample = now - CDur::seconds(every);
        t.record(now, session.map(str::to_string), 900.0);
    }

    fn scan(m: &NetworkModule) -> Vec<ThreatEvent> {
        m.detect_c2_beacon(&[], &HashMap::new())
    }

    #[test]
    fn severity_follows_the_evidence() {
        use ThreatSeverity::*;
        assert_eq!(beacon_severity(4, 105.0), Medium);
        assert_eq!(beacon_severity(20, 599.0), Medium);
        assert_eq!(beacon_severity(7, 3000.0), Medium);
        assert_eq!(beacon_severity(8, 600.0), High);
        assert_eq!(beacon_severity(11, 3000.0), High);
        assert_eq!(beacon_severity(12, 1799.0), High);
        assert_eq!(beacon_severity(12, 1800.0), Critical);
    }

    #[test]
    fn burst_is_medium_reported_once_then_escalates() {
        let m = module("esc");
        let k = key("/opt/agent/beacon");
        put(&m, &k, 4, 35, None);
        let e = scan(&m);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].severity, ThreatSeverity::Medium);
        assert_eq!(e[0].details["evidence"], "short burst");
        assert!(!e[0].details.contains_key("protected_user_session"));
        assert!(scan(&m).is_empty(), "same level: not re-sent every tick");

        put(&m, &k, 10, 100, None);
        let e = scan(&m);
        assert_eq!((e.len(), e[0].severity), (1, ThreatSeverity::High));
        assert!(scan(&m).is_empty());

        put(&m, &k, 30, 90, None);
        let e = scan(&m);
        assert_eq!((e.len(), e[0].severity), (1, ThreatSeverity::Critical));
        assert_eq!(e[0].details["evidence"], "long-running");
    }

    #[test]
    fn fast_beacon_reaches_critical_despite_the_sample_cap() {
        // 30 s beacon: 40 stored samples span only ~20 min, but the series
        // has been running for 45 min.
        let m = module("fast");
        let k = key("/opt/agent/beacon");
        let now = Utc::now();
        let mut t = BeaconTrack::new(now - CDur::minutes(45));
        t.last_sample = now - CDur::seconds(30);
        m.beacon_tracks.lock().unwrap().insert(k.clone(), t);
        put(&m, &k, 40, 30, None);
        let e = scan(&m);
        assert_eq!(e[0].severity, ThreatSeverity::Critical);
        assert!(e[0].details["series_secs"].parse::<f64>().unwrap() >= 2700.0);
    }

    #[test]
    fn slow_beacons_are_now_visible() {
        let m = module("slow");
        assert_eq!(m.config.c2_beacon_window, 3600);
        let k = key("/home/u/.config/updater/svc");
        put(&m, &k, 12, 300, None);
        assert_eq!(scan(&m)[0].severity, ThreatSeverity::Critical);
    }

    #[test]
    fn local_session_caps_at_medium_and_routes_to_alert() {
        let m = module("cap");
        let k = key("/home/u/.local/share/claude/versions/2.1.356");
        put(&m, &k, 30, 90, Some("gnome-terminal-"));
        let e = scan(&m);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].severity, ThreatSeverity::Medium);
        assert_eq!(e[0].details["severity_pre_demotion"], "critical");
        assert_eq!(e[0].details["protected_user_session"], "gnome-terminal-");
        assert_eq!(e[0].details["degraded_by_dev_parent"], "true");
        assert_eq!(e[0].details["response_hint"], "alert");
        put(&m, &k, 40, 80, Some("gnome-terminal-"));
        assert!(scan(&m).is_empty(), "capped: no re-report");

        // One sample from outside a session lifts the cap ...
        put(&m, &k, 40, 80, None);
        let e = scan(&m);
        assert_eq!(e[0].severity, ThreatSeverity::Critical);
        assert!(!e[0].details.contains_key("protected_user_session"));
    }

    #[test]
    fn cap_returns_only_after_the_window() {
        let now = Utc::now();
        let mut t = BeaconTrack::new(now - CDur::hours(3));
        t.record(now - CDur::hours(2), None, 900.0);
        t.record(now, Some("kitty".into()), 900.0);
        // Non-session sample 2 h ago, window 1 h: it has left the window.
        assert_eq!(t.protected_by(now, 3600), Some("kitty"));
        // Window 3 h: still inside, no cap.
        assert_eq!(t.protected_by(now, 3 * 3600), None);
        t.record(now, None, 900.0);
        assert_eq!(t.protected_by(now, 3600), None);
        assert_eq!(BeaconTrack::new(now).protected_by(now, 3600), None);
    }

    #[test]
    fn restart_does_not_restore_the_cap() {
        // History on disk from before a restart: origin unknown.
        let d = dir("restart");
        let k = key("/home/u/bin/agent");
        let mut h = BeaconHistory::new(100, 40, 3600);
        let now = Utc::now();
        h.entries.insert(
            k.clone(),
            (0..30).rev().map(|i| now - CDur::seconds(i * 90)).collect(),
        );
        std::fs::create_dir_all(&d).unwrap();
        h.save(&beacon_history::history_file_path(&d));

        let m = NetworkModule::new_with_data_dir(NetworkConfig::default(), d);
        // A new sample from a session does not vouch for the old ones.
        m.beacon_tracks
            .lock()
            .unwrap()
            .get_mut(&k)
            .expect("seeded from disk")
            .record(Utc::now(), Some("gnome-terminal-".into()), 900.0);
        let e = scan(&m);
        assert_eq!(e[0].severity, ThreatSeverity::Critical);
    }

    #[test]
    fn a_pause_starts_a_new_series() {
        // Irregular hourly use for hours, then a 23 min burst: the series is
        // the burst, not the whole day.
        let now = Utc::now();
        let mut t = BeaconTrack::new(now - CDur::hours(5));
        for h in (1..5).rev() {
            t.record(now - CDur::hours(h), None, 900.0);
        }
        assert_eq!(t.since, now - CDur::hours(1));
        t.record(now - CDur::minutes(23), None, 900.0);
        assert_eq!(t.since, now - CDur::minutes(23));
        // Polling every 35 s from then on: one series.
        for i in (0..=39).rev() {
            t.record(now - CDur::seconds(i * 35), None, 900.0);
        }
        assert_eq!(
            t.since,
            now - CDur::minutes(23),
            "23 min gap: series continues"
        );

        // Same rule when seeding from an old history file.
        let d: VecDeque<_> = vec![
            now - CDur::hours(2),
            now - CDur::minutes(30),
            now - CDur::minutes(20),
            now - CDur::minutes(10),
            now,
        ]
        .into();
        let t = BeaconTrack::from_samples(&d, 900.0).unwrap();
        assert_eq!(t.since, now - CDur::minutes(30));
        assert_eq!(t.last_nonlocal, Some(now));
    }

    #[test]
    fn saved_tracks_keep_the_cap_across_a_restart() {
        let d = dir("persist");
        let k = key("/home/u/.local/share/claude/versions/2.1.356");
        {
            let m = NetworkModule::new_with_data_dir(NetworkConfig::default(), d.clone());
            put(&m, &k, 30, 90, Some("gnome-terminal-"));
            assert_eq!(scan(&m)[0].severity, ThreatSeverity::Medium); // saves both files
        }
        let m = NetworkModule::new_with_data_dir(NetworkConfig::default(), d);
        let t = m
            .beacon_tracks
            .lock()
            .unwrap()
            .get(&k)
            .cloned()
            .expect("loaded");
        assert_eq!(t.session.as_deref(), Some("gnome-terminal-"));
        let e = scan(&m);
        assert_eq!(
            e[0].severity,
            ThreatSeverity::Medium,
            "still capped after restart"
        );
        assert_eq!(e[0].details["protected_user_session"], "gnome-terminal-");
    }

    #[test]
    fn a_stale_saved_track_is_not_trusted() {
        // Tracks saved, then a newer sample saved to the history only (crash
        // between the two writes): the old track must not vouch for it.
        let d = dir("stale");
        let k = key("/home/u/bin/agent");
        {
            let m = NetworkModule::new_with_data_dir(NetworkConfig::default(), d.clone());
            put(&m, &k, 30, 90, Some("gnome-terminal-"));
            scan(&m);
        }
        let hp = beacon_history::history_file_path(&d);
        let mut h = BeaconHistory::load_or_default(&hp, 100, 40, 3600);
        h.entries
            .get_mut(&k)
            .unwrap()
            .push_back(Utc::now() + CDur::seconds(60));
        h.save(&hp);
        let m = NetworkModule::new_with_data_dir(NetworkConfig::default(), d);
        let t = m.beacon_tracks.lock().unwrap().get(&k).cloned().unwrap();
        assert!(t.session.is_none() && t.last_nonlocal.is_some(), "{t:?}");
    }

    #[test]
    fn argument_analysis_never_panics() {
        // Every 1-3 char string over separators, slashes, dashes and
        // multi-byte characters, as argument and as working directory, for
        // an interpreter, a shell and a plain program.
        let alphabet = [
            '-', '/', '.', '@', '=', 'e', 's', ' ', 'é', 'Σ', '\u{FFFD}', '日',
        ];
        let mut strings = vec![String::new()];
        for _ in 0..3 {
            let prev = strings.clone();
            for p in &prev {
                for c in alphabet {
                    strings.push(format!("{p}{c}"));
                }
            }
        }
        strings.sort();
        strings.dedup();
        let none = |_: &Path| None;
        for exe in ["python3", "bash", "tool"] {
            for a in &strings {
                let cmd = vec![
                    exe.to_string(),
                    a.clone(),
                    format!("-{a}"),
                    format!("--{a}"),
                ];
                let _ = payload_untrusted(exe, &cmd, Some("/home/u"), none);
                let _ = payload_untrusted(exe, &cmd, Some(a), none);
                let _ = is_inline_code_option(a);
                let _ = resolve_like_process(Path::new(a), none);
            }
        }
    }

    #[test]
    fn cap_can_be_turned_off() {
        let mut cfg = NetworkConfig::default();
        cfg.c2_beacon_protect_user_sessions = false;
        let m = NetworkModule::new_with_data_dir(cfg, dir("off"));
        let k = key("/home/u/bin/tool");
        put(&m, &k, 30, 90, Some("gnome-terminal-"));
        assert_eq!(scan(&m)[0].severity, ThreatSeverity::Critical);
    }

    #[test]
    fn never_protected_exes_and_drop_dir_scripts() {
        for exe in [
            "/tmp/x/beacon",
            "/var/tmp/.a",
            "/dev/shm/b",
            "/run/shm/c",
            "/home/u/.cache/svc (deleted)",
            "/home/u/../../tmp/x",
            "unknown:inode-42",
        ] {
            assert!(exe_never_protected(exe), "{exe}");
        }
        for exe in [
            "/home/u/.local/share/claude/versions/2.1.356",
            "/opt/google/chrome/chrome",
            "/usr/bin/gh",
            "/home/u/tmp/build/tool",
        ] {
            assert!(!exe_never_protected(exe), "{exe}");
        }
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let none = |_: &Path| None;
        let bad = |a: &[&str], cwd: Option<&str>| payload_untrusted(a[0], &v(a), cwd, none);
        assert!(bad(&["python3", "/tmp/x.py"], None));
        assert!(bad(&["node", "--require=/dev/shm/a.js", "app.js"], None));
        assert!(bad(&["python3", "x.py"], Some("/var/tmp/w")));
        assert!(bad(&["sh"], Some("/tmp")));
        assert!(bad(&["tool", "cd //tmp && ./x"], Some("/home/u")));
        assert!(bad(&["tool", "/./tmp/./x"], None));
        assert!(bad(&["python3", "../../tmp/x.py"], Some("/home/u")));
        assert!(bad(&["python3", "./x/../../../var/tmp/y"], Some("/home/u")));
        assert!(bad(&["gcc", "-I/dev/shm/m", "a.c"], Some("/home/u")));
        assert!(bad(&["tool", "--x='/tmp/y'"], None));
        // Inline code in an interpreter: nothing to check.
        assert!(bad(&["python3", "-c", "import socket"], Some("/home/u")));
        assert!(bad(&["node", "-e", "fetch('x')"], Some("/home/u")));
        assert!(bad(&["bash", "-lc", "curl x"], Some("/home/u")));
        assert!(bad(&["perl", "-E", "1"], Some("/home/u")));
        assert!(bad(&["node", "--eval=fetch('x')"], Some("/home/u")));
        assert!(bad(&["pwsh", "-Command", "iwr x"], Some("/home/u")));
        assert!(bad(&["python3"], Some("/home/u")), "REPL / stdin script");
        assert!(bad(&["python3", "-"], Some("/home/u")));
        assert!(bad(&["python3", "-u", "-"], Some("/home/u")));
        assert!(bad(&["node", "x.js", "--eval", "1"], Some("/home/u")));
        // procfs and fd paths cannot be judged from outside.
        assert!(bad(&["python3", "/proc/self/fd/3"], Some("/home/u")));
        assert!(bad(&["python3", "/dev/fd/3"], Some("/home/u")));
        assert!(bad(&["tool", "x=//tmp/y"], None));
        assert!(bad(&["tool", "a;/tmp/y"], None));
        // Too many tokens to examine: fail closed.
        let mut many = vec!["tool".to_string()];
        many.extend((0..600).map(|i| format!("a{i}")));
        assert!(payload_untrusted("tool", &many, Some("/home/u"), none));
        assert!(bad(&["node", "--eval", "1"], Some("/home/u")));
        // Symlinks, resolved as the process sees them (the target need not
        // exist for the daemon).
        let links = |p: &Path| match p.to_str()? {
            "/home/u/run.py" => Some(PathBuf::from("/tmp/real.py")),
            "/home/u/l" => Some(PathBuf::from("../../var/tmp")),
            "/home/u/proj" => Some(PathBuf::from("/srv/proj")),
            _ => None,
        };
        assert!(payload_untrusted(
            "python3",
            &v(&["python3", "run.py"]),
            Some("/home/u"),
            links
        ));
        assert!(payload_untrusted(
            "python3",
            &v(&["python3", "l/x.py"]),
            Some("/home/u"),
            links
        ));
        assert!(payload_untrusted("x", &v(&["x"]), Some("/home/u/l"), links));
        assert!(!payload_untrusted(
            "python3",
            &v(&["python3", "proj/x.py"]),
            Some("/home/u"),
            links
        ));
        // Legitimate.
        assert!(
            !bad(&["/tmp/bin/x"], Some("/home/u")),
            "argv0 is the exe check's job"
        );
        assert!(!bad(
            &["claude", "-p", "--model", "claude-sonnet-5-5"],
            Some("/home/u/proj")
        ));
        assert!(!bad(&["node", "/home/u/tmp/x.js"], None));
        assert!(!bad(&["python3", "tmp/x.py"], Some("/home/u")));
        assert!(!bad(&["tool", "--out=/home/u/tmpdir/x"], None));
        assert!(!bad(&["python3", "-u", "server.py"], Some("/home/u/mcp")));
        assert!(!bad(
            &["python3", "-m", "mcp_server", "--port", "0"],
            Some("/home/u/mcp")
        ));
        assert!(!bad(
            &["node", "/home/u/proj/dist/server.js"],
            Some("/home/u")
        ));
        assert!(!bad(&["tool", "https://example.com/a/b"], Some("/home/u")));
        assert!(!bad(
            &[
                "node",
                "/home/u/.npm/_npx/a/node_modules/.bin/mcp",
                "--port",
                "0"
            ],
            Some("/home/u")
        ));
        assert!(!payload_untrusted(
            "/home/u/.nvm/versions/node/v26/bin/node",
            &v(&["npm", "exec", "@playwright/mcp@latest"]),
            Some("/home/u"),
            none
        ));
        // A process that rewrote its title into argv[0] (npm does) hides its
        // real arguments: an interpreter without a visible operand.
        assert!(payload_untrusted(
            "/home/u/.nvm/versions/node/v26/bin/node",
            &v(&["npm exec @playwright/mcp@latest"]),
            Some("/home/u"),
            none
        ));
        // The servers it starts have honest command lines.
        assert!(!payload_untrusted(
            "/home/u/.nvm/versions/node/v26/bin/node",
            &v(&[
                "node",
                "/home/u/.npm/_npx/9833c18b/node_modules/.bin/playwright-mcp"
            ]),
            Some("/mnt/data/proj"),
            none
        ));
        // Regressions from the 4.3.6 review.
        assert!(bad(&["tool", "@/tmp/args"], Some("/home/u")));
        assert!(bad(&["bash", "-s", "arg"], Some("/home/u")));
        assert!(bad(&["deno", "eval", "fetch('x')"], Some("/home/u")));
        assert!(bad(
            &["node", "--import=data:text/javascript,1", "app.js"],
            Some("/home/u")
        ));
        assert!(bad(
            &["node", "--import=DATA:text/x,1", "a.js"],
            Some("/home/u")
        ));
        assert!(bad(
            &["node", "--import=da\tta:text/x,1", "a.js"],
            Some("/home/u")
        ));
        assert!(!bad(
            &["bash", "--posix", "/home/u/run.sh"],
            Some("/home/u")
        ));
        assert!(
            !bad(&["python3", "-s", "/home/u/x.py"], Some("/home/u")),
            "-s is only stdin for shells"
        );
        // /dev/stdin -> /proc/self/fd/0 must not be followed as the daemon.
        let stdin_links = |p: &Path| match p.to_str()? {
            "/dev/stdin" => Some(PathBuf::from("/proc/self/fd/0")),
            "/proc/self" => Some(PathBuf::from("4242")),
            "/proc/4242/fd/0" => Some(PathBuf::from("/dev/null")),
            "/home/u/s" => Some(PathBuf::from("/dev/stdin")),
            _ => None,
        };
        assert!(payload_untrusted(
            "python3",
            &v(&["python3", "/dev/stdin"]),
            Some("/home/u"),
            stdin_links
        ));
        assert!(payload_untrusted(
            "python3",
            &v(&["python3", "s"]),
            Some("/home/u"),
            stdin_links
        ));
        // Non-ASCII arguments (a Greek file name crashed the scan in 4.3.6).
        assert!(!bad(
            &["python3", "/home/u/Ελληνικά.py", "Αθήνα"],
            Some("/home/u/έργο")
        ));
        assert!(!bad(
            &["node", "/home/u/x.js", "é", "日本"],
            Some("/home/u")
        ));
        // Resolution itself.
        assert_eq!(
            resolve_like_process(Path::new("/a/../../b/./c"), none),
            PathBuf::from("/b/c")
        );
        let loop_ = |p: &Path| (p == Path::new("/x")).then(|| PathBuf::from("/x"));
        let _ = resolve_like_process(Path::new("/x/y"), loop_); // terminates
    }

    #[test]
    fn state_is_dropped_with_the_history() {
        let m = module("prune");
        let k = key("/opt/agent/beacon");
        put(&m, &k, 4, 35, None);
        assert_eq!(scan(&m).len(), 1);
        let old = Utc::now() - CDur::hours(3);
        m.beacon_history
            .lock()
            .unwrap()
            .entries
            .insert(k.clone(), VecDeque::from(vec![old]));
        assert!(scan(&m).is_empty());
        assert!(m.beacon_tracks.lock().unwrap().is_empty());
        assert!(m.beacon_reported.lock().unwrap().is_empty());
        put(&m, &k, 4, 35, None);
        assert_eq!(scan(&m).len(), 1, "a new series is reported again");
    }
}
