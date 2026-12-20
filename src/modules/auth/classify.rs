//! Pure sshd message classification and syslog line parsing (v4 WP-B).
//!
//! [`classify_sshd_line`] takes the bare sshd MESSAGE (what journald stores
//! in `MESSAGE`, or the part after `sshd[pid]: ` in a syslog file) and maps
//! it to an [`SshEvent`]. It performs no I/O and keeps no state.

use std::net::IpAddr;
use std::sync::OnceLock;

use chrono::{DateTime, Datelike, Local, NaiveDateTime, TimeZone, Utc};
use regex::Regex;

use crate::util::ip::canonicalize;

/// One security-relevant sshd log message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshEvent {
    /// `Failed <method> for [invalid user ]<user> from <ip> port <n> ssh2`.
    FailedAuth {
        user: String,
        ip: IpAddr,
        port: Option<u16>,
        method: String,
        invalid_user: bool,
    },
    /// `Invalid user <user> from <ip>[ port <n>]` (user may be empty).
    InvalidUser {
        user: String,
        ip: IpAddr,
        port: Option<u16>,
    },
    /// `User <user> from <ip> not allowed because <reason>`: an existing
    /// account rejected by AllowUsers/DenyUsers/AllowGroups/shell checks.
    /// sshd treats the rest of the connection as an invalid user.
    DisallowedUser {
        user: String,
        ip: IpAddr,
        reason: String,
    },
    /// Pre-auth close/disconnect of an (invalid|authenticating) user:
    /// `Connection closed by ...`, `Connection reset by ...`,
    /// `Disconnected from ...`.
    PreauthClose {
        user: Option<String>,
        ip: IpAddr,
        port: Option<u16>,
        invalid_user: bool,
    },
    /// `maximum authentication attempts exceeded for ...` or
    /// `Disconnecting ... Too many authentication failures`.
    MaxAuthExceeded {
        user: Option<String>,
        ip: IpAddr,
        port: Option<u16>,
        invalid_user: bool,
    },
    /// Protocol-level garbage: no identification string, bad banner,
    /// failed kex negotiation. `kex_exchange_identification` lines carry no
    /// IP; the analyzer attributes them through the connection's PID.
    ProtocolProbe {
        ip: Option<IpAddr>,
        port: Option<u16>,
        reason: &'static str,
    },
    /// Plain connection teardown with an IP but no user context
    /// (`Connection closed by <ip> port <n>`, `Received disconnect from ...`).
    /// Not an attempt; used to attribute a pending IP-less protocol probe.
    ConnectionClosed { ip: IpAddr, port: Option<u16> },
    /// `Accepted <method> for <user> from <ip> port <n> ssh2[: <key>]`.
    Accepted {
        user: String,
        ip: IpAddr,
        port: Option<u16>,
        method: String,
    },
}

impl SshEvent {
    /// Source IP of the event, if the message carries one.
    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            SshEvent::FailedAuth { ip, .. }
            | SshEvent::InvalidUser { ip, .. }
            | SshEvent::DisallowedUser { ip, .. }
            | SshEvent::PreauthClose { ip, .. }
            | SshEvent::MaxAuthExceeded { ip, .. }
            | SshEvent::ConnectionClosed { ip, .. }
            | SshEvent::Accepted { ip, .. } => Some(*ip),
            SshEvent::ProtocolProbe { ip, .. } => *ip,
        }
    }

    /// Client source port, if the message carries one.
    pub fn port(&self) -> Option<u16> {
        match self {
            SshEvent::FailedAuth { port, .. }
            | SshEvent::InvalidUser { port, .. }
            | SshEvent::PreauthClose { port, .. }
            | SshEvent::MaxAuthExceeded { port, .. }
            | SshEvent::ProtocolProbe { port, .. }
            | SshEvent::ConnectionClosed { port, .. }
            | SshEvent::Accepted { port, .. } => *port,
            SshEvent::DisallowedUser { .. } => None,
        }
    }
}

struct Patterns {
    failed: Regex,
    invalid_user: Regex,
    invalid_user_noport: Regex,
    disallowed_user: Regex,
    preauth_close: Regex,
    max_auth: Regex,
    too_many: Regex,
    unable_negotiate: Regex,
    banner_exchange: Regex,
    no_ident: Regex,
    bad_version: Regex,
    dispatch_fatal: Regex,
    kex: Regex,
    conn_closed: Regex,
    received_disconnect: Regex,
    disconnected: Regex,
    accepted: Regex,
    syslog: Regex,
}

// Security note (log-injection framing): SSH usernames are attacker
// controlled, may contain spaces, and sshd logs up to 100 bytes of them
// verbatim. A username such as `x from 8.8.8.8 port 22` must never make us
// attribute the line to 8.8.8.8. Therefore every pattern below:
//   * is anchored with `^` and `$` on the whole message body;
//   * spells out the sshd-generated suffix (` ssh2`, ` [preauth]`,
//     `: <reason>`) explicitly before `$`;
//   * takes IP/port from the END of the message, with a greedy `(.*)` for
//     any attacker-controlled text that precedes them, so the LAST
//     `from <ip> port <n>` wins (that one is always written by sshd);
//   * or, where the IP comes right after a fixed sshd prefix and nothing
//     attacker controlled precedes it, takes it from there with `(\S+)`.
// Lines that do not fit exactly are rejected.
fn patterns() -> &'static Patterns {
    static P: OnceLock<Patterns> = OnceLock::new();
    P.get_or_init(|| {
        let re = |s: &str| Regex::new(s).expect("static sshd regex");
        Patterns {
            failed: re(
                r"^Failed (\S+) for (invalid user )?(.*) from (\S+) port (\d+)(?: ssh2)?(?:: [A-Za-z0-9-]+ SHA256:[A-Za-z0-9+/=]+)?$",
            ),
            invalid_user: re(r"^Invalid user (.*) from (\S+) port (\d+)$"),
            // OpenSSH < 7.5 had no port.
            invalid_user_noport: re(r"^Invalid user (.*) from (\S+)$"),
            disallowed_user: re(r"^User (\S+) from (\S+) not allowed because (.*)$"),
            preauth_close: re(
                r"^(?:Connection (?:closed|reset) by|Disconnected from) (invalid|authenticating) user (.*) (\S+) port (\d+)(?: \[preauth\])?$",
            ),
            max_auth: re(
                r"^(?:error: )?maximum authentication attempts exceeded for (invalid user )?(.*) from (\S+) port (\d+)(?: ssh2)?(?: \[preauth\])?$",
            ),
            too_many: re(
                r"^Disconnecting (invalid|authenticating) user (.*) (\S+) port (\d+): Too many authentication failures(?: \[preauth\])?$",
            ),
            // IP directly after a fixed prefix; the client-controlled offer
            // list follows it.
            unable_negotiate: re(r"^Unable to negotiate with (\S+) port (\d+): .*$"),
            banner_exchange: re(r"^banner exchange: Connection from (\S+) port (\d+): .*$"),
            no_ident: re(r"^Did not receive identification string from (\S+)(?: port (\d+))?$"),
            // The client version string precedes the IP: greedy, take the last.
            bad_version: re(
                r"^Bad protocol version identification '(?:.*)' from (\S+)(?: port (\d+))?$",
            ),
            dispatch_fatal: re(
                r"^ssh_dispatch_run_fatal: Connection from (\S+) port (\d+): .*$",
            ),
            kex: re(r"^(?:error: )?kex_exchange_identification: .*$"),
            conn_closed: re(r"^Connection (?:closed|reset) by (\S+) port (\d+)(?: \[preauth\])?$"),
            // The disconnect reason is client controlled but follows the IP.
            received_disconnect: re(r"^Received disconnect from (\S+) port (\d+):\d+: .*$"),
            disconnected: re(r"^Disconnected from (\S+) port (\d+)(?: \[preauth\])?$"),
            // A successful login's user is a real account (no spaces).
            accepted: re(
                r"^Accepted (\S+) for (\S+) from (\S+) port (\d+)(?: ssh2)?(?:: .*)?$",
            ),
            // Traditional (`Mar 12 10:15:32`) or RFC 3339 (`2026-12-20T10:15:32.123+02:00`)
            // timestamp, hostname, program[pid]: message.
            syslog: re(
                r"^(?:(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})|(\d{4}-\d{2}-\d{2}T\S+))\s+\S+\s+([^\s\[:]+)(?:\[(\d+)\])?:\s?(.*)$",
            ),
        }
    })
}

/// Parse an IP as sshd prints it: plain v4/v6, optional `[..]`, optional
/// `%scope`. IPv4-mapped IPv6 is collapsed to IPv4.
pub fn parse_sshd_ip(s: &str) -> Option<IpAddr> {
    let s = s.trim().trim_start_matches('[').trim_end_matches(']');
    let s = s.split('%').next().unwrap_or(s);
    s.parse::<IpAddr>().ok().map(canonicalize)
}

fn port(m: Option<regex::Match<'_>>) -> Option<u16> {
    m.and_then(|m| m.as_str().parse().ok())
}

/// Classify one sshd MESSAGE. Returns `None` for messages that carry no
/// security signal (session open/close, PAM chatter, ...) and for lines
/// that do not match a pattern exactly.
pub fn classify_sshd_line(message: &str) -> Option<SshEvent> {
    let p = patterns();
    // Only line-ending whitespace is trimmed; everything else must match
    // the anchored patterns exactly.
    let m = message.trim_end_matches(['\n', '\r']);

    if m.starts_with("Failed ") {
        let c = p.failed.captures(m)?;
        return Some(SshEvent::FailedAuth {
            method: c[1].to_string(),
            invalid_user: c.get(2).is_some(),
            user: c[3].to_string(),
            ip: parse_sshd_ip(&c[4])?,
            port: port(c.get(5)),
        });
    }
    if m.starts_with("Accepted ") {
        let c = p.accepted.captures(m)?;
        return Some(SshEvent::Accepted {
            method: c[1].to_string(),
            user: c[2].to_string(),
            ip: parse_sshd_ip(&c[3])?,
            port: port(c.get(4)),
        });
    }
    if m.starts_with("Invalid user ") {
        if let Some(c) = p.invalid_user.captures(m) {
            return Some(SshEvent::InvalidUser {
                user: c[1].to_string(),
                ip: parse_sshd_ip(&c[2])?,
                port: port(c.get(3)),
            });
        }
        let c = p.invalid_user_noport.captures(m)?;
        return Some(SshEvent::InvalidUser {
            user: c[1].to_string(),
            ip: parse_sshd_ip(&c[2])?,
            port: None,
        });
    }
    if let Some(c) = p.disallowed_user.captures(m) {
        return Some(SshEvent::DisallowedUser {
            user: c[1].to_string(),
            ip: parse_sshd_ip(&c[2])?,
            reason: c[3].chars().take(120).collect(),
        });
    }
    if let Some(c) = p.preauth_close.captures(m) {
        return Some(SshEvent::PreauthClose {
            invalid_user: &c[1] == "invalid",
            user: Some(c[2].to_string()),
            ip: parse_sshd_ip(&c[3])?,
            port: port(c.get(4)),
        });
    }
    if let Some(c) = p.max_auth.captures(m) {
        return Some(SshEvent::MaxAuthExceeded {
            invalid_user: c.get(1).is_some(),
            user: Some(c[2].to_string()),
            ip: parse_sshd_ip(&c[3])?,
            port: port(c.get(4)),
        });
    }
    if let Some(c) = p.too_many.captures(m) {
        return Some(SshEvent::MaxAuthExceeded {
            invalid_user: &c[1] == "invalid",
            user: Some(c[2].to_string()),
            ip: parse_sshd_ip(&c[3])?,
            port: port(c.get(4)),
        });
    }
    let probe = |re: &Regex, reason: &'static str| -> Option<SshEvent> {
        let c = re.captures(m)?;
        Some(SshEvent::ProtocolProbe {
            ip: Some(parse_sshd_ip(&c[1])?),
            port: port(c.get(2)),
            reason,
        })
    };
    if let Some(ev) = probe(&p.unable_negotiate, "unable_to_negotiate") {
        return Some(ev);
    }
    if let Some(ev) = probe(&p.banner_exchange, "banner_exchange_invalid") {
        return Some(ev);
    }
    if let Some(ev) = probe(&p.no_ident, "no_identification_string") {
        return Some(ev);
    }
    if let Some(ev) = probe(&p.bad_version, "bad_protocol_version") {
        return Some(ev);
    }
    if let Some(ev) = probe(&p.dispatch_fatal, "dispatch_fatal") {
        return Some(ev);
    }
    if p.kex.is_match(m) {
        return Some(SshEvent::ProtocolProbe {
            ip: None,
            port: None,
            reason: "kex_exchange_identification",
        });
    }
    if let Some(c) = p
        .conn_closed
        .captures(m)
        .or_else(|| p.received_disconnect.captures(m))
        .or_else(|| p.disconnected.captures(m))
    {
        return Some(SshEvent::ConnectionClosed {
            ip: parse_sshd_ip(&c[1])?,
            port: port(c.get(2)),
        });
    }
    None
}

/// A syslog-format line split into its parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyslogLine<'a> {
    pub ts: Option<DateTime<Utc>>,
    pub program: Option<&'a str>,
    pub pid: Option<u32>,
    pub message: &'a str,
}

/// Split a syslog line (`auth.log` / `secure`). Lines that do not look like
/// syslog are returned whole as the message, with no timestamp or program.
pub fn parse_syslog_line(line: &str) -> SyslogLine<'_> {
    let p = patterns();
    let Some(c) = p.syslog.captures(line) else {
        return SyslogLine {
            ts: None,
            program: None,
            pid: None,
            message: line,
        };
    };
    let ts = if let Some(trad) = c.get(1) {
        parse_traditional_ts(trad.as_str())
    } else {
        c.get(2)
            .and_then(|m| DateTime::parse_from_rfc3339(m.as_str()).ok())
            .map(|d| d.with_timezone(&Utc))
    };
    SyslogLine {
        ts,
        program: c.get(3).map(|m| m.as_str()),
        pid: c.get(4).and_then(|m| m.as_str().parse().ok()),
        message: c.get(5).map(|m| m.as_str()).unwrap_or(""),
    }
}

/// Parse `Mar 12 10:15:32` as local time, inferring the year (previous year
/// when the result would be more than a day in the future).
fn parse_traditional_ts(ts: &str) -> Option<DateTime<Utc>> {
    let now = Local::now();
    let parse = |year: i32| -> Option<DateTime<Utc>> {
        let naive =
            NaiveDateTime::parse_from_str(&format!("{} {}", ts, year), "%b %e %H:%M:%S %Y").ok()?;
        Local
            .from_local_datetime(&naive)
            .earliest()
            .map(|d| d.with_timezone(&Utc))
    };
    let dt = parse(now.year())?;
    if dt > Utc::now() + chrono::Duration::days(1) {
        parse(now.year() - 1)
    } else {
        Some(dt)
    }
}

/// Expand rsyslog's `message repeated N times: [ <msg>]` compression.
/// Returns the inner message and the repeat count (1..=MAX_REPEAT).
pub fn expand_repeated(message: &str) -> Option<(&str, u32)> {
    let rest = message.strip_prefix("message repeated ")?;
    let (n, rest) = rest.split_once(" times: [")?;
    let n: u32 = n.trim().parse().ok()?;
    let inner = rest.trim_end().strip_suffix(']')?.trim();
    Some((
        inner,
        n.clamp(1, crate::modules::auth::analyzer::MAX_REPEAT),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn failed_password_invalid_user_root() {
        assert_eq!(
            classify_sshd_line(
                "Failed password for invalid user root from 164.30.17.82 port 51122 ssh2"
            ),
            Some(SshEvent::FailedAuth {
                user: "root".into(),
                ip: ip("164.30.17.82"),
                port: Some(51122),
                method: "password".into(),
                invalid_user: true,
            })
        );
    }

    #[test]
    fn failed_password_valid_user() {
        let ev = classify_sshd_line("Failed password for root from 1.2.3.4 port 5 ssh2").unwrap();
        assert!(
            matches!(ev, SshEvent::FailedAuth { ref user, invalid_user: false, ref method, .. }
            if user == "root" && method == "password")
        );
    }

    #[test]
    fn failed_publickey_with_key_suffix() {
        let ev = classify_sshd_line(
            "Failed publickey for deploy from 203.0.113.9 port 40000 ssh2: RSA SHA256:abcDEF/123",
        )
        .unwrap();
        assert!(
            matches!(ev, SshEvent::FailedAuth { ref user, ref method, port: Some(40000), .. }
            if user == "deploy" && method == "publickey")
        );
    }

    #[test]
    fn failed_keyboard_interactive_and_none() {
        let ev = classify_sshd_line(
            "Failed keyboard-interactive/pam for invalid user admin from 1.2.3.4 port 7 ssh2",
        )
        .unwrap();
        assert!(
            matches!(ev, SshEvent::FailedAuth { ref method, invalid_user: true, .. }
            if method == "keyboard-interactive/pam")
        );
        let ev = classify_sshd_line("Failed none for invalid user oracle from 1.2.3.4 port 7 ssh2")
            .unwrap();
        assert!(
            matches!(ev, SshEvent::FailedAuth { ref method, ref user, .. }
            if method == "none" && user == "oracle")
        );
    }

    #[test]
    fn failed_password_ipv6() {
        let ev = classify_sshd_line(
            "Failed password for invalid user test from 2001:db8:abcd::17 port 51122 ssh2",
        )
        .unwrap();
        assert_eq!(ev.ip(), Some(ip("2001:db8:abcd::17")));
        assert_eq!(ev.port(), Some(51122));
    }

    #[test]
    fn failed_password_empty_user() {
        let ev =
            classify_sshd_line("Failed password for invalid user  from 1.2.3.4 port 40022 ssh2")
                .unwrap();
        assert!(
            matches!(ev, SshEvent::FailedAuth { ref user, invalid_user: true, .. } if user.is_empty())
        );
    }

    #[test]
    fn invalid_user_shapes() {
        assert_eq!(
            classify_sshd_line("Invalid user NL5xUDpV2xRa from 1.2.3.4 port 40022"),
            Some(SshEvent::InvalidUser {
                user: "NL5xUDpV2xRa".into(),
                ip: ip("1.2.3.4"),
                port: Some(40022)
            })
        );
        // Empty username (two spaces).
        assert_eq!(
            classify_sshd_line("Invalid user  from 1.2.3.4 port 40022"),
            Some(SshEvent::InvalidUser {
                user: String::new(),
                ip: ip("1.2.3.4"),
                port: Some(40022)
            })
        );
        // Old OpenSSH without port.
        assert_eq!(
            classify_sshd_line("Invalid user ghost from 192.168.1.50"),
            Some(SshEvent::InvalidUser {
                user: "ghost".into(),
                ip: ip("192.168.1.50"),
                port: None
            })
        );
        // IPv6
        assert_eq!(
            classify_sshd_line("Invalid user admin from 2a01:4f8::1 port 22"),
            Some(SshEvent::InvalidUser {
                user: "admin".into(),
                ip: ip("2a01:4f8::1"),
                port: Some(22)
            })
        );
        // Username containing a space.
        let ev = classify_sshd_line("Invalid user test user from 1.2.3.4 port 1").unwrap();
        assert!(matches!(ev, SshEvent::InvalidUser { ref user, .. } if user == "test user"));
    }

    #[test]
    fn preauth_close_shapes() {
        assert_eq!(
            classify_sshd_line(
                "Connection closed by authenticating user root 1.2.3.4 port 5 [preauth]"
            ),
            Some(SshEvent::PreauthClose {
                user: Some("root".into()),
                ip: ip("1.2.3.4"),
                port: Some(5),
                invalid_user: false,
            })
        );
        assert_eq!(
            classify_sshd_line("Connection closed by invalid user  1.2.3.4 port 5 [preauth]"),
            Some(SshEvent::PreauthClose {
                user: Some(String::new()),
                ip: ip("1.2.3.4"),
                port: Some(5),
                invalid_user: true,
            })
        );
        assert_eq!(
            classify_sshd_line(
                "Disconnected from invalid user admin 2001:db8::5 port 33448 [preauth]"
            ),
            Some(SshEvent::PreauthClose {
                user: Some("admin".into()),
                ip: ip("2001:db8::5"),
                port: Some(33448),
                invalid_user: true,
            })
        );
        assert!(matches!(
            classify_sshd_line(
                "Disconnected from authenticating user root 1.2.3.4 port 9 [preauth]"
            ),
            Some(SshEvent::PreauthClose { .. })
        ));
        assert!(matches!(
            classify_sshd_line("Connection reset by invalid user ubnt 1.2.3.4 port 9 [preauth]"),
            Some(SshEvent::PreauthClose { .. })
        ));
    }

    #[test]
    fn max_auth_shapes() {
        assert_eq!(
            classify_sshd_line(
                "error: maximum authentication attempts exceeded for root from 1.2.3.4 port 5 ssh2 [preauth]"
            ),
            Some(SshEvent::MaxAuthExceeded {
                user: Some("root".into()),
                ip: ip("1.2.3.4"),
                port: Some(5),
                invalid_user: false,
            })
        );
        assert!(matches!(
            classify_sshd_line(
                "error: maximum authentication attempts exceeded for invalid user x from ::1 port 5 ssh2 [preauth]"
            ),
            Some(SshEvent::MaxAuthExceeded { ip, .. }) if ip == "::1".parse::<IpAddr>().unwrap()
        ));
        assert!(matches!(
            classify_sshd_line(
                "Disconnecting authenticating user root 1.2.3.4 port 5: Too many authentication failures [preauth]"
            ),
            Some(SshEvent::MaxAuthExceeded { .. })
        ));
        assert_eq!(
            classify_sshd_line(
                "Disconnecting invalid user root 1.2.3.4 port 5: Too many authentication failures [preauth]"
            ),
            Some(SshEvent::MaxAuthExceeded {
                user: Some("root".into()),
                ip: ip("1.2.3.4"),
                port: Some(5),
                invalid_user: true,
            })
        );
    }

    #[test]
    fn disallowed_user_shape() {
        assert_eq!(
            classify_sshd_line(
                "User root from 164.30.17.82 not allowed because not listed in AllowUsers"
            ),
            Some(SshEvent::DisallowedUser {
                user: "root".into(),
                ip: ip("164.30.17.82"),
                reason: "not listed in AllowUsers".into(),
            })
        );
        assert!(matches!(
            classify_sshd_line("User postgres from 2001:db8::1 not allowed because shell /bin/false does not exist"),
            Some(SshEvent::DisallowedUser { ip: i, .. }) if i == ip("2001:db8::1")
        ));
    }

    /// Log-injection framing: an attacker-chosen username that contains
    /// `from 8.8.8.8 port 22` (or the equivalent framing for each pattern)
    /// must never yield 8.8.8.8. The real (last) IP wins, or the line is
    /// rejected.
    #[test]
    fn adversarial_username_injection() {
        let real = ip("5.6.7.8");
        let victim = ip("8.8.8.8");
        let cases: &[&str] = &[
            "Invalid user x from 8.8.8.8 port 22 from 5.6.7.8 port 4444",
            "Invalid user from 8.8.8.8 port 22 from 5.6.7.8 port 4444",
            "Invalid user x from 8.8.8.8 from 5.6.7.8",
            "Failed password for invalid user x from 8.8.8.8 port 22 from 5.6.7.8 port 4444 ssh2",
            "Failed password for invalid user x from 8.8.8.8 port 22 ssh2 from 5.6.7.8 port 4444 ssh2",
            "Failed none for invalid user a from 8.8.8.8 port 22 from 5.6.7.8 port 4444 ssh2",
            "Failed publickey for invalid user x from 8.8.8.8 port 22 ssh2: RSA SHA256:abc from 5.6.7.8 port 4444 ssh2: RSA SHA256:def",
            "Connection closed by invalid user x 8.8.8.8 port 22 5.6.7.8 port 4444 [preauth]",
            "Connection closed by invalid user x 8.8.8.8 port 22 [preauth] 5.6.7.8 port 4444 [preauth]",
            "Disconnected from invalid user x 8.8.8.8 port 22 5.6.7.8 port 4444 [preauth]",
            "Connection reset by invalid user x 8.8.8.8 port 22 5.6.7.8 port 4444 [preauth]",
            "error: maximum authentication attempts exceeded for invalid user x from 8.8.8.8 port 22 ssh2 from 5.6.7.8 port 4444 ssh2 [preauth]",
            "Disconnecting invalid user x 8.8.8.8 port 22: Too many authentication failures 5.6.7.8 port 4444: Too many authentication failures [preauth]",
            "Bad protocol version identification 'x' from 8.8.8.8 port 22' from 5.6.7.8 port 4444",
        ];
        for line in cases {
            let got = classify_sshd_line(line).and_then(|e| e.ip());
            assert!(
                got.is_none() || got == Some(real),
                "line {line:?} attributed to {got:?}"
            );
            assert_ne!(got, Some(victim), "line {line:?}");
        }
        // These must resolve to the real IP (not merely be rejected).
        for line in &cases[..7] {
            assert_eq!(
                classify_sshd_line(line).and_then(|e| e.ip()),
                Some(real),
                "{line:?}"
            );
        }

        // Injection where nothing attacker controlled precedes the IP:
        // the fixed sshd prefix pins the real IP; trailing junk is reason text.
        let fixed_prefix: &[&str] = &[
            "Unable to negotiate with 5.6.7.8 port 4444: no matching key exchange method found. Their offer: from 8.8.8.8 port 22 [preauth]",
            "banner exchange: Connection from 5.6.7.8 port 4444: invalid format from 8.8.8.8 port 22",
            "Received disconnect from 5.6.7.8 port 4444:11: from 8.8.8.8 port 22 [preauth]",
            "ssh_dispatch_run_fatal: Connection from 5.6.7.8 port 4444: from 8.8.8.8 port 22 [preauth]",
        ];
        for line in fixed_prefix {
            assert_eq!(
                classify_sshd_line(line).and_then(|e| e.ip()),
                Some(real),
                "{line:?}"
            );
        }

        // Spaces cannot appear in the user of these patterns: rejected.
        for line in [
            "User x from 8.8.8.8 from 5.6.7.8 not allowed because not listed in AllowUsers",
            "Accepted password for x from 8.8.8.8 port 22 from 5.6.7.8 port 4444 ssh2",
            "Connection closed by 8.8.8.8 port 22 5.6.7.8 port 4444",
            "Did not receive identification string from 8.8.8.8 port 22 from 5.6.7.8",
        ] {
            let got = classify_sshd_line(line).and_then(|e| e.ip());
            assert_ne!(got, Some(victim), "{line:?}");
        }
        // kex lines carry no IP at all, even with injected text.
        assert_eq!(
            classify_sshd_line(
                "error: kex_exchange_identification: client sent invalid protocol identifier \"from 8.8.8.8 port 22\""
            )
            .and_then(|e| e.ip()),
            None
        );
    }

    #[test]
    fn trailing_garbage_is_rejected() {
        for line in [
            "Invalid user x from 1.2.3.4 port 22 trailing",
            "Failed password for root from 1.2.3.4 port 5 ssh2 trailing",
            "Connection closed by 1.2.3.4 port 5 [preauth] x",
            "error: maximum authentication attempts exceeded for root from 1.2.3.4 port 5 ssh2 [preauth] x",
            " Failed password for root from 1.2.3.4 port 5 ssh2",
        ] {
            assert_eq!(classify_sshd_line(line), None, "{line:?}");
        }
    }

    #[test]
    fn protocol_probe_shapes() {
        let probe = |s: &str| match classify_sshd_line(s) {
            Some(SshEvent::ProtocolProbe { ip, reason, .. }) => Some((ip, reason)),
            _ => None,
        };
        assert_eq!(
            probe("Unable to negotiate with 1.2.3.4 port 5: no matching key exchange method found. Their offer: diffie-hellman-group1-sha1 [preauth]"),
            Some((Some(ip("1.2.3.4")), "unable_to_negotiate"))
        );
        assert_eq!(
            probe("banner exchange: Connection from 2001:db8::9 port 5: invalid format"),
            Some((Some(ip("2001:db8::9")), "banner_exchange_invalid"))
        );
        assert_eq!(
            probe("error: kex_exchange_identification: Connection closed by remote host"),
            Some((None, "kex_exchange_identification"))
        );
        assert_eq!(
            probe("error: kex_exchange_identification: client sent invalid protocol identifier \"GET / HTTP/1.1\""),
            Some((None, "kex_exchange_identification"))
        );
        assert_eq!(
            probe("Did not receive identification string from 1.2.3.4 port 5"),
            Some((Some(ip("1.2.3.4")), "no_identification_string"))
        );
        assert_eq!(
            probe("Did not receive identification string from 1.2.3.4"),
            Some((Some(ip("1.2.3.4")), "no_identification_string"))
        );
    }

    #[test]
    fn connection_closed_plain() {
        assert_eq!(
            classify_sshd_line("Connection closed by 1.2.3.4 port 46632"),
            Some(SshEvent::ConnectionClosed {
                ip: ip("1.2.3.4"),
                port: Some(46632)
            })
        );
        assert_eq!(
            classify_sshd_line("Received disconnect from 1.2.3.4 port 5:11: Bye Bye [preauth]"),
            Some(SshEvent::ConnectionClosed {
                ip: ip("1.2.3.4"),
                port: Some(5)
            })
        );
        // Post-auth logout is not a signal.
        assert_eq!(
            classify_sshd_line("Disconnected from user chris 127.0.0.1 port 39804"),
            None
        );
    }

    #[test]
    fn accepted_shapes() {
        assert_eq!(
            classify_sshd_line("Accepted password for chris from 127.0.0.1 port 39804 ssh2"),
            Some(SshEvent::Accepted {
                user: "chris".into(),
                ip: ip("127.0.0.1"),
                port: Some(39804),
                method: "password".into()
            })
        );
        let ev = classify_sshd_line(
            "Accepted publickey for root from ::1 port 50000 ssh2: ED25519 SHA256:xyz",
        )
        .unwrap();
        assert!(
            matches!(ev, SshEvent::Accepted { ref user, ref method, ip, .. }
            if user == "root" && method == "publickey" && ip == "::1".parse::<IpAddr>().unwrap())
        );
        assert!(matches!(
            classify_sshd_line(
                "Accepted keyboard-interactive/pam for bob from 8.8.8.8 port 1 ssh2"
            ),
            Some(SshEvent::Accepted { .. })
        ));
    }

    #[test]
    fn ipv4_mapped_is_canonicalized() {
        let ev = classify_sshd_line("Invalid user x from ::ffff:1.2.3.4 port 5").unwrap();
        assert_eq!(ev.ip(), Some(ip("1.2.3.4")));
    }

    #[test]
    fn irrelevant_lines() {
        for l in [
            "pam_unix(sshd:session): session opened for user chris(uid=1000) by (uid=0)",
            "Server listening on 0.0.0.0 port 2222.",
            "Received signal 15; terminating.",
            "Failed to frobnicate",
            "Invalid user garbage-without-ip",
            "",
        ] {
            assert_eq!(classify_sshd_line(l), None, "line: {l}");
        }
    }

    #[test]
    fn syslog_traditional() {
        let l = parse_syslog_line(
            "Mar 12 10:15:32 server sshd[12345]: Failed password for admin from 192.168.1.100 port 22",
        );
        assert_eq!(l.program, Some("sshd"));
        assert_eq!(l.pid, Some(12345));
        assert!(l.ts.is_some());
        assert_eq!(
            l.message,
            "Failed password for admin from 192.168.1.100 port 22"
        );
    }

    #[test]
    fn syslog_rfc3339() {
        let l = parse_syslog_line(
            "2026-12-20T10:15:32.123456+02:00 host sshd-session[77]: Invalid user  from 1.2.3.4 port 40022",
        );
        assert_eq!(l.program, Some("sshd-session"));
        assert_eq!(l.pid, Some(77));
        assert_eq!(
            l.ts.unwrap(),
            DateTime::parse_from_rfc3339("2026-12-20T08:15:32.123456Z").unwrap()
        );
        assert_eq!(l.message, "Invalid user  from 1.2.3.4 port 40022");
    }

    #[test]
    fn syslog_non_matching_line() {
        let l = parse_syslog_line("garbage");
        assert_eq!(l.message, "garbage");
        assert_eq!(l.program, None);
    }

    #[test]
    fn repeated_expansion() {
        assert_eq!(
            expand_repeated(
                "message repeated 5 times: [ Failed password for root from 1.2.3.4 port 5 ssh2]"
            ),
            Some(("Failed password for root from 1.2.3.4 port 5 ssh2", 5))
        );
        assert_eq!(expand_repeated("Failed password"), None);
    }
}
