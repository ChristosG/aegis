use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use anyhow::{Context, Result};

/// Information about a running process, parsed from /proc.
#[derive(Debug, Clone)]
pub struct ProcInfo {
    pub pid: u32,
    pub name: String,
    pub exe: Option<String>,
    pub cmdline: Vec<String>,
    pub uid: u32,
    /// Parent pid when the process list was read.
    pub ppid: u32,
    /// Start time in clock ticks since boot (`/proc/<pid>/stat` field 22).
    /// Together with the pid it names one process for good: a recycled pid
    /// gets a new start time.
    pub start_time: u64,
}

/// `(ppid, start_time)` from the raw bytes of `/proc/<pid>/stat`. comm
/// (field 2) is chosen by the process: it may hold spaces, parentheses and
/// bytes that are not UTF-8, so the line is parsed as bytes and fields are
/// counted from the last `)`.
pub fn parse_stat_ppid_start(stat: &[u8]) -> Option<(u32, u64)> {
    let close = stat.iter().rposition(|&b| b == b')')?;
    let rest = std::str::from_utf8(stat.get(close + 2..)?).ok()?;
    let f: Vec<&str> = rest.split_whitespace().collect();
    // rest[0] is field 3 (state): ppid is field 4, starttime field 22.
    Some((f.get(1)?.parse().ok()?, f.get(19)?.parse().ok()?))
}

/// What `/proc/<pid>/stat` says about a pid right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartTime {
    /// The process exists and started at this tick.
    At(u64),
    /// No such process.
    Gone,
    /// It exists (or may), but its start time could not be read.
    Unknown,
}

/// Start time of `pid` now.
pub fn read_start_time(pid: u32) -> StartTime {
    match std::fs::read(format!("/proc/{pid}/stat")) {
        Ok(b) => parse_stat_ppid_start(&b).map_or(StartTime::Unknown, |(_, t)| StartTime::At(t)),
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                || e.raw_os_error() == Some(libc::ESRCH) =>
        {
            StartTime::Gone
        }
        Err(_) => StartTime::Unknown,
    }
}

/// Read the contents of a procfs file (or any text file) as a string.
///
/// Returns an error if the file does not exist or is not readable.
pub fn read_proc_file(path: &Path) -> Result<String> {
    std::fs::read_to_string(path) // nosemgrep: rust.actix.path-traversal.tainted-path.tainted-path
        .with_context(|| format!("Failed to read proc file: {}", path.display()))
}

/// Parse a hex-encoded IP address as found in /proc/net/tcp and /proc/net/tcp6.
///
/// IPv4 addresses are 8 hex chars (4 bytes, little-endian on x86).
/// IPv6 addresses are 32 hex chars (16 bytes, little-endian per 4-byte group).
pub fn parse_hex_ip(hex: &str) -> Result<IpAddr> {
    let hex = hex.trim();
    match hex.len() {
        8 => {
            // IPv4: stored as a single 32-bit value in host byte order (little-endian on x86)
            let val = u32::from_str_radix(hex, 16)
                .with_context(|| format!("Invalid hex IPv4: '{}'", hex))?;
            // Convert from the printed host-order representation back to an IP.
            // The kernel prints the u32 in hex, and on LE systems bytes are reversed.
            let bytes = val.to_be_bytes();
            Ok(IpAddr::V4(Ipv4Addr::new(
                bytes[3], bytes[2], bytes[1], bytes[0],
            )))
        }
        32 => {
            // IPv6: stored as four 32-bit groups, each in host byte order
            let mut octets = [0u8; 16];
            for i in 0..4 {
                let chunk = &hex[i * 8..(i + 1) * 8];
                let val = u32::from_str_radix(chunk, 16)
                    .with_context(|| format!("Invalid hex IPv6 chunk: '{}'", chunk))?;
                let be = val.to_be_bytes();
                octets[i * 4] = be[3];
                octets[i * 4 + 1] = be[2];
                octets[i * 4 + 2] = be[1];
                octets[i * 4 + 3] = be[0];
            }
            let v6 = Ipv6Addr::from(octets);
            // Dual-stack sockets (Java's default, plus many other runtimes)
            // cause `/proc/net/tcp6` to report IPv4 peers as IPv4-mapped IPv6
            // addresses of the form `::ffff:a.b.c.d`. Canonicalize at parse
            // time so the rest of the pipeline sees a normal IPv4 address
            // and all IPv4-based safety checks apply uniformly. This is the
            // source-level fix for the 2026-04-10 loopback outage and
            // companion Cloudflare/Google/CloudFront false-block bugs.
            Ok(match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            })
        }
        _ => {
            anyhow::bail!(
                "Invalid hex IP length {}: expected 8 (IPv4) or 32 (IPv6), got '{}'",
                hex.len(),
                hex
            );
        }
    }
}

/// Parse a hex-encoded port number as found in /proc/net/tcp.
///
/// Port numbers are stored as up to 4 hex chars in network byte order.
pub fn parse_hex_port(hex: &str) -> Result<u16> {
    let hex = hex.trim();
    u16::from_str_radix(hex, 16).with_context(|| format!("Invalid hex port: '{}'", hex))
}

/// Read basic process info from /proc/<pid>.
pub fn read_proc_info(pid: u32) -> Result<ProcInfo> {
    let proc_dir = Path::new("/proc").join(pid.to_string()); // nosemgrep: rust.actix.path-traversal.tainted-path.tainted-path

    // comm is whatever the process set (prctl): not necessarily UTF-8.
    let comm = std::fs::read(proc_dir.join("comm")) // nosemgrep: rust.actix.path-traversal.tainted-path.tainted-path
        .map(|b| String::from_utf8_lossy(&b).trim().to_string())
        .unwrap_or_default();

    let exe = std::fs::read_link(proc_dir.join("exe")) // nosemgrep: rust.actix.path-traversal.tainted-path.tainted-path
        .ok()
        .map(|p| p.to_string_lossy().to_string());

    let cmdline_raw = std::fs::read(proc_dir.join("cmdline")) // nosemgrep: rust.actix.path-traversal.tainted-path.tainted-path
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    let cmdline: Vec<String> = cmdline_raw
        .split('\0')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect();

    let status = std::fs::read(proc_dir.join("status")) // nosemgrep: rust.actix.path-traversal.tainted-path.tainted-path
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    let uid = status
        .lines()
        .find(|l| l.starts_with("Uid:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let (ppid, start_time) = std::fs::read(proc_dir.join("stat")) // nosemgrep: rust.actix.path-traversal.tainted-path.tainted-path
        .ok()
        .and_then(|s| parse_stat_ppid_start(&s))
        .unwrap_or((0, 0));

    Ok(ProcInfo {
        pid,
        name: comm,
        exe,
        cmdline,
        uid,
        ppid,
        start_time,
    })
}

/// Directories whose root-owned files count as system-installed executables
/// (package manager, snap, or admin-installed under /opt).
pub const TRUSTED_EXE_DIRS: &[&str] = &["/usr/", "/bin/", "/sbin/", "/lib/", "/opt/", "/snap/"];

/// Pure check behind [`pid_exe_trust`]: `path` (as read from
/// `/proc/<pid>/exe`) lies under a [`TRUSTED_EXE_DIRS`] entry, is not a
/// deleted file, has no `..` component, and the file is owned by root and
/// not group- or world-writable. A process name (comm) is attacker-chosen;
/// a root-owned binary in a system directory is not.
pub fn is_trusted_system_exe(path: &str, owner_uid: u32, mode: u32) -> bool {
    !path.ends_with(" (deleted)")
        && !path.split('/').any(|c| c == "..")
        && TRUSTED_EXE_DIRS.iter().any(|d| path.starts_with(d))
        && owner_uid == 0
        && mode & 0o022 == 0
}

/// `(resolved exe path, is_trusted_system_exe)` for `pid`, or `None` if
/// `/proc/<pid>/exe` cannot be read. Owner and mode come from the mapped
/// inode (`stat /proc/<pid>/exe`), so swapping the file on disk after exec
/// does not help.
pub fn pid_exe_trust(pid: u32) -> Option<(String, bool)> {
    use std::os::unix::fs::MetadataExt;
    let exe_link = format!("/proc/{}/exe", pid);
    let target = std::fs::read_link(&exe_link).ok()?;
    let meta = std::fs::metadata(&exe_link).ok()?;
    let path = target.to_string_lossy().to_string();
    let trusted = is_trusted_system_exe(&path, meta.uid(), meta.mode());
    Some((path, trusted))
}

/// List all numeric PIDs from /proc.
pub fn list_pids() -> Vec<u32> {
    let mut pids = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if let Ok(pid) = name.parse::<u32>() {
                    pids.push(pid);
                }
            }
        }
    }
    pids
}

/// Parse a single line from /proc/net/tcp into (local_ip, local_port, remote_ip, remote_port, state).
///
/// Format: `sl local_address rem_address st ...`
/// where addresses are `HEXIP:HEXPORT`.
pub fn parse_tcp_line(line: &str) -> Result<(IpAddr, u16, IpAddr, u16, u8)> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 4 {
        anyhow::bail!("TCP line too short: '{}'", line);
    }

    let (local_ip, local_port) = parse_addr_field(parts[1])?;
    let (remote_ip, remote_port) = parse_addr_field(parts[2])?;
    let state = u8::from_str_radix(parts[3], 16)
        .with_context(|| format!("Invalid TCP state: '{}'", parts[3]))?;

    Ok((local_ip, local_port, remote_ip, remote_port, state))
}

/// Parse an address field like "0100007F:0050" into (IpAddr, u16).
fn parse_addr_field(field: &str) -> Result<(IpAddr, u16)> {
    let mut split = field.split(':');
    let ip_hex = split
        .next()
        .ok_or_else(|| anyhow::anyhow!("Missing IP in address field: '{}'", field))?;
    let port_hex = split
        .next()
        .ok_or_else(|| anyhow::anyhow!("Missing port in address field: '{}'", field))?;

    let ip = parse_hex_ip(ip_hex)?;
    let port = parse_hex_port(port_hex)?;
    Ok((ip, port))
}

/// Well-known TCP state codes from /proc/net/tcp.
pub mod tcp_state {
    pub const ESTABLISHED: u8 = 0x01;
    pub const SYN_SENT: u8 = 0x02;
    pub const SYN_RECV: u8 = 0x03;
    pub const FIN_WAIT1: u8 = 0x04;
    pub const FIN_WAIT2: u8 = 0x05;
    pub const TIME_WAIT: u8 = 0x06;
    pub const CLOSE: u8 = 0x07;
    pub const CLOSE_WAIT: u8 = 0x08;
    pub const LAST_ACK: u8 = 0x09;
    pub const LISTEN: u8 = 0x0A;
    pub const CLOSING: u8 = 0x0B;

    /// Return a human-readable name for a TCP state code.
    pub fn name(state: u8) -> &'static str {
        match state {
            ESTABLISHED => "ESTABLISHED",
            SYN_SENT => "SYN_SENT",
            SYN_RECV => "SYN_RECV",
            FIN_WAIT1 => "FIN_WAIT1",
            FIN_WAIT2 => "FIN_WAIT2",
            TIME_WAIT => "TIME_WAIT",
            CLOSE => "CLOSE",
            CLOSE_WAIT => "CLOSE_WAIT",
            LAST_ACK => "LAST_ACK",
            LISTEN => "LISTEN",
            CLOSING => "CLOSING",
            _ => "UNKNOWN",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_trusted_system_exe() {
        assert!(is_trusted_system_exe(
            "/usr/bin/gnome-terminal",
            0,
            0o100755
        ));
        assert!(is_trusted_system_exe(
            "/opt/google/chrome/chrome",
            0,
            0o100755
        ));
        assert!(is_trusted_system_exe(
            "/snap/firefox/123/usr/lib/firefox/firefox",
            0,
            0o100755
        ));
        // Not root-owned, writable, deleted, outside system dirs, traversal.
        assert!(!is_trusted_system_exe("/usr/bin/x", 1000, 0o100755));
        assert!(!is_trusted_system_exe("/usr/bin/x", 0, 0o100775));
        assert!(!is_trusted_system_exe("/usr/bin/x", 0, 0o100757));
        assert!(!is_trusted_system_exe("/usr/bin/x (deleted)", 0, 0o100755));
        assert!(!is_trusted_system_exe(
            "/home/u/.local/bin/claude",
            0,
            0o100755
        ));
        assert!(!is_trusted_system_exe("/tmp/gnome-terminal-", 0, 0o100755));
        assert!(!is_trusted_system_exe("/usr/../tmp/x", 0, 0o100755));
        assert!(!is_trusted_system_exe("/usrx/bin/x", 0, 0o100755));
    }

    #[test]
    fn test_parse_hex_ip_v4_loopback() {
        // 0100007F = 127.0.0.1 in little-endian
        let ip = parse_hex_ip("0100007F").unwrap();
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
    }

    #[test]
    fn test_parse_hex_ip_v4_zero() {
        let ip = parse_hex_ip("00000000").unwrap();
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)));
    }

    #[test]
    fn test_parse_hex_ip_v4_example() {
        // 192.168.1.100 stored little-endian: 0x6401A8C0
        let ip = parse_hex_ip("6401A8C0").unwrap();
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)));
    }

    #[test]
    fn test_parse_hex_port() {
        assert_eq!(parse_hex_port("0050").unwrap(), 80);
        assert_eq!(parse_hex_port("01BB").unwrap(), 443);
        assert_eq!(parse_hex_port("0016").unwrap(), 22);
        assert_eq!(parse_hex_port("0000").unwrap(), 0);
    }

    #[test]
    fn test_parse_hex_port_invalid() {
        assert!(parse_hex_port("ZZZZ").is_err());
    }

    #[test]
    fn test_parse_hex_ip_invalid_length() {
        assert!(parse_hex_ip("ABC").is_err());
        assert!(parse_hex_ip("").is_err());
    }

    #[test]
    fn test_parse_tcp_line() {
        let line = "   0: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0";
        let (local_ip, local_port, remote_ip, remote_port, state) = parse_tcp_line(line).unwrap();
        assert_eq!(local_ip, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(local_port, 80);
        assert_eq!(remote_ip, IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)));
        assert_eq!(remote_port, 0);
        assert_eq!(state, tcp_state::LISTEN);
    }

    #[test]
    fn test_tcp_state_names() {
        assert_eq!(tcp_state::name(0x01), "ESTABLISHED");
        assert_eq!(tcp_state::name(0x0A), "LISTEN");
        assert_eq!(tcp_state::name(0x03), "SYN_RECV");
        assert_eq!(tcp_state::name(0xFF), "UNKNOWN");
    }

    #[test]
    fn test_read_proc_file_nonexistent() {
        let result = read_proc_file(Path::new("/proc/nonexistent_file_aegis_test"));
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_hex_ip_v6_mapped_loopback_normalized_to_v4() {
        // /proc/net/tcp6 stores addresses as four u32 groups printed in hex,
        // each group in host byte order (little-endian on x86). For
        // `::ffff:127.0.0.1` the in-memory bytes are
        //   [0,0,0,0, 0,0,0,0, 0,0,ff,ff, 7f,00,00,01]
        // Group 2 holds bytes [0,0,ff,ff] which as a LE u32 reads back as
        // 0xffff0000, hex "FFFF0000". Group 3 holds [7f,0,0,1] which as a
        // LE u32 is 0x0100007f, hex "0100007F". This is the actual form the
        // kernel produces for dual-stack Java sockets.
        let hex = "0000000000000000FFFF00000100007F";
        let ip = parse_hex_ip(hex).unwrap();
        // Canonicalized: should be IPv4 127.0.0.1, NOT IPv6 ::ffff:127.0.0.1.
        // This is the regression guard for the 2026-04-10 incident.
        assert_eq!(
            ip,
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            "IPv4-mapped IPv6 must be canonicalized to bare IPv4 at parse time"
        );
    }

    #[test]
    fn test_parse_hex_ip_v6_real_unchanged() {
        // A pure IPv6 address (e.g., ::1 in the same encoding) should stay
        // IPv6. This guards against over-eager collapsing.
        // ::1 is [0;15] + [1] → 16 bytes. In the LE-per-group encoding:
        // groups are 0,0,0,0x01000000 → hex chunks "00000000 00000000 00000000 01000000"
        let hex = "00000000000000000000000001000000";
        let ip = parse_hex_ip(hex).unwrap();
        assert_eq!(ip, IpAddr::V6(Ipv6Addr::LOCALHOST));
    }
}
