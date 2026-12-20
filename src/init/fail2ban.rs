use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result};
use colored::Colorize;

const FILTER_PATH: &str = "/etc/fail2ban/filter.d/aegis-threat.conf";
const JAIL_PATH: &str = "/etc/fail2ban/jail.d/aegis-threat.conf";

const FILTER_CONTENT: &str = r#"[Definition]
# Matches source_ip from Aegis JSONL threat log entries
failregex = "source_ip":"<HOST>"
ignoreregex =
"#;

/// Install the aegis-threat fail2ban filter and jail.
///
/// - Only creates files that don't already exist (preserves existing configs).
/// - Reloads fail2ban if changes were made.
/// - Skips entirely if fail2ban is not installed.
///
/// `threats_log_path` should be the resolved absolute path to threats.jsonl.
/// Jail text. `ignore` (whitelist + inbound never-block) becomes fail2ban's
/// `ignoreip`, so the jail never bans what Aegis itself would never block.
pub fn jail_content(threats_log_path: &Path, ignore: &[String]) -> String {
    let mut ips = vec!["127.0.0.1/8".to_string(), "::1".to_string()];
    for i in ignore {
        let i = i.trim();
        // Only plain IP/CIDR tokens: the value is space-separated.
        if !i.is_empty()
            && i.chars()
                .all(|c| c.is_ascii_hexdigit() || matches!(c, '.' | ':' | '/'))
            && !ips.iter().any(|x| x == i)
        {
            ips.push(i.to_string());
        }
    }
    format!(
        r#"[aegis-threat]
enabled = true
filter = aegis-threat
logpath = {}
maxretry = 1
findtime = 24h
bantime = 24h
# Never ban what Aegis never blocks inbound ([response] whitelist + inbound_never_block).
ignoreip = {}
action = iptables-allports[name=aegis, chain=INPUT]
"#,
        threats_log_path.display(),
        ips.join(" ")
    )
}

pub fn install_fail2ban(threats_log_path: &Path, ignore: &[String]) -> Result<String> {
    println!("\n  {}", "Phase 6: fail2ban Integration".bold());
    println!("  {}", "-".repeat(40).dimmed());

    // Skip entirely if fail2ban is not installed.
    if !fail2ban_available() {
        println!(
            "    {} fail2ban not installed (skipping)",
            "SKIP".blue().bold()
        );
        return Ok("skipped (fail2ban not installed)".to_string());
    }

    let mut changed = false;

    // --- Filter file ---
    let filter_path = Path::new(FILTER_PATH);
    if filter_path.exists() {
        println!(
            "    {} {} (already exists)",
            "SKIP".blue().bold(),
            FILTER_PATH
        );
    } else {
        if let Some(parent) = filter_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(filter_path, FILTER_CONTENT)
            .with_context(|| format!("Failed to write {}", FILTER_PATH))?;
        println!("    {} Wrote {}", "OK".green().bold(), FILTER_PATH);
        changed = true;
    }

    // --- Jail file ---
    let jail_path = Path::new(JAIL_PATH);
    if jail_path.exists() {
        println!(
            "    {} {} (already exists)",
            "SKIP".blue().bold(),
            JAIL_PATH
        );
    } else {
        let jail_content = jail_content(threats_log_path, ignore);

        if let Some(parent) = jail_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(jail_path, &jail_content)
            .with_context(|| format!("Failed to write {}", JAIL_PATH))?;
        println!("    {} Wrote {}", "OK".green().bold(), JAIL_PATH);
        changed = true;
    }

    // --- Reload fail2ban if we wrote anything ---
    if changed {
        let reload = Command::new("fail2ban-client")
            .arg("reload")
            .output()
            .context("Failed to run fail2ban-client reload")?;
        if reload.status.success() {
            println!("    {} fail2ban reloaded", "OK".green().bold());
        } else {
            let stderr = String::from_utf8_lossy(&reload.stderr);
            println!(
                "    {} fail2ban-client reload: {}",
                "WARN".yellow().bold(),
                stderr.trim()
            );
        }
    }

    Ok("aegis-threat jail installed".to_string())
}

/// Check whether fail2ban-client is available.
fn fail2ban_available() -> bool {
    Command::new("fail2ban-client")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jail_ignores_whitelist_and_safety_pin() {
        let j = jail_content(
            Path::new("/root/.aegis/threats.jsonl"),
            &[
                "192.168.0.0/24".into(),
                "104.16.0.0/12".into(),
                "127.0.0.1/8".into(),
                "bad entry; rm".into(),
                "2400:cb00::/32".into(),
            ],
        );
        let line = j.lines().find(|l| l.starts_with("ignoreip = ")).unwrap();
        assert_eq!(
            line,
            "ignoreip = 127.0.0.1/8 ::1 192.168.0.0/24 104.16.0.0/12 2400:cb00::/32"
        );
        assert!(j.contains("logpath = /root/.aegis/threats.jsonl"));
    }
}
