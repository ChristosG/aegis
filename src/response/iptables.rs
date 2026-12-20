//! iptables / ip6tables firewall backend (`AEGIS_BLOCK` chain).
//!
//! v4 (WP-A) changes:
//! - IPv6 addresses go to `ip6tables`; the chain, loopback guards and
//!   jumps are initialised in both families.
//! - When Docker's `DOCKER-USER` chain exists, it also jumps to
//!   `AEGIS_BLOCK`, so blocks cover Docker-published ports (FORWARD path).
//! - Every subprocess goes through [`CommandRunner`] (mockable in tests).

use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use tracing::{debug, warn};

use super::runner::CommandRunner;
use super::FirewallBackend;
use crate::util::ip::canonicalize;

const CHAIN: &str = "AEGIS_BLOCK";

/// Binary for an address family.
fn bin_for(ip: &IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(_) => "iptables",
        IpAddr::V6(_) => "ip6tables",
    }
}

/// Loopback guard rules (appended to `-C`/`-I`) per binary.
///
/// Post-2026-04-10 incident: a detector bug installed `-s 127.0.0.1 -j DROP`
/// and cut all loopback traffic. Unconditional RETURN rules at the top of
/// the chain mean loopback can never be dropped here, whatever a later
/// DROP rule says. Idempotent (checked with -C first).
fn loopback_guards(bin: &str) -> [[&'static str; 5]; 3] {
    if bin == "ip6tables" {
        [
            [CHAIN, "-i", "lo", "-j", "RETURN"],
            [CHAIN, "-s", "::1/128", "-j", "RETURN"],
            [CHAIN, "-d", "::1/128", "-j", "RETURN"],
        ]
    } else {
        [
            [CHAIN, "-i", "lo", "-j", "RETURN"],
            [CHAIN, "-s", "127.0.0.0/8", "-j", "RETURN"],
            [CHAIN, "-d", "127.0.0.0/8", "-j", "RETURN"],
        ]
    }
}

pub struct IptablesBackend {
    runner: Arc<dyn CommandRunner>,
}

impl IptablesBackend {
    pub fn new(runner: Arc<dyn CommandRunner>) -> Self {
        Self { runner }
    }

    fn run(&self, bin: &str, args: &[&str]) -> Result<super::runner::CmdOutput> {
        self.runner
            .run(bin, args, None)
            .with_context(|| format!("failed to execute {} {}", bin, args.join(" ")))
    }

    /// Insert `rule` (with -I) unless `-C` says it is already present.
    fn ensure(&self, bin: &str, rule: &[&str]) -> Result<bool> {
        let mut check = vec!["-C"];
        check.extend_from_slice(rule);
        if self.run(bin, &check)?.success {
            return Ok(true);
        }
        let mut insert = vec!["-I"];
        insert.extend_from_slice(rule);
        let out = self.run(bin, &insert)?;
        if !out.success {
            warn!(binary = bin, rule = ?rule, stderr = %out.stderr.trim(), "Failed to insert iptables rule");
        }
        Ok(out.success)
    }

    fn init_family(&self, bin: &str) -> Result<()> {
        // Create the chain (error if it already exists is fine).
        let _ = self.runner.run(bin, &["-N", CHAIN], None);

        for guard in loopback_guards(bin) {
            self.ensure(bin, &guard)?;
        }

        if !self.ensure(bin, &["INPUT", "-j", CHAIN])? {
            anyhow::bail!("{} -I INPUT -j {} failed", bin, CHAIN);
        }

        // Docker-published ports are reached via FORWARD, which INPUT never
        // sees. Docker evaluates DOCKER-USER first in FORWARD, so jump from
        // there when it exists.
        let docker_user = self.runner.run(bin, &["-S", "DOCKER-USER"], None);
        if matches!(docker_user, Ok(ref o) if o.success)
            && self.ensure(bin, &["DOCKER-USER", "-j", CHAIN])?
        {
            debug!(binary = bin, "DOCKER-USER jumps to AEGIS_BLOCK");
        }
        Ok(())
    }
}

impl FirewallBackend for IptablesBackend {
    fn name(&self) -> &'static str {
        "iptables"
    }

    fn init(&self) -> Result<()> {
        // IPv4 is mandatory (same as before v4); IPv6 is best-effort so
        // hosts without ip6tables keep working.
        self.init_family("iptables")?;
        if let Err(e) = self.init_family("ip6tables") {
            warn!(error = %e, "ip6tables initialisation failed; IPv6 blocking unavailable");
        }
        Ok(())
    }

    fn block_ip(&self, ip: &IpAddr) -> Result<()> {
        let ip = canonicalize(*ip);
        let bin = bin_for(&ip);
        let ip_s = ip.to_string();
        // Check if rule already exists (prevents duplicate rules).
        if self
            .run(bin, &["-C", CHAIN, "-s", &ip_s, "-j", "DROP"])?
            .success
        {
            return Ok(());
        }
        let out = self.run(bin, &["-A", CHAIN, "-s", &ip_s, "-j", "DROP"])?;
        if !out.success {
            anyhow::bail!("{} block failed for {}: {}", bin, ip, out.stderr.trim());
        }
        Ok(())
    }

    fn unblock_ip(&self, ip: &IpAddr) -> Result<()> {
        let ip = canonicalize(*ip);
        let bin = bin_for(&ip);
        let ip_s = ip.to_string();
        let out = self.run(bin, &["-D", CHAIN, "-s", &ip_s, "-j", "DROP"])?;
        if !out.success {
            anyhow::bail!("{} unblock failed for {}: {}", bin, ip, out.stderr.trim());
        }
        Ok(())
    }

    fn list_blocked_ips(&self) -> Result<Vec<IpAddr>> {
        // `iptables -S AEGIS_BLOCK` emits one line per rule. No `-n`:
        // iptables-nft 1.8.10 rejects `-n` with `-S` ("Illegal option"),
        // which once made drift detection silently see an empty chain.
        // `-S` prints numeric addresses natively.
        let mut ips = Vec::new();
        for bin in ["iptables", "ip6tables"] {
            match self.runner.run(bin, &["-S", CHAIN], None) {
                Ok(out) if out.success => {
                    ips.extend(super::parse_iptables_list_output(&out.stdout));
                }
                Ok(out) => {
                    debug!(binary = bin, stderr = %out.stderr.trim(), "-S AEGIS_BLOCK returned non-zero; treating as empty");
                }
                Err(e) => {
                    debug!(binary = bin, error = %e, "-S AEGIS_BLOCK failed; treating as empty");
                }
            }
        }
        Ok(ips)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::response::runner::{CmdOutput, MockRunner};

    /// Host with an empty firewall: every `-C`/`-S` check fails, every
    /// mutation succeeds. `docker` controls whether DOCKER-USER exists.
    fn fresh_host(docker: bool) -> Arc<MockRunner> {
        MockRunner::new(move |_, args, _| {
            Ok(match args.first().copied() {
                Some("-C") => CmdOutput::fail("Bad rule"),
                Some("-S") if args.get(1) == Some(&"DOCKER-USER") && docker => {
                    CmdOutput::ok("-N DOCKER-USER\n")
                }
                Some("-S") => CmdOutput::fail("No chain/target/match by that name."),
                _ => CmdOutput::ok(""),
            })
        })
    }

    #[test]
    fn test_init_sets_up_both_families_with_loopback_guards() {
        let m = fresh_host(false);
        IptablesBackend::new(m.clone()).init().unwrap();
        let cmds = m.cmdlines();
        for want in [
            "iptables -N AEGIS_BLOCK",
            "iptables -I AEGIS_BLOCK -i lo -j RETURN",
            "iptables -I AEGIS_BLOCK -s 127.0.0.0/8 -j RETURN",
            "iptables -I AEGIS_BLOCK -d 127.0.0.0/8 -j RETURN",
            "iptables -I INPUT -j AEGIS_BLOCK",
            "ip6tables -N AEGIS_BLOCK",
            "ip6tables -I AEGIS_BLOCK -i lo -j RETURN",
            "ip6tables -I AEGIS_BLOCK -s ::1/128 -j RETURN",
            "ip6tables -I AEGIS_BLOCK -d ::1/128 -j RETURN",
            "ip6tables -I INPUT -j AEGIS_BLOCK",
        ] {
            assert!(
                cmds.iter().any(|c| c == want),
                "missing `{want}` in {cmds:?}"
            );
        }
        assert!(!cmds.iter().any(|c| c.contains("-I DOCKER-USER")));
    }

    #[test]
    fn test_init_hooks_docker_user_when_present() {
        let m = fresh_host(true);
        IptablesBackend::new(m.clone()).init().unwrap();
        let cmds = m.cmdlines();
        assert!(cmds
            .iter()
            .any(|c| c == "iptables -I DOCKER-USER -j AEGIS_BLOCK"));
        assert!(cmds
            .iter()
            .any(|c| c == "ip6tables -I DOCKER-USER -j AEGIS_BLOCK"));
    }

    #[test]
    fn test_init_is_idempotent_when_rules_exist() {
        // Every -C succeeds → nothing is inserted.
        let m = MockRunner::new(|_, _, _| Ok(CmdOutput::ok("")));
        IptablesBackend::new(m.clone()).init().unwrap();
        assert!(!m.cmdlines().iter().any(|c| c.contains(" -I ")));
    }

    #[test]
    fn test_init_tolerates_missing_ip6tables() {
        let m = MockRunner::new(|prog, args, _| {
            if prog == "ip6tables" {
                return Err(std::io::Error::new(std::io::ErrorKind::NotFound, "nope"));
            }
            Ok(match args.first().copied() {
                Some("-C") | Some("-S") => CmdOutput::fail("Bad rule"),
                _ => CmdOutput::ok(""),
            })
        });
        assert!(IptablesBackend::new(m).init().is_ok());
    }

    #[test]
    fn test_block_routes_by_family() {
        let m = fresh_host(false);
        let b = IptablesBackend::new(m.clone());
        b.block_ip(&"1.2.3.4".parse().unwrap()).unwrap();
        b.block_ip(&"2001:db8::1".parse().unwrap()).unwrap();
        b.block_ip(&"::ffff:5.6.7.8".parse().unwrap()).unwrap();
        let cmds = m.cmdlines();
        assert!(cmds.contains(&"iptables -A AEGIS_BLOCK -s 1.2.3.4 -j DROP".to_string()));
        assert!(cmds.contains(&"ip6tables -A AEGIS_BLOCK -s 2001:db8::1 -j DROP".to_string()));
        // IPv4-mapped goes to iptables in its bare v4 form.
        assert!(cmds.contains(&"iptables -A AEGIS_BLOCK -s 5.6.7.8 -j DROP".to_string()));
    }

    #[test]
    fn test_block_skips_existing_rule() {
        let m = MockRunner::new(|_, _, _| Ok(CmdOutput::ok("")));
        IptablesBackend::new(m.clone())
            .block_ip(&"1.2.3.4".parse().unwrap())
            .unwrap();
        assert_eq!(
            m.cmdlines(),
            vec!["iptables -C AEGIS_BLOCK -s 1.2.3.4 -j DROP"]
        );
    }

    #[test]
    fn test_unblock_v6_uses_ip6tables() {
        let m = MockRunner::all_ok();
        IptablesBackend::new(m.clone())
            .unblock_ip(&"2001:db8::9".parse().unwrap())
            .unwrap();
        assert_eq!(
            m.cmdlines(),
            vec!["ip6tables -D AEGIS_BLOCK -s 2001:db8::9 -j DROP"]
        );
    }

    #[test]
    fn test_list_merges_both_families() {
        let m = MockRunner::new(|prog, _, _| {
            Ok(if prog == "iptables" {
                CmdOutput::ok("-N AEGIS_BLOCK\n-A AEGIS_BLOCK -s 1.2.3.4/32 -j DROP\n")
            } else {
                CmdOutput::ok("-N AEGIS_BLOCK\n-A AEGIS_BLOCK -s 2001:db8::1/128 -j DROP\n")
            })
        });
        let ips = IptablesBackend::new(m).list_blocked_ips().unwrap();
        assert_eq!(ips.len(), 2);
    }
}
