//! Who can log in, and as what: a semantic diff of /etc/passwd,
//! /etc/shadow and /etc/group.
//!
//! A byte-level "passwd changed" alert fires on every `apt install` that
//! adds a service user. What matters is narrower: a second uid-0 account,
//! a system account that suddenly has a login shell or a password, a user
//! slipped into `sudo` or `docker`. Password hashes are never stored: only
//! a SHA-256 of each shadow password field, to tell that it changed.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::core::threat::ThreatSeverity;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRec {
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordRec {
    /// The account can be logged into with a password.
    pub usable: bool,
    /// The field is empty: no password needed at all.
    pub empty: bool,
    /// SHA-256 of the field, to notice changes without keeping the hash.
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRec {
    pub gid: u32,
    pub members: BTreeSet<String>,
}

/// The account databases, reduced to what the diff needs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Accounts {
    pub users: BTreeMap<String, UserRec>,
    pub passwords: BTreeMap<String, PasswordRec>,
    pub groups: BTreeMap<String, GroupRec>,
    /// Whether shadow could be read (it needs root). Without it, password
    /// findings are skipped rather than reported as "all removed".
    pub shadow_read: bool,
}

/// Groups whose members are effectively root (or can read every secret).
pub const PRIVILEGED_GROUPS: [&str; 9] = [
    "root", "sudo", "admin", "wheel", "docker", "lxd", "libvirt", "disk", "shadow",
];

/// One account change worth telling someone about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountFinding {
    pub severity: ThreatSeverity,
    /// The account or group the finding is about.
    pub subject: String,
    pub message: String,
}

impl Accounts {
    pub fn parse(passwd: &str, shadow: Option<&str>, group: &str) -> Self {
        let mut a = Accounts::default();
        for line in passwd.lines() {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() < 7 || f[0].is_empty() {
                continue;
            }
            let (Ok(uid), Ok(gid)) = (f[2].parse(), f[3].parse()) else {
                continue;
            };
            a.users.insert(
                f[0].to_string(),
                UserRec {
                    uid,
                    gid,
                    home: f[5].to_string(),
                    shell: f[6].to_string(),
                },
            );
        }
        if let Some(shadow) = shadow {
            a.shadow_read = true;
            for line in shadow.lines() {
                let mut it = line.split(':');
                let (Some(name), Some(pw)) = (it.next(), it.next()) else {
                    continue;
                };
                if name.is_empty() {
                    continue;
                }
                a.passwords.insert(
                    name.to_string(),
                    PasswordRec {
                        usable: !pw.starts_with('!') && !pw.starts_with('*'),
                        empty: pw.is_empty(),
                        digest: hex_sha256(pw.as_bytes()),
                    },
                );
            }
        }
        for line in group.lines() {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() < 4 || f[0].is_empty() {
                continue;
            }
            let Ok(gid) = f[2].parse() else { continue };
            a.groups.insert(
                f[0].to_string(),
                GroupRec {
                    gid,
                    members: f[3]
                        .split(',')
                        .filter(|m| !m.is_empty())
                        .map(str::to_string)
                        .collect(),
                },
            );
        }
        a
    }

    /// Homes whose authorized_keys and user units are worth watching:
    /// root and regular users (uid >= 1000), skipping placeholder homes.
    pub fn watched_homes(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .users
            .values()
            .filter(|u| u.uid == 0 || (1000..65534).contains(&u.uid))
            .map(|u| u.home.clone())
            .filter(|h| h.starts_with('/') && h != "/" && !h.starts_with("/nonexistent"))
            .collect();
        v.sort();
        v.dedup();
        v
    }

    /// Problems that exist right now, regardless of history (first run and
    /// `aegis integrity`).
    pub fn audit(&self) -> Vec<AccountFinding> {
        let mut out = Vec::new();
        for (name, u) in &self.users {
            if u.uid == 0 && name != "root" {
                out.push(finding(
                    ThreatSeverity::Critical,
                    name,
                    format!("account '{name}' has uid 0: a second root account"),
                ));
            }
        }
        for (name, pw) in &self.passwords {
            let uid = self.users.get(name).map(|u| u.uid);
            if pw.empty && self.users.contains_key(name) {
                out.push(finding(
                    ThreatSeverity::Critical,
                    name,
                    format!("account '{name}' has an empty password: anyone can log in as it"),
                ));
            } else if pw.usable && matches!(uid, Some(1..=999)) {
                out.push(finding(
                    ThreatSeverity::High,
                    name,
                    format!(
                        "system account '{name}' (uid {}) has a password set; \
                         service accounts normally have none",
                        uid.unwrap_or_default()
                    ),
                ));
            }
        }
        out
    }

    /// What changed between `old` and `self` that someone should hear about.
    /// `during_package_run`: dpkg ran since the last look, so new service
    /// users and group joins are most likely a package's postinst.
    pub fn diff(&self, old: &Accounts, during_package_run: bool) -> Vec<AccountFinding> {
        let mut out = Vec::new();
        let pkg_note = if during_package_run {
            " (during a package install/upgrade)"
        } else {
            ""
        };
        let soften = |s: ThreatSeverity| {
            if during_package_run {
                ThreatSeverity::Low
            } else {
                s
            }
        };

        // sudo and friends match a user's primary group too (`%sudo` in
        // sudoers), so a primary gid moving into one is a group join.
        let privileged_gid = |gid: u32| {
            self.groups
                .iter()
                .find(|(n, g)| g.gid == gid && PRIVILEGED_GROUPS.contains(&n.as_str()))
                .map(|(n, _)| n.clone())
        };
        for (name, u) in &self.users {
            let gid_now = privileged_gid(u.gid);
            let gid_was = old.users.get(name).map(|w| w.gid);
            if let Some(g) = &gid_now {
                if gid_was != Some(u.gid) && u.uid != 0 {
                    out.push(finding(
                        soften(ThreatSeverity::High),
                        &format!("{name}@{g}"),
                        format!(
                            "account '{name}' now has the privileged group '{g}' as its primary group{pkg_note}"
                        ),
                    ));
                }
            }
            match old.users.get(name) {
                None => {
                    if u.uid == 0 {
                        out.push(finding(
                            ThreatSeverity::Critical,
                            name,
                            format!("new account '{name}' with uid 0 (root)"),
                        ));
                    } else if login_shell(&u.shell) {
                        out.push(finding(
                            soften(ThreatSeverity::High),
                            name,
                            format!(
                                "new account '{name}' (uid {}) with login shell {}{pkg_note}",
                                u.uid, u.shell
                            ),
                        ));
                    }
                }
                Some(was) => {
                    if u.uid == 0 && was.uid != 0 {
                        out.push(finding(
                            ThreatSeverity::Critical,
                            name,
                            format!(
                                "account '{name}' changed from uid {} to uid 0 (root)",
                                was.uid
                            ),
                        ));
                    }
                    if login_shell(&u.shell) && !login_shell(&was.shell) && u.uid < 1000 {
                        out.push(finding(
                            ThreatSeverity::High,
                            name,
                            format!(
                                "system account '{name}' can now log in: shell {} -> {}",
                                was.shell, u.shell
                            ),
                        ));
                    }
                }
            }
        }
        for name in old.users.keys() {
            if !self.users.contains_key(name) {
                out.push(finding(
                    ThreatSeverity::Low,
                    name,
                    format!("account '{name}' was removed{pkg_note}"),
                ));
            }
        }

        if self.shadow_read && old.shadow_read {
            for (name, pw) in &self.passwords {
                let was = old.passwords.get(name);
                if was.is_some_and(|w| w.digest == pw.digest) {
                    continue;
                }
                let uid = self.users.get(name).map(|u| u.uid);
                if pw.empty && self.users.contains_key(name) {
                    out.push(finding(
                        ThreatSeverity::Critical,
                        name,
                        format!("account '{name}' now has an empty password: anyone can log in"),
                    ));
                } else if pw.usable && matches!(uid, Some(1..=999)) {
                    out.push(finding(
                        ThreatSeverity::Critical,
                        name,
                        format!(
                            "system account '{name}' (uid {}) was given a password",
                            uid.unwrap_or_default()
                        ),
                    ));
                } else if was.is_some() && pw.usable {
                    let sev = if uid == Some(0) {
                        ThreatSeverity::Medium
                    } else {
                        ThreatSeverity::Low
                    };
                    out.push(finding(sev, name, format!("password changed for '{name}'")));
                }
            }
        }

        for g in PRIVILEGED_GROUPS {
            let Some(now) = self.groups.get(g) else {
                continue;
            };
            let before = old.groups.get(g).map(|x| &x.members);
            for m in &now.members {
                if before.is_none_or(|b| !b.contains(m)) {
                    // A new group created by a package with its members is
                    // a package postinst too; softened the same way.
                    out.push(finding(
                        soften(ThreatSeverity::High),
                        &format!("{m}@{g}"),
                        format!("user '{m}' was added to the privileged group '{g}'{pkg_note}"),
                    ));
                }
            }
        }
        out
    }
}

fn finding(severity: ThreatSeverity, subject: &str, message: String) -> AccountFinding {
    AccountFinding {
        severity,
        subject: subject.to_string(),
        message,
    }
}

/// Can this shell be used to log in? (Empty means /bin/sh.)
pub fn login_shell(shell: &str) -> bool {
    !(shell.ends_with("nologin")
        || shell.ends_with("/false")
        || shell.ends_with("/sync")
        || shell.ends_with("/shutdown")
        || shell.ends_with("/halt"))
}

fn hex_sha256(b: &[u8]) -> String {
    use std::fmt::Write;
    Sha256::digest(b)
        .iter()
        .fold(String::with_capacity(64), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
        daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
        games:x:5:60:games:/usr/games:/usr/sbin/nologin\n\
        chris:x:1000:1000:Chris:/home/chris:/bin/bash\n\
        nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n";
    const SHADOW: &str = "root:!:19000::::::\ndaemon:*:19000::::::\ngames:*:19000::::::\n\
        chris:$y$j9T$abc$def:19000:0:99999:7:::\nnobody:*:19000::::::\n";
    const GROUP: &str = "root:x:0:\nsudo:x:27:chris\ndocker:x:998:\nchris:x:1000:\n";

    fn base() -> Accounts {
        Accounts::parse(PASSWD, Some(SHADOW), GROUP)
    }

    fn sevs(f: &[AccountFinding]) -> Vec<(ThreatSeverity, String)> {
        f.iter().map(|x| (x.severity, x.subject.clone())).collect()
    }

    #[test]
    fn parse_and_homes() {
        let a = base();
        assert_eq!(a.users.len(), 5);
        assert!(a.passwords["chris"].usable);
        assert!(!a.passwords["root"].usable);
        assert!(
            !a.passwords["chris"].digest.contains("$y$"),
            "hash never stored"
        );
        assert_eq!(
            a.groups["sudo"].members.iter().collect::<Vec<_>>(),
            vec!["chris"]
        );
        assert_eq!(a.watched_homes(), vec!["/home/chris", "/root"]);
        assert!(a.audit().is_empty(), "a clean system audits clean");
    }

    #[test]
    fn backdoor_accounts_are_critical() {
        let old = base();
        let p = format!("{PASSWD}toor:x:0:0::/root:/bin/bash\n");
        let new = Accounts::parse(&p, Some(SHADOW), GROUP);
        let f = new.diff(&old, false);
        assert_eq!(sevs(&f), vec![(ThreatSeverity::Critical, "toor".into())]);
        // Even during apt: a uid-0 account is never softened.
        assert_eq!(new.diff(&old, true)[0].severity, ThreatSeverity::Critical);
        assert_eq!(new.audit()[0].severity, ThreatSeverity::Critical);
    }

    #[test]
    fn system_account_waking_up() {
        let old = base();
        let p = PASSWD.replace(
            "games:x:5:60:games:/usr/games:/usr/sbin/nologin",
            "games:x:5:60:games:/usr/games:/bin/bash",
        );
        let s = SHADOW.replace("games:*:", "games:$y$j9T$x$y:");
        let new = Accounts::parse(&p, Some(&s), GROUP);
        let f = new.diff(&old, false);
        assert!(f.contains(&finding(
            ThreatSeverity::High,
            "games",
            "system account 'games' can now log in: shell /usr/sbin/nologin -> /bin/bash".into()
        )));
        assert!(f
            .iter()
            .any(|x| x.severity == ThreatSeverity::Critical && x.subject == "games"));
    }

    #[test]
    fn package_users_are_softened_and_nologin_users_ignored() {
        let old = base();
        let p = format!(
            "{PASSWD}postgres:x:120:130::/var/lib/postgresql:/bin/bash\n\
             _apt:x:105:65534::/nonexistent:/usr/sbin/nologin\n"
        );
        let new = Accounts::parse(&p, Some(SHADOW), GROUP);
        assert_eq!(
            sevs(&new.diff(&old, false)),
            vec![(ThreatSeverity::High, "postgres".into())]
        );
        assert_eq!(
            sevs(&new.diff(&old, true)),
            vec![(ThreatSeverity::Low, "postgres".into())]
        );
    }

    #[test]
    fn privileged_group_joins_and_password_changes() {
        let old = base();
        let g = GROUP.replace("docker:x:998:", "docker:x:998:mallory");
        let s = SHADOW.replace("root:!:", "root:$y$j9T$new$pw:");
        let new = Accounts::parse(PASSWD, Some(&s), &g);
        let f = sevs(&new.diff(&old, false));
        assert!(f.contains(&(ThreatSeverity::High, "mallory@docker".into())));
        assert!(f.contains(&(ThreatSeverity::Medium, "root".into())));
        // Without shadow (not root), no password findings at all.
        let blind_old = Accounts::parse(PASSWD, None, GROUP);
        let blind_new = Accounts::parse(PASSWD, None, GROUP);
        assert!(blind_new.diff(&blind_old, false).is_empty());
    }

    #[test]
    fn primary_group_into_sudo_is_a_group_join() {
        let old = base();
        let p = PASSWD.replace(
            "chris:x:1000:1000:Chris:/home/chris:/bin/bash",
            "chris:x:1000:27:Chris:/home/chris:/bin/bash",
        );
        let new = Accounts::parse(&p, Some(SHADOW), GROUP);
        assert_eq!(
            sevs(&new.diff(&old, false)),
            vec![(ThreatSeverity::High, "chris@sudo".into())]
        );
        let p2 = format!("{PASSWD}eve:x:1001:998::/home/eve:/bin/bash\n");
        let new2 = Accounts::parse(&p2, Some(SHADOW), GROUP);
        let f = sevs(&new2.diff(&old, false));
        assert!(
            f.contains(&(ThreatSeverity::High, "eve@docker".into())),
            "{f:?}"
        );
    }

    #[test]
    fn empty_password_is_critical() {
        let old = base();
        let s = SHADOW.replace("chris:$y$j9T$abc$def:", "chris::");
        let new = Accounts::parse(PASSWD, Some(&s), GROUP);
        assert_eq!(new.diff(&old, false)[0].severity, ThreatSeverity::Critical);
        assert_eq!(new.audit()[0].severity, ThreatSeverity::Critical);
    }

    #[test]
    fn login_shells() {
        assert!(login_shell("/bin/bash"));
        assert!(login_shell(""));
        assert!(!login_shell("/usr/sbin/nologin"));
        assert!(!login_shell("/bin/false"));
    }
}
