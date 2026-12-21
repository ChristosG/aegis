//! What the package manager says a file should be.
//!
//! dpkg records an MD5 for every regular file a package installs
//! (`/var/lib/dpkg/info/<pkg>.md5sums`) and for every conffile
//! (`Conffiles:` in `/var/lib/dpkg/status`). A changed system file whose
//! MD5 matches is an apt/dpkg update; a mismatch means something other
//! than the package manager rewrote it. MD5 is used only because that is
//! what dpkg stores: forging a file to an existing MD5 needs a second
//! preimage, which is still infeasible.
//!
//! The index is built only when a scan finds changed content (after an
//! apt run, typically), and only for paths the caller watches, so it
//! stays small even though the md5sums files total ~30 MB.

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Where dpkg keeps its database. `root` prefixes every path a package
/// lists (`/` on a real system; a temp dir in tests).
#[derive(Debug, Clone)]
pub struct DpkgPaths {
    pub root: PathBuf,
    pub info_dir: PathBuf,
    pub status: PathBuf,
    pub diversions: PathBuf,
    pub log: PathBuf,
    pub proc_dir: PathBuf,
    /// Who a real dpkg process runs as (root; tests use their own uid).
    pub proc_owner: u32,
}

/// Where dpkg's binary lives (merged /usr: /bin/dpkg resolves here).
const DPKG_EXE: &str = "/usr/bin/dpkg";

impl Default for DpkgPaths {
    fn default() -> Self {
        Self {
            root: PathBuf::from("/"),
            info_dir: PathBuf::from("/var/lib/dpkg/info"),
            status: PathBuf::from("/var/lib/dpkg/status"),
            diversions: PathBuf::from("/var/lib/dpkg/diversions"),
            log: PathBuf::from("/var/log/dpkg.log"),
            proc_dir: PathBuf::from("/proc"),
            proc_owner: 0,
        }
    }
}

impl DpkgPaths {
    /// Is this a dpkg system at all?
    pub fn available(&self) -> bool {
        self.info_dir.is_dir() && self.status.is_file()
    }

    /// True while a dpkg process runs: files are mid-update, so a scan
    /// would see half an upgrade. The caller skips that cycle.
    ///
    /// The process name alone proves nothing: any user can start a program
    /// called `dpkg` to pause the scans. A process counts only if root owns
    /// it and it really executes /usr/bin/dpkg (or a copy of it that an
    /// upgrade of dpkg itself has just replaced).
    pub fn dpkg_running(&self) -> bool {
        use std::os::unix::fs::MetadataExt;
        let Ok(rd) = std::fs::read_dir(&self.proc_dir) else {
            return false;
        };
        rd.flatten().any(|e| {
            let pid = e.path();
            e.file_name()
                .to_str()
                .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
                // Cheap filter first; the checks below decide.
                && std::fs::read_to_string(pid.join("comm"))
                    .is_ok_and(|c| c.trim_end() == "dpkg")
                && std::fs::symlink_metadata(&pid).is_ok_and(|m| m.uid() == self.proc_owner)
                && std::fs::read_link(pid.join("exe")).is_ok_and(|t| {
                    let t = t.to_string_lossy();
                    t == DPKG_EXE || t == format!("{DPKG_EXE} (deleted)")
                })
        })
    }

    /// Last write to dpkg.log: when the package manager last did anything.
    pub fn log_mtime(&self) -> Option<SystemTime> {
        std::fs::metadata(&self.log).and_then(|m| m.modified()).ok()
    }
}

/// How the package database judges one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Content is exactly what package `0` installed.
    Matches(String),
    /// A package owns this path, but the content differs.
    Differs(String),
    /// A conffile the admin has edited (allowed to differ from the package).
    EditedConffile(String),
    /// No package lists this path.
    Unowned,
}

/// Expected MD5s for the watched paths.
#[derive(Debug, Default)]
pub struct PackageIndex {
    /// Regular files from md5sums: path -> [(md5, package)]. Several
    /// entries when a diversion moved one package's file aside.
    files: HashMap<PathBuf, Vec<(String, String)>>,
    /// Conffiles from the status file: path -> (md5, package).
    conffiles: HashMap<PathBuf, (String, String)>,
}

impl PackageIndex {
    /// Read the dpkg database, keeping only paths for which `keep` is true.
    pub fn load(paths: &DpkgPaths, keep: &dyn Fn(&Path) -> bool) -> Self {
        let mut idx = PackageIndex::default();
        if let Ok(rd) = std::fs::read_dir(&paths.info_dir) {
            for e in rd.flatten() {
                let name = e.file_name();
                let Some(pkg) = name.to_str().and_then(|n| n.strip_suffix(".md5sums")) else {
                    continue;
                };
                let Ok(f) = std::fs::File::open(e.path()) else {
                    continue;
                };
                for line in BufReader::new(f).lines().map_while(Result::ok) {
                    let Some((md5, rel)) = line.split_once("  ") else {
                        continue;
                    };
                    for p in candidates(&paths.root, rel) {
                        if keep(&p) {
                            idx.files
                                .entry(p)
                                .or_default()
                                .push((md5.to_ascii_lowercase(), pkg.to_string()));
                        }
                    }
                }
            }
        }
        idx.load_conffiles(paths, keep);
        idx.apply_diversions(paths, keep);
        idx
    }

    fn load_conffiles(&mut self, paths: &DpkgPaths, keep: &dyn Fn(&Path) -> bool) {
        let Ok(f) = std::fs::File::open(&paths.status) else {
            return;
        };
        let mut pkg = String::new();
        let mut in_conffiles = false;
        for line in BufReader::new(f).lines().map_while(Result::ok) {
            if let Some(p) = line.strip_prefix("Package: ") {
                pkg = p.trim().to_string();
                in_conffiles = false;
            } else if line.starts_with("Conffiles:") {
                in_conffiles = true;
            } else if in_conffiles && line.starts_with(' ') {
                let mut it = line.split_whitespace();
                let (Some(path), Some(md5)) = (it.next(), it.next()) else {
                    continue;
                };
                // "obsolete" conffiles are no longer shipped by the package.
                if it.next() == Some("obsolete") {
                    continue;
                }
                let p = paths.root.join(path.trim_start_matches('/'));
                if keep(&p) {
                    self.conffiles
                        .insert(p, (md5.to_ascii_lowercase(), pkg.clone()));
                }
            } else {
                in_conffiles = false;
            }
        }
    }

    /// `/var/lib/dpkg/diversions` is triplets: from, to, diverting package.
    /// The original package's file now lives at `to`.
    fn apply_diversions(&mut self, paths: &DpkgPaths, keep: &dyn Fn(&Path) -> bool) {
        let Ok(text) = std::fs::read_to_string(&paths.diversions) else {
            return;
        };
        let lines: Vec<&str> = text.lines().collect();
        for t in lines.as_chunks::<3>().0 {
            let from = paths.root.join(t[0].trim_start_matches('/'));
            let to = paths.root.join(t[1].trim_start_matches('/'));
            if !keep(&to) {
                continue;
            }
            if let Some(entries) = self.files.get(&from).cloned() {
                self.files.entry(to).or_default().extend(entries);
            }
        }
    }

    /// Judge a file by its MD5 (lowercase hex).
    pub fn verdict(&self, path: &Path, md5: &str) -> Verdict {
        if let Some(entries) = self.files.get(path) {
            if let Some((_, pkg)) = entries.iter().find(|(m, _)| m == md5) {
                return Verdict::Matches(pkg.clone());
            }
            return Verdict::Differs(entries[0].1.clone());
        }
        if let Some((m, pkg)) = self.conffiles.get(path) {
            return if m == md5 {
                Verdict::Matches(pkg.clone())
            } else {
                Verdict::EditedConffile(pkg.clone())
            };
        }
        Verdict::Unowned
    }

    /// The package that ships this path, if any.
    pub fn owner(&self, path: &Path) -> Option<&str> {
        self.files
            .get(path)
            .and_then(|e| e.first().map(|(_, p)| p.as_str()))
            .or_else(|| self.conffiles.get(path).map(|(_, p)| p.as_str()))
    }

    pub fn len(&self) -> usize {
        self.files.len() + self.conffiles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A listed path and, on merged-/usr systems, its /usr twin: packages
/// built before the merge still list `bin/ls` for what is `/usr/bin/ls`.
fn candidates(root: &Path, rel: &str) -> Vec<PathBuf> {
    let rel = rel.trim_start_matches('/');
    let mut v = vec![root.join(rel)];
    for top in ["bin/", "sbin/", "lib/", "lib64/"] {
        if rel.starts_with(top) {
            v.push(root.join("usr").join(rel));
        }
    }
    v
}

/// MD5 of a file, lowercase hex (dpkg's format).
pub fn md5_file(path: &Path) -> std::io::Result<String> {
    use md5::{Digest, Md5};
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut h = Md5::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()[..]))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_dpkg(dir: &Path) -> DpkgPaths {
        let p = DpkgPaths {
            root: dir.join("root"),
            info_dir: dir.join("info"),
            status: dir.join("status"),
            diversions: dir.join("diversions"),
            log: dir.join("dpkg.log"),
            proc_dir: dir.join("proc"),
            proc_owner: {
                use std::os::unix::fs::MetadataExt;
                std::fs::metadata(dir).unwrap().uid()
            },
        };
        std::fs::create_dir_all(&p.info_dir).unwrap();
        std::fs::create_dir_all(p.root.join("usr/bin")).unwrap();
        p
    }

    #[test]
    fn md5sums_conffiles_diversions_and_usrmerge() {
        let d = tempfile::tempdir().unwrap();
        let p = fake_dpkg(d.path());
        std::fs::write(p.root.join("usr/bin/ls"), b"ls-binary").unwrap();
        let ls_md5 = md5_file(&p.root.join("usr/bin/ls")).unwrap();
        std::fs::write(
            p.info_dir.join("coreutils:amd64.md5sums"),
            format!("{ls_md5}  bin/ls\n0123456789abcdef0123456789abcdef  usr/bin/cat\n"),
        )
        .unwrap();
        std::fs::write(
            p.info_dir.join("libpq-dev.md5sums"),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  usr/bin/pg_config\n",
        )
        .unwrap();
        std::fs::write(
            &p.status,
            "Package: openssh-server\nStatus: install ok installed\nConffiles:\n \
             /etc/ssh/moduli bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n \
             /etc/old.conf cccccccccccccccccccccccccccccccc obsolete\nDescription: x\n",
        )
        .unwrap();
        std::fs::write(
            &p.diversions,
            "/usr/bin/pg_config\n/usr/bin/pg_config.libpq-dev\npostgresql-common\n",
        )
        .unwrap();

        let idx = PackageIndex::load(&p, &|_| true);
        let ls = p.root.join("usr/bin/ls");
        // bin/ls in md5sums also covers /usr/bin/ls (merged /usr).
        assert_eq!(
            idx.verdict(&ls, &ls_md5),
            Verdict::Matches("coreutils:amd64".into())
        );
        assert_eq!(
            idx.verdict(&ls, "ffffffffffffffffffffffffffffffff"),
            Verdict::Differs("coreutils:amd64".into())
        );
        // The diverted copy is judged by the original package's md5.
        assert_eq!(
            idx.verdict(
                &p.root.join("usr/bin/pg_config.libpq-dev"),
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            ),
            Verdict::Matches("libpq-dev".into())
        );
        let moduli = p.root.join("etc/ssh/moduli");
        assert_eq!(
            idx.verdict(&moduli, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            Verdict::Matches("openssh-server".into())
        );
        assert_eq!(
            idx.verdict(&moduli, "dddddddddddddddddddddddddddddddd"),
            Verdict::EditedConffile("openssh-server".into())
        );
        assert_eq!(
            idx.verdict(
                &p.root.join("etc/old.conf"),
                "cccccccccccccccccccccccccccccccc"
            ),
            Verdict::Unowned
        );
        assert_eq!(
            idx.verdict(&p.root.join("usr/bin/evil"), &ls_md5),
            Verdict::Unowned
        );
    }

    #[test]
    fn keep_filter_limits_the_index() {
        let d = tempfile::tempdir().unwrap();
        let p = fake_dpkg(d.path());
        std::fs::write(&p.status, "").unwrap();
        std::fs::write(
            p.info_dir.join("a.md5sums"),
            "0123456789abcdef0123456789abcdef  usr/bin/a\n0123456789abcdef0123456789abcdef  usr/share/doc/a\n",
        )
        .unwrap();
        let bin = p.root.join("usr/bin");
        let idx = PackageIndex::load(&p, &|path| path.starts_with(&bin));
        assert_eq!(idx.len(), 1);
        assert_eq!(idx.owner(&bin.join("a")), Some("a"));
    }

    #[test]
    fn dpkg_running_needs_the_real_binary_and_owner() {
        let d = tempfile::tempdir().unwrap();
        let mut p = fake_dpkg(d.path());
        let proc = |pid: &str, comm: &str, exe: &str| {
            let dir = p.proc_dir.join(pid);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("comm"), comm).unwrap();
            std::os::unix::fs::symlink(exe, dir.join("exe")).unwrap();
        };
        proc("123", "bash\n", "/usr/bin/bash");
        proc("self", "dpkg\n", DPKG_EXE);
        assert!(!p.dpkg_running(), "only numeric pid dirs count");
        // A user's own program named dpkg (comm spoofed) must not pause scans.
        proc("456", "dpkg\n", "/home/u/dpkg");
        proc("457", "dpkg\n", "/usr/bin/dpkg-fake");
        assert!(!p.dpkg_running());
        proc("789", "dpkg\n", "/usr/bin/dpkg (deleted)");
        assert!(p.dpkg_running(), "dpkg mid self-upgrade still counts");
        // Same binary, wrong owner (a user running /usr/bin/dpkg themselves).
        p.proc_owner = p.proc_owner.wrapping_add(1);
        assert!(!p.dpkg_running());
    }
}
