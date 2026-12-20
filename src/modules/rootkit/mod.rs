use std::collections::HashSet;
use std::fs;
use std::path::Path;

use anyhow::Result;
use async_trait::async_trait;
use tracing::info;

use crate::config::schema::RootkitConfig;
use crate::core::threat::{ThreatEvent, ThreatType};
use crate::modules::ScanModule;

/// Every PID listed by `readdir(proc_root)` plus every thread ID listed in
/// each `<proc_root>/<tgid>/task`. `None` if `proc_root` is unreadable.
fn visible_pids_and_tids(proc_root: &Path) -> Option<HashSet<u32>> {
    let tgids: Vec<u32> = fs::read_dir(proc_root)
        .ok()?
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .collect();
    let mut known: HashSet<u32> = tgids.iter().copied().collect();
    for tgid in tgids {
        if let Ok(tasks) = fs::read_dir(proc_root.join(tgid.to_string()).join("task")) {
            known.extend(
                tasks
                    .filter_map(|e| e.ok())
                    .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok()),
            );
        }
    }
    Some(known)
}

/// `kill(pid, 0)`: the process exists if the call succeeds or is refused
/// with EPERM (exists, but owned by someone else).
fn pid_exists(pid: u32) -> bool {
    let Ok(raw) = i32::try_from(pid) else {
        return false;
    };
    match nix::sys::signal::kill(nix::unistd::Pid::from_raw(raw), None) {
        Ok(()) => true,
        Err(e) => e == nix::errno::Errno::EPERM,
    }
}

/// Second look at a hidden-process candidate: it is explained (not hidden)
/// if it is now listed in `proc_root` (born after the first listing), or if
/// its `status` names a different `Tgid` that is listed (a thread created
/// after the task scan).
fn explained_on_recheck(proc_root: &Path, pid: u32) -> bool {
    let listed = |p: u32| {
        proc_root.join(p.to_string()).is_dir()
            && fs::read_dir(proc_root)
                .map(|rd| {
                    rd.filter_map(|e| e.ok())
                        .any(|e| e.file_name().to_str() == Some(p.to_string().as_str()))
                })
                .unwrap_or(false)
    };
    if listed(pid) {
        return true;
    }
    let status = fs::read_to_string(proc_root.join(pid.to_string()).join("status"));
    match status.ok().as_deref().and_then(parse_status_tgid) {
        Some(tgid) if tgid != pid => listed(tgid),
        _ => false,
    }
}

/// `Tgid:` field of a `/proc/<pid>/status` file.
fn parse_status_tgid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Tgid:"))
        .and_then(|v| v.trim().parse().ok())
}

/// Core of the hidden-process check, over injectable probes: PIDs in
/// `1..probe_max` that are not `known` (listed PIDs and thread IDs), do
/// `exist`, and are not `explained` on a second look.
fn find_hidden_pids<E, X>(probe_max: u32, known: &HashSet<u32>, exists: E, explained: X) -> Vec<u32>
where
    E: Fn(u32) -> bool,
    X: Fn(u32) -> bool,
{
    (1..probe_max)
        .filter(|pid| !known.contains(pid))
        .filter(|pid| exists(*pid))
        .filter(|pid| !explained(*pid))
        .collect()
}

pub struct RootkitModule {
    config: RootkitConfig,
}

impl RootkitModule {
    pub fn new(config: RootkitConfig) -> Self {
        Self { config }
    }

    /// Check for hidden processes by comparing readdir(/proc) vs kill(pid, 0).
    ///
    /// v4 WP-D: `readdir(/proc)` lists only thread-group leaders, but
    /// `kill(tid, 0)` also succeeds for every thread ID, so pre-v4 each
    /// thread of a multi-threaded process was reported as "hidden" (and the
    /// default critical -> block+kill response then signalled it). Thread IDs
    /// under `/proc/<tgid>/task` are now known, and each candidate is
    /// re-checked so threads and processes born mid-scan are not reported.
    fn check_hidden_processes(&self) -> Vec<ThreatEvent> {
        let Some(known) = visible_pids_and_tids(Path::new("/proc")) else {
            return Vec::new();
        };

        // Probe PID range with kill(pid, 0) - returns 0 if process exists
        let max_pid = fs::read_to_string("/proc/sys/kernel/pid_max")
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(32768);

        // Only probe a reasonable range to avoid performance issues
        let probe_max = max_pid.min(65536);

        find_hidden_pids(probe_max, &known, pid_exists, |pid| {
            explained_on_recheck(Path::new("/proc"), pid)
        })
        .into_iter()
        .map(|pid| {
            ThreatEvent::new(
                ThreatType::HiddenProcess,
                "rootkit",
                format!(
                    "Hidden process detected: PID {} exists but not visible in /proc",
                    pid
                ),
            )
            .with_detail("pid", pid.to_string())
            .with_detail("detection_method", "readdir_vs_kill")
        })
        .collect()
    }

    /// Check for LD_PRELOAD hooks in process environments.
    fn check_ld_preload(&self) -> Vec<ThreatEvent> {
        let mut threats = Vec::new();

        // Check system-wide ld.so.preload
        if let Ok(content) = fs::read_to_string("/etc/ld.so.preload") {
            let content = content.trim();
            if !content.is_empty() && !content.starts_with('#') {
                threats.push(
                    ThreatEvent::new(
                        ThreatType::LdPreloadHook,
                        "rootkit",
                        format!(
                            "System-wide LD_PRELOAD found in /etc/ld.so.preload: {}",
                            content
                        ),
                    )
                    .with_detail("file", "/etc/ld.so.preload")
                    .with_detail("libraries", content)
                    .with_detail("detection_method", "ld_so_preload"),
                );
            }
        }

        // Check per-process LD_PRELOAD environment
        if let Ok(entries) = fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let pid_str = entry.file_name();
                let pid_str = pid_str.to_string_lossy();
                if pid_str.chars().all(|c| c.is_ascii_digit()) {
                    let environ_path = format!("/proc/{}/environ", pid_str);
                    if let Ok(environ) = fs::read_to_string(&environ_path) {
                        // environ is NUL-separated
                        for var in environ.split('\0') {
                            if let Some(value) = var.strip_prefix("LD_PRELOAD=") {
                                if !value.is_empty() {
                                    // Get process name for context
                                    let comm =
                                        fs::read_to_string(format!("/proc/{}/comm", pid_str))
                                            .unwrap_or_default()
                                            .trim()
                                            .to_string();

                                    threats.push(
                                        ThreatEvent::new(
                                            ThreatType::LdPreloadHook,
                                            "rootkit",
                                            format!(
                                                "LD_PRELOAD set for process {} (PID {}): {}",
                                                comm, pid_str, value
                                            ),
                                        )
                                        .with_detail("pid", pid_str.to_string())
                                        .with_detail("process", &comm)
                                        .with_detail("ld_preload", value)
                                        .with_detail("detection_method", "process_environ"),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        threats
    }

    /// Check for suspicious kernel symbol hooks in /proc/kallsyms.
    fn check_kernel_symbols(&self) -> Vec<ThreatEvent> {
        let mut threats = Vec::new();

        let kallsyms = match fs::read_to_string("/proc/kallsyms") {
            Ok(content) => content,
            Err(_) => return threats,
        };

        // Known suspicious patterns in kernel symbols
        let suspicious_patterns = ["rootkit", "hide_pid", "hidden_", "invisible", "stealth"];

        for line in kallsyms.lines() {
            let lower = line.to_lowercase();
            for pattern in &suspicious_patterns {
                if lower.contains(pattern) {
                    threats.push(
                        ThreatEvent::new(
                            ThreatType::RootkitDetected,
                            "rootkit",
                            format!("Suspicious kernel symbol found: {}", line.trim()),
                        )
                        .with_detail("symbol", line.trim())
                        .with_detail("pattern", *pattern)
                        .with_detail("detection_method", "kallsyms"),
                    );
                    break;
                }
            }
        }

        threats
    }

    /// Check for hidden files in suspicious directories by comparing readdir vs stat.
    fn check_hidden_files(&self) -> Vec<ThreatEvent> {
        let mut threats = Vec::new();

        for dir_path in &self.config.hidden_files_dirs {
            let dir = Path::new(dir_path);
            if !dir.exists() || !dir.is_dir() {
                continue;
            }

            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let name_str = name.to_string_lossy();

                    // Check for files starting with "..." or other rootkit hiding patterns
                    if name_str.starts_with("...") || name_str.starts_with(". ") {
                        threats.push(
                            ThreatEvent::new(
                                ThreatType::RootkitDetected,
                                "rootkit",
                                format!("Suspicious hidden file in {}: {}", dir_path, name_str),
                            )
                            .with_detail("file", entry.path().to_string_lossy().to_string())
                            .with_detail("directory", dir_path)
                            .with_detail("detection_method", "hidden_files"),
                        );
                    }
                }
            }
        }

        threats
    }

    /// Verify integrity of critical shared libraries.
    fn check_shared_libraries(&self) -> Vec<ThreatEvent> {
        let mut threats = Vec::new();

        // Check if ld.so.preload was recently modified
        // Note: ld.so.preload content is already checked by check_ld_preload().
        // We skip the mtime check here to avoid duplicate alerts.

        // Check for unexpected entries in /etc/ld.so.conf.d/
        let ld_conf_dir = Path::new("/etc/ld.so.conf.d");
        if ld_conf_dir.exists() {
            if let Ok(entries) = fs::read_dir(ld_conf_dir) {
                for entry in entries.flatten() {
                    if let Ok(content) = fs::read_to_string(entry.path()) {
                        for line in content.lines() {
                            let line = line.trim();
                            if line.is_empty() || line.starts_with('#') {
                                continue;
                            }
                            // Flag paths pointing to tmp/shm directories
                            if line.starts_with("/tmp")
                                || line.starts_with("/dev/shm")
                                || line.starts_with("/var/tmp")
                            {
                                threats.push(
                                    ThreatEvent::new(
                                        ThreatType::RootkitDetected,
                                        "rootkit",
                                        format!(
                                            "Suspicious library path in ld.so.conf.d: {} -> {}",
                                            entry.path().display(),
                                            line
                                        ),
                                    )
                                    .with_detail(
                                        "config_file",
                                        entry.path().to_string_lossy().to_string(),
                                    )
                                    .with_detail("suspicious_path", line)
                                    .with_detail("detection_method", "ld_conf"),
                                );
                            }
                        }
                    }
                }
            }
        }

        threats
    }
}

#[async_trait]
impl ScanModule for RootkitModule {
    fn name(&self) -> &str {
        "rootkit"
    }

    async fn scan(&self) -> Result<Vec<ThreatEvent>> {
        let mut threats = Vec::new();

        // Hidden process check probes up to 65K PIDs with syscalls —
        // offload to a blocking thread to avoid stalling the async runtime.
        if self.config.check_hidden_processes {
            let config = self.config.clone();
            let module = RootkitModule::new(config);
            let hidden = tokio::task::spawn_blocking(move || module.check_hidden_processes())
                .await
                .unwrap_or_default();
            threats.extend(hidden);
        }

        if self.config.check_ld_preload {
            threats.extend(self.check_ld_preload());
        }

        if self.config.check_kernel_symbols {
            threats.extend(self.check_kernel_symbols());
        }

        if self.config.check_hidden_files {
            threats.extend(self.check_hidden_files());
        }

        if self.config.check_shared_libraries {
            threats.extend(self.check_shared_libraries());
        }

        if !threats.is_empty() {
            info!(
                count = threats.len(),
                "Rootkit module detected {} threat(s)",
                threats.len()
            );
        }

        Ok(threats)
    }

    // Rootkit detection is scan-only (point-in-time, expensive)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_thread_ids_are_not_hidden() {
        // pid 100 is listed; 101 and 102 are its threads (in task/); 200
        // exists but is listed nowhere -> hidden.
        let known: HashSet<u32> = [1, 100, 101, 102].into_iter().collect();
        let exists = |pid: u32| matches!(pid, 1 | 100 | 101 | 102 | 200);
        let hidden = find_hidden_pids(1000, &known, exists, |_| false);
        assert_eq!(hidden, vec![200]);
    }

    #[test]
    fn test_recheck_explains_late_threads_and_processes() {
        let known: HashSet<u32> = [1].into_iter().collect();
        let exists = |pid: u32| matches!(pid, 1 | 300 | 301);
        // 300 was born after the listing / is a late thread; 301 is not.
        let hidden = find_hidden_pids(1000, &known, exists, |pid| pid == 300);
        assert_eq!(hidden, vec![301]);
    }

    #[test]
    fn test_visible_pids_include_task_dirs() {
        let root = std::env::temp_dir().join(format!("aegis-wpd-proc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("100/task/100")).unwrap();
        fs::create_dir_all(root.join("100/task/105")).unwrap();
        fs::create_dir_all(root.join("200/task/200")).unwrap();
        fs::create_dir_all(root.join("self")).unwrap();
        let known = visible_pids_and_tids(&root).unwrap();
        assert_eq!(known, [100, 105, 200].into_iter().collect());

        // Recheck: an unlisted TID whose status names a listed Tgid.
        fs::create_dir_all(root.join("106")).unwrap();
        fs::write(root.join("106/status"), "Name:\tx\nTgid:\t100\nPid:\t106\n").unwrap();
        // 106 is itself listed now (we created the dir), so it is explained.
        assert!(explained_on_recheck(&root, 106));
        assert!(!explained_on_recheck(&root, 999));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_parse_status_tgid() {
        assert_eq!(
            parse_status_tgid("Name:\tbash\nTgid:\t4242\nPid:\t4243\n"),
            Some(4242)
        );
        assert_eq!(parse_status_tgid("Name:\tbash\n"), None);
    }

    #[test]
    fn test_hidden_process_defaults_to_alert() {
        let rc = crate::config::schema::ResponseConfig::default();
        assert_eq!(
            rc.overrides.get("hidden_process").map(String::as_str),
            Some("alert")
        );
    }

    #[test]
    fn test_rootkit_module_creation() {
        let config = RootkitConfig::default();
        let module = RootkitModule::new(config);
        assert_eq!(module.name(), "rootkit");
        assert!(!module.supports_watch());
    }
}
