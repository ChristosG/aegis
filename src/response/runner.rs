//! Small command-runner abstraction for firewall tooling (`nft`,
//! `iptables`, `ip6tables`, `ip`).
//!
//! Every firewall subprocess in the nftset / iptables backends and the
//! `kernel_guard` module goes through [`CommandRunner`], so unit tests can
//! substitute a mock and never touch the real kernel firewall. Commands are
//! always spawned with an explicit argv (`Command::new(prog).args(..)`),
//! never through a shell.
//!
//! Under `cfg(test)`, [`system_runner`] returns a runner that refuses to
//! execute anything. That keeps every test that builds a real `Engine` or
//! `ResponseEngine` hermetic, even when `cargo test` is run as root.

use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Arc;

/// Captured result of one command invocation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CmdOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

impl CmdOutput {
    /// Successful exit with the given stdout.
    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            success: true,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    /// Non-zero exit with the given stderr.
    pub fn fail(stderr: impl Into<String>) -> Self {
        Self {
            success: false,
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }
}

/// Runs an external program with explicit arguments and optional stdin.
pub trait CommandRunner: Send + Sync {
    /// Spawn `program` with `args`, feed `stdin` (if any), wait, and
    /// capture the output. `Err` means the program could not be spawned
    /// at all (e.g. not installed); a non-zero exit is `Ok` with
    /// `success = false`.
    fn run(&self, program: &str, args: &[&str], stdin: Option<&str>) -> std::io::Result<CmdOutput>;
}

/// Real runner backed by `std::process::Command`.
pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run(&self, program: &str, args: &[&str], stdin: Option<&str>) -> std::io::Result<CmdOutput> {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            });
        let mut child = cmd.spawn()?;
        if let Some(input) = stdin {
            if let Some(mut pipe) = child.stdin.take() {
                pipe.write_all(input.as_bytes())?;
                // Dropping `pipe` closes stdin so `nft -f -` sees EOF.
            }
        }
        let out = child.wait_with_output()?;
        Ok(CmdOutput {
            success: out.status.success(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

/// Runner used in test builds: every invocation fails to spawn.
#[cfg(test)]
pub struct DisabledRunner;

#[cfg(test)]
impl CommandRunner for DisabledRunner {
    fn run(
        &self,
        program: &str,
        _args: &[&str],
        _stdin: Option<&str>,
    ) -> std::io::Result<CmdOutput> {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("command execution of '{}' is disabled in tests", program),
        ))
    }
}

/// The runner production code should use. In test builds this is a
/// runner that never executes anything (see module docs).
pub fn system_runner() -> Arc<dyn CommandRunner> {
    #[cfg(test)]
    {
        Arc::new(DisabledRunner)
    }
    #[cfg(not(test))]
    {
        Arc::new(SystemRunner)
    }
}

// ---------------------------------------------------------------------------
// Test mock
// ---------------------------------------------------------------------------

/// Recorded invocation for assertions.
#[cfg(test)]
#[derive(Debug, Clone)]
pub struct RecordedCall {
    /// `program arg1 arg2 ...` joined by single spaces.
    pub cmdline: String,
    pub stdin: Option<String>,
}

#[cfg(test)]
type Responder = dyn Fn(&str, &[&str], Option<&str>) -> std::io::Result<CmdOutput> + Send + Sync;

/// Scriptable mock: records every call and answers via a closure.
#[cfg(test)]
pub struct MockRunner {
    pub calls: std::sync::Mutex<Vec<RecordedCall>>,
    responder: Box<Responder>,
}

#[cfg(test)]
impl MockRunner {
    pub fn new<F>(f: F) -> Arc<Self>
    where
        F: Fn(&str, &[&str], Option<&str>) -> std::io::Result<CmdOutput> + Send + Sync + 'static,
    {
        Arc::new(Self {
            calls: std::sync::Mutex::new(Vec::new()),
            responder: Box::new(f),
        })
    }

    /// Mock where every command succeeds with empty output.
    pub fn all_ok() -> Arc<Self> {
        Self::new(|_, _, _| Ok(CmdOutput::ok("")))
    }

    /// All recorded command lines, in order.
    pub fn cmdlines(&self) -> Vec<String> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .map(|c| c.cmdline.clone())
            .collect()
    }

    /// All stdin payloads that were sent, in order.
    pub fn stdins(&self) -> Vec<String> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter_map(|c| c.stdin.clone())
            .collect()
    }
}

#[cfg(test)]
impl CommandRunner for MockRunner {
    fn run(&self, program: &str, args: &[&str], stdin: Option<&str>) -> std::io::Result<CmdOutput> {
        let mut cmdline = program.to_string();
        for a in args {
            cmdline.push(' ');
            cmdline.push_str(a);
        }
        self.calls.lock().unwrap().push(RecordedCall {
            cmdline,
            stdin: stdin.map(str::to_string),
        });
        (self.responder)(program, args, stdin)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_system_runner_is_disabled_under_cfg_test() {
        let r = system_runner();
        let err = r.run("nft", &["list", "tables"], None).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn test_mock_runner_records_calls() {
        let m = MockRunner::all_ok();
        m.run("nft", &["-f", "-"], Some("flush ruleset")).unwrap();
        assert_eq!(m.cmdlines(), vec!["nft -f -".to_string()]);
        assert_eq!(m.stdins(), vec!["flush ruleset".to_string()]);
    }
}
