use std::collections::HashMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

/// Upper bound on bytes read in one call. A daemon that was stopped for a
/// day can come back to a log that grew by gigabytes; the oldest part of
/// such a backlog is skipped (with a warning) instead of loaded into memory.
pub const MAX_READ_BYTES: u64 = 32 * 1024 * 1024;

/// Tracks byte offsets for log files across scans so modules only process
/// new lines instead of re-reading the full history every time.
///
/// Reads are byte-exact: each call seeks to the saved offset, reads only
/// the bytes appended since, and advances the offset to the end of the last
/// *complete* line, so a line the writer is still in the middle of is
/// returned whole on the next call. Rotation is detected by a changed inode
/// or a file shorter than the saved offset.
#[derive(Debug, Serialize, Deserialize, Default)]
pub struct LogCursors {
    offsets: HashMap<String, u64>,
    /// Inode of each file when its offset was recorded (absent in cursor
    /// files written before v4; adopted on the next read).
    #[serde(default)]
    inodes: HashMap<String, u64>,
    /// Set when an offset changed since load, so an idle scan does not
    /// rewrite the cursor file.
    #[serde(skip)]
    dirty: bool,
}

impl LogCursors {
    /// Load cursors from a JSON file. Returns default if file doesn't exist.
    pub fn load(path: &Path) -> Self {
        if path.exists() {
            fs::read_to_string(path)
                .ok()
                .and_then(|json| serde_json::from_str(&json).ok())
                .unwrap_or_default()
        } else {
            Self::default()
        }
    }

    /// Save cursors to a JSON file (atomically, and only if they changed).
    pub fn save(&self, path: &Path) -> Result<()> {
        if !self.dirty && path.exists() {
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(&self)?;
        let tmp = path.with_extension("json.tmp");
        {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(json.as_bytes())?;
        }
        fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Saved byte offset for `file_path`, if any.
    pub fn offset(&self, file_path: &Path) -> Option<u64> {
        self.offsets.get(&*file_path.to_string_lossy()).copied()
    }

    fn set(&mut self, key: String, offset: u64, inode: u64) {
        if self.offsets.get(&key) != Some(&offset) || self.inodes.get(&key) != Some(&inode) {
            self.dirty = true;
        }
        self.offsets.insert(key.clone(), offset);
        self.inodes.insert(key, inode);
    }

    /// Read lines from a log file with incremental tracking.
    ///
    /// - First scan (no saved offset): reads the last `tail_lines` complete
    ///   lines (scanning backwards from EOF, never the whole file)
    /// - Subsequent scans: reads only bytes appended since the last scan
    /// - Rotation (new inode, or file smaller than the saved offset): reads
    ///   the new file from the beginning
    ///
    /// Invalid UTF-8 is replaced (U+FFFD) rather than ending the read.
    pub fn read_lines(&mut self, file_path: &Path, tail_lines: usize) -> Result<Vec<String>> {
        let key = file_path.to_string_lossy().to_string();
        let mut file = fs::File::open(file_path)?; // nosemgrep: rust.actix.path-traversal.tainted-path.tainted-path
        let meta = file.metadata()?;
        let file_len = meta.len();
        let inode = meta.ino();

        // `fresh`: first read of this file or of a rotated file. Its last
        // line is taken even without a trailing newline (a file read for the
        // first time is assumed settled); on incremental reads an
        // unterminated line is held back until the writer finishes it.
        let (start, fresh) = match self.offsets.get(&key).copied() {
            Some(saved) => {
                let rotated =
                    self.inodes.get(&key).is_some_and(|&i| i != inode) || saved > file_len;
                if rotated {
                    debug!(path = %key, "Log file rotated, reading from beginning");
                    (0, true)
                } else {
                    (saved, false)
                }
            }
            None => {
                let start = tail_start(&mut file, file_len, tail_lines)?;
                debug!(path = %key, from = start, "Initial scan: reading last {} line(s)", tail_lines);
                (start, true)
            }
        };

        let mut from = start;
        if file_len.saturating_sub(from) > MAX_READ_BYTES {
            from = file_len - MAX_READ_BYTES;
            warn!(
                path = %key,
                skipped_bytes = from - start,
                "Log backlog larger than {} MiB; skipping the oldest part",
                MAX_READ_BYTES / (1024 * 1024)
            );
        }
        let skip_partial_first = from != start;

        let mut buf = Vec::new();
        file.seek(SeekFrom::Start(from))?;
        (&mut file).take(file_len - from).read_to_end(&mut buf)?;

        // Consume only complete lines; a trailing partial line stays for
        // the next call.
        let complete = match buf.iter().rposition(|&b| b == b'\n') {
            _ if fresh => buf.len(),
            Some(i) => i + 1,
            None => 0,
        };
        let mut body = &buf[..complete];
        if skip_partial_first {
            // We jumped into the middle of a line: drop up to the first '\n'.
            match body.iter().position(|&b| b == b'\n') {
                Some(i) => body = &body[i + 1..],
                None => body = &[],
            }
        }
        let lines: Vec<String> = body
            .split(|&b| b == b'\n')
            .filter(|l| !l.is_empty())
            .map(|l| {
                let l = l.strip_suffix(b"\r").unwrap_or(l);
                String::from_utf8_lossy(l).into_owned()
            })
            .collect();
        debug!(
            path = %key,
            new_lines = lines.len(),
            bytes = complete,
            "Incremental read: {} new line(s)",
            lines.len()
        );
        self.set(key, from + complete as u64, inode);
        Ok(lines)
    }

    /// Derive the cursor file path for a given module name.
    /// Stored in `<data_dir>/cursor_{module}.json`.
    pub fn path_for_module(module_name: &str, data_dir: &Path) -> PathBuf {
        data_dir.join(format!("cursor_{}.json", module_name))
    }
}

/// Byte offset where the last `n` complete lines of the file begin, found
/// by scanning backwards in 64 KiB blocks (never more than
/// [`MAX_READ_BYTES`] from the end, and never reading the whole file).
fn tail_start(file: &mut fs::File, file_len: u64, n: usize) -> Result<u64> {
    const BLOCK: u64 = 64 * 1024;
    if n == 0 {
        return Ok(file_len);
    }
    let floor = file_len.saturating_sub(MAX_READ_BYTES);
    // Counting every '\n' from the end: the (n+1)-th one closes the line
    // just before the last n lines. An unterminated last line counts as
    // one of the n.
    let mut last = [0u8; 1];
    if file_len > 0 {
        file.seek(SeekFrom::Start(file_len - 1))?;
        file.read_exact(&mut last)?;
    }
    let n = if file_len > 0 && last[0] != b'\n' {
        n - 1
    } else {
        n
    };
    let mut newlines = 0usize;
    let mut earliest_newline = None;
    let mut pos = file_len;
    let mut buf = vec![0u8; BLOCK as usize];
    while pos > floor {
        let size = (pos - floor).min(BLOCK);
        pos -= size;
        file.seek(SeekFrom::Start(pos))?;
        let chunk = &mut buf[..size as usize];
        file.read_exact(chunk)?;
        for i in (0..chunk.len()).rev() {
            if chunk[i] == b'\n' {
                let abs = pos + i as u64;
                newlines += 1;
                if newlines > n {
                    return Ok(abs + 1);
                }
                earliest_newline = Some(abs);
            }
        }
    }
    if floor == 0 {
        return Ok(0);
    }
    // Capped: start at a line boundary, not mid-line.
    Ok(earliest_newline.map_or(file_len, |nl| nl + 1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_first_read_gets_tail_lines() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("test.log");

        // Write 20 lines
        let mut content = String::new();
        for i in 0..20 {
            content.push_str(&format!("line {}\n", i));
        }
        std::fs::write(&log_path, &content).unwrap();

        let mut cursors = LogCursors::default();
        let lines = cursors.read_lines(&log_path, 5).unwrap();

        // Should get last 5 lines
        assert_eq!(lines.len(), 5);
        assert_eq!(lines[0], "line 15");
        assert_eq!(lines[4], "line 19");
    }

    #[test]
    fn test_incremental_read_gets_new_lines_only() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("test.log");

        // Write initial content
        let mut content = String::new();
        for i in 0..10 {
            content.push_str(&format!("line {}\n", i));
        }
        std::fs::write(&log_path, &content).unwrap();

        let mut cursors = LogCursors::default();

        // First read
        let lines = cursors.read_lines(&log_path, 100).unwrap();
        assert_eq!(lines.len(), 10);

        // Append new lines
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&log_path)
            .unwrap();
        use std::io::Write;
        writeln!(file, "new line 1").unwrap();
        writeln!(file, "new line 2").unwrap();
        drop(file);

        // Second read — should only get the 2 new lines
        let lines = cursors.read_lines(&log_path, 100).unwrap();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], "new line 1");
        assert_eq!(lines[1], "new line 2");
    }

    #[test]
    fn test_log_rotation_resets_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("test.log");

        // Write large initial content
        let content: String = (0..100).map(|i| format!("line {}\n", i)).collect();
        std::fs::write(&log_path, &content).unwrap();

        let mut cursors = LogCursors::default();
        let _ = cursors.read_lines(&log_path, 100).unwrap();

        // Simulate log rotation: replace with smaller file
        std::fs::write(&log_path, "rotated line 1\nrotated line 2\n").unwrap();

        let lines = cursors.read_lines(&log_path, 100).unwrap();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], "rotated line 1");
    }

    #[test]
    fn test_save_and_load_cursors() {
        let dir = tempfile::tempdir().unwrap();
        let cursor_path = dir.path().join("cursors.json");
        let log_path = dir.path().join("test.log");

        std::fs::write(&log_path, "line 1\nline 2\n").unwrap();

        let mut cursors = LogCursors::default();
        let _ = cursors.read_lines(&log_path, 100).unwrap();
        cursors.save(&cursor_path).unwrap();

        // Load from disk
        let loaded = LogCursors::load(&cursor_path);
        let key = log_path.to_string_lossy().to_string();
        assert!(loaded.offsets.contains_key(&key));
    }

    #[test]
    fn test_no_new_lines_returns_empty() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("test.log");

        std::fs::write(&log_path, "line 1\nline 2\n").unwrap();

        let mut cursors = LogCursors::default();
        let _ = cursors.read_lines(&log_path, 100).unwrap();

        // Read again with no changes — should get 0 lines
        let lines = cursors.read_lines(&log_path, 100).unwrap();
        assert_eq!(lines.len(), 0);
    }

    fn append(path: &Path, text: &str) {
        let mut f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        f.write_all(text.as_bytes()).unwrap();
    }

    #[test]
    fn partial_line_is_held_until_complete() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("access.log");
        std::fs::write(&log, "a\n").unwrap();
        let mut c = LogCursors::default();
        assert_eq!(c.read_lines(&log, 100).unwrap(), vec!["a"]);

        // The writer is mid-line: nothing is returned and the cursor stays.
        append(&log, "1.2.3.4 - - \"GET /par");
        assert!(c.read_lines(&log, 100).unwrap().is_empty());
        assert_eq!(c.offset(&log), Some(2));

        append(&log, "tial HTTP/1.1\" 200\r\nnext\n");
        assert_eq!(
            c.read_lines(&log, 100).unwrap(),
            vec!["1.2.3.4 - - \"GET /partial HTTP/1.1\" 200", "next"]
        );
        assert_eq!(c.offset(&log), Some(std::fs::metadata(&log).unwrap().len()));
    }

    #[test]
    fn incremental_read_starts_at_saved_byte_offset() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("access.log");
        // A large history that must never be re-read.
        let history: String = (0..50_000).map(|i| format!("old {i}\n")).collect();
        std::fs::write(&log, &history).unwrap();
        let mut c = LogCursors::default();
        let first = c.read_lines(&log, 10).unwrap();
        assert_eq!(first.len(), 10);
        assert_eq!(first[9], "old 49999");
        assert_eq!(c.offset(&log), Some(history.len() as u64));

        // Overwrite the history in place (same length, same inode): a reader
        // that re-read old bytes would now see "XXX" lines.
        let scrubbed = history.replace("old", "XXX");
        let mut f = std::fs::OpenOptions::new().write(true).open(&log).unwrap();
        f.write_all(scrubbed.as_bytes()).unwrap();
        drop(f);
        append(&log, "new 1\nnew 2\n");
        assert_eq!(c.read_lines(&log, 10).unwrap(), vec!["new 1", "new 2"]);
    }

    #[test]
    fn rotation_by_inode_is_detected_even_if_new_file_is_larger() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("access.log");
        std::fs::write(&log, "a\nb\n").unwrap();
        let mut c = LogCursors::default();
        c.read_lines(&log, 100).unwrap();
        // logrotate: rename, create a fresh file that is already longer.
        std::fs::rename(&log, dir.path().join("access.log.1")).unwrap();
        std::fs::write(&log, "rotated 1\nrotated 2\nrotated 3\n").unwrap();
        assert_eq!(
            c.read_lines(&log, 100).unwrap(),
            vec!["rotated 1", "rotated 2", "rotated 3"]
        );
    }

    #[test]
    fn invalid_utf8_does_not_stop_the_read() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("access.log");
        std::fs::write(&log, b"ok 1\nbad \xff\xfe\nok 2\n").unwrap();
        let mut c = LogCursors::default();
        let lines = c.read_lines(&log, 100).unwrap();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[2], "ok 2");
    }

    #[test]
    fn tail_with_trailing_partial_line() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("access.log");
        std::fs::write(&log, "l1\nl2\nl3\npartial").unwrap();
        let mut c = LogCursors::default();
        // A first read takes the unterminated last line as a line.
        assert_eq!(c.read_lines(&log, 2).unwrap(), vec!["l3", "partial"]);
        append(&log, "\nl5\n");
        assert_eq!(c.read_lines(&log, 2).unwrap(), vec!["l5"]);
    }

    #[test]
    fn idle_scan_does_not_rewrite_cursor_file() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("access.log");
        let cursor = dir.path().join("cursor_web.json");
        std::fs::write(&log, "a\n").unwrap();
        let mut c = LogCursors::default();
        c.read_lines(&log, 100).unwrap();
        c.save(&cursor).unwrap();

        let mut c = LogCursors::load(&cursor);
        assert!(c.read_lines(&log, 100).unwrap().is_empty());
        std::fs::remove_file(&cursor).unwrap();
        std::fs::write(&cursor, "sentinel").unwrap();
        c.save(&cursor).unwrap();
        assert_eq!(std::fs::read_to_string(&cursor).unwrap(), "sentinel");
    }

    #[test]
    fn huge_backlog_is_capped_at_a_line_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("access.log");
        std::fs::write(&log, "a\n").unwrap();
        let mut c = LogCursors::default();
        c.read_lines(&log, 100).unwrap();
        // Sparse 40 MiB gap of NULs, then two lines.
        let f = std::fs::OpenOptions::new().write(true).open(&log).unwrap();
        f.set_len(40 * 1024 * 1024).unwrap();
        drop(f);
        append(&log, "x\ny\n");
        // "x" shares a line with the skipped backlog, so only "y" is whole.
        assert_eq!(c.read_lines(&log, 100).unwrap(), vec!["y"]);
        assert_eq!(c.offset(&log), Some(std::fs::metadata(&log).unwrap().len()));
    }
}
