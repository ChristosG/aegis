//! Minimal unified diff for `--dry-run` output (line based, LCS).

/// Lines of context around each change.
const CONTEXT: usize = 2;
/// Above this many cells the LCS table is not built; the whole file is
/// shown as replaced instead (config files are far smaller).
const MAX_CELLS: usize = 4_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Keep,
    Del,
    Add,
}

/// Unified diff of `old` -> `new` for `path`. `old = None` means the file
/// is created. Empty when nothing changes.
pub fn unified_diff(old: Option<&str>, new: &str, path: &str) -> String {
    let a: Vec<&str> = old.map(|o| o.lines().collect()).unwrap_or_default();
    let b: Vec<&str> = new.lines().collect();
    if old == Some(new) {
        return String::new();
    }
    let ops = edit_script(&a, &b);
    let mut out = match old {
        Some(_) => format!("--- {path}\n+++ {path}\n"),
        None => format!("--- /dev/null\n+++ {path} (new file)\n"),
    };

    // Positions (index into ops) of changes, grouped into hunks.
    let changed: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter(|(_, (op, _))| *op != Op::Keep)
        .map(|(i, _)| i)
        .collect();
    let mut i = 0;
    while i < changed.len() {
        let start = changed[i].saturating_sub(CONTEXT);
        let mut end = changed[i];
        while i < changed.len() && changed[i] <= end + 2 * CONTEXT + 1 {
            end = changed[i];
            i += 1;
        }
        let end = (end + CONTEXT + 1).min(ops.len());
        let (mut a_line, mut b_line) = (1, 1);
        for (op, _) in &ops[..start] {
            match op {
                Op::Keep => {
                    a_line += 1;
                    b_line += 1;
                }
                Op::Del => a_line += 1,
                Op::Add => b_line += 1,
            }
        }
        let a_len = ops[start..end]
            .iter()
            .filter(|(o, _)| *o != Op::Add)
            .count();
        let b_len = ops[start..end]
            .iter()
            .filter(|(o, _)| *o != Op::Del)
            .count();
        let a_start = if a_len == 0 { a_line - 1 } else { a_line };
        let b_start = if b_len == 0 { b_line - 1 } else { b_line };
        out.push_str(&format!("@@ -{a_start},{a_len} +{b_start},{b_len} @@\n"));
        for (op, text) in &ops[start..end] {
            let sign = match op {
                Op::Keep => ' ',
                Op::Del => '-',
                Op::Add => '+',
            };
            out.push(sign);
            out.push_str(text);
            out.push('\n');
        }
    }
    out
}

fn edit_script<'a>(a: &[&'a str], b: &[&'a str]) -> Vec<(Op, &'a str)> {
    // Common prefix and suffix first: the edits here are small.
    let pre = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let suf = a[pre..]
        .iter()
        .rev()
        .zip(b[pre..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let (am, bm) = (&a[pre..a.len() - suf], &b[pre..b.len() - suf]);
    let mut ops: Vec<(Op, &str)> = a[..pre].iter().map(|l| (Op::Keep, *l)).collect();

    if (am.len() + 1) * (bm.len() + 1) > MAX_CELLS {
        ops.extend(am.iter().map(|l| (Op::Del, *l)));
        ops.extend(bm.iter().map(|l| (Op::Add, *l)));
    } else {
        // lcs[i][j] = LCS length of am[i..] and bm[j..].
        let w = bm.len() + 1;
        let mut lcs = vec![0u32; (am.len() + 1) * w];
        for i in (0..am.len()).rev() {
            for j in (0..bm.len()).rev() {
                lcs[i * w + j] = if am[i] == bm[j] {
                    lcs[(i + 1) * w + j + 1] + 1
                } else {
                    lcs[(i + 1) * w + j].max(lcs[i * w + j + 1])
                };
            }
        }
        let (mut i, mut j) = (0, 0);
        while i < am.len() || j < bm.len() {
            if i < am.len() && j < bm.len() && am[i] == bm[j] {
                ops.push((Op::Keep, am[i]));
                i += 1;
                j += 1;
            } else if i < am.len() && (j == bm.len() || lcs[(i + 1) * w + j] >= lcs[i * w + j + 1])
            {
                // Deletions first, like diff(1).
                ops.push((Op::Del, am[i]));
                i += 1;
            } else {
                ops.push((Op::Add, bm[j]));
                j += 1;
            }
        }
    }
    ops.extend(a[a.len() - suf..].iter().map(|l| (Op::Keep, *l)));
    ops
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insertion_hunk_with_context() {
        let old = "a\nb\nc\nd\ne\nf\n";
        let new = "a\nb\nc\nX\nd\ne\nf\n";
        let d = unified_diff(Some(old), new, "f.conf");
        assert_eq!(
            d,
            "--- f.conf\n+++ f.conf\n@@ -2,4 +2,5 @@\n b\n c\n+X\n d\n e\n"
        );
    }

    #[test]
    fn replacement_and_new_file_and_no_change() {
        let d = unified_diff(
            Some("x = 1\nenabled = false\ny = 2\n"),
            "x = 1\nenabled = true\ny = 2\n",
            "t",
        );
        assert!(d.contains("-enabled = false\n+enabled = true\n"), "{d}");
        let n = unified_diff(None, "include /x;\n", "new.conf");
        assert_eq!(
            n,
            "--- /dev/null\n+++ new.conf (new file)\n@@ -0,0 +1,1 @@\n+include /x;\n"
        );
        assert_eq!(unified_diff(Some("same\n"), "same\n", "s"), "");
    }

    #[test]
    fn distant_changes_make_two_hunks() {
        let old: String = (0..20).map(|i| format!("l{i}\n")).collect();
        let new = old.replace("l2\n", "L2\n").replace("l17\n", "L17\n");
        let d = unified_diff(Some(&old), &new, "f");
        assert_eq!(d.matches("@@ ").count(), 2, "{d}");
    }
}
