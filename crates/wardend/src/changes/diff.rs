//! A small line diff (Myers' O(ND) algorithm) and unified-diff output, for the
//! change viewer and the patch export. No external crate: the inputs are capped
//! (text files under 1 MB) and the edit distance is bounded, so the worst case
//! stays cheap; beyond the bound the diff falls back to "replace the changed
//! middle", which is still a correct (just not minimal) diff.
use std::collections::HashMap;

/// Lines of context around each change, as in `diff -u`.
pub const CONTEXT: usize = 3;
/// Largest edit distance searched before falling back to a whole-block replace.
pub const MAX_EDIT_DISTANCE: usize = 2000;

/// One step of an edit script, with 0-based line indexes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Equal(usize, usize),
    Delete(usize),
    Insert(usize),
}

/// Splits text into lines, each keeping its terminator (`\n` or `\r\n`), so
/// joining the lines gives back the exact text. The last line may lack one.
pub fn split_lines(s: &str) -> Vec<&str> {
    s.split_inclusive('\n').collect()
}

/// A line without its terminator.
pub fn strip_eol(l: &str) -> &str {
    let l = l.strip_suffix('\n').unwrap_or(l);
    l.strip_suffix('\r').unwrap_or(l)
}

/// The edit script turning `a` into `b`, and whether it is minimal (false when
/// the edit distance exceeded `max_d` and the changed middle was replaced whole).
pub fn diff_lines<'a>(a: &[&'a str], b: &[&'a str], max_d: usize) -> (Vec<Op>, bool) {
    // Common prefix and suffix first: most edits are local, and this keeps the
    // quadratic part of the algorithm small.
    let mut pre = 0;
    while pre < a.len() && pre < b.len() && a[pre] == b[pre] {
        pre += 1;
    }
    let mut suf = 0;
    while suf < a.len() - pre && suf < b.len() - pre && a[a.len() - 1 - suf] == b[b.len() - 1 - suf] {
        suf += 1;
    }
    let (am, bm) = (&a[pre..a.len() - suf], &b[pre..b.len() - suf]);
    // Intern lines so the inner loop compares integers.
    let mut ids: HashMap<&str, u32> = HashMap::new();
    let mut intern = |ls: &[&'a str]| -> Vec<u32> {
        ls.iter()
            .map(|l| {
                let n = ids.len() as u32;
                *ids.entry(*l).or_insert(n)
            })
            .collect()
    };
    let ai = intern(am);
    let bi = intern(bm);
    let mut ops: Vec<Op> = (0..pre).map(|i| Op::Equal(i, i)).collect();
    let minimal = match myers(&ai, &bi, max_d) {
        Some(mid) => {
            ops.extend(mid.into_iter().map(|o| match o {
                Op::Equal(x, y) => Op::Equal(x + pre, y + pre),
                Op::Delete(x) => Op::Delete(x + pre),
                Op::Insert(y) => Op::Insert(y + pre),
            }));
            true
        }
        None => {
            ops.extend((0..am.len()).map(|x| Op::Delete(x + pre)));
            ops.extend((0..bm.len()).map(|y| Op::Insert(y + pre)));
            false
        }
    };
    ops.extend((0..suf).map(|i| Op::Equal(a.len() - suf + i, b.len() - suf + i)));
    (ops, minimal)
}

/// Myers' greedy algorithm with a stored trace for the backtrack. The trace only
/// keeps the diagonals that can be reached at each step, so memory is O(D²).
fn myers(a: &[u32], b: &[u32], max_d: usize) -> Option<Vec<Op>> {
    let (n, m) = (a.len() as isize, b.len() as isize);
    if n == 0 || m == 0 {
        return Some((0..a.len()).map(Op::Delete).chain((0..b.len()).map(Op::Insert)).collect());
    }
    let lim = ((n + m) as usize).min(max_d) as isize;
    let off = lim + 1;
    let mut v = vec![0isize; (2 * off + 1) as usize];
    // trace[d] = the diagonals -(d+1)..=(d+1) of `v` before step d.
    let mut trace: Vec<Vec<isize>> = Vec::new();
    for d in 0..=lim {
        trace.push(v[(off - d - 1) as usize..=(off + d + 1) as usize].to_vec());
        let mut k = -d;
        while k <= d {
            let i = (off + k) as usize;
            let mut x = if k == -d || (k != d && v[i - 1] < v[i + 1]) { v[i + 1] } else { v[i - 1] + 1 };
            let mut y = x - k;
            while x < n && y < m && a[x as usize] == b[y as usize] {
                x += 1;
                y += 1;
            }
            v[i] = x;
            if x >= n && y >= m {
                return Some(backtrack(&trace, n, m));
            }
            k += 2;
        }
    }
    None
}

fn backtrack(trace: &[Vec<isize>], n: isize, m: isize) -> Vec<Op> {
    let mut out = Vec::new();
    let (mut x, mut y) = (n, m);
    for d in (0..trace.len() as isize).rev() {
        let v = &trace[d as usize];
        let at = |k: isize| v[(k + d + 1) as usize];
        let k = x - y;
        let prev_k = if k == -d || (k != d && at(k - 1) < at(k + 1)) { k + 1 } else { k - 1 };
        let prev_x = at(prev_k);
        let prev_y = prev_x - prev_k;
        while x > prev_x && y > prev_y {
            out.push(Op::Equal((x - 1) as usize, (y - 1) as usize));
            x -= 1;
            y -= 1;
        }
        if d > 0 {
            if x == prev_x {
                out.push(Op::Insert(prev_y as usize));
            } else {
                out.push(Op::Delete(prev_x as usize));
            }
        }
        x = prev_x;
        y = prev_y;
    }
    out.reverse();
    out
}

/// One line of a hunk: `' '`, `'-'` or `'+'`, the 1-based line numbers on each
/// side (where it exists), and the text without its line terminator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HunkLine {
    pub tag: char,
    pub old_no: Option<usize>,
    pub new_no: Option<usize>,
    /// The line exactly as in the file, including its terminator (if any).
    pub raw: String,
}

#[derive(Debug, Clone)]
pub struct Hunk {
    pub old_start: usize,
    pub old_len: usize,
    pub new_start: usize,
    pub new_len: usize,
    pub lines: Vec<HunkLine>,
}

/// Groups an edit script into unified-diff hunks with `ctx` lines of context.
pub fn hunks(a: &[&str], b: &[&str], ops: &[Op], ctx: usize) -> Vec<Hunk> {
    let changed: Vec<usize> = ops.iter().enumerate().filter(|(_, o)| !matches!(o, Op::Equal(..))).map(|(i, _)| i).collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < changed.len() {
        // Extend the group while the gap between two changes is small enough to share context.
        let mut j = i;
        while j + 1 < changed.len() && changed[j + 1] - changed[j] <= 2 * ctx + 1 {
            j += 1;
        }
        let start = changed[i].saturating_sub(ctx);
        let end = (changed[j] + ctx + 1).min(ops.len());
        let mut h = Hunk { old_start: 0, old_len: 0, new_start: 0, new_len: 0, lines: Vec::new() };
        // Line numbers at the start of the hunk: count what precedes it.
        let (mut o, mut nn) = (0usize, 0usize);
        for op in &ops[..start] {
            match op {
                Op::Equal(..) => {
                    o += 1;
                    nn += 1;
                }
                Op::Delete(_) => o += 1,
                Op::Insert(_) => nn += 1,
            }
        }
        for op in &ops[start..end] {
            match *op {
                Op::Equal(x, y) => {
                    h.lines.push(HunkLine { tag: ' ', old_no: Some(x + 1), new_no: Some(y + 1), raw: a[x].to_string() });
                    h.old_len += 1;
                    h.new_len += 1;
                }
                Op::Delete(x) => {
                    h.lines.push(HunkLine { tag: '-', old_no: Some(x + 1), new_no: None, raw: a[x].to_string() });
                    h.old_len += 1;
                }
                Op::Insert(y) => {
                    h.lines.push(HunkLine { tag: '+', old_no: None, new_no: Some(y + 1), raw: b[y].to_string() });
                    h.new_len += 1;
                }
            }
        }
        // Unified diff convention: a range of length 0 starts at the line before it.
        h.old_start = if h.old_len == 0 { o } else { o + 1 };
        h.new_start = if h.new_len == 0 { nn } else { nn + 1 };
        out.push(h);
        i = j + 1;
    }
    out
}

fn range(start: usize, len: usize) -> String {
    if len == 1 {
        format!("{start}")
    } else {
        format!("{start},{len}")
    }
}

/// Renders hunks as unified-diff text (without the `---`/`+++` header).
pub fn render_hunks(hs: &[Hunk]) -> String {
    let mut s = String::new();
    for h in hs {
        s.push_str(&format!("@@ -{} +{} @@\n", range(h.old_start, h.old_len), range(h.new_start, h.new_len)));
        for l in &h.lines {
            s.push(l.tag);
            s.push_str(&l.raw);
            if !l.raw.ends_with('\n') {
                s.push_str("\n\\ No newline at end of file\n");
            }
        }
    }
    s
}

/// The complete unified diff between two texts, or an empty string when they are equal.
pub fn unified(old: &str, new: &str, old_name: &str, new_name: &str) -> String {
    let (a, b) = (split_lines(old), split_lines(new));
    let (ops, _) = diff_lines(&a, &b, MAX_EDIT_DISTANCE);
    let hs = hunks(&a, &b, &ops, CONTEXT);
    if hs.is_empty() {
        return String::new();
    }
    format!("--- {old_name}\n+++ {new_name}\n{}", render_hunks(&hs))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Applies an edit script, to check it really turns `a` into `b`.
    fn apply(a: &[&str], b: &[&str], ops: &[Op]) -> Vec<String> {
        let mut out = vec![];
        for o in ops {
            match *o {
                Op::Equal(x, y) => {
                    assert_eq!(a[x], b[y]);
                    out.push(a[x].to_string());
                }
                Op::Insert(y) => out.push(b[y].to_string()),
                Op::Delete(_) => {}
            }
        }
        out
    }

    fn check(a: &str, b: &str) -> usize {
        let (la, lb) = (split_lines(a), split_lines(b));
        let (ops, minimal) = diff_lines(&la, &lb, MAX_EDIT_DISTANCE);
        assert!(minimal);
        assert_eq!(apply(&la, &lb, &ops).concat(), b);
        // every old line is consumed exactly once, in order
        let olds: Vec<usize> = ops.iter().filter_map(|o| match o { Op::Equal(x, _) | Op::Delete(x) => Some(*x), _ => None }).collect();
        assert_eq!(olds, (0..la.len()).collect::<Vec<_>>());
        ops.iter().filter(|o| !matches!(o, Op::Equal(..))).count()
    }

    #[test]
    fn edit_scripts_are_correct_and_minimal() {
        assert_eq!(check("", ""), 0);
        assert_eq!(check("a\nb\nc\n", "a\nb\nc\n"), 0);
        assert_eq!(check("", "x\ny\n"), 2);
        assert_eq!(check("x\ny\n", ""), 2);
        assert_eq!(check("a\nb\nc\n", "a\nx\nc\n"), 2);
        assert_eq!(check("a\nb\nc\nd\n", "b\nc\nd\ne\n"), 2);
        // the classic example from Myers' paper: ABCABBA -> CBABAC, D = 5
        let a = "A\nB\nC\nA\nB\nB\nA\n";
        let b = "C\nB\nA\nB\nA\nC\n";
        assert_eq!(check(a, b), 5);
        // last line without newline
        assert_eq!(check("a\nb", "a\nb\n"), 2);
    }

    #[test]
    fn falls_back_when_too_different() {
        let a: String = (0..300).map(|i| format!("a{i}\n")).collect();
        let b: String = (0..300).map(|i| format!("b{i}\n")).collect();
        let (la, lb) = (split_lines(&a), split_lines(&b));
        let (ops, minimal) = diff_lines(&la, &lb, 10);
        assert!(!minimal);
        assert_eq!(apply(&la, &lb, &ops).concat(), b);
    }

    #[test]
    fn unified_output_matches_diff_u() {
        let old = "one\ntwo\nthree\nfour\nfive\nsix\nseven\neight\nnine\nten\n";
        let new = "one\ntwo\nthree\nFOUR\nfive\nsix\nseven\neight\nnine\nten\neleven\n";
        let u = unified(old, new, "a/f.txt", "b/f.txt");
        let want = "--- a/f.txt\n+++ b/f.txt\n@@ -1,10 +1,11 @@\n one\n two\n three\n-four\n+FOUR\n five\n six\n seven\n eight\n nine\n ten\n+eleven\n";
        assert_eq!(u, want);
        // far-apart changes make two hunks
        let old: String = (1..=20).map(|i| format!("{i}\n")).collect();
        let new: String = (1..=20).map(|i| match i { 2 => "two\n".to_string(), 19 => "nineteen\n".to_string(), _ => format!("{i}\n") }).collect();
        let u = unified(&old, &new, "a", "b");
        assert_eq!(u.matches("@@ -").count(), 2, "{u}");
        assert!(u.contains("@@ -1,5 +1,5 @@"), "{u}");
        assert!(u.contains("@@ -16,5 +16,5 @@"), "{u}");
        assert_eq!(unified("same\n", "same\n", "a", "b"), "");
    }

    #[test]
    fn creation_deletion_and_missing_newline() {
        assert_eq!(unified("", "hi\n", "/dev/null", "b/x"), "--- /dev/null\n+++ b/x\n@@ -0,0 +1 @@\n+hi\n");
        assert_eq!(unified("hi\n", "", "a/x", "/dev/null"), "--- a/x\n+++ /dev/null\n@@ -1 +0,0 @@\n-hi\n");
        let u = unified("a\nb", "a\nc", "a/x", "b/x");
        assert_eq!(u, "--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n a\n-b\n\\ No newline at end of file\n+c\n\\ No newline at end of file\n");
        // CRLF is kept exactly
        let u = unified("a\r\nb\r\n", "a\r\nc\r\n", "a/x", "b/x");
        assert!(u.contains("-b\r\n+c\r\n"), "{u:?}");
        assert_eq!(strip_eol("x\r\n"), "x");
    }

    #[test]
    fn hunk_line_numbers() {
        let a = split_lines("1\n2\n3\n");
        let b = split_lines("1\n2\nX\n3\n");
        let (ops, _) = diff_lines(&a, &b, 100);
        let hs = hunks(&a, &b, &ops, 1);
        assert_eq!(hs.len(), 1);
        let l: Vec<(char, Option<usize>, Option<usize>)> = hs[0].lines.iter().map(|l| (l.tag, l.old_no, l.new_no)).collect();
        assert_eq!(l, vec![(' ', Some(2), Some(2)), ('+', None, Some(3)), (' ', Some(3), Some(4))]);
    }
}
