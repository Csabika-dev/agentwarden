//! Changes a JSON file as text: adds or removes one member or one array element and leaves
//! every other byte alone (the person's layout, key order and comments). Comments and
//! trailing commas are understood, because some tools' settings files allow them.
//!
//! Adding and then removing the same thing gives back the original bytes.
use anyhow::{anyhow, bail, ensure, Result};
use serde_json::Value;

/// A JSON value to write, with its keys in the order given.
#[derive(Debug, Clone, PartialEq)]
pub enum J {
    Obj(Vec<(String, J)>),
    Arr(Vec<J>),
    Val(Value),
}

impl From<&str> for J {
    fn from(v: &str) -> Self {
        J::Val(v.into())
    }
}

impl From<String> for J {
    fn from(v: String) -> Self {
        J::Val(v.into())
    }
}

impl From<u64> for J {
    fn from(v: u64) -> Self {
        J::Val(v.into())
    }
}

impl From<bool> for J {
    fn from(v: bool) -> Self {
        J::Val(v.into())
    }
}

/// `obj([("type", "command".into()), …])`
pub fn obj<const N: usize>(pairs: [(&str, J); N]) -> J {
    J::Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

pub fn arr<const N: usize>(items: [J; N]) -> J {
    J::Arr(items.into())
}

impl J {
    pub fn to_value(&self) -> Value {
        match self {
            J::Obj(pairs) => Value::Object(pairs.iter().map(|(k, v)| (k.clone(), v.to_value())).collect()),
            J::Arr(items) => Value::Array(items.iter().map(J::to_value).collect()),
            J::Val(v) => v.clone(),
        }
    }

    /// Pretty text. `indent` is the indentation of the line the value starts on.
    pub fn render(&self, indent: &str, unit: &str, nl: &str) -> String {
        let inner = format!("{indent}{unit}");
        let lines = |open: char, close: char, parts: Vec<String>| format!("{open}{nl}{}{nl}{indent}{close}", parts.join(&format!(",{nl}")));
        match self {
            J::Val(v) => serde_json::to_string(v).unwrap_or_default(),
            J::Arr(items) if items.iter().all(|i| matches!(i, J::Val(_))) => {
                format!("[{}]", items.iter().map(|i| i.render("", unit, nl)).collect::<Vec<_>>().join(", "))
            }
            J::Obj(pairs) if pairs.is_empty() => "{}".into(),
            J::Arr(items) => lines('[', ']', items.iter().map(|i| format!("{inner}{}", i.render(&inner, unit, nl))).collect()),
            J::Obj(pairs) => lines('{', '}', pairs.iter().map(|(k, v)| format!("{inner}{}: {}", Value::from(k.as_str()), v.render(&inner, unit, nl))).collect()),
        }
    }

    /// A whole new file.
    pub fn file(&self) -> String {
        format!("{}\n", self.render("", "  ", "\n"))
    }
}

#[derive(Debug, Clone)]
pub struct Node {
    pub start: usize,
    /// One past the last byte.
    pub end: usize,
    pub kind: Kind,
    /// Where the comma after the last child is, when the container ends with one.
    trailing_comma: Option<usize>,
}

#[derive(Debug, Clone)]
pub enum Kind {
    Object(Vec<Member>),
    Array(Vec<Node>),
    Scalar,
}

#[derive(Debug, Clone)]
pub struct Member {
    pub key: String,
    /// Where the key's opening quote is.
    pub start: usize,
    pub value: Node,
}

/// One step into a document: a member of an object or an element of an array.
#[derive(Debug, Clone, Copy)]
pub enum Seg<'a> {
    Key(&'a str),
    Idx(usize),
}

const MAX_DEPTH: usize = 64;

struct Parser<'a> {
    text: &'a str,
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    /// Skips spaces and comments.
    fn skip(&mut self) -> Result<()> {
        loop {
            while self.peek().is_some_and(|b| b.is_ascii_whitespace()) {
                self.i += 1;
            }
            if self.s[self.i..].starts_with(b"//") {
                while self.peek().is_some_and(|b| b != b'\n') {
                    self.i += 1;
                }
            } else if self.s[self.i..].starts_with(b"/*") {
                let close = self.text[self.i + 2..].find("*/").ok_or_else(|| anyhow!("a comment is not closed"))?;
                self.i += close + 4;
            } else {
                return Ok(());
            }
        }
    }

    /// At an opening quote: moves past the closing one.
    fn string(&mut self) -> Result<()> {
        self.i += 1;
        loop {
            match self.peek().ok_or_else(|| anyhow!("a text value is not closed"))? {
                b'"' => {
                    self.i += 1;
                    return Ok(());
                }
                b'\\' => self.i += 2,
                b'\n' => bail!("a text value is not closed"),
                _ => self.i += 1,
            }
        }
    }

    fn value(&mut self, depth: usize) -> Result<Node> {
        ensure!(depth < MAX_DEPTH, "nested too deeply");
        self.skip()?;
        let start = self.i;
        let open = self.peek().ok_or_else(|| anyhow!("ends too early"))?;
        if open == b'{' || open == b'[' {
            let close = if open == b'{' { b'}' } else { b']' };
            self.i += 1;
            let (mut members, mut items, mut trailing_comma) = (vec![], vec![], None);
            loop {
                self.skip()?;
                if self.peek() == Some(close) {
                    self.i += 1;
                    break;
                }
                ensure!((members.is_empty() && items.is_empty()) || trailing_comma.is_some(), "a comma is missing at byte {}", self.i);
                trailing_comma = None;
                if open == b'{' {
                    ensure!(self.peek() == Some(b'"'), "a name in quotes is expected at byte {}", self.i);
                    let key_start = self.i;
                    self.string()?;
                    let key: String = serde_json::from_str(self.text.get(key_start..self.i).unwrap_or_default())?;
                    self.skip()?;
                    ensure!(self.peek() == Some(b':'), "a colon is expected at byte {}", self.i);
                    self.i += 1;
                    members.push(Member { key, start: key_start, value: self.value(depth + 1)? });
                } else {
                    items.push(self.value(depth + 1)?);
                }
                self.skip()?;
                if self.peek() == Some(b',') {
                    trailing_comma = Some(self.i);
                    self.i += 1;
                }
            }
            let kind = if open == b'{' { Kind::Object(members) } else { Kind::Array(items) };
            return Ok(Node { start, end: self.i, kind, trailing_comma });
        }
        if open == b'"' {
            self.string()?;
        } else {
            while self.peek().is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) {
                self.i += 1;
            }
        }
        let token = self.text.get(start..self.i).unwrap_or_default();
        serde_json::from_str::<Value>(token).map_err(|_| anyhow!("unexpected text at byte {start}"))?;
        Ok(Node { start, end: self.i, kind: Kind::Scalar, trailing_comma: None })
    }
}

/// Reads a document. Fails on anything that is not JSON (comments and trailing commas allowed).
pub fn parse(text: &str) -> Result<Node> {
    let mut p = Parser { text, s: text.as_bytes(), i: if text.starts_with('\u{feff}') { 3 } else { 0 } };
    let root = p.value(0)?;
    p.skip()?;
    ensure!(p.i == text.len(), "unexpected text after the end at byte {}", p.i);
    Ok(root)
}

fn node_value(text: &str, node: &Node) -> Result<Value> {
    Ok(match &node.kind {
        Kind::Object(members) => Value::Object(members.iter().map(|m| Ok((m.key.clone(), node_value(text, &m.value)?))).collect::<Result<_>>()?),
        Kind::Array(items) => Value::Array(items.iter().map(|i| node_value(text, i)).collect::<Result<_>>()?),
        Kind::Scalar => serde_json::from_str(&text[node.start..node.end])?,
    })
}

/// The document as a value (for reading; comments are dropped).
pub fn value(text: &str) -> Result<Value> {
    node_value(text, &parse(text)?)
}

/// The line in which a part of a document begins.
pub fn line(text: &str, path: &[Seg]) -> Option<usize> {
    find(&parse(text).ok()?, path).map(|node| 1 + text[..node.start].matches('\n').count())
}

fn step<'a>(node: &'a Node, seg: Seg) -> Option<&'a Node> {
    match (seg, &node.kind) {
        // As JSON readers do: of two members with the same name the last one counts.
        (Seg::Key(k), Kind::Object(members)) => members.iter().rev().find(|m| m.key == k).map(|m| &m.value),
        (Seg::Idx(n), Kind::Array(items)) => items.get(n),
        _ => None,
    }
}

fn find<'a>(root: &'a Node, path: &[Seg]) -> Option<&'a Node> {
    path.iter().try_fold(root, |node, seg| step(node, *seg))
}

fn children(node: &Node) -> Vec<(usize, usize)> {
    match &node.kind {
        Kind::Object(members) => members.iter().map(|m| (m.start, m.value.end)).collect(),
        Kind::Array(items) => items.iter().map(|i| (i.start, i.end)).collect(),
        Kind::Scalar => vec![],
    }
}

fn newline(text: &str) -> &'static str {
    if text.contains("\r\n") { "\r\n" } else { "\n" }
}

fn line_start(text: &str, pos: usize) -> usize {
    text[..pos].rfind('\n').map_or(0, |i| i + 1)
}

/// The spaces and tabs the line of `pos` starts with.
fn line_indent(text: &str, pos: usize) -> &str {
    let line = &text[line_start(text, pos)..];
    &line[..line.len() - line.trim_start_matches([' ', '\t']).len()]
}

/// Whether only spaces come before `pos` on its line.
fn on_own_line(text: &str, pos: usize) -> bool {
    text[line_start(text, pos)..pos].trim().is_empty()
}

/// One past the last byte before `pos` that is not white space.
fn content_end(text: &str, pos: usize) -> usize {
    text[..pos].trim_end().len()
}

/// How far one level is indented below `node`, if its first child shows it.
fn unit_below<'a>(text: &'a str, node: &Node) -> Option<&'a str> {
    let (first, _) = *children(node).first()?;
    let (child, parent) = (line_indent(text, first), line_indent(text, node.start));
    (on_own_line(text, first) && child.len() > parent.len() && child.starts_with(parent)).then(|| &child[parent.len()..])
}

/// Where the comma after the value ending at `end` is, if a comma is what follows.
fn comma_after(text: &str, end: usize) -> Result<Option<usize>> {
    let mut p = Parser { text, s: text.as_bytes(), i: end };
    p.skip()?;
    Ok((p.peek() == Some(b',')).then_some(p.i))
}

/// Adds a child at the end of an object or array. `make` gets the child's indentation.
fn insert_child(text: &str, root: &Node, node: &Node, make: impl Fn(&str, &str, &str) -> String) -> String {
    let nl = newline(text);
    let unit = unit_below(text, node).or_else(|| unit_below(text, root)).unwrap_or("  ");
    let parent = line_indent(text, node.start);
    let close = node.end - 1;
    // New text goes after the last thing before the closing bracket, comments included.
    let tail = content_end(text, close);
    match children(node).last() {
        None => {
            let indent = format!("{parent}{unit}");
            let child = make(&indent, unit, nl);
            if text[node.start + 1..close].trim().is_empty() {
                format!("{}{nl}{indent}{child}{nl}{parent}{}", &text[..node.start + 1], &text[close..])
            } else {
                format!("{}{nl}{indent}{child}{}", &text[..tail], &text[tail..])
            }
        }
        Some(&(start, end)) => {
            let indent = if on_own_line(text, start) { line_indent(text, start).to_string() } else { format!("{parent}{unit}") };
            let child = make(&indent, unit, nl);
            if node.trailing_comma.is_some() {
                // The file ends its lists with a comma: do the same, so removing is the exact reverse.
                format!("{}{nl}{indent}{child},{}", &text[..tail], &text[tail..])
            } else {
                format!("{},{}{nl}{indent}{child}{}", &text[..end], &text[end..tail], &text[tail..])
            }
        }
    }
}

fn remove_child(text: &str, node: &Node, idx: usize) -> Result<String> {
    let spans = children(node);
    let &(start, end) = spans.get(idx).ok_or_else(|| anyhow!("nothing to remove there"))?;
    let lead = content_end(text, start);
    let mut out = match comma_after(text, end)? {
        Some(comma) => format!("{}{}", &text[..lead], &text[comma + 1..]),
        None if idx > 0 => {
            let comma = comma_after(text, spans[idx - 1].1)?.ok_or_else(|| anyhow!("a comma is missing"))?;
            format!("{}{}{}", &text[..comma], &text[comma + 1..lead], &text[end..])
        }
        None => format!("{}{}", &text[..lead], &text[end..]),
    };
    if spans.len() == 1 {
        // Nothing left inside: `{}` rather than brackets on two lines.
        let close = node.end - 1 - (text.len() - out.len());
        if out[node.start + 1..close].trim().is_empty() {
            out.replace_range(node.start + 1..close, "");
        }
    }
    Ok(out)
}

fn member_text(key: &str, value: &J) -> impl Fn(&str, &str, &str) -> String {
    let (key, value) = (Value::from(key).to_string(), value.clone());
    move |indent, unit, nl| format!("{key}: {}", value.render(indent, unit, nl))
}

/// Adds `element` at the end of the array at `path`, creating the array (and the objects
/// on the way to it) when they are missing.
pub fn append(text: &str, path: &[Seg], element: &J) -> Result<String> {
    let root = parse(text)?;
    let mut node = &root;
    for (i, seg) in path.iter().enumerate() {
        match (step(node, *seg), seg) {
            (Some(next), _) => node = next,
            (None, Seg::Key(key)) if matches!(node.kind, Kind::Object(_)) => {
                let mut value = J::Arr(vec![element.clone()]);
                for rest in path[i + 1..].iter().rev() {
                    let Seg::Key(k) = rest else { bail!("cannot create a list position") };
                    value = J::Obj(vec![(k.to_string(), value)]);
                }
                return Ok(insert_child(text, &root, node, member_text(key, &value)));
            }
            _ => bail!("the file has an unexpected shape"),
        }
    }
    ensure!(matches!(node.kind, Kind::Array(_)), "the file has an unexpected shape");
    Ok(insert_child(text, &root, node, |indent, unit, nl| element.render(indent, unit, nl)))
}

/// Adds a member to the object at `path`. The member must not exist yet.
pub fn set_member(text: &str, path: &[Seg], key: &str, value: &J) -> Result<String> {
    let root = parse(text)?;
    let node = find(&root, path).ok_or_else(|| anyhow!("the file has an unexpected shape"))?;
    ensure!(matches!(node.kind, Kind::Object(_)) && step(node, Seg::Key(key)).is_none(), "the file has an unexpected shape");
    Ok(insert_child(text, &root, node, member_text(key, value)))
}

/// Removes the member or element at `path`.
pub fn remove(text: &str, path: &[Seg]) -> Result<String> {
    let root = parse(text)?;
    let (last, parent) = path.split_last().ok_or_else(|| anyhow!("nothing to remove"))?;
    let node = find(&root, parent).ok_or_else(|| anyhow!("nothing to remove there"))?;
    let idx = match (last, &node.kind) {
        (Seg::Key(k), Kind::Object(members)) => members.iter().rposition(|m| m.key == *k),
        (Seg::Idx(n), Kind::Array(_)) => Some(*n),
        _ => None,
    };
    remove_child(text, node, idx.ok_or_else(|| anyhow!("nothing to remove there"))?)
}

/// Removes the member or element at `path` if it is an empty object or list
/// (and holds no comment either).
pub fn remove_if_empty(text: &str, path: &[Seg]) -> Result<String> {
    let root = parse(text)?;
    match find(&root, path) {
        Some(node) if !matches!(node.kind, Kind::Scalar) && text[node.start + 1..node.end - 1].trim().is_empty() => remove(text, path),
        _ => Ok(text.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use Seg::{Idx, Key};

    fn entry() -> J {
        obj([("matcher", "*".into()), ("hooks", arr([obj([("type", "command".into()), ("args", arr(["hook".into(), "x".into()])), ("timeout", 30u64.into())])]))])
    }

    const PATH: [Seg; 2] = [Key("hooks"), Key("PreToolUse")];

    #[test]
    fn reads_json_with_comments_and_trailing_commas() {
        let text = "\u{feff}// top\n{\n  \"a\": 1, /* mid */\n  \"b\": [true, null, \"x//y\",], // tail\n}\n";
        assert_eq!(value(text).unwrap(), json!({ "a": 1, "b": [true, null, "x//y"] }));
        for bad in ["", "{", "{\"a\" 1}", "{\"a\":1 \"b\":2}", "[1 2]", "{\"a\":1} x", "{'a':1}", "{\"a\":tru}", "/* open", "{\"a\":\"x\ny\"}"] {
            assert!(parse(bad).is_err(), "{bad:?} must be refused");
        }
        assert!(parse(&"[".repeat(100)).is_err());
    }

    #[test]
    fn says_in_which_line_something_begins() {
        let text = "{\r\n  \"hooks\": {\r\n    \"a\": [1,\r\n      {}]\r\n  },\r\n  \"hooks\": { \"a\": [\r\n    2] }\r\n}";
        assert_eq!((line(text, &[]), line(text, &[Key("hooks")]), line(text, &[Key("hooks"), Key("a"), Idx(0)])), (Some(1), Some(6), Some(7)), "of two with one name the last");
        assert_eq!((line(text, &[Key("hooks"), Key("a"), Idx(1)]), line("{ x", &[])), (None, None));
    }

    #[test]
    fn new_text_keeps_the_given_key_order() {
        assert_eq!(
            obj([("version", 1u64.into()), ("hooks", obj([("b", arr([entry()])), ("a", J::Arr(vec![]))]))]).file(),
            "{\n  \"version\": 1,\n  \"hooks\": {\n    \"b\": [\n      {\n        \"matcher\": \"*\",\n        \"hooks\": [\n          {\n            \"type\": \"command\",\n            \"args\": [\"hook\", \"x\"],\n            \"timeout\": 30\n          }\n        ]\n      }\n    ],\n    \"a\": []\n  }\n}\n"
        );
    }

    /// Adding leaves the rest of the file as it was, and removing what was added gives
    /// back the first text, byte for byte.
    #[test]
    fn adding_then_removing_gives_back_the_same_bytes() {
        let files = [
            "{}",
            "{}\n",
            "{\n  \"model\": \"x\"\n}\n",
            "{\r\n    \"model\": \"x\",\r\n    \"env\": { \"A\": \"b\" }\r\n}\r\n",
            "{\"model\":\"x\"}",
            "{\n\t\"hooks\": {\n\t\t\"Stop\": [\n\t\t\t{ \"hooks\": [] }\n\t\t]\n\t}\n}\n",
            "{\n  \"hooks\": {\n    \"PreToolUse\": [\n      { \"matcher\": \"Bash\", \"hooks\": [] }\n    ]\n  }\n}\n",
            "{\n  // my settings\n  \"model\": \"x\", // keep\n  /* more */\n}\n",
            "{\n  \"hooks\": {\n    \"PreToolUse\": [\n      1, // one\n      2 // two\n    ]\n  }\n}\n",
            "{\n  \"hooks\": {\n    // nothing yet\n  }\n}\n",
            "{ \"hooks\": { \"PreToolUse\": [1,2,], }, }",
        ];
        for original in files {
            let before = value(original).unwrap();
            let added = append(original, &PATH, &entry()).unwrap();
            let after = value(&added).unwrap_or_else(|e| panic!("{original:?} became unreadable: {e}\n{added}"));
            let list = after["hooks"]["PreToolUse"].as_array().unwrap();
            assert_eq!(list.last(), Some(&entry().to_value()), "{added}");
            // Everything else is the same.
            let mut rest = after.clone();
            rest["hooks"]["PreToolUse"].as_array_mut().unwrap().pop();
            let mut expected = before.clone();
            if expected.pointer("/hooks/PreToolUse").is_none() {
                if expected.get("hooks").is_none() {
                    expected["hooks"] = json!({});
                }
                expected["hooks"]["PreToolUse"] = json!([]);
            }
            assert_eq!(rest, expected, "{added}");
            // Comments survive.
            for comment in ["// my settings", "// keep", "/* more */", "// one", "// two", "// nothing yet"] {
                assert_eq!(original.contains(comment), added.contains(comment), "{added}");
            }

            let idx = list.len() - 1;
            let mut undone = remove(&added, &[Key("hooks"), Key("PreToolUse"), Idx(idx)]).unwrap();
            if before.pointer("/hooks/PreToolUse").is_none() {
                undone = remove_if_empty(&undone, &PATH).unwrap();
            }
            if before.get("hooks").is_none() {
                undone = remove_if_empty(&undone, &[Key("hooks")]).unwrap();
            }
            assert_eq!(undone, original, "after adding:\n{added}");
        }
    }

    #[test]
    fn new_lines_follow_the_files_own_layout() {
        let four = "{\r\n    \"model\": \"x\"\r\n}\r\n";
        let added = append(four, &PATH, &J::from("e")).unwrap();
        assert_eq!(added, "{\r\n    \"model\": \"x\",\r\n    \"hooks\": {\r\n        \"PreToolUse\": [\"e\"]\r\n    }\r\n}\r\n");
        let tabs = "{\n\t\"hooks\": {\n\t\t\"PreToolUse\": [\n\t\t\t\"a\"\n\t\t]\n\t}\n}\n";
        assert_eq!(append(tabs, &PATH, &J::from("e")).unwrap(), "{\n\t\"hooks\": {\n\t\t\"PreToolUse\": [\n\t\t\t\"a\",\n\t\t\t\"e\"\n\t\t]\n\t}\n}\n");
    }

    #[test]
    fn removes_from_the_start_and_the_middle() {
        let text = "{\n  \"list\": [\n    1,\n    2, // two\n    3\n  ],\n  \"z\": 0\n}\n";
        assert_eq!(remove(text, &[Key("list"), Idx(0)]).unwrap(), "{\n  \"list\": [\n    2, // two\n    3\n  ],\n  \"z\": 0\n}\n");
        assert_eq!(remove(text, &[Key("list"), Idx(1)]).unwrap(), "{\n  \"list\": [\n    1, // two\n    3\n  ],\n  \"z\": 0\n}\n");
        assert_eq!(remove(text, &[Key("list"), Idx(2)]).unwrap(), "{\n  \"list\": [\n    1,\n    2 // two\n  ],\n  \"z\": 0\n}\n");
        assert_eq!(remove(text, &[Key("list")]).unwrap(), "{\n  \"z\": 0\n}\n");
        assert_eq!(remove(text, &[Key("z")]).unwrap(), "{\n  \"list\": [\n    1,\n    2, // two\n    3\n  ]\n}\n");
        assert!(remove(text, &[Key("missing")]).is_err());
        assert!(remove(text, &[Key("list"), Idx(3)]).is_err());
    }

    #[test]
    fn refuses_a_shape_it_does_not_expect() {
        assert!(append("{\"hooks\": 5}", &PATH, &entry()).is_err());
        assert!(append("{\"hooks\": {\"PreToolUse\": {}}}", &PATH, &entry()).is_err());
        assert!(append("[]", &PATH, &entry()).is_err());
        assert!(set_member("{\"a\": 1}", &[], "a", &J::from(2u64)).is_err());
        assert_eq!(set_member("{\"a\": 1}", &[], "b", &J::from(2u64)).unwrap(), "{\"a\": 1,\n  \"b\": 2}");
        // Not empty, or holding a comment: left alone.
        assert_eq!(remove_if_empty("{\"a\": [1]}", &[Key("a")]).unwrap(), "{\"a\": [1]}");
        assert_eq!(remove_if_empty("{\"a\": [ /* x */ ]}", &[Key("a")]).unwrap(), "{\"a\": [ /* x */ ]}");
    }
}
