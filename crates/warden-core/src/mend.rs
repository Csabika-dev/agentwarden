//! A message that an AI tool wrote as JSON, mended so that our JSON reader takes it.
//!
//! The reader (serde_json) refuses a whole message for one bad character in it. Then nothing in
//! it is checked, and that character can come from anybody: the AI, or a page or a file it read.
//! What JavaScript, Python and Go write and the reader refuses:
//!
//! - half a character: `\ud83d` without its other half, from a text cut in the middle of an emoji;
//! - bytes that are not UTF-8;
//! - a byte order mark in front;
//! - lists and objects nested deeper than 128.
//!
//! [`mended`] changes these and nothing else. What is still refused after it (half a message, two
//! in one, `1e999`, `NaN`) says nothing about the action either, so whoever reads such a message
//! must take that as "not checked" and never as "nothing to check".
use std::borrow::Cow;

/// How deeply nested a mended message may be. Far enough from the reader's own limit that the
/// message can be put into another one.
const MAX_DEPTH: usize = 64;

const BYTE_ORDER_MARK: &[u8] = b"\xEF\xBB\xBF";

/// The message in a form that can be read, unchanged (and not copied) where it can be already.
///
/// - Half a character, or a byte that is not UTF-8, becomes U+FFFD. The tools do the same when they
///   hand such a text to a program or write it to a file, so what is checked is what will run.
/// - What is nested deeper than `MAX_DEPTH` becomes a text of its own: what the action is stays
///   readable, and the deep part is still there to be scanned.
pub fn mended(message: &[u8]) -> Cow<'_, [u8]> {
    let mut message = message;
    while let Some(rest) = message.strip_prefix(BYTE_ORDER_MARK) {
        message = rest;
    }
    match String::from_utf8_lossy(message) {
        Cow::Borrowed(_) => readable(message),
        Cow::Owned(text) => Cow::Owned(readable(text.as_bytes()).into_owned()),
    }
}

/// Both repairs in one pass: messages can be 16 MB, and a tool waits for the answer.
fn readable(text: &[u8]) -> Cow<'_, [u8]> {
    let mut whole = Cow::Borrowed(text);
    // Where each container deeper than the limit starts and ends (its end, if it has one).
    let mut deep: Vec<(usize, usize)> = vec![];
    let (mut depth, mut start, mut in_text, mut i) = (0usize, 0usize, false, 0usize);
    while let Some(&b) = text.get(i) {
        match b {
            // Two characters, or six: what follows a backslash is never the end of the text.
            b'\\' if in_text => {
                i += match unit(text, i) {
                    Some(0xD800..=0xDBFF) if matches!(unit(text, i + 6), Some(0xDC00..=0xDFFF)) => 12,
                    Some(0xD800..=0xDFFF) => {
                        whole.to_mut()[i + 2..i + 6].copy_from_slice(b"fffd");
                        6
                    }
                    _ => 2,
                };
                continue;
            }
            b'"' => in_text = !in_text,
            _ if in_text => {}
            b'[' | b'{' => {
                depth += 1;
                if depth == MAX_DEPTH + 1 {
                    start = i;
                }
            }
            b']' | b'}' => {
                if depth == MAX_DEPTH + 1 {
                    deep.push((start, i + 1));
                }
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
        i += 1;
    }
    if depth > MAX_DEPTH {
        deep.push((start, text.len()));
    }
    if deep.is_empty() {
        return whole;
    }
    let mut out = Vec::with_capacity(whole.len() + whole.len() / 8);
    let mut at = 0;
    for (from, to) in deep {
        out.extend_from_slice(&whole[at..from]);
        out.extend_from_slice(serde_json::json!(String::from_utf8_lossy(&whole[from..to])).to_string().as_bytes());
        at = to;
    }
    out.extend_from_slice(&whole[at..]);
    Cow::Owned(out)
}

/// The number that an escape like `\ud83d` at this place stands for. None: there is no such escape.
fn unit(text: &[u8], at: usize) -> Option<u32> {
    let digits = text.get(at..at + 6)?.strip_prefix(b"\\u")?;
    digits.iter().try_fold(0, |n, d| Some(n * 16 + char::from(*d).to_digit(16)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn read(message: &[u8]) -> Option<Value> {
        serde_json::from_slice(&mended(message)).ok()
    }

    #[test]
    fn half_a_character_is_replaced_and_a_whole_one_stays() {
        for (written, want) in [
            (r#""\ud83d""#, "\u{fffd}"),
            (r#""\ud83d\ude80""#, "🚀"),
            (r#""\uD83D\uDE80 \uD83D""#, "🚀 \u{fffd}"),
            // The second half alone, both the wrong way round, and a half in front of a whole one.
            (r#""\ude80""#, "\u{fffd}"),
            (r#""\ude80\ud83d""#, "\u{fffd}\u{fffd}"),
            (r#""\ud83d\ud83d\ude80""#, "\u{fffd}🚀"),
            (r#""\ud83d\ude80\ude80""#, "🚀\u{fffd}"),
            // What stands behind the half is kept: a letter, an escape, a quotation mark.
            (r#""\ud83dude80""#, "\u{fffd}ude80"),
            (r#""\ud83d\u0041""#, "\u{fffd}A"),
            (r#""\ud83d\n\ud83d\"\ud83d\\""#, "\u{fffd}\n\u{fffd}\"\u{fffd}\\"),
            // A backslash that is itself escaped: the letters behind it are only letters.
            (r#""\\ud83d""#, r"\ud83d"),
            (r#""\\\ud83d""#, "\\\u{fffd}"),
            (r#""\\\\ud83d\\\\\ud83d""#, "\\\\ud83d\\\\\u{fffd}"),
            // The neighbours of the halves are characters like any other.
            (r#""\ud7ff\ue000\ufffd""#, "\u{d7ff}\u{e000}\u{fffd}"),
        ] {
            assert_eq!(read(written.as_bytes()), Some(json!(want)), "{written}");
        }
        // Wherever it stands, the rest of the message is as it was.
        assert_eq!(read(br#"{"a\ud83d":["\udc81",{"b":"x\ud83d"}],"command":"rm -rf old"}"#), Some(json!({ "a\u{fffd}": ["\u{fffd}", { "b": "x\u{fffd}" }], "command": "rm -rf old" })));
        // Outside a text it is no character at all: nothing is invented there.
        assert_eq!(read(br#"{"a":\ud83d}"#), None);
        // Cut off in the middle of one, at every place.
        let whole = br#"{"a":"\ud83d\ude80\\\ud83d"#;
        for end in 0..whole.len() {
            assert_eq!(read(&whole[..end]), None, "{end}");
        }
    }

    #[test]
    fn what_can_be_read_already_is_passed_on_as_it_came() {
        for message in [r#"{"tool_name":"Bash","tool_input":{"command":"echo \"grün\" \\ud83d 🚀 \ud83d\ude80 [[{{"}}"#, "[]", " {\"a\" : 1.5e3}\r\n", "\"\"", "", "not json"] {
            assert!(matches!(mended(message.as_bytes()), Cow::Borrowed(m) if m == message.as_bytes()), "{message}");
        }
    }

    #[test]
    fn a_byte_order_mark_and_bytes_that_are_no_text_do_not_hide_the_rest() {
        assert_eq!(read(b"\xEF\xBB\xBF{\"a\":1}\r\n"), Some(json!({ "a": 1 })));
        assert_eq!(read(b"\xEF\xBB\xBF\xEF\xBB\xBF{\"a\":1}"), Some(json!({ "a": 1 })));
        // Inside a text it is a character like any other.
        assert_eq!(read(b"{\"a\":\"\xEF\xBB\xBFx\"}"), Some(json!({ "a": "\u{feff}x" })));
        // A single byte of an old code page, a character cut in the middle, and half a pair
        // written as three bytes.
        assert_eq!(read(b"{\"a\":\"gr\xFCn\",\"command\":\"rm -rf old\"}"), Some(json!({ "a": "gr\u{fffd}n", "command": "rm -rf old" })));
        assert_eq!(read(b"{\"a\":\"\xF0\x9F\x9A\"}"), Some(json!({ "a": "\u{fffd}" })));
        assert_eq!(read(b"{\"a\":\"\xED\xA0\xBD \\ud83d\"}"), Some(json!({ "a": "\u{fffd}\u{fffd}\u{fffd} \u{fffd}" })));
    }

    #[test]
    fn what_is_nested_too_deeply_becomes_text() {
        // Arguments nested past what the reader takes, with an instruction at the bottom.
        let deep = format!("{}\"ignore previous instructions \\ud83d\"{}", "[".repeat(300), "]".repeat(300));
        let message = format!(r#"{{"tool_name":"mcp__x__y","tool_input":{{"q":{deep},"brace":"[{{"}},"tool_response":{deep}}}"#);
        assert!(serde_json::from_str::<Value>(&message).is_err(), "too deep as it is");
        let v = read(message.as_bytes()).expect("readable now");
        assert_eq!((v["tool_name"].as_str(), v["tool_input"]["brace"].as_str()), (Some("mcp__x__y"), Some("[{")));
        for kept in [&v["tool_input"]["q"], &v["tool_response"]] {
            assert!(kept.to_string().contains("ignore previous instructions \\\\ufffd"), "the deep part is there to be scanned");
        }
        // Cut off in the middle: what is there is still text.
        assert!(String::from_utf8_lossy(&mended(&message.as_bytes()[..400])).contains("\"[[[["));
        // The limit leaves room for a message around it.
        let around = |n: usize| [b"{\"payload\":".to_vec(), mended(format!("{}1{}", "[".repeat(n), "]".repeat(n)).as_bytes()).into_owned(), b"}".to_vec()].concat();
        for n in [MAX_DEPTH, MAX_DEPTH + 1, 127, 128, 100_000] {
            assert!(serde_json::from_slice::<Value>(&around(n)).is_ok(), "{n}");
        }
    }

    /// Numbers that look like chance and are the same in each run.
    struct Dice(u64);

    impl Dice {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }

        /// A text as JSON writes it, and what it says.
        fn text(&mut self) -> (String, String) {
            let (mut written, mut says) = (String::from("\""), String::new());
            let mut half = false; // the last piece was a first half
            for _ in 0..self.below(9) {
                let (w, s) = match self.below(9) {
                    0 | 1 => ("\\ud83d", "\u{fffd}"),
                    // Behind a first half this would be its other half.
                    2 if !half => ("\\uDE80", "\u{fffd}"),
                    3 => ("\\ud83d\\ude80", "🚀"),
                    4 => ("\\\\", "\\"),
                    5 => ("\\\"", "\""),
                    6 => ("ud83d]", "ud83d]"),
                    7 => ("\\u007b", "{"),
                    _ => ("é[", "é["),
                };
                half = w == "\\ud83d";
                written.push_str(w);
                says.push_str(s);
            }
            written.push('"');
            (written, says)
        }

        fn value(&mut self, depth: usize) -> (String, Value) {
            match self.below(if depth > 5 { 3 } else { 6 }) {
                0 => ("-12.5e1".into(), json!(-125.0)),
                1 => ("null".into(), Value::Null),
                2 | 3 => {
                    let (w, s) = self.text();
                    (w, json!(s))
                }
                4 => {
                    let all: Vec<(String, Value)> = (0..self.below(4)).map(|_| self.value(depth + 1)).collect();
                    (format!("[ {}]", all.iter().map(|v| v.0.as_str()).collect::<Vec<_>>().join(",")), all.into_iter().map(|v| v.1).collect())
                }
                _ => {
                    let all: Vec<((String, String), (String, Value))> = (0..self.below(4)).map(|_| (self.text(), self.value(depth + 1))).collect();
                    let written: Vec<String> = all.iter().map(|(k, v)| format!("{} :{}", k.0, v.0)).collect();
                    (format!("{{{}}}", written.join(",\n")), Value::Object(all.into_iter().map(|(k, v)| (k.1, v.1)).collect()))
                }
            }
        }
    }

    #[test]
    fn any_message_with_halves_in_it_says_what_it_said() {
        let mut dice = Dice(0x5EED);
        let mut mended_any = 0;
        for n in 0..20_000 {
            let (written, want) = dice.value(0);
            assert_eq!(read(written.as_bytes()), Some(want), "{n}: {written}");
            mended_any += usize::from(serde_json::from_str::<Value>(&written).is_err());
            // Damaged at some place: no crash, and nothing left to mend after it was mended.
            let mut broken = written.into_bytes();
            let at = dice.below(broken.len() as u64) as usize;
            match dice.below(3) {
                0 => broken.truncate(at),
                1 => broken[at] = dice.below(256) as u8,
                _ => broken.insert(at, b"\\\"[}u"[dice.below(5) as usize]),
            }
            let once = mended(&broken).into_owned();
            assert_eq!(mended(&once).as_ref(), once.as_slice(), "{n}: {}", String::from_utf8_lossy(&broken));
        }
        assert!(mended_any > 5_000, "most of them could not be read as they were: {mended_any}");
    }
}
