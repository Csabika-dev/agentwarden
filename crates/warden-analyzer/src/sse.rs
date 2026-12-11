//! Server-Sent Events client for the daemon's live event stream, with gap-free
//! delivery: it remembers the last seq it forwarded and, on (re)connect, on a
//! `lagged` notice from the daemon and on any seq gap, backfills the missing
//! events with GET /api/events?since_seq=.. (oldest first) before going on.
//! Events the daemon no longer holds are reported as a gap, never skipped
//! silently. Reconnects forever with exponential backoff.
use crate::client::Daemon;
use futures_util::StreamExt;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use warden_core::event::Event;

/// Events per backfill request.
pub const BACKFILL_PAGE: usize = 500;
/// Upper bound on pages per catch-up (the daemon keeps a bounded window anyway).
const BACKFILL_MAX_PAGES: usize = 400;

/// What the stream task hands to the main loop, in seq order.
#[derive(Debug)]
pub enum Incoming {
    Event(Event),
    /// Events first..=last could not be obtained (no longer held by the daemon,
    /// or unparseable) and were not analyzed.
    Gap { first: u64, last: u64 },
}

/// Lines longer than this are discarded (protects against a runaway buffer).
const MAX_PENDING: usize = 4 * 1024 * 1024;

/// One dispatched SSE message: its `event:` type ("message" when absent) and data.
#[derive(Debug, Clone, PartialEq)]
pub struct SseMsg {
    pub event: String,
    pub data: String,
}

/// Incremental SSE parser: feed raw bytes, get complete messages back.
/// Follows the SSE spec for what we need: `\n` / `\r\n` line endings, comment
/// lines (`:`), `event:` types, multi-line `data:` fields joined with `\n`,
/// dispatch on blank line.
#[derive(Default)]
pub struct SseParser {
    buf: Vec<u8>,
    data: Vec<String>,
    event: Option<String>,
}

impl SseParser {
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<SseMsg> {
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        let mut start = 0;
        while let Some(rel) = self.buf[start..].iter().position(|&b| b == b'\n') {
            let end = start + rel;
            let mut line = &self.buf[start..end];
            if line.last() == Some(&b'\r') {
                line = &line[..line.len() - 1];
            }
            let line = String::from_utf8_lossy(line).into_owned();
            self.on_line(&line, &mut out);
            start = end + 1;
        }
        self.buf.drain(..start);
        if self.buf.len() > MAX_PENDING {
            self.buf.clear();
            self.data.clear();
            self.event = None;
        }
        out
    }

    fn on_line(&mut self, line: &str, out: &mut Vec<SseMsg>) {
        if line.is_empty() {
            let event = self.event.take().filter(|e| !e.is_empty()).unwrap_or_else(|| "message".into());
            if !self.data.is_empty() {
                out.push(SseMsg { event, data: self.data.join("\n") });
                self.data.clear();
            }
            return;
        }
        if line.starts_with(':') {
            return; // comment / keep-alive
        }
        let (field, value) = match line.find(':') {
            Some(i) => {
                let v = &line[i + 1..];
                (&line[..i], v.strip_prefix(' ').unwrap_or(v))
            }
            None => (line, ""),
        };
        match field {
            "data" => self.data.push(value.to_string()),
            "event" => self.event = Some(value.to_string()),
            _ => {}
        }
    }
}

/// Run forever: connect, catch up, forward events in seq order; reconnect with
/// backoff. `start_after` is the last seq already processed (from the state
/// file); None means start at the current head without replaying history.
pub async fn run(daemon: Daemon, start_after: Option<u64>, tx: mpsc::Sender<Incoming>) {
    let mut last = start_after;
    let mut backoff = 1u64;
    loop {
        let started = Instant::now();
        match read_stream(&daemon, &mut last, &tx).await {
            Ok(()) => crate::log!("event stream closed by daemon; reconnecting"),
            Err(e) => crate::log!("event stream error: {e:#}; reconnecting in {backoff}s"),
        }
        if tx.is_closed() {
            return;
        }
        // A connection that stayed up for a while resets the backoff.
        if started.elapsed() > Duration::from_secs(30) {
            backoff = 1;
        }
        tokio::time::sleep(Duration::from_secs(backoff)).await;
        backoff = (backoff * 2).min(30);
    }
}

/// Channel closed: the main loop is gone.
struct Closed;

impl From<Closed> for anyhow::Error {
    fn from(_: Closed) -> Self {
        anyhow::anyhow!("analyzer is shutting down")
    }
}

/// Where the stream picks up: the last forwarded seq, or the head on first run.
/// A last seq beyond the head means the daemon's audit log was reset.
pub fn resume_point(last: Option<u64>, head: u64) -> u64 {
    match last {
        Some(l) if l <= head => l,
        Some(l) => {
            crate::log!("last processed seq {l} is beyond the daemon's head {head} (audit log reset?); resuming at {head}");
            head
        }
        None => head,
    }
}

/// Decide what to do with one page of backfill: which events to forward and
/// whether events before them are missing. Returns (gap, events, new last).
pub fn plan_page(last: u64, page: crate::client::EventPage) -> (Option<(u64, u64)>, Vec<Event>, u64) {
    let events: Vec<Event> = page.events.into_iter().filter(|e| e.seq > last).collect();
    let first = events.first().map(|e| e.seq);
    let max = page.max_seq.filter(|m| *m > last);
    // Lowest seq the daemon returned beyond `last`, parsed or not.
    let lowest = match (first, max) {
        (Some(f), _) => Some(f),
        (None, m) => m,
    };
    let gap = lowest.filter(|lo| *lo > last + 1).map(|lo| (last + 1, lo - 1));
    let new_last = max.unwrap_or(last).max(events.last().map_or(last, |e| e.seq));
    (gap, events, new_last)
}

/// Fetch and forward everything after `*last` up to the daemon's current head.
async fn backfill(daemon: &Daemon, last: &mut u64, tx: &mpsc::Sender<Incoming>) -> anyhow::Result<()> {
    let mut total = 0usize;
    for _ in 0..BACKFILL_MAX_PAGES {
        let page = daemon.events_since(*last, BACKFILL_PAGE).await?;
        let raw_len = page.raw_len;
        if page.unparseable > 0 {
            crate::log!("skipping {} unparseable event(s) during catch-up", page.unparseable);
        }
        let before = *last;
        let (gap, events, new_last) = plan_page(*last, page);
        if let Some((first, l)) = gap {
            tx.send(Incoming::Gap { first, last: l }).await.map_err(|_| Closed)?;
        }
        total += events.len();
        for ev in events {
            *last = ev.seq;
            tx.send(Incoming::Event(ev)).await.map_err(|_| Closed)?;
        }
        *last = (*last).max(new_last);
        if raw_len < BACKFILL_PAGE || *last == before {
            break;
        }
    }
    if total > 0 {
        crate::log!("caught up {total} event(s) from the audit log (through seq {})", *last);
    }
    Ok(())
}

async fn read_stream(daemon: &Daemon, last: &mut Option<u64>, tx: &mpsc::Sender<Incoming>) -> anyhow::Result<()> {
    // Subscribe first, then catch up: nothing can fall between the two.
    let resp = daemon.open_stream().await?;
    let head = daemon.head_seq().await?;
    let mut cur = resume_point(*last, head);
    *last = Some(cur);
    crate::log!("connected to event stream (resuming after seq {cur})");
    let result = async {
        backfill(daemon, &mut cur, tx).await?;
        let mut parser = SseParser::default();
        let mut stream = resp.bytes_stream();
        let mut bad = 0u32;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            for msg in parser.feed(&chunk) {
                if msg.event == "lagged" {
                    // The daemon dropped events for this subscriber: fetch them.
                    crate::log!("event stream lagged ({}); catching up from the audit log", msg.data.chars().take(80).collect::<String>());
                    backfill(daemon, &mut cur, tx).await?;
                    continue;
                }
                if msg.event != "message" {
                    continue;
                }
                match serde_json::from_str::<Event>(&msg.data) {
                    Ok(ev) => {
                        if ev.seq <= cur {
                            continue; // already delivered by a catch-up
                        }
                        if ev.seq > cur + 1 {
                            backfill(daemon, &mut cur, tx).await?;
                            if ev.seq <= cur {
                                continue;
                            }
                            if ev.seq > cur + 1 {
                                tx.send(Incoming::Gap { first: cur + 1, last: ev.seq - 1 }).await.map_err(|_| Closed)?;
                            }
                        }
                        cur = ev.seq;
                        tx.send(Incoming::Event(ev)).await.map_err(|_| Closed)?;
                    }
                    Err(e) => {
                        // Its seq will show up as a gap and be fetched again.
                        bad += 1;
                        if bad <= 5 || bad % 100 == 0 {
                            crate::log!("skipping unparseable event ({bad} so far): {e}");
                        }
                    }
                }
            }
        }
        anyhow::Ok(())
    }
    .await;
    *last = Some(cur);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::EventPage;

    fn data(v: Vec<SseMsg>) -> Vec<String> {
        v.into_iter().map(|m| m.data).collect()
    }

    fn page(seqs: &[u64], raw_max: Option<u64>) -> EventPage {
        EventPage {
            events: seqs.iter().map(|s| crate::rules::tests::ev(*s, 0, "file.create")).collect(),
            raw_len: seqs.len(),
            max_seq: raw_max.or(seqs.iter().copied().max()),
            unparseable: 0,
        }
    }

    #[test]
    fn backfill_pages() {
        // Contiguous: no gap, all forwarded.
        let (gap, evs, last) = plan_page(10, page(&[11, 12, 13], None));
        assert_eq!(gap, None);
        assert_eq!(evs.len(), 3);
        assert_eq!(last, 13);
        // Oldest events no longer held by the daemon: reported, not hidden.
        let (gap, evs, last) = plan_page(10, page(&[15, 16], None));
        assert_eq!(gap, Some((11, 14)));
        assert_eq!(evs.len(), 2);
        assert_eq!(last, 16);
        // Already-seen events are dropped; an unparseable newest entry still
        // advances the position so it is not fetched forever.
        let (gap, evs, last) = plan_page(12, page(&[11, 12, 13], Some(14)));
        assert_eq!(gap, None);
        assert_eq!(evs.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![13]);
        assert_eq!(last, 14);
        // Empty page: nothing to do.
        let (gap, evs, last) = plan_page(5, page(&[], None));
        assert!(gap.is_none() && evs.is_empty());
        assert_eq!(last, 5);
    }

    #[test]
    fn resume_points() {
        assert_eq!(resume_point(None, 40), 40);
        assert_eq!(resume_point(Some(30), 40), 30);
        assert_eq!(resume_point(Some(50), 40), 40);
    }

    #[test]
    fn basic_events() {
        let mut p = SseParser::default();
        let out = p.feed(b"data: {\"a\":1}\n\ndata: {\"b\":2}\n\n");
        assert_eq!(data(out), vec!["{\"a\":1}", "{\"b\":2}"]);
    }

    #[test]
    fn split_across_chunks_and_crlf() {
        let mut p = SseParser::default();
        assert!(p.feed(b"data: {\"a\"").is_empty());
        assert!(p.feed(b":1}\r").is_empty());
        assert!(p.feed(b"\n").is_empty());
        assert_eq!(data(p.feed(b"\r\n")), vec!["{\"a\":1}"]);
    }

    #[test]
    fn comments_other_fields_and_multiline() {
        let mut p = SseParser::default();
        let out = p.feed(b": keep-alive\n\nevent: message\nid: 7\ndata: line1\ndata:line2\nretry: 5\n\n");
        assert_eq!(out, vec![SseMsg { event: "message".into(), data: "line1\nline2".into() }]);
        // Named events (the daemon's lag notice) keep their type, for one message only.
        let out = p.feed(b"event: lagged\ndata: {\"missed\":12}\n\ndata: x\n\n");
        assert_eq!(out[0], SseMsg { event: "lagged".into(), data: "{\"missed\":12}".into() });
        assert_eq!(out[1].event, "message");
    }

    #[test]
    fn blank_lines_without_data_dispatch_nothing() {
        let mut p = SseParser::default();
        assert!(p.feed(b"\n\n\n").is_empty());
        assert_eq!(data(p.feed(b"data\n\n")), vec![""]);
    }

    #[test]
    fn parses_real_event() {
        let mut p = SseParser::default();
        let json = r#"{"seq":42,"id":"u","ts":"2026-12-11T10:00:00.123Z","sandbox_id":"a1b2c3d4e5","agent_id":"reference","os":"windows","category":"process","action":"process.start","resource":"C:\\Windows\\System32\\cmd.exe","process":{"pid":123,"ppid":100,"image":"cmd.exe","cmdline":"cmd /c dir"},"network":null,"permission":"appcontainer","result":"ok","severity":"info","source":"os-monitor","details":{},"prev_hash":"x","hash":"y"}"#;
        let out = p.feed(format!("data: {json}\n\n").as_bytes());
        let ev: Event = serde_json::from_str(&out[0].data).unwrap();
        assert_eq!(ev.seq, 42);
        assert_eq!(ev.process.unwrap().cmdline.unwrap(), "cmd /c dir");
    }
}
