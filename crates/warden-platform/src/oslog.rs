//! Reads AgentWarden's own lines back from the system's log, with the user's own rights:
//! - **Windows**: the Application log, through the Windows Event Log API. An interactively
//!   signed-in user may read it (its default access list grants read and write to INTERACTIVE;
//!   clearing it takes an administrator).
//! - **Linux**: the systemd journal, through `journalctl`. A user reads the entries of their
//!   own programs when the journal is kept per user, and all of them as a member of
//!   `systemd-journal`, `adm` or `wheel`.
//! - **macOS**: the unified log, through `log show`. Only an administrator account gets
//!   anything; for others `log show` answers with an empty list and no error.
//!
//! Nothing here writes. Reading is slow compared to everything else AgentWarden does (seconds
//! on a Mac), so it has a time limit and runs in the background.
use std::time::{Duration, Instant};

/// One line, and when the system's log received it (microseconds since 1970).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub at_us: i64,
    pub text: String,
}

#[derive(Debug, Clone, Default)]
pub struct Read {
    pub lines: Vec<Line>,
    /// A plain sentence when not everything was read.
    pub limit: Option<String>,
    /// It stopped early for a reason that AgentWarden's own lines do not give: older ones may
    /// be hidden behind lines that something else wrote.
    pub crowded: bool,
}

/// Lines looked at, at most: the newest ones. AgentWarden writes one at every start and stop,
/// and at most one every ten minutes or 1,000 records in between, so this is years of them.
/// Any program can write lines that look like AgentWarden's: those that are no fingerprint are
/// dropped, and when there are more than this, the reader says so (`Read::crowded`).
pub const MAX_LINES: usize = 200_000;

/// Takes lines one by one, newest first, and keeps those the caller can use.
pub struct Sieve<'a> {
    keep: &'a dyn Fn(&str) -> bool,
    looked: usize,
    pub read: Read,
}

impl<'a> Sieve<'a> {
    pub fn new(keep: &'a dyn Fn(&str) -> bool) -> Self {
        Self { keep, looked: 0, read: Read::default() }
    }
    /// `false`: this line and older ones are not looked at any more.
    pub fn take(&mut self, l: Line) -> bool {
        if self.looked >= MAX_LINES {
            if !self.read.crowded {
                self.read.crowded = true;
                self.read.limit = Some(format!("There are more than {},000 lines in AgentWarden's name in {}, far more than it writes itself, so only the newest were read.", MAX_LINES / 1000, name()));
            }
            return false;
        }
        self.looked += 1;
        if (self.keep)(&l.text) {
            self.read.lines.push(l);
        }
        true
    }
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    fn out_of_time(&mut self) {
        self.read.crowded = true;
        self.read.limit = Some(format!("Reading {} took longer than {} seconds, so not all of its lines were read.", name(), TIME_LIMIT.as_secs()));
    }
}

pub const TIME_LIMIT: Duration = Duration::from_secs(45);

/// What the system's log is called in a sentence.
pub fn name() -> &'static str {
    if cfg!(windows) {
        "the Windows event log"
    } else if cfg!(target_os = "macos") {
        "the macOS log"
    } else {
        "the system journal"
    }
}

/// Why nothing may come back although something is there.
pub fn empty_hint() -> Option<&'static str> {
    if cfg!(target_os = "macos") {
        Some("macOS shows its log only to administrator accounts, and says nothing when an account may not read it.")
    } else if cfg!(target_os = "linux") {
        Some("On this system the journal may keep AgentWarden's lines where only members of the group systemd-journal can read them.")
    } else {
        None
    }
}

/// AgentWarden's informational lines that begin with `prefix` (plain text: letters, digits,
/// spaces, brackets) and that `keep` can use. Blocks; call it on a thread of its own.
pub fn read(prefix: &str, keep: &dyn Fn(&str) -> bool) -> Result<Read, String> {
    let until = Instant::now() + TIME_LIMIT;
    let wanted = |t: &str| t.starts_with(prefix) && keep(t);
    let sieve = Sieve::new(&wanted);
    #[cfg(windows)]
    let r = win::read(sieve, until);
    #[cfg(target_os = "linux")]
    let r = journal(sieve, prefix, until);
    #[cfg(target_os = "macos")]
    let r = unified(sieve, prefix, until);
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    let r = {
        let _ = (sieve, until);
        Err("AgentWarden writes to no system log on this system".to_string())
    };
    r
}

// ---------------------------------------------------------------- what the tools print

/// `journalctl -o json`: one object per line; numbers are strings. Other lines are notes.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_journal(out: &str, prefix: &str) -> Vec<Line> {
    out.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter_map(|v| Some(Line { at_us: v["__REALTIME_TIMESTAMP"].as_str()?.parse().ok()?, text: v["MESSAGE"].as_str()?.to_string() }))
        .filter(|l| l.text.starts_with(prefix))
        .collect()
}

/// `log show --style ndjson`: one object per line, and one at the end that counts them.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_unified(out: &str, prefix: &str) -> Vec<Line> {
    out.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter_map(|v| Some(Line { at_us: unified_time(v["timestamp"].as_str()?)?, text: v["eventMessage"].as_str()?.to_string() }))
        .filter(|l| l.text.starts_with(prefix))
        .collect()
}

/// "2026-12-21 10:00:00.123456-0800" in microseconds since 1970.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn unified_time(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let n = |from: usize, len: usize| s.get(from..from + len).filter(|x| x.bytes().all(|c| c.is_ascii_digit()))?.parse::<i64>().ok();
    let (y, mo, d, h, mi, se) = (n(0, 4)?, n(5, 2)?, n(8, 2)?, n(11, 2)?, n(14, 2)?, n(17, 2)?);
    let zone = s.rfind(['+', '-']).filter(|z| *z >= 19)?;
    let frac = if b.get(19) == Some(&b'.') { s.get(20..zone)? } else { "" };
    if !(1..=12).contains(&mo) || frac.len() > 9 || !frac.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let us: i64 = format!("{frac:0<6}")[..6].parse().ok()?;
    let off = (n(zone + 1, 2)? * 60 + n(s.len() - 2, 2)?) * if b[zone] == b'-' { -60 } else { 60 };
    // Days since 1970 of a civil date (Howard Hinnant's algorithm).
    let (yy, mm) = if mo <= 2 { (y - 1, mo + 9) } else { (y, mo - 3) };
    let (era, yoe) = (yy.div_euclid(400), yy.rem_euclid(400));
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + (153 * mm + 2) / 5 + d - 1 - 719_468;
    Some((days * 86_400 + h * 3600 + mi * 60 + se - off) * 1_000_000 + us)
}

// ---------------------------------------------------------------- Linux and macOS

/// Bytes of output that are kept: enough for `MAX_LINES` lines as `journalctl` prints them.
#[cfg(unix)]
const OUTPUT: u64 = 192 << 20;

/// Runs a program of the system (full path) and returns what it printed. It is stopped when
/// the time is up; `Ok(None)` then.
#[cfg(unix)]
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
fn run(exe: &str, args: &[&str], until: Instant) -> Result<Option<(bool, String, String)>, String> {
    use std::io::Read as _;
    use std::process::{Command, Stdio};
    let mut child = Command::new(exe)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{exe} could not be started ({e})"))?;
    // Both pipes are emptied while the program runs, or it would stop when one is full.
    fn drain<R: std::io::Read + Send + 'static>(r: R, max: u64) -> std::thread::JoinHandle<Vec<u8>> {
        std::thread::spawn(move || {
            let mut b = vec![];
            let mut r = r.take(max);
            let _ = r.read_to_end(&mut b);
            let _ = std::io::copy(&mut r.into_inner(), &mut std::io::sink());
            b
        })
    }
    let out = drain(child.stdout.take().expect("piped"), OUTPUT);
    let err = drain(child.stderr.take().expect("piped"), 64 << 10);
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill(); // the program started above, by its own handle
                let _ = child.wait();
                break None;
            }
        }
    };
    let text = |h: std::thread::JoinHandle<Vec<u8>>| String::from_utf8_lossy(&h.join().unwrap_or_default()).into_owned();
    let (out, err) = (text(out), text(err));
    Ok(status.map(|s| (s.success(), out, err)))
}

#[cfg(target_os = "linux")]
fn journal(mut sieve: Sieve, prefix: &str, until: Instant) -> Result<Read, String> {
    if !crate::linux::journald::available() {
        return Err("this system has no systemd journal".into());
    }
    let Some(exe) = ["/usr/bin/journalctl", "/bin/journalctl", "/run/current-system/sw/bin/journalctl"].into_iter().find(|p| std::path::Path::new(p).is_file()) else {
        return Err("journalctl is not installed".into());
    };
    // SAFETY: getuid takes nothing and cannot fail. The journal adds _UID itself, so another
    // user's lines are left out.
    let uid = format!("_UID={}", unsafe { libc::getuid() });
    // One more than is looked at, to know that there are more.
    let n = (MAX_LINES + 1).to_string();
    let args = ["--no-pager", "-o", "json", "--output-fields=MESSAGE", "-t", "agentwarden", "-p", "6..6", "-r", "-n", &n, &uid];
    let Some((ok, out, err)) = run(exe, &args, until)? else {
        sieve.out_of_time();
        return Ok(sieve.read);
    };
    let lines = parse_journal(&out, prefix);
    if lines.is_empty() && (err.contains("insufficient permissions") || err.contains("Permission denied")) {
        return Err("this account may not read it (members of the group systemd-journal may)".into());
    }
    if lines.is_empty() && !ok {
        let why = err.lines().find(|l| !l.trim().is_empty()).unwrap_or("no reason given");
        // An empty journal is no failure.
        if !why.contains("No journal files were found") {
            return Err(format!("journalctl failed ({})", why.chars().take(160).collect::<String>()));
        }
    }
    if out.len() as u64 >= OUTPUT {
        sieve.read.crowded = true;
        sieve.read.limit = Some("The system journal holds far more text in AgentWarden's name than it writes itself, so only the newest was read.".into());
    }
    for l in lines {
        if !sieve.take(l) {
            break;
        }
    }
    Ok(sieve.read)
}

/// `log show` reads the whole period from disk, however tight the predicate, so it is asked for
/// a day first and for longer while there is time.
#[cfg(target_os = "macos")]
fn unified(mut sieve: Sieve, prefix: &str, until: Instant) -> Result<Read, String> {
    let predicate = format!("process == \"wardend\" AND eventMessage BEGINSWITH \"{prefix}\"");
    let mut best: Option<(u32, Vec<Line>)> = None;
    for days in [1u32, 7, 30] {
        let last = format!("{days}d");
        match run("/usr/bin/log", &["show", "--style", "ndjson", "--last", &last, "--predicate", &predicate], until)? {
            Some((true, out, _)) => best = Some((days, parse_unified(&out, prefix))),
            Some((false, _, err)) if best.is_none() => {
                return Err(format!("log show failed ({})", err.lines().find(|l| !l.trim().is_empty()).unwrap_or("no reason given").chars().take(160).collect::<String>()));
            }
            _ => break, // out of time: what the shorter period gave stands
        }
    }
    let (days, lines) = best.ok_or_else(|| format!("reading it took longer than {} seconds", TIME_LIMIT.as_secs()))?;
    if !lines.is_empty() {
        sieve.read.limit = Some(if days < 30 {
            format!("Reading the macOS log takes long, so only the last {} looked at.", if days == 1 { "day was".to_string() } else { format!("{days} days were") })
        } else {
            "Only the last 30 days of the macOS log were looked at.".into()
        });
    }
    // `log show` prints the oldest first.
    for l in lines.into_iter().rev() {
        if !sieve.take(l) {
            break;
        }
    }
    Ok(sieve.read)
}

// ---------------------------------------------------------------- Windows

#[cfg(windows)]
mod win {
    use super::{Line, Read, Sieve};
    use std::time::Instant;
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT};
    use windows_sys::Win32::System::EventLog::*;

    struct Handle(EVT_HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: a handle this module opened, closed once.
            unsafe { EvtClose(self.0) };
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    fn open<T>(h: EVT_HANDLE, ok: impl FnOnce(Handle) -> T) -> Result<T, String> {
        if h == 0 as EVT_HANDLE {
            return Err(why());
        }
        Ok(ok(Handle(h)))
    }

    fn why() -> String {
        match std::io::Error::last_os_error() {
            e if e.raw_os_error() == Some(5) => "this account may not read it".into(),
            e => format!("Windows answered: {e}"),
        }
    }

    pub fn read(mut sieve: Sieve, until: Instant) -> Result<Read, String> {
        // Level 4: information. AgentWarden's warnings and alarms are other lines.
        let (channel, query) = (wide("Application"), wide("*[System[Provider[@Name='AgentWarden'] and (EventID=1000) and (Level=4)]]"));
        let paths = [wide("Event/System/TimeCreated/@SystemTime"), wide("Event/EventData/Data")];
        let ptrs = [paths[0].as_ptr(), paths[1].as_ptr()];
        // SAFETY: zero-terminated strings that outlive the calls; the handles are checked.
        let context = open(unsafe { EvtCreateRenderContext(2, ptrs.as_ptr(), EvtRenderContextValues as u32) }, |h| h)?;
        let result = open(unsafe { EvtQuery(0 as EVT_HANDLE, channel.as_ptr(), query.as_ptr(), EvtQueryChannelPath | EvtQueryReverseDirection) }, |h| h)?;
        let mut buf: Vec<u64> = vec![0; 1024]; // u64: the values in it need 8-byte alignment
        let mut got = [0 as EVT_HANDLE; 64];
        let mut more = true;
        while more {
            if Instant::now() >= until {
                sieve.out_of_time();
                break;
            }
            let mut n = 0u32;
            // SAFETY: room for 64 handles, and `n` says how many were filled in.
            if unsafe { EvtNext(result.0, got.len() as u32, got.as_mut_ptr() as *mut isize, 2000, 0, &mut n) } == 0 {
                match unsafe { GetLastError() } {
                    ERROR_NO_MORE_ITEMS => break,
                    ERROR_TIMEOUT => continue,
                    _ if sieve.read.lines.is_empty() => return Err(why()),
                    _ => {
                        sieve.read.limit = Some(format!("The Windows event log could not be read to its end ({}).", why()));
                        break;
                    }
                }
            }
            for h in got[..n as usize].iter().map(|h| Handle(*h)) {
                // A line that cannot be read counts as one that was looked at.
                more = more && sieve.take(render(&context, &h, &mut buf).unwrap_or(Line { at_us: 0, text: String::new() }));
            }
        }
        Ok(sieve.read)
    }

    fn render(context: &Handle, event: &Handle, buf: &mut Vec<u64>) -> Option<Line> {
        let (mut used, mut count) = (0u32, 0u32);
        for _ in 0..2 {
            // SAFETY: the size given is the buffer's own, in bytes.
            let ok = unsafe { EvtRender(context.0, event.0, EvtRenderEventValues, (buf.len() * 8) as u32, buf.as_mut_ptr().cast(), &mut used, &mut count) };
            if ok != 0 {
                break;
            }
            if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER || used > 1 << 20 {
                return None;
            }
            *buf = vec![0; used as usize / 8 + 1];
            count = 0;
        }
        if count != 2 {
            return None;
        }
        // SAFETY: EvtRender filled the buffer with `count` values, which point into it.
        let v = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<EVT_VARIANT>(), 2) };
        if v[0].Type != EvtVarTypeFileTime as u32 {
            return None;
        }
        // SAFETY: the union's member is chosen by its type. An old-style event's strings come as
        // an array (Windows 11 does so even for a single one); AgentWarden writes one.
        let (time, text) = unsafe {
            let text = match v[1].Type {
                t if t == EvtVarTypeString as u32 => v[1].Anonymous.StringVal,
                t if t == EvtVarTypeString as u32 | EVT_VARIANT_TYPE_ARRAY && v[1].Count > 0 && !v[1].Anonymous.StringArr.is_null() => (*v[1].Anonymous.StringArr).cast_const(),
                _ => return None,
            };
            (v[0].Anonymous.FileTimeVal, text)
        };
        if text.is_null() {
            return None;
        }
        // SAFETY: a zero-terminated string inside the buffer.
        let text = unsafe {
            let mut n = 0;
            while *text.add(n) != 0 {
                n += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(text, n))
        };
        // 100 ns since 1601.
        Some(Line { at_us: (time / 10) as i64 - 11_644_473_600_000_000, text })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: &str = "AgentWarden audit anchor (";

    #[test]
    fn journal_lines() {
        let out = "-- No entries --\n{\"__REALTIME_TIMESTAMP\":\"1766311200123456\",\"MESSAGE\":\"AgentWarden audit anchor (start): x\",\"PRIORITY\":\"6\"}\n{\"__REALTIME_TIMESTAMP\":\"1766311200000000\",\"MESSAGE\":[1,2]}\n{\"__REALTIME_TIMESTAMP\":\"1766311200000001\",\"MESSAGE\":\"other\"}\n{\"MESSAGE\":\"AgentWarden audit anchor (no time)\"}\n";
        assert_eq!(parse_journal(out, P), [Line { at_us: 1_766_311_200_123_456, text: "AgentWarden audit anchor (start): x".into() }]);
        assert!(parse_journal("", P).is_empty());
    }

    #[test]
    fn unified_log_lines() {
        let out = "{\"timestamp\":\"2026-12-21 02:00:00.123456-0800\",\"eventMessage\":\"AgentWarden audit anchor (start): x\",\"processImagePath\":\"/x/wardend\"}\n{\"timestamp\":\"bad\",\"eventMessage\":\"AgentWarden audit anchor (y)\"}\n{\"count\":1,\"finished\":1}\n";
        assert_eq!(parse_unified(out, P), [Line { at_us: 1_797_847_200_123_456, text: "AgentWarden audit anchor (start): x".into() }]);
        assert_eq!(unified_time("1970-01-01 00:00:00+0000"), Some(0));
        assert_eq!(unified_time("1970-01-01 05:30:00.5+0530"), Some(500_000));
        assert_eq!(unified_time("2024-02-29 12:00:00.000000+0000"), Some(1_709_208_000_000_000));
        for bad in ["", "2026-12-21", "2026-13-21 02:00:00.1-0800", "2026-12-21 02:00:00", "ä026-12-21 02:00:00.1-0800", "2026-12-21 02:00:00.1-"] {
            assert_eq!(unified_time(bad), None, "{bad}");
        }
    }

    /// Junk in AgentWarden's name takes no room from the lines that count, up to a limit that
    /// is then said.
    #[test]
    fn junk_does_not_push_out_what_counts() {
        let keep = |t: &str| t == "real";
        let line = |t: &str| Line { at_us: 1, text: t.into() };
        let mut s = Sieve::new(&keep);
        for _ in 0..MAX_LINES - 1 {
            assert!(s.take(line("junk")));
        }
        assert!(s.take(line("real")) && !s.read.crowded && s.read.limit.is_none());
        assert!(!s.take(line("real")) && !s.take(line("real")));
        assert_eq!((s.read.lines.len(), s.read.crowded), (1, true));
        assert!(s.read.limit.unwrap().starts_with("There are more than 200,000 lines"));
    }

    /// Reads the real log and writes nothing to it. Whether anything is there, or may be read,
    /// depends on the PC: what comes back must be AgentWarden's lines only, and in time.
    #[test]
    fn the_real_log_is_only_read() {
        let t = Instant::now();
        match read(P, &|_| true) {
            Ok(r) => {
                println!("{} lines in {:?}, limit {:?}", r.lines.len(), t.elapsed(), r.limit);
                assert!(r.lines.len() <= MAX_LINES);
                assert!(r.lines.iter().all(|l| l.text.starts_with(P) && l.at_us > 1_600_000_000_000_000), "{:?}", r.lines.first());
            }
            Err(why) => {
                println!("not readable here: {why}");
                assert!(!why.is_empty());
                // An ordinary Windows user can read the Application log.
                assert!(!cfg!(windows), "{why}");
            }
        }
        assert!(t.elapsed() < TIME_LIMIT + Duration::from_secs(20), "{:?}", t.elapsed());
    }
}
