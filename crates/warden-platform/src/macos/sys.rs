//! Thin, checked wrappers around the macOS calls the backend uses: libproc (process
//! list and details), sysctl (command lines), Seatbelt's `sandbox_check` (which sandbox a
//! process is in), openpty and signals. libc only: no extra C library.
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};
use std::sync::OnceLock;

// sys/proc_info.h (not in the libc crate).
const PROC_RUID_ONLY: u32 = 5;

/// What libproc reports about one process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bsd {
    pub pid: u32,
    pub ppid: u32,
    pub pgid: u32,
    pub ruid: u32,
    pub status: u32,
    /// Start time: seconds and microseconds since 1970. Together with the pid it names one
    /// process for good (a pid can be reused, this pair cannot).
    pub start: (u64, u64),
}

impl Bsd {
    pub fn zombie(&self) -> bool {
        self.status == libc::SZOMB
    }
    pub fn stopped(&self) -> bool {
        self.status == libc::SSTOP
    }
}

pub fn bsdinfo(pid: u32) -> Option<Bsd> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as c_int;
    // SAFETY: the buffer is a proc_bsdinfo of exactly `size` bytes.
    let n = unsafe { libc::proc_pidinfo(pid as c_int, libc::PROC_PIDTBSDINFO, 0, &mut info as *mut _ as *mut c_void, size) };
    if n != size {
        return None;
    }
    Some(Bsd { pid: info.pbi_pid, ppid: info.pbi_ppid, pgid: info.pbi_pgid, ruid: info.pbi_ruid, status: info.pbi_status, start: (info.pbi_start_tvsec, info.pbi_start_tvusec) })
}

/// `returns_bytes`: `proc_listpids` answers in bytes, `proc_listallpids` in pids.
fn list(returns_bytes: bool, call: impl Fn(*mut c_void, c_int) -> c_int) -> Vec<u32> {
    let mut cap = 1024usize;
    loop {
        let mut buf = vec![0 as libc::pid_t; cap];
        let bytes = (cap * std::mem::size_of::<libc::pid_t>()) as c_int;
        let n = call(buf.as_mut_ptr() as *mut c_void, bytes);
        if n <= 0 {
            return vec![];
        }
        // A full buffer may mean more processes: try again with a larger one.
        let count = if returns_bytes { n as usize / std::mem::size_of::<libc::pid_t>() } else { n as usize }.min(cap);
        if count >= cap && cap < 1 << 20 {
            cap *= 4;
            continue;
        }
        buf.truncate(count);
        return buf.into_iter().filter(|p| *p > 0).map(|p| p as u32).collect();
    }
}

/// Processes whose real user is `uid` (a set-uid program keeps its real user).
pub fn pids_of_user(uid: u32) -> Vec<u32> {
    // SAFETY: the buffer pointer and its byte size come from `list`.
    let v = list(true, |b, n| unsafe { libc::proc_listpids(PROC_RUID_ONLY, uid, b, n) });
    if !v.is_empty() {
        return v;
    }
    // SAFETY: as above.
    list(false, |b, n| unsafe { libc::proc_listallpids(b, n) })
}

pub fn all_pids() -> Vec<u32> {
    // SAFETY: the buffer pointer and its byte size come from `list`.
    list(false, |b, n| unsafe { libc::proc_listallpids(b, n) })
}

pub fn path(pid: u32) -> Option<String> {
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: the buffer has the size passed.
    let n = unsafe { libc::proc_pidpath(pid as c_int, buf.as_mut_ptr() as *mut c_void, buf.len() as u32) };
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize);
    Some(String::from_utf8_lossy(&buf).into_owned())
}

pub fn name(pid: u32) -> Option<String> {
    let mut buf = [0u8; 64];
    // SAFETY: the buffer has the size passed.
    let n = unsafe { libc::proc_name(pid as c_int, buf.as_mut_ptr() as *mut c_void, buf.len() as u32) };
    if n <= 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&buf[..n as usize]).into_owned())
}

fn argmax() -> usize {
    static ARGMAX: OnceLock<usize> = OnceLock::new();
    *ARGMAX.get_or_init(|| {
        let mut mib = [libc::CTL_KERN, libc::KERN_ARGMAX];
        let mut v: c_int = 0;
        let mut size = std::mem::size_of::<c_int>();
        // SAFETY: `v` is a c_int and `size` its size.
        let r = unsafe { libc::sysctl(mib.as_mut_ptr(), 2, &mut v as *mut _ as *mut c_void, &mut size, std::ptr::null_mut(), 0) };
        if r == 0 && v > 0 {
            v as usize
        } else {
            1 << 20
        }
    })
}

/// argv of `pid` (`KERN_PROCARGS2`; works for the user's own processes).
pub fn argv(pid: u32) -> Option<Vec<String>> {
    let mut buf = vec![0u8; argmax()];
    let mut size = buf.len();
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid as c_int];
    // SAFETY: `buf` has `size` bytes; the kernel writes at most that and updates `size`.
    let r = unsafe { libc::sysctl(mib.as_mut_ptr(), 3, buf.as_mut_ptr() as *mut c_void, &mut size, std::ptr::null_mut(), 0) };
    if r != 0 {
        return None;
    }
    buf.truncate(size);
    super::launchspec::parse_procargs2(&buf)
}

#[repr(C)]
struct Timebase {
    numer: u32,
    denom: u32,
}

extern "C" {
    // <mach/mach_time.h>, in libSystem.
    fn mach_timebase_info(info: *mut Timebase) -> c_int;
}

fn timebase() -> (u64, u64) {
    static TB: OnceLock<(u64, u64)> = OnceLock::new();
    *TB.get_or_init(|| {
        let mut tb = Timebase { numer: 0, denom: 0 };
        // SAFETY: writes the struct.
        if unsafe { mach_timebase_info(&mut tb) } == 0 && tb.numer > 0 && tb.denom > 0 {
            (tb.numer as u64, tb.denom as u64)
        } else {
            (1, 1)
        }
    })
}

/// Resource use of one process.
#[derive(Debug, Clone, Copy, Default)]
pub struct Usage {
    /// What Activity Monitor shows as the process's memory.
    pub footprint: u64,
    pub cpu_ns: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
}

pub fn usage(pid: u32) -> Option<Usage> {
    let mut ri: libc::rusage_info_v2 = unsafe { std::mem::zeroed() };
    // SAFETY: the kernel fills a rusage_info_v2 for flavor RUSAGE_INFO_V2. The libc
    // binding types the buffer as `*mut rusage_info_t` (itself a pointer type).
    let r = unsafe { libc::proc_pid_rusage(pid as c_int, libc::RUSAGE_INFO_V2, &mut ri as *mut _ as *mut libc::rusage_info_t) };
    if r != 0 {
        return None;
    }
    // CPU times are in Mach absolute time units (not nanoseconds on Apple silicon).
    let (n, d) = timebase();
    let cpu = (ri.ri_user_time as u128 + ri.ri_system_time as u128) * n as u128 / d as u128;
    Some(Usage { footprint: ri.ri_phys_footprint, cpu_ns: cpu.min(u64::MAX as u128) as u64, read_bytes: ri.ri_diskio_bytesread, write_bytes: ri.ri_diskio_byteswritten })
}

pub fn signal(pid: u32, sig: c_int) -> bool {
    if pid <= 1 {
        return false;
    }
    // SAFETY: plain syscall.
    unsafe { libc::kill(pid as libc::pid_t, sig) == 0 }
}

pub fn signal_group(pgid: u32, sig: c_int) -> bool {
    if pgid <= 1 {
        return false;
    }
    // SAFETY: plain syscall.
    unsafe { libc::killpg(pgid as libc::pid_t, sig) == 0 }
}

pub fn uid() -> u32 {
    // SAFETY: plain syscall.
    unsafe { libc::getuid() }
}

// ---------------------------------------------------------------- Seatbelt membership

type SandboxCheck = unsafe extern "C" fn(libc::pid_t, *const c_char, c_int, ...) -> c_int;
const SANDBOX_FILTER_NONE: c_int = 0;
const SANDBOX_FILTER_PATH: c_int = 1;

struct Check {
    f: SandboxCheck,
    no_report: c_int,
}

fn check_fn() -> Option<&'static Check> {
    static C: OnceLock<Option<Check>> = OnceLock::new();
    C.get_or_init(|| {
        // SAFETY: dlsym with RTLD_DEFAULT and NUL-terminated names; a found symbol is a
        // function of libsystem_sandbox with the C signature declared above.
        unsafe {
            let f = libc::dlsym(libc::RTLD_DEFAULT, c"sandbox_check".as_ptr());
            if f.is_null() {
                return None;
            }
            let nr = libc::dlsym(libc::RTLD_DEFAULT, c"SANDBOX_CHECK_NO_REPORT".as_ptr()) as *const c_int;
            let no_report = if nr.is_null() { 0 } else { *nr };
            Some(Check { f: std::mem::transmute::<*mut c_void, SandboxCheck>(f), no_report })
        }
    })
    .as_ref()
}

/// Whether Seatbelt confines `pid` at all. None: cannot tell.
pub fn sandboxed(pid: u32) -> Option<bool> {
    let c = check_fn()?;
    // SAFETY: variadic call with no extra argument for SANDBOX_FILTER_NONE.
    match unsafe { (c.f)(pid as libc::pid_t, std::ptr::null(), SANDBOX_FILTER_NONE) } {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// Whether the sandbox of `pid` lets it read the data of `path` (asked without
/// logging a violation when the system supports that). None: cannot tell.
pub fn may_read(pid: u32, path: &str) -> Option<bool> {
    let c = check_fn()?;
    let p = CString::new(path).ok()?;
    // SAFETY: variadic call; SANDBOX_FILTER_PATH takes one `const char *` argument.
    match unsafe { (c.f)(pid as libc::pid_t, c"file-read-data".as_ptr(), SANDBOX_FILTER_PATH | c.no_report, p.as_ptr()) } {
        0 => Some(true),
        1 => Some(false),
        _ => None,
    }
}

/// Whether `pid` runs under the profile with this marker pair.
pub fn has_marker(pid: u32, yes: &str, no: &str) -> Option<bool> {
    if !sandboxed(pid)? {
        return Some(false);
    }
    Some(may_read(pid, yes)? && !may_read(pid, no)?)
}

// ---------------------------------------------------------------- pty

pub struct Pty {
    pub master: std::fs::File,
    pub slave: std::fs::File,
    pub slave_path: String,
}

fn cloexec(fd: c_int) {
    // SAFETY: plain fcntl on an fd we own.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
}

pub fn openpty() -> anyhow::Result<Pty> {
    use std::os::fd::FromRawFd;
    let (mut m, mut s): (c_int, c_int) = (-1, -1);
    let mut name = [0 as c_char; 128];
    let mut ws = libc::winsize { ws_row: 50, ws_col: 200, ws_xpixel: 0, ws_ypixel: 0 };
    // SAFETY: openpty writes two fds and the slave's name (at most 128 bytes is plenty:
    // the names are /dev/ttysNNN).
    let r = unsafe { libc::openpty(&mut m, &mut s, name.as_mut_ptr(), std::ptr::null_mut(), &mut ws) };
    if r != 0 {
        anyhow::bail!("openpty failed: {}", std::io::Error::last_os_error());
    }
    cloexec(m);
    cloexec(s);
    // SAFETY: NUL-terminated by openpty.
    let slave_path = unsafe { CStr::from_ptr(name.as_ptr()) }.to_string_lossy().into_owned();
    // SAFETY: fresh fds now owned by the Files.
    let (master, slave) = unsafe { (std::fs::File::from_raw_fd(m), std::fs::File::from_raw_fd(s)) };
    Ok(Pty { master, slave, slave_path })
}

// ---------------------------------------------------------------- unified logging

/// Writes one line to the macOS log through syslog(3), which macOS routes into Unified
/// Logging (`log show --predicate 'process == "wardend"'`).
pub fn syslog(priority: c_int, message: &str) {
    static OPEN: OnceLock<()> = OnceLock::new();
    OPEN.get_or_init(|| {
        // SAFETY: the ident is a 'static C string, as openlog requires.
        unsafe { libc::openlog(c"AgentWarden".as_ptr(), libc::LOG_PID, libc::LOG_USER) };
    });
    let clean: String = message.chars().map(|c| if c == '\0' { ' ' } else { c }).take(8000).collect();
    let Ok(m) = CString::new(clean) else { return };
    // SAFETY: "%s" with one C string argument.
    unsafe { libc::syslog(priority, c"%s".as_ptr(), m.as_ptr()) };
}
