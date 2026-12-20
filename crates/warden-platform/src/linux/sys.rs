//! Thin, checked wrappers around the system calls the Linux backend makes.
use std::ffi::{CStr, CString};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

pub type R<T> = Result<T, String>;

pub fn last_err(what: &str) -> String {
    format!("{what}: {}", std::io::Error::last_os_error())
}

pub fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

pub fn cpath(p: &Path) -> R<CString> {
    CString::new(p.as_os_str().as_bytes()).map_err(|_| format!("{} contains a NUL byte", p.display()))
}

pub fn cstr(s: &str) -> CString {
    CString::new(s).unwrap_or_default()
}

pub fn mount(src: Option<&CStr>, dst: &Path, fstype: Option<&CStr>, flags: libc::c_ulong, data: Option<&CStr>) -> R<()> {
    let d = cpath(dst)?;
    let p = |c: Option<&CStr>| c.map(|c| c.as_ptr()).unwrap_or(std::ptr::null());
    // SAFETY: every pointer is either null or a NUL-terminated string that outlives the call.
    let r = unsafe { libc::mount(p(src), d.as_ptr(), p(fstype), flags, p(data) as *const libc::c_void) };
    if r != 0 {
        return Err(last_err(&format!("mounting {}", dst.display())));
    }
    Ok(())
}

/// Writes all of `data` to an existing file (the /proc files for id maps and setgroups).
pub fn write_file(path: &str, data: &str) -> R<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().write(true).open(path).map_err(|e| format!("opening {path}: {e}"))?;
    f.write_all(data.as_bytes()).map_err(|e| format!("writing {path}: {e}"))
}

/// Maps one id inside a fresh user namespace to one outside, for the calling process.
/// The only mapping an unprivileged process may write: its own ids (user_namespaces(7)).
pub fn map_ids(uid_inside: u32, uid_outside: u32, gid_inside: u32, gid_outside: u32) -> R<()> {
    match write_file("/proc/self/setgroups", "deny") {
        Ok(()) => {}
        Err(_) if !Path::new("/proc/self/setgroups").exists() => {} // kernels before 3.19
        Err(e) => return Err(e),
    }
    write_file("/proc/self/uid_map", &format!("{uid_inside} {uid_outside} 1\n"))?;
    write_file("/proc/self/gid_map", &format!("{gid_inside} {gid_outside} 1\n"))
}

pub fn mkdir_p(p: &Path) -> R<()> {
    std::fs::create_dir_all(p).map_err(|e| format!("creating {}: {e}", p.display()))
}

/// Brings up the loopback interface of the current network namespace (needs
/// CAP_NET_ADMIN there, which the sandbox's PID 1 has inside its own user namespace).
pub fn loopback_up() -> R<()> {
    // SAFETY: plain socket; closed below.
    let s = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if s < 0 {
        return Err(last_err("opening a socket to configure loopback"));
    }
    // SAFETY: ifreq is plain data; the name fits (2 bytes + NUL).
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (i, b) in b"lo".iter().enumerate() {
        ifr.ifr_name[i] = *b as libc::c_char;
    }
    // SAFETY: `s` is a socket, `ifr` a valid ifreq for SIOCGIFFLAGS/SIOCSIFFLAGS.
    let r = unsafe {
        if libc::ioctl(s, libc::SIOCGIFFLAGS as _, &mut ifr) != 0 {
            -1
        } else {
            ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
            libc::ioctl(s, libc::SIOCSIFFLAGS as _, &ifr)
        }
    };
    let e = last_err("bringing up the loopback interface");
    // SAFETY: closing the socket opened above.
    unsafe { libc::close(s) };
    if r != 0 {
        return Err(e);
    }
    Ok(())
}

pub fn prctl(op: libc::c_int, arg: libc::c_ulong) -> R<()> {
    // SAFETY: the options used take integer arguments only.
    if unsafe { libc::prctl(op, arg, 0, 0, 0) } != 0 {
        return Err(last_err(&format!("prctl({op})")));
    }
    Ok(())
}

/// Writes raw bytes to a file descriptor, retrying on interruption (status lines).
pub fn write_all_fd(fd: libc::c_int, mut b: &[u8]) {
    while !b.is_empty() {
        // SAFETY: `b` is valid for `b.len()` bytes.
        let n = unsafe { libc::write(fd, b.as_ptr().cast(), b.len()) };
        if n < 0 && errno() == libc::EINTR {
            continue;
        }
        if n <= 0 {
            return;
        }
        b = &b[n as usize..];
    }
}

/// Reads exactly `buf.len()` bytes. Err on end of file or error.
pub fn read_exact_fd(fd: libc::c_int, buf: &mut [u8]) -> R<()> {
    let mut got = 0;
    while got < buf.len() {
        // SAFETY: the slice from `got` is writable.
        let n = unsafe { libc::read(fd, buf[got..].as_mut_ptr().cast(), buf.len() - got) };
        if n < 0 && errno() == libc::EINTR {
            continue;
        }
        if n <= 0 {
            return Err(if n == 0 { "the daemon closed the settings channel early".into() } else { last_err("reading the settings") });
        }
        got += n as usize;
    }
    Ok(())
}

/// waitpid that retries on EINTR. Returns (pid, status).
pub fn wait(pid: libc::pid_t) -> Option<(libc::pid_t, libc::c_int)> {
    loop {
        let mut st = 0;
        // SAFETY: `st` is a valid out pointer.
        let r = unsafe { libc::waitpid(pid, &mut st, 0) };
        if r < 0 && errno() == libc::EINTR {
            continue;
        }
        return (r > 0).then_some((r, st));
    }
}

/// An exit status as a shell reports it: the exit code, or 128 + the signal.
pub fn exit_code(st: libc::c_int) -> i32 {
    if libc::WIFEXITED(st) {
        libc::WEXITSTATUS(st)
    } else if libc::WIFSIGNALED(st) {
        128 + libc::WTERMSIG(st)
    } else {
        1
    }
}
