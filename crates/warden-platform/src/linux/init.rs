//! The program inside every Linux sandbox (`warden-sandbox-init`). Three processes:
//!
//! 1. **Stage 1** (started by the daemon, single-threaded): reads its settings on stdin,
//!    creates the user, mount, PID, network, IPC, UTS and cgroup namespaces in one
//!    `unshare`, maps the user's uid to root of the new user namespace, and forks. It then
//!    waits for the sandbox and watches stdin: when the daemon goes away (end of file), it
//!    kills the sandbox, the way Windows kills a job whose last handle is closed.
//! 2. **Stage 2** = PID 1 of the sandbox: makes itself undumpable (so nothing in the
//!    sandbox can read or write its memory), builds the private file system and pivots into
//!    it, brings up loopback, opens the proxy and gateway ports on 127.0.0.1 inside the
//!    sandbox's own network namespace, starts the agent, passes those ports' connections on
//!    to the daemon's Unix sockets, and reaps every process until the last one is gone.
//! 3. **Stage 3** = the agent: a new session on the terminal AgentWarden reads, a nested
//!    user namespace in which it is the user's own uid with no capabilities at all,
//!    no_new_privs, Landlock (kernel ABI 2+), the seccomp filter, then `execve`.
//!
//! The same program also has small helper jobs the daemon uses: `probe` (can this machine
//! build a sandbox at all?) and `mounts` (unmount or make read-only a granted folder inside
//! a running sandbox, for revoke).
use super::landlock;
use super::pure::config::{InitConfig, Mount, Status, INIT_ENV, MAX_CONFIG};
use super::pure::plan;
use super::pure::seccomp;
use super::sys::*;
use std::ffi::CString;
use std::os::unix::io::{AsRawFd, IntoRawFd};
use std::path::{Path, PathBuf};

const NS_FLAGS: libc::c_int = libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWPID | libc::CLONE_NEWNET | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS | libc::CLONE_NEWCGROUP;
const STATUS_FD: libc::c_int = 1;
/// The daemon makes stderr the terminal (pty) the agent's output goes to.
const TTY_FD: libc::c_int = 2;

pub fn main() -> ! {
    let job = std::env::var(INIT_ENV).unwrap_or_default();
    let code = match job.as_str() {
        "run" => stage1(),
        "probe" => probe(),
        "mounts" => mounts_job(),
        _ => {
            eprintln!("warden-sandbox-init is started by AgentWarden for each sandbox; it is not meant to be run by hand.");
            2
        }
    };
    // SAFETY: ends the process without running anything else.
    unsafe { libc::_exit(code) }
}

fn status(s: Status) {
    write_all_fd(STATUS_FD, &s.line());
}

fn fail(msg: String) -> i32 {
    status(Status::Error { message: msg });
    125
}

fn read_config() -> R<InitConfig> {
    let mut len = [0u8; 8];
    read_exact_fd(0, &mut len)?;
    let n = u64::from_le_bytes(len);
    if n > MAX_CONFIG {
        return Err("the sandbox settings are too large".into());
    }
    let mut body = vec![0u8; n as usize];
    read_exact_fd(0, &mut body)?;
    InitConfig::decode(&body)
}

/// Why `unshare` failed, in words a person can act on.
fn explain_unshare(e: i32) -> String {
    let base = std::io::Error::from_raw_os_error(e);
    match e {
        libc::EPERM | libc::EACCES => format!("this system does not let an ordinary user create the sandbox's namespaces ({base}); AgentWarden's capability list names the one-time fix"),
        libc::ENOSPC => format!("the limit on user namespaces is reached ({base}); raise user.max_user_namespaces"),
        libc::EINVAL => format!("the kernel refused the namespace set ({base}); a kernel with user, PID, network and cgroup namespaces (3.8+, cgroup namespaces 4.6+) is needed"),
        _ => format!("creating the sandbox's namespaces failed: {base}"),
    }
}

// ------------------------------------------------------------------ stage 1

fn stage1() -> i32 {
    let cfg = match read_config() {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    // SAFETY: plain call in a process that has only this one thread.
    if unsafe { libc::unshare(NS_FLAGS) } != 0 {
        return fail(explain_unshare(errno()));
    }
    if let Err(e) = map_ids(0, cfg.uid, 0, cfg.gid) {
        return fail(format!("setting up the sandbox's user namespace failed ({e}); on Ubuntu this is usually the AppArmor restriction on user namespaces"));
    }

    // SAFETY: fork in a single-threaded process; the child only runs our own code.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return fail(last_err("starting the sandbox's first process"));
    }
    if pid == 0 {
        let code = stage2(&cfg);
        // SAFETY: the child ends here.
        unsafe { libc::_exit(code) };
    }
    status(Status::Forked { pid1: pid as u32 });
    // Only the processes that still have something to say keep the status channel open.
    drop_fd_to_null(STATUS_FD);
    // The daemon holds the other end of stdin for as long as it runs.
    let watched = pid;
    let _ = std::thread::Builder::new().name("lifeline".into()).spawn(move || {
        let mut b = [0u8; 256];
        loop {
            // SAFETY: reading into a local buffer.
            let n = unsafe { libc::read(0, b.as_mut_ptr().cast(), b.len()) };
            if n < 0 && errno() == libc::EINTR {
                continue;
            }
            if n <= 0 {
                // SAFETY: kills the sandbox's PID 1, which takes every process in it along.
                unsafe { libc::kill(watched, libc::SIGKILL) };
                return;
            }
        }
    });
    match wait(pid) {
        Some((_, st)) => exit_code(st),
        None => 1,
    }
}

fn drop_fd_to_null(fd: libc::c_int) {
    let null = cstr("/dev/null");
    // SAFETY: opening /dev/null and putting it in place of `fd`.
    unsafe {
        let n = libc::open(null.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        if n >= 0 {
            libc::dup2(n, fd);
            libc::close(n);
        }
    }
}

// ------------------------------------------------------------------ stage 2

fn stage2(cfg: &InitConfig) -> i32 {
    // Nothing in the sandbox can trace this process or read its memory: the agent runs in a
    // nested user namespace without the capabilities this process holds, which the kernel's
    // ptrace check requires (and seccomp refuses ptrace attach besides). The process is left
    // dumpable on purpose, so the daemon (owner of the outer user namespace) can enter its
    // namespaces to unmount a revoked folder.
    // SAFETY: plain prctl call.
    unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, 0, 0, 0) };
    if let Err(e) = build_root(cfg) {
        return fail(format!("building the sandbox's file system failed: {e}"));
    }
    let host = cstr(&cfg.hostname);
    // SAFETY: valid buffer and length.
    unsafe { libc::sethostname(host.as_ptr(), cfg.hostname.len()) };
    if let Err(e) = loopback_up() {
        return fail(e);
    }
    let mut listeners = vec![];
    for f in &cfg.forwards {
        match std::net::TcpListener::bind(("127.0.0.1", f.port)) {
            Ok(l) => listeners.push((l, f.socket.clone())),
            Err(e) => return fail(format!("opening port {} inside the sandbox failed: {e}", f.port)),
        }
    }
    // Fork the agent while this process still has a single thread.
    // SAFETY: as in stage 1.
    let agent = unsafe { libc::fork() };
    if agent < 0 {
        return fail(last_err("starting the agent"));
    }
    if agent == 0 {
        let e = stage3(cfg);
        let msg = format!("[AgentWarden] the agent could not be started: {e}\n");
        write_all_fd(TTY_FD, msg.as_bytes());
        // The daemon is still waiting for the outcome.
        status(Status::Error { message: format!("starting the agent failed: {e}") });
        // SAFETY: the child ends here.
        unsafe { libc::_exit(127) };
    }
    drop_fd_to_null(STATUS_FD);
    for (l, sock) in listeners {
        let _ = std::thread::Builder::new().name("forward".into()).spawn(move || forward_loop(l, sock));
    }
    // PID 1: reap everything; the sandbox ends when its last process has.
    let mut main_status = 0;
    loop {
        match wait(-1) {
            Some((pid, st)) if pid == agent => main_status = exit_code(st),
            Some(_) => {}
            None => break, // ECHILD: nothing left
        }
    }
    main_status
}

/// Passes each connection to a loopback port on to the daemon's Unix socket. The daemon's
/// end knows which sandbox a socket belongs to, so nothing is added to the stream.
fn forward_loop(l: std::net::TcpListener, sock: PathBuf) {
    for c in l.incoming() {
        let Ok(tcp) = c else { continue };
        let sock = sock.clone();
        let _ = std::thread::Builder::new().name("conn".into()).spawn(move || {
            let Ok(unix) = std::os::unix::net::UnixStream::connect(&sock) else {
                let mut t = tcp;
                let _ = std::io::Write::write_all(&mut t, b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: 34\r\n\r\nAgentWarden could not be reached.\n");
                return;
            };
            let _ = tcp.set_nodelay(true);
            let (Ok(mut t2), Ok(mut u2)) = (tcp.try_clone(), unix.try_clone()) else { return };
            let up = std::thread::spawn(move || {
                let _ = std::io::copy(&mut t2, &mut u2);
                let _ = u2.shutdown(std::net::Shutdown::Write);
            });
            let (mut t3, mut u3) = (tcp, unix);
            let _ = std::io::copy(&mut u3, &mut t3);
            let _ = t3.shutdown(std::net::Shutdown::Write);
            let _ = up.join();
        });
    }
}

fn below(root: &Path, p: &Path) -> PathBuf {
    root.join(p.strip_prefix("/").unwrap_or(p))
}

fn flags_of(target: &Path) -> libc::c_ulong {
    flags_at(target).unwrap_or(0)
}

/// How the disk is mounted that `target` leads to. Err: the error's number.
fn flags_at(target: &Path) -> Result<libc::c_ulong, i32> {
    let c = cpath(target).map_err(|_| libc::EINVAL)?;
    // SAFETY: `st` is a valid out pointer.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return Err(errno());
    }
    let mut f = 0;
    // Flags the original mount has must be kept on a remount in a user namespace (they are
    // locked); otherwise the kernel refuses it.
    for (st_flag, ms) in [(libc::ST_RDONLY, libc::MS_RDONLY), (libc::ST_NOSUID, libc::MS_NOSUID), (libc::ST_NODEV, libc::MS_NODEV), (libc::ST_NOEXEC, libc::MS_NOEXEC), (libc::ST_NOATIME, libc::MS_NOATIME), (libc::ST_NODIRATIME, libc::MS_NODIRATIME), (libc::ST_RELATIME, libc::MS_RELATIME)] {
        if st.f_flag & st_flag != 0 {
            f |= ms;
        }
    }
    Ok(f)
}

/// Everything that is mounted below `dir` for this process.
fn mounts_below(dir: &Path) -> R<Vec<PathBuf>> {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let info = std::fs::read("/proc/self/mountinfo").map_err(|e| format!("reading what is mounted: {e}"))?;
    Ok(super::pure::parse::mounts_below(&info, dir.as_os_str().as_bytes()).into_iter().map(|p| PathBuf::from(std::ffi::OsString::from_vec(p))).collect())
}

/// Shows `src` at `target`, never through a link at `src` itself. `whole`: with the disks that are
/// mounted inside it, all read-only. The kernel refuses to show a folder without them, because what
/// they hide would be seen then.
fn bind(src: &Path, target: &Path, write: bool, dev: bool, optional: bool, whole: bool) -> R<()> {
    let c = cpath(src)?;
    // SAFETY: plain open; closed below.
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 {
        if optional && errno() == libc::ENOENT {
            return Ok(());
        }
        return Err(last_err(&format!("opening {}", src.display())));
    }
    let r = (|| {
        // SAFETY: `st` is a valid out pointer.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            return Err(last_err(&format!("examining {}", src.display())));
        }
        let fmt = st.st_mode & libc::S_IFMT;
        if fmt == libc::S_IFLNK {
            return Err(format!("{} is a link (symbolic link); AgentWarden does not grant access through links", src.display()));
        }
        if fmt == libc::S_IFDIR {
            if !target.is_dir() {
                mkdir_p(target)?;
            }
        } else {
            if let Some(p) = target.parent() {
                mkdir_p(p)?;
            }
            if std::fs::symlink_metadata(target).is_err() {
                std::fs::OpenOptions::new().write(true).create_new(true).open(target).map_err(|e| format!("creating the mount point {}: {e}", target.display()))?;
            }
        }
        // The magic link names exactly the object opened above.
        let via = cstr(&format!("/proc/self/fd/{fd}"));
        if let Err(e) = mount(Some(&via), target, None, libc::MS_BIND | if whole { libc::MS_REC } else { 0 }, None) {
            return Err(match mounts_below(src)?.first().filter(|_| !whole) {
                Some(inner) => format!("{} is a disk or a folder of its own inside {}, and AgentWarden cannot share a folder with one in it. Share the folders you need one by one", inner.display(), src.display()),
                None => e,
            });
        }
        const CLOSED: libc::c_ulong = libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV;
        let mut refused = vec![];
        for inner in if whole { mounts_below(target)? } else { vec![] } {
            if let Err(e) = mount(None, &inner, None, libc::MS_REMOUNT | libc::MS_BIND | CLOSED | flags_of(&inner), None) {
                refused.push((inner, e));
            }
        }
        let mut fl = libc::MS_REMOUNT | libc::MS_BIND | libc::MS_NOSUID | flags_of(target);
        if !dev {
            fl |= libc::MS_NODEV;
        } else {
            fl &= !libc::MS_NODEV;
        }
        if !write {
            fl |= libc::MS_RDONLY;
        }
        mount(None, target, None, fl, None)?;
        // A disk that another one hides cannot be changed, and nobody gets to it either: its place
        // is not there, or it belongs to the one above, which is closed by now.
        for (inner, e) in refused {
            match flags_at(&inner) {
                Err(libc::ENOENT | libc::ENOTDIR | libc::EACCES) => {}
                Ok(f) if f & CLOSED == CLOSED => {}
                _ => return Err(e),
            }
        }
        Ok(())
    })();
    // SAFETY: closing the descriptor opened above.
    unsafe { libc::close(fd) };
    r
}

fn build_root(cfg: &InitConfig) -> R<()> {
    // Nothing done here may reach the real system's mount table.
    mount(None, Path::new("/"), None, libc::MS_REC | libc::MS_PRIVATE, None)?;
    // Without links in it: the kernel names what is mounted by such a path (see `mounts_below`).
    let root = &std::fs::canonicalize(&cfg.root).map_err(|e| format!("finding {}: {e}", cfg.root.display()))?;
    let tmpfs = cstr("tmpfs");
    mount(Some(&tmpfs), root, Some(&tmpfs), libc::MS_NOSUID | libc::MS_NODEV, Some(&cstr("mode=0755,size=16m")))?;
    for m in &cfg.mounts {
        match m {
            Mount::Dir { dst } => mkdir_p(&below(root, dst))?,
            Mount::Tmpfs { dst, mode, size_mb } => {
                let t = below(root, dst);
                mkdir_p(&t)?;
                mount(Some(&tmpfs), &t, Some(&tmpfs), libc::MS_NOSUID | libc::MS_NODEV, Some(&cstr(&format!("mode={mode:o},size={size_mb}m"))))?;
            }
            Mount::Bind { src, dst, write, dev, optional } => bind(src, &below(root, dst), *write, *dev, *optional, !*write && plan::SYSTEM.iter().any(|s| dst == Path::new(s)))?,
            Mount::Proc { dst } => {
                let t = below(root, dst);
                mkdir_p(&t)?;
                let proc_ = cstr("proc");
                mount(Some(&proc_), &t, Some(&proc_), libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC, None)?;
            }
            Mount::DevPts { dst } => {
                let t = below(root, dst);
                mkdir_p(&t)?;
                let d = cstr("devpts");
                // Best effort: without it, programs that open new terminals fail; nothing else does.
                let _ = mount(Some(&d), &t, Some(&d), libc::MS_NOSUID | libc::MS_NOEXEC, Some(&cstr("newinstance,ptmxmode=0666,mode=0620")));
            }
            Mount::Symlink { target, dst } => {
                let t = below(root, dst);
                if let Some(p) = t.parent() {
                    mkdir_p(p)?;
                }
                if std::fs::symlink_metadata(&t).is_err() {
                    std::os::unix::fs::symlink(target, &t).map_err(|e| format!("creating the link {}: {e}", dst.display()))?;
                }
            }
        }
    }
    let old = root.join(".oldroot");
    mkdir_p(&old)?;
    let (r, o) = (cpath(root)?, cpath(&old)?);
    // SAFETY: pivot_root with two valid paths.
    if unsafe { libc::syscall(libc::SYS_pivot_root, r.as_ptr(), o.as_ptr()) } != 0 {
        return Err(last_err("switching to the sandbox's root (pivot_root)"));
    }
    let slash = cstr("/");
    let gone = cstr("/.oldroot");
    // SAFETY: plain calls with valid paths.
    unsafe {
        if libc::chdir(slash.as_ptr()) != 0 {
            return Err(last_err("entering the sandbox's root"));
        }
        if libc::umount2(gone.as_ptr(), libc::MNT_DETACH) != 0 {
            return Err(last_err("detaching the real system's file tree"));
        }
        libc::rmdir(gone.as_ptr());
    }
    // The root itself: read-only, like every folder that is not granted.
    mount(None, Path::new("/"), None, libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV, None)
}

// ------------------------------------------------------------------ stage 3

fn stage3(cfg: &InitConfig) -> String {
    match stage3_inner(cfg) {
        Ok(never) => match never {},
        Err(e) => e,
    }
}

fn stage3_inner(cfg: &InitConfig) -> R<std::convert::Infallible> {
    // SAFETY: plain calls on our own descriptors.
    unsafe {
        libc::setsid();
        libc::ioctl(TTY_FD, libc::TIOCSCTTY as _, 0);
        let null = cstr("/dev/null");
        let n = libc::open(null.as_ptr(), libc::O_RDONLY);
        if n >= 0 {
            libc::dup2(n, 0);
            libc::close(n);
        } else {
            libc::close(0);
        }
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let cwd = cpath(&cfg.cwd)?;
    // SAFETY: valid path.
    if unsafe { libc::chdir(cwd.as_ptr()) } != 0 {
        return Err(last_err(&format!("entering {}", cfg.cwd.display())));
    }
    // A user namespace of its own in which the agent is the user's own uid: no capability
    // over anything, not even over the sandbox's mounts.
    // SAFETY: single-threaded child.
    if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
        return Err(last_err("creating the agent's user namespace"));
    }
    map_ids(cfg.uid, 0, cfg.gid, 0)?;
    // SAFETY: plain calls.
    unsafe {
        if cfg.low_priority {
            libc::setpriority(libc::PRIO_PROCESS, 0, 10);
        }
        let core = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::setrlimit(libc::RLIMIT_CORE, &core);
        libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong, 0, 0, 0);
    }
    prctl(libc::PR_SET_NO_NEW_PRIVS, 1)?;
    let mut landlock_abi = 0;
    if cfg.landlock {
        // The terminal is a file of the real system's devpts, outside the sandbox's tree:
        // allowed by its own rule, so `echo > /dev/stdout` keeps working.
        landlock_abi = landlock::restrict(&plan::landlock_rules(&cfg.mounts), &[TTY_FD])?;
    }
    if cfg.seccomp {
        install_seccomp()?;
    }
    let argv: Vec<CString> = cfg.argv.iter().map(|a| cstr(a)).collect();
    if argv.is_empty() {
        return Err("no program to start".into());
    }
    let envp: Vec<CString> = cfg.env.iter().filter(|(k, _)| !k.is_empty() && !k.contains('=')).map(|(k, v)| cstr(&format!("{k}={v}"))).collect();
    let mut a: Vec<*const libc::c_char> = argv.iter().map(|c| c.as_ptr()).collect();
    a.push(std::ptr::null());
    let mut e: Vec<*const libc::c_char> = envp.iter().map(|c| c.as_ptr()).collect();
    e.push(std::ptr::null());
    status(Status::Running { landlock_abi, seccomp: cfg.seccomp });
    // SAFETY: the terminal becomes stdout; the status channel is closed by this.
    unsafe { libc::dup2(TTY_FD, STATUS_FD) };
    // SAFETY: argv and envp are NUL-terminated arrays of NUL-terminated strings.
    unsafe { libc::execve(argv[0].as_ptr(), a.as_ptr(), e.as_ptr()) };
    Err(last_err(&format!("starting {}", cfg.argv[0])))
}

fn arch() -> seccomp::Arch {
    #[cfg(target_arch = "aarch64")]
    {
        seccomp::Arch::Aarch64
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        seccomp::Arch::X86_64
    }
}

fn install_seccomp() -> R<()> {
    let prog: Vec<libc::sock_filter> = seccomp::program(arch()).into_iter().map(|i| libc::sock_filter { code: i.code, jt: i.jt, jf: i.jf, k: i.k }).collect();
    let fprog = libc::sock_fprog { len: prog.len() as libc::c_ushort, filter: prog.as_ptr() as *mut libc::sock_filter };
    // SAFETY: `fprog` points at a valid program that outlives the call.
    if unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER as libc::c_ulong, &fprog as *const libc::sock_fprog as libc::c_ulong, 0, 0) } != 0 {
        return Err(last_err("installing the seccomp filter"));
    }
    Ok(())
}

// ------------------------------------------------------------------ helper jobs

/// Can this machine build a sandbox? Tries everything stage 1 to 3 need, in throw-away
/// namespaces. Prints the first problem; exit code 0 when all works.
fn probe() -> i32 {
    // SAFETY: plain queries, then as in stage 1.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    if unsafe { libc::unshare(NS_FLAGS) } != 0 {
        println!("{}", explain_unshare(errno()));
        return 1;
    }
    if let Err(e) = map_ids(0, uid, 0, gid) {
        println!("setting up a user namespace failed: {e}");
        return 1;
    }
    // SAFETY: single-threaded fork.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        let r = (|| -> R<()> {
            mount(None, Path::new("/"), None, libc::MS_REC | libc::MS_PRIVATE, None)?;
            let t = cstr("tmpfs");
            let dir = PathBuf::from("/tmp");
            mount(Some(&t), &dir, Some(&t), libc::MS_NOSUID | libc::MS_NODEV, Some(&cstr("size=1m")))?;
            let p = dir.join("proc");
            mkdir_p(&p)?;
            let pr = cstr("proc");
            mount(Some(&pr), &p, Some(&pr), libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC, None).map_err(|e| format!("{e} (a new /proc for the sandbox)"))?;
            loopback_up()?;
            // SAFETY: single-threaded.
            if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
                return Err(last_err("a nested user namespace"));
            }
            map_ids(uid, 0, gid, 0)?;
            prctl(libc::PR_SET_NO_NEW_PRIVS, 1)?;
            install_seccomp()
        })();
        match r {
            Ok(()) => unsafe { libc::_exit(0) },
            Err(e) => {
                println!("{e}");
                // SAFETY: the child ends here.
                unsafe { libc::_exit(1) }
            }
        }
    }
    if pid < 0 {
        println!("{}", last_err("fork"));
        return 1;
    }
    match wait(pid) {
        Some((_, st)) => exit_code(st),
        None => 1,
    }
}

/// `mounts <pid> (u|r):<path>...`: inside the running sandbox whose PID 1 is `pid`,
/// unmounts (u) or makes read-only (r) each path. The daemon owns the sandbox's outer user
/// namespace, so this process may enter it and its mount namespace.
fn mounts_job() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(pid) = args.first().and_then(|p| p.parse::<u32>().ok()) else {
        eprintln!("usage: mounts <pid> (u|r):<path>...");
        return 2;
    };
    let open = |kind: &str| -> R<std::fs::File> { std::fs::File::open(format!("/proc/{pid}/ns/{kind}")).map_err(|e| format!("opening the sandbox's {kind} namespace: {e}")) };
    let r = (|| -> R<()> {
        let (user, mnt) = (open("user")?, open("mnt")?);
        // SAFETY: entering namespaces through descriptors that stay open for the calls.
        unsafe {
            if libc::setns(user.as_raw_fd(), libc::CLONE_NEWUSER) != 0 {
                return Err(last_err("entering the sandbox's user namespace"));
            }
            if libc::setns(mnt.as_raw_fd(), libc::CLONE_NEWNS) != 0 {
                return Err(last_err("entering the sandbox's mount namespace"));
            }
        }
        let _ = (user.into_raw_fd(), mnt.into_raw_fd());
        let mut errors = vec![];
        for a in &args[1..] {
            let Some((op, path)) = a.split_once(':') else { continue };
            let p = Path::new(path);
            let c = cpath(p)?;
            match op {
                "u" => {
                    // SAFETY: valid path.
                    if unsafe { libc::umount2(c.as_ptr(), libc::MNT_DETACH) } != 0 && errno() != libc::EINVAL && errno() != libc::ENOENT {
                        errors.push(last_err(&format!("unmounting {path}")));
                    }
                }
                "r" => {
                    let fl = libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | flags_of(p);
                    if let Err(e) = mount(None, p, None, fl, None) {
                        errors.push(e);
                    }
                }
                _ => errors.push(format!("unknown operation {op}")),
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    })();
    match r {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}
