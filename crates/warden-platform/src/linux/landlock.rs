//! Landlock (kernel 5.13+, see landlock(7)): a second, independent layer under the
//! sandbox's mount tree. The same paths with the same rights are allowed; everything else
//! the agent could reach by some way around the mounts is refused by the kernel.
//!
//! ABI 1 (kernels 5.13 to 5.18) refuses every rename or link between folders, which
//! breaks ordinary tools, so Landlock is only used from ABI 2 (kernel 5.19) on.
use super::pure::plan::Rights;
use super::sys::{last_err, R};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

const SYS_CREATE_RULESET: libc::c_long = 444;
const SYS_ADD_RULE: libc::c_long = 445;
const SYS_RESTRICT_SELF: libc::c_long = 446;
const CREATE_RULESET_VERSION: u32 = 1;
const RULE_PATH_BENEATH: u32 = 1;

const EXECUTE: u64 = 1 << 0;
const WRITE_FILE: u64 = 1 << 1;
const READ_FILE: u64 = 1 << 2;
const READ_DIR: u64 = 1 << 3;
const MAKE_CHAR: u64 = 1 << 6;
const MAKE_BLOCK: u64 = 1 << 11;
const REFER: u64 = 1 << 13;
const TRUNCATE: u64 = 1 << 14;
/// Rights that apply to files (anything else on a file rule is EINVAL).
const FILE_RIGHTS: u64 = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE;

/// The Landlock ABI version of the running kernel, 0 when it has none (or it is off).
pub fn abi() -> u32 {
    // SAFETY: the documented way to ask for the ABI: no attribute, size 0, the VERSION flag.
    let v = unsafe { libc::syscall(SYS_CREATE_RULESET, std::ptr::null::<u8>(), 0usize, CREATE_RULESET_VERSION) };
    if v < 0 {
        0
    } else {
        v as u32
    }
}

fn handled(abi: u32) -> u64 {
    let mut h = (1u64 << 13) - 1; // EXECUTE .. MAKE_SYM (ABI 1)
    if abi >= 2 {
        h |= REFER;
    }
    if abi >= 3 {
        h |= TRUNCATE;
    }
    h
}

fn rights(r: Rights, handled: u64) -> u64 {
    let v = match r {
        Rights::ListOnly => READ_DIR,
        Rights::Read => EXECUTE | READ_FILE | READ_DIR,
        Rights::Write => handled & !(MAKE_CHAR | MAKE_BLOCK),
        Rights::Devices => READ_FILE | WRITE_FILE | READ_DIR | TRUNCATE,
    };
    v & handled
}

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct PathBeneath {
    allowed_access: u64,
    parent_fd: i32,
}

/// Restricts the calling process (and everything it starts) to `rules`, plus read and
/// write of the open files `files` (the agent's terminal). Needs no_new_privs set first.
/// Returns the ABI that was applied.
pub fn restrict(rules: &[(PathBuf, Rights)], files: &[libc::c_int]) -> R<u32> {
    let abi = abi();
    if abi < 2 {
        return Err(format!("Landlock ABI {abi} is too old to use"));
    }
    let h = handled(abi);
    let attr = RulesetAttr { handled_access_fs: h };
    // SAFETY: `attr` is a valid ruleset attribute of the given size.
    let rs = unsafe { libc::syscall(SYS_CREATE_RULESET, &attr as *const RulesetAttr, std::mem::size_of::<RulesetAttr>(), 0u32) };
    if rs < 0 {
        return Err(last_err("creating the Landlock ruleset"));
    }
    let rs = rs as libc::c_int;
    let result = (|| {
        for (path, r) in rules {
            let c = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| "a path with a NUL byte".to_string())?;
            // SAFETY: plain open of a path; closed below.
            let fd = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
            if fd < 0 {
                continue; // an optional system folder that is not on this machine
            }
            // SAFETY: `st` is a valid out pointer for fstat.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            let is_dir = unsafe { libc::fstat(fd, &mut st) } == 0 && st.st_mode & libc::S_IFMT == libc::S_IFDIR;
            let mut allowed = rights(*r, h);
            if !is_dir {
                allowed &= FILE_RIGHTS;
            }
            let pb = PathBeneath { allowed_access: allowed, parent_fd: fd };
            let ok = allowed == 0 || unsafe { libc::syscall(SYS_ADD_RULE, rs, RULE_PATH_BENEATH, &pb as *const PathBeneath, 0u32) } == 0;
            let e = last_err(&format!("adding the Landlock rule for {}", path.display()));
            // SAFETY: closing the descriptor opened above.
            unsafe { libc::close(fd) };
            if !ok {
                return Err(e);
            }
        }
        for fd in files {
            let pb = PathBeneath { allowed_access: rights(Rights::Devices, h) & FILE_RIGHTS, parent_fd: *fd };
            // SAFETY: `pb` is a valid rule; `fd` is an open descriptor of this process.
            if unsafe { libc::syscall(SYS_ADD_RULE, rs, RULE_PATH_BENEATH, &pb as *const PathBeneath, 0u32) } != 0 {
                return Err(last_err("adding the Landlock rule for the agent's terminal"));
            }
        }
        // SAFETY: restricts this thread's process to the ruleset.
        if unsafe { libc::syscall(SYS_RESTRICT_SELF, rs, 0u32) } != 0 {
            return Err(last_err("applying the Landlock ruleset"));
        }
        Ok(abi)
    })();
    // SAFETY: closing the ruleset descriptor.
    unsafe { libc::close(rs) };
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rights_stay_within_what_the_abi_handles() {
        for abi in [2, 3, 6] {
            let h = handled(abi);
            for r in [Rights::ListOnly, Rights::Read, Rights::Write, Rights::Devices] {
                assert_eq!(rights(r, h) & !h, 0);
            }
            assert_eq!(rights(Rights::Write, h) & (MAKE_CHAR | MAKE_BLOCK), 0, "no device files");
            assert_ne!(rights(Rights::Write, h) & REFER, 0, "moving files between granted folders works");
        }
        assert_eq!(handled(2) & TRUNCATE, 0);
        assert_ne!(handled(3) & TRUNCATE, 0);
    }
}
