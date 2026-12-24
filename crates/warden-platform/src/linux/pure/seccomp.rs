//! The seccomp filter every agent process runs under (a classic BPF program over
//! `struct seccomp_data`, see seccomp(2)). It refuses, with EPERM:
//! - leaving or rebuilding the sandbox: unshare, setns, clone with any namespace flag,
//!   mount and the new mount API, umount2, pivot_root;
//! - kernel modules, kexec, keyrings (add_key, request_key, keyctl), bpf, perf_event_open,
//!   userfaultfd, open_by_handle_at, io_uring (its requests bypass seccomp), swap, reboot,
//!   clock and time changes, acct, quotactl, syslog, iopl/ioperm;
//! - ptrace ATTACH/SEIZE of any process (debugging a child the agent starts itself, with
//!   PTRACE_TRACEME, still works; processes outside the sandbox are not even visible);
//! - TIOCSTI and TIOCLINUX (typing into a terminal).
//!
//! Sockets are only for the families IPv4, IPv6, Unix and netlink (EAFNOSUPPORT for all others).
//! A network namespace does not hold back every other one: over AF_VSOCK a program in a virtual
//! machine talks to the computer the machine runs on, whatever namespace it is in.
//!
//! clone3 gets ENOSYS: its flags are in memory a filter cannot read, and libc falls back
//! to clone, whose flags are checked. Any other architecture than the one the filter was
//! built for (for example 32-bit system calls on x86_64) kills the process.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Insn {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    X86_64,
    Aarch64,
}

const LD_W_ABS: u16 = 0x20;
const JEQ_K: u16 = 0x15;
const JGE_K: u16 = 0x35;
const JSET_K: u16 = 0x45;
const RET_K: u16 = 0x06;

pub const RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const RET_ALLOW: u32 = 0x7fff_0000;
pub const RET_ERRNO: u32 = 0x0005_0000;
pub const EPERM: u32 = 1;
pub const ENOSYS: u32 = 38;
pub const EAFNOSUPPORT: u32 = 97;
/// AF_UNIX, AF_INET, AF_INET6, AF_NETLINK.
const FAMILIES: [u32; 4] = [1, 2, 10, 16];

const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
/// Low 32 bits of args[i] (both supported architectures are little-endian).
const fn off_arg(i: u32) -> u32 {
    16 + 8 * i
}

/// CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET.
pub const CLONE_NS_FLAGS: u32 = 0x0002_0000 | 0x0200_0000 | 0x0400_0000 | 0x0800_0000 | 0x1000_0000 | 0x2000_0000 | 0x4000_0000;
const PTRACE_ATTACH: u32 = 16;
const PTRACE_SEIZE: u32 = 0x4206;
const TIOCSTI: u32 = 0x5412;
const TIOCLINUX: u32 = 0x541C;

pub struct Numbers {
    pub audit_arch: u32,
    pub clone: u32,
    pub clone3: u32,
    pub ptrace: u32,
    pub ioctl: u32,
    pub socket: u32,
    /// Refused outright.
    pub denied: &'static [(&'static str, u32)],
    /// x86_64: x32 system calls (bit 30 set) are refused.
    pub x32_bit: bool,
}

pub const X86_64: Numbers = Numbers {
    audit_arch: 0xC000_003E,
    clone: 56,
    clone3: 435,
    ptrace: 101,
    ioctl: 16,
    socket: 41,
    x32_bit: true,
    denied: &[
        ("unshare", 272), ("setns", 308), ("mount", 165), ("umount2", 166), ("pivot_root", 155), ("chroot", 161),
        ("open_tree", 428), ("move_mount", 429), ("fsopen", 430), ("fsconfig", 431), ("fsmount", 432), ("fspick", 433), ("mount_setattr", 442),
        ("init_module", 175), ("finit_module", 313), ("delete_module", 176), ("kexec_load", 246), ("kexec_file_load", 320),
        ("add_key", 248), ("request_key", 249), ("keyctl", 250), ("bpf", 321), ("perf_event_open", 298), ("userfaultfd", 323),
        ("open_by_handle_at", 304), ("io_uring_setup", 425), ("io_uring_enter", 426), ("io_uring_register", 427),
        ("swapon", 167), ("swapoff", 168), ("reboot", 169), ("settimeofday", 164), ("clock_settime", 227), ("adjtimex", 159),
        ("clock_adjtime", 305), ("acct", 163), ("quotactl", 179), ("syslog", 103), ("iopl", 172), ("ioperm", 173), ("vhangup", 153),
        ("lookup_dcookie", 212), ("uselib", 134),
    ],
};

pub const AARCH64: Numbers = Numbers {
    audit_arch: 0xC000_00B7,
    clone: 220,
    clone3: 435,
    ptrace: 117,
    ioctl: 29,
    socket: 198,
    x32_bit: false,
    denied: &[
        ("unshare", 97), ("setns", 268), ("mount", 40), ("umount2", 39), ("pivot_root", 41), ("chroot", 51),
        ("open_tree", 428), ("move_mount", 429), ("fsopen", 430), ("fsconfig", 431), ("fsmount", 432), ("fspick", 433), ("mount_setattr", 442),
        ("init_module", 105), ("finit_module", 273), ("delete_module", 106), ("kexec_load", 104), ("kexec_file_load", 294),
        ("add_key", 217), ("request_key", 218), ("keyctl", 219), ("bpf", 280), ("perf_event_open", 241), ("userfaultfd", 282),
        ("open_by_handle_at", 265), ("io_uring_setup", 425), ("io_uring_enter", 426), ("io_uring_register", 427),
        ("swapon", 224), ("swapoff", 225), ("reboot", 142), ("settimeofday", 170), ("clock_settime", 112), ("adjtimex", 171),
        ("clock_adjtime", 266), ("acct", 89), ("quotactl", 60), ("syslog", 116), ("vhangup", 58), ("lookup_dcookie", 18),
    ],
};

pub fn numbers(arch: Arch) -> &'static Numbers {
    match arch {
        Arch::X86_64 => &X86_64,
        Arch::Aarch64 => &AARCH64,
    }
}

fn i(code: u16, jt: u8, jf: u8, k: u32) -> Insn {
    Insn { code, jt, jf, k }
}

pub fn program(arch: Arch) -> Vec<Insn> {
    let n = numbers(arch);
    let eperm = RET_ERRNO | EPERM;
    let mut p = vec![
        i(LD_W_ABS, 0, 0, OFF_ARCH),
        i(JEQ_K, 1, 0, n.audit_arch),
        i(RET_K, 0, 0, RET_KILL_PROCESS),
        i(LD_W_ABS, 0, 0, OFF_NR),
    ];
    if n.x32_bit {
        p.push(i(JGE_K, 0, 1, 0x4000_0000));
        p.push(i(RET_K, 0, 0, RET_ERRNO | ENOSYS));
    }
    for (_, nr) in n.denied {
        p.push(i(JEQ_K, 0, 1, *nr));
        p.push(i(RET_K, 0, 0, eperm));
    }
    p.push(i(JEQ_K, 0, 1, n.clone3));
    p.push(i(RET_K, 0, 0, RET_ERRNO | ENOSYS));
    // socket: only for the families above (args[0]).
    p.push(i(JEQ_K, 0, FAMILIES.len() as u8 + 3, n.socket));
    p.push(i(LD_W_ABS, 0, 0, off_arg(0)));
    for (k, family) in FAMILIES.iter().enumerate() {
        p.push(i(JEQ_K, (FAMILIES.len() - k) as u8, 0, *family));
    }
    p.push(i(RET_K, 0, 0, RET_ERRNO | EAFNOSUPPORT));
    p.push(i(RET_K, 0, 0, RET_ALLOW));
    // clone: refused when any namespace flag is set in its flags (args[0]).
    p.push(i(JEQ_K, 0, 4, n.clone));
    p.push(i(LD_W_ABS, 0, 0, off_arg(0)));
    p.push(i(JSET_K, 0, 1, CLONE_NS_FLAGS));
    p.push(i(RET_K, 0, 0, eperm));
    p.push(i(RET_K, 0, 0, RET_ALLOW));
    // ptrace: no attaching (args[0] is the request).
    p.push(i(JEQ_K, 0, 5, n.ptrace));
    p.push(i(LD_W_ABS, 0, 0, off_arg(0)));
    p.push(i(JEQ_K, 2, 0, PTRACE_ATTACH));
    p.push(i(JEQ_K, 1, 0, PTRACE_SEIZE));
    p.push(i(RET_K, 0, 0, RET_ALLOW));
    p.push(i(RET_K, 0, 0, eperm));
    // ioctl: no typing into terminals (args[1] is the request).
    p.push(i(JEQ_K, 0, 5, n.ioctl));
    p.push(i(LD_W_ABS, 0, 0, off_arg(1)));
    p.push(i(JEQ_K, 2, 0, TIOCSTI));
    p.push(i(JEQ_K, 1, 0, TIOCLINUX));
    p.push(i(RET_K, 0, 0, RET_ALLOW));
    p.push(i(RET_K, 0, 0, eperm));
    p.push(i(RET_K, 0, 0, RET_ALLOW));
    p
}

/// Runs a program over one system call the way the kernel would (only the instructions
/// `program` uses). For tests and for a self-check before the filter is installed.
pub fn run(p: &[Insn], arch: u32, nr: u32, args: [u64; 6]) -> Result<u32, String> {
    let mut data = [0u8; 64];
    data[0..4].copy_from_slice(&nr.to_le_bytes());
    data[4..8].copy_from_slice(&arch.to_le_bytes());
    for (k, a) in args.iter().enumerate() {
        data[16 + 8 * k..24 + 8 * k].copy_from_slice(&a.to_le_bytes());
    }
    let mut acc: u32 = 0;
    let mut pc = 0usize;
    for _ in 0..p.len() + 1 {
        let ins = p.get(pc).ok_or("ran past the end of the program")?;
        pc += 1;
        let jump = |cond: bool, pc: &mut usize| *pc += if cond { ins.jt as usize } else { ins.jf as usize };
        match ins.code {
            LD_W_ABS => {
                let o = ins.k as usize;
                acc = u32::from_le_bytes(data.get(o..o + 4).ok_or("load out of range")?.try_into().unwrap());
            }
            JEQ_K => jump(acc == ins.k, &mut pc),
            JGE_K => jump(acc >= ins.k, &mut pc),
            JSET_K => jump(acc & ins.k != 0, &mut pc),
            RET_K => return Ok(ins.k),
            c => return Err(format!("unknown instruction {c:#x}")),
        }
    }
    Err("the program did not return".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verdict(arch: Arch, nr: u32, a0: u64, a1: u64) -> u32 {
        let n = numbers(arch);
        run(&program(arch), n.audit_arch, nr, [a0, a1, 0, 0, 0, 0]).unwrap()
    }

    #[test]
    fn escapes_and_kernel_interfaces_are_refused_on_both_architectures() {
        for arch in [Arch::X86_64, Arch::Aarch64] {
            let n = numbers(arch);
            assert!(program(arch).len() < 255, "jump offsets stay small");
            for (name, nr) in n.denied {
                assert_eq!(verdict(arch, *nr, 0, 0), RET_ERRNO | EPERM, "{arch:?} {name}");
            }
            assert_eq!(verdict(arch, n.clone3, 0, 0), RET_ERRNO | ENOSYS, "clone3 falls back to clone");
            // a thread or a fork is fine; a new user or network namespace is not
            assert_eq!(verdict(arch, n.clone, 0x003D_0F00, 0), RET_ALLOW, "pthread_create flags");
            assert_eq!(verdict(arch, n.clone, 0x0120_0011, 0), RET_ALLOW, "fork flags");
            assert_eq!(verdict(arch, n.clone, 0x1000_0011, 0), RET_ERRNO | EPERM, "CLONE_NEWUSER");
            assert_eq!(verdict(arch, n.clone, 0x4000_0000, 0), RET_ERRNO | EPERM, "CLONE_NEWNET");
            assert_eq!(verdict(arch, n.ptrace, PTRACE_ATTACH as u64, 0), RET_ERRNO | EPERM);
            assert_eq!(verdict(arch, n.ptrace, PTRACE_SEIZE as u64, 0), RET_ERRNO | EPERM);
            assert_eq!(verdict(arch, n.ptrace, 0 /* TRACEME */, 0), RET_ALLOW);
            assert_eq!(verdict(arch, n.ioctl, 0, TIOCSTI as u64), RET_ERRNO | EPERM);
            assert_eq!(verdict(arch, n.ioctl, 0, 0x5401 /* TCGETS */), RET_ALLOW);
            for family in 0..=50u64 {
                let expected = if [1, 2, 10, 16].contains(&family) { RET_ALLOW } else { RET_ERRNO | EAFNOSUPPORT };
                assert_eq!(verdict(arch, n.socket, family, 1), expected, "socket family {family}");
                // (The kernel only looks at the low half of the argument.)
                assert_eq!(verdict(arch, n.socket, family | 1 << 32, 1), expected, "socket family {family}");
            }
            assert_eq!(verdict(arch, 0, 0, 0), RET_ALLOW, "ordinary calls pass");
            // a different architecture is killed
            assert_eq!(run(&program(arch), 0x4000_0003 /* i386 */, 1, [0; 6]).unwrap(), RET_KILL_PROCESS);
        }
        assert_eq!(verdict(Arch::X86_64, 0x4000_0000 | 1, 0, 0), RET_ERRNO | ENOSYS, "x32 calls are refused");
    }

    #[test]
    fn tables_have_no_duplicates() {
        for arch in [Arch::X86_64, Arch::Aarch64] {
            let n = numbers(arch);
            let mut nrs: Vec<u32> = n.denied.iter().map(|d| d.1).collect();
            nrs.extend([n.clone, n.clone3, n.ptrace, n.ioctl, n.socket]);
            let before = nrs.len();
            nrs.sort_unstable();
            nrs.dedup();
            assert_eq!(nrs.len(), before, "{arch:?}");
        }
    }
}
