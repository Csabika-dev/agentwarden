//! Windows backend.
//!
//! Isolation: every sandbox is a dedicated **AppContainer** (low integrity, own SID,
//! no capabilities => no network at all, no access to the user's files except
//! folders explicitly granted through ACLs). All agent processes live in a **Job
//! Object** (memory / CPU / process-count limits, kill-on-close, one-call
//! terminate). Process monitoring uses the job's completion port, which reports
//! every process creation and exit in the job in real time, without admin rights.
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde_json::json;
use warden_core::event::{Draft, ProcInfo, Severity};
use warden_core::platform::*;

use windows_sys::core::PWSTR;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::Authorization::*;
use windows_sys::Win32::Security::Isolation::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
use windows_sys::Win32::System::JobObjects::*;
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Threading::*;
use windows_sys::Win32::System::IO::*;

#[link(name = "ntdll")]
extern "system" {
    fn NtQueryInformationProcess(h: HANDLE, class: u32, buf: *mut c_void, len: u32, ret: *mut u32) -> i32;
    fn NtSuspendProcess(h: HANDLE) -> i32;
    fn NtResumeProcess(h: HANDLE) -> i32;
    fn NtSetInformationJobObject(job: HANDLE, class: u32, info: *const c_void, len: u32) -> i32;
}

/// JOBOBJECTINFOCLASS JobObjectFreezeInformation.
const JOB_OBJECT_FREEZE_INFORMATION_CLASS: u32 = 18;

/// JOBOBJECT_FREEZE_INFORMATION (ntpsapi.h / phnt).
#[repr(C)]
struct JobFreezeInformation {
    /// bit 0 FreezeOperation, bit 1 FilterOperation, bit 2 SwapOperation
    flags: u32,
    freeze: u8,
    swap: u8,
    reserved0: [u8; 2],
    wake_filter: [u32; 2],
}

/// Freezes (or thaws) every process of the job as one unit, including processes
/// that join it later. A freeze is separate from the per-thread suspend count,
/// so a sandbox process calling NtResumeProcess/ResumeThread on a sibling
/// cannot undo it; only a holder of the job handle (the daemon) can thaw.
fn set_job_frozen(job: HANDLE, freeze: bool) -> Result<()> {
    let fi = JobFreezeInformation { flags: 1, freeze: freeze as u8, swap: 0, reserved0: [0; 2], wake_filter: [0; 2] };
    let st = unsafe { NtSetInformationJobObject(job, JOB_OBJECT_FREEZE_INFORMATION_CLASS, &fi as *const _ as *const c_void, std::mem::size_of::<JobFreezeInformation>() as u32) };
    if st < 0 {
        bail!("{} the job failed: NTSTATUS 0x{:08x}", if freeze { "freezing" } else { "thawing" }, st as u32);
    }
    Ok(())
}

const PROCESS_BASIC_INFORMATION_CLASS: u32 = 0;
const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
const MSG_SHUTDOWN: u32 = 0xFFFF_0001;
// Job object completion-port message ids (winnt.h).
const JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO: u32 = 4;
const JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT: u32 = 3;
const JOB_OBJECT_MSG_NEW_PROCESS: u32 = 6;
const JOB_OBJECT_MSG_EXIT_PROCESS: u32 = 7;
const JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS: u32 = 8;
const JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT: u32 = 9;
const JOB_OBJECT_MSG_JOB_MEMORY_LIMIT: u32 = 10;
/// NtSuspendProcess / NtResumeProcess on a process that is already exiting.
const STATUS_PROCESS_IS_TERMINATING: u32 = 0xC000_010A;
/// Exit code used when the daemon kills the job (STATUS_CONTROL_C_EXIT).
const TERMINATE_CODE: u32 = 0xC000_013A;

/// Rights for a read/write grant: roughly icacls "M" (modify). Deliberately
/// WITHOUT WRITE_DAC / WRITE_OWNER (which FILE_ALL_ACCESS carries): with those
/// the agent could rewrite the DACL of the granted tree, add ACEs for other
/// principals and make its access survive revoke/destroy.
const FILE_MODIFY: u32 = FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE | FILE_DELETE_CHILD;
const FILE_READ_EXECUTE: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;

// ACE header values (winnt.h).
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 9;
const SYSTEM_MANDATORY_LABEL_ACE_TYPE: u8 = 0x11;
/// SECURITY_MANDATORY_MEDIUM_RID.
const MEDIUM_RID: u32 = 0x2000;
/// Depth bound for the post-revoke walk of a granted tree (the walk is
/// iterative; this only guards against absurd nesting).
const REVOKE_SCAN_MAX_DEPTH: usize = 4096;

pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wide_path(p: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

/// Like `wide_path`, but long absolute paths get the `\\?\` prefix so the
/// security APIs can reach entries deeper than MAX_PATH.
fn wide_path_long(p: &Path) -> Vec<u16> {
    let s = p.as_os_str().to_string_lossy();
    if s.len() < 240 || s.starts_with(r"\\?\") || !p.is_absolute() {
        return wide_path(p);
    }
    match s.strip_prefix(r"\\") {
        Some(unc) => wide(&format!(r"\\?\UNC\{unc}")),
        None => {
            let mut w = wide(r"\\?\");
            w.pop();
            w.extend(wide_path(p));
            w
        }
    }
}

unsafe fn from_wide_ptr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
}

/// Owned HANDLE that is Send + Sync and closed on drop.
struct H(HANDLE);
unsafe impl Send for H {}
unsafe impl Sync for H {}
impl Drop for H {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.0) };
        }
    }
}

fn last_err(what: &str) -> anyhow::Error {
    anyhow::anyhow!("{what} failed: {}", std::io::Error::last_os_error())
}

// ---------------------------------------------------------------- SIDs

struct LocalSid(PSID);
impl Drop for LocalSid {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0 as _) };
    }
}

fn string_to_sid(s: &str) -> Result<LocalSid> {
    let w = wide(s);
    let mut sid: PSID = null_mut();
    if unsafe { ConvertStringSidToSidW(w.as_ptr(), &mut sid) } == 0 {
        return Err(last_err("ConvertStringSidToSid"));
    }
    Ok(LocalSid(sid))
}

fn sid_to_string(sid: PSID) -> Result<String> {
    let mut p: PWSTR = null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut p) } == 0 {
        return Err(last_err("ConvertSidToStringSid"));
    }
    let s = unsafe { from_wide_ptr(p) };
    unsafe { LocalFree(p as _) };
    Ok(s)
}

pub fn current_user_sid() -> Result<String> {
    unsafe {
        let mut tok: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
            return Err(last_err("OpenProcessToken"));
        }
        let tok = H(tok);
        let mut len = 0u32;
        GetTokenInformation(tok.0, TokenUser, null_mut(), 0, &mut len);
        let mut buf = vec![0u8; len as usize];
        if GetTokenInformation(tok.0, TokenUser, buf.as_mut_ptr() as _, len, &mut len) == 0 {
            return Err(last_err("GetTokenInformation"));
        }
        let tu = &*(buf.as_ptr() as *const TOKEN_USER);
        sid_to_string(tu.User.Sid)
    }
}

// ---------------------------------------------------------------- ACLs

/// Opens `path` itself for reading and changing its permissions. A junction,
/// mount point or symbolic link at `path` is opened as the link, never as what
/// it points to. With `check_link`, also returns whether `path` is such a link
/// (that needs read-attributes access; without it the answer is `false`).
fn open_no_follow(path: &Path, check_link: bool) -> Result<(H, bool)> {
    let wp = wide_path_long(path);
    unsafe {
        let h = CreateFileW(
            wp.as_ptr(),
            READ_CONTROL | WRITE_DAC | if check_link { FILE_READ_ATTRIBUTES } else { 0 },
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        );
        if h == INVALID_HANDLE_VALUE {
            bail!("opening {} to change its permissions failed: {}", path.display(), std::io::Error::last_os_error());
        }
        let h = H(h);
        if !check_link {
            return Ok((h, false));
        }
        let mut info: FILE_ATTRIBUTE_TAG_INFO = std::mem::zeroed();
        if GetFileInformationByHandleEx(h.0, FileAttributeTagInfo, &mut info as *mut _ as *mut c_void, std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32) == 0 {
            return Err(last_err(&format!("reading the attributes of {}", path.display())));
        }
        Ok((h, info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 && is_name_surrogate(info.ReparseTag)))
    }
}

/// Reparse points that lead to another name (junctions, mount points, symbolic
/// links), as opposed to ones that only change how a file is stored (OneDrive
/// placeholders, deduplicated files), which are the real folder or file.
fn is_name_surrogate(tag: u32) -> bool {
    tag & 0x2000_0000 != 0
}

/// Sets or removes the ACE for `sid` on `path` (inherited by everything below).
///
/// `path` is opened without following a reparse point, and the permissions are
/// changed through that handle. A grant (`SET_ACCESS`/`GRANT_ACCESS`) on a
/// junction, mount point or symbolic link is refused: the link's target is a
/// string that can mean something else by the time it is followed (for example a
/// drive letter that now leads elsewhere), and a sandbox can turn a folder it may
/// change into such a link. Revoking on a link changes only the link itself.
fn set_acl(path: &Path, sid: &str, mask: u32, mode: ACCESS_MODE) -> Result<()> {
    let sid = string_to_sid(sid)?;
    let granting = mode != REVOKE_ACCESS;
    let (h, is_link) = open_no_follow(path, granting)?;
    if is_link {
        bail!("{} is a link (junction, mount point or symbolic link); AgentWarden does not grant access through links", path.display());
    }
    unsafe {
        let mut old: *mut ACL = null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let r = GetSecurityInfo(h.0, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, null_mut(), null_mut(), &mut old, null_mut(), &mut sd);
        if r != 0 {
            bail!("GetSecurityInfo({}) failed: {}", path.display(), std::io::Error::from_raw_os_error(r as i32));
        }
        let ea = EXPLICIT_ACCESS_W {
            grfAccessPermissions: mask,
            grfAccessMode: mode,
            grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
                ptstrName: sid.0 as *mut u16,
            },
        };
        let mut new: *mut ACL = null_mut();
        let r = SetEntriesInAclW(1, &ea, old, &mut new);
        if r != 0 {
            LocalFree(sd as _);
            bail!("SetEntriesInAcl failed: {}", std::io::Error::from_raw_os_error(r as i32));
        }
        // Through the handle: the system still passes inheritable ACEs on to what is
        // below a folder, the same way SetNamedSecurityInfo does.
        let r = SetSecurityInfo(h.0, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, null_mut(), null_mut(), new, null());
        LocalFree(new as _);
        LocalFree(sd as _);
        if r != 0 {
            bail!("SetSecurityInfo({}) failed: {}", path.display(), std::io::Error::from_raw_os_error(r as i32));
        }
    }
    Ok(())
}

/// Whether `path` carries an explicit (not inherited) allow ACE for `sid`.
#[cfg(test)]
fn has_explicit_allow(path: &Path, sid: PSID) -> Result<bool> {
    Ok(explicit_allow_mask(path, sid)?.is_some())
}

/// The combined mask of the explicit (not inherited) allow ACEs for `sid` on `path`.
#[cfg(test)]
fn explicit_allow_mask(path: &Path, sid: PSID) -> Result<Option<u32>> {
    let wp = wide_path_long(path);
    unsafe {
        let mut dacl: *mut ACL = null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let r = GetNamedSecurityInfoW(wp.as_ptr(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, null_mut(), null_mut(), &mut dacl, null_mut(), &mut sd);
        if r != 0 {
            bail!("GetNamedSecurityInfo({}) failed: {}", path.display(), std::io::Error::from_raw_os_error(r as i32));
        }
        let mut found: Option<u32> = None;
        for (hdr, mask, ace_sid) in aces(dacl) {
            if hdr.AceFlags as u32 & INHERITED_ACE == 0 && is_allow(hdr.AceType) && EqualSid(ace_sid, sid) != 0 {
                found = Some(found.unwrap_or(0) | mask);
            }
        }
        LocalFree(sd as _);
        Ok(found)
    }
}

fn is_allow(ace_type: u8) -> bool {
    ace_type == ACCESS_ALLOWED_ACE_TYPE || ace_type == ACCESS_ALLOWED_CALLBACK_ACE_TYPE
}

/// (header, mask, SID) of every ACE of `acl` (empty for a NULL ACL). Valid while
/// the security descriptor that owns `acl` is alive.
unsafe fn aces(acl: *mut ACL) -> Vec<(ACE_HEADER, u32, PSID)> {
    let mut out = vec![];
    if acl.is_null() {
        return out;
    }
    for i in 0..(*acl).AceCount as u32 {
        let mut ace: *mut c_void = null_mut();
        if GetAce(acl, i, &mut ace) == 0 || ace.is_null() {
            continue;
        }
        let hdr = std::ptr::read_unaligned(ace as *const ACE_HEADER);
        // ACCESS_ALLOWED/DENIED/SYSTEM_MANDATORY_LABEL ACEs: header (4 bytes),
        // mask (4 bytes), then the SID.
        let mask = std::ptr::read_unaligned((ace as *const u8).add(4) as *const u32);
        out.push((hdr, mask, (ace as *mut u8).add(8) as PSID));
    }
    out
}

/// Identifier authority and sub-authorities of a SID.
unsafe fn sid_parts(sid: PSID) -> (u64, Vec<u32>) {
    let p = sid as *const u8;
    let n = *p.add(1) as usize;
    let mut auth = 0u64;
    for i in 0..6 {
        auth = (auth << 8) | *p.add(2 + i) as u64;
    }
    let subs = (0..n).map(|i| std::ptr::read_unaligned(p.add(8 + 4 * i) as *const u32)).collect();
    (auth, subs)
}

/// An app-package SID other than the sandbox's own: S-1-15-2-1 (ALL APPLICATION
/// PACKAGES), S-1-15-2-2 (ALL RESTRICTED APPLICATION PACKAGES), another
/// AppContainer (S-1-15-2-*) or a capability (S-1-15-3-*). An allow ACE for one
/// of these lets AppContainers in, independent of the sandbox's own ACE.
fn is_app_package_sid(auth: u64, subs: &[u32]) -> bool {
    auth == 15 && matches!(subs.first(), Some(2) | Some(3))
}

/// What the revoke walk needs to know about one object's security descriptor.
#[derive(Debug, Default)]
struct SdInfo {
    /// An allow ACE for the sandbox SID, explicit or inherited.
    sandbox_ace: bool,
    /// Number of explicit (not inherited) ACEs of any type.
    explicit_aces: usize,
    /// The DACL is protected (does not inherit from the parent).
    protected: bool,
    /// The object has a NULL DACL (everyone, AppContainers included, has full access).
    null_dacl: bool,
    /// An explicit integrity label below medium: the object was created by a
    /// low-integrity process, i.e. by the sandbox (AppContainers run at low IL
    /// and cannot label objects above their own level).
    low_label: bool,
    /// Explicit allow ACEs for other app-package SIDs (as strings).
    app_package_aces: Vec<String>,
}

fn inspect_sd(path: &Path, sid: PSID) -> Result<SdInfo> {
    let wp = wide_path_long(path);
    let mut info = SdInfo::default();
    unsafe {
        let mut dacl: *mut ACL = null_mut();
        let mut sacl: *mut ACL = null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let r = GetNamedSecurityInfoW(wp.as_ptr(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION, null_mut(), null_mut(), &mut dacl, &mut sacl, &mut sd);
        if r != 0 {
            bail!("{}: cannot read its permissions ({})", path.display(), std::io::Error::from_raw_os_error(r as i32));
        }
        let mut control: u16 = 0;
        let mut rev = 0u32;
        if GetSecurityDescriptorControl(sd, &mut control, &mut rev) != 0 {
            info.protected = control & SE_DACL_PROTECTED != 0;
            info.null_dacl = control & SE_DACL_PRESENT != 0 && dacl.is_null();
        }
        for (hdr, _mask, ace_sid) in aces(dacl) {
            let inherited = hdr.AceFlags as u32 & INHERITED_ACE != 0;
            if !inherited {
                info.explicit_aces += 1;
            }
            if !is_allow(hdr.AceType) {
                continue;
            }
            if EqualSid(ace_sid, sid) != 0 {
                info.sandbox_ace = true;
            } else if !inherited {
                let (auth, subs) = sid_parts(ace_sid);
                if is_app_package_sid(auth, &subs) {
                    info.app_package_aces.push(sid_to_string(ace_sid).unwrap_or_else(|_| "S-1-15-?".into()));
                }
            }
        }
        for (hdr, _mask, label_sid) in aces(sacl) {
            if hdr.AceType == SYSTEM_MANDATORY_LABEL_ACE_TYPE {
                let (auth, subs) = sid_parts(label_sid);
                if auth == 16 && subs.last().map(|rid| *rid < MEDIUM_RID).unwrap_or(false) {
                    info.low_label = true;
                }
            }
        }
        LocalFree(sd as _);
    }
    Ok(info)
}

/// Replaces the DACL of `path` with only what it inherits from its parent:
/// drops every explicit ACE and the "protected" flag.
fn reset_to_inherited(path: &Path) -> Result<()> {
    let wp = wide_path_long(path);
    let mut buf = [0u32; 8];
    unsafe {
        let acl = buf.as_mut_ptr() as *mut ACL;
        if InitializeAcl(acl, std::mem::size_of_val(&buf) as u32, ACL_REVISION) == 0 {
            return Err(last_err("InitializeAcl"));
        }
        let r = SetNamedSecurityInfoW(wp.as_ptr(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION, null_mut(), null_mut(), acl, null());
        if r != 0 {
            bail!("{}", std::io::Error::from_raw_os_error(r as i32));
        }
    }
    Ok(())
}

/// Outcome of a walk over a granted tree.
#[derive(Default)]
struct TreeReport {
    errors: Vec<String>,
    warnings: Vec<String>,
    repaired: Vec<String>,
}

/// Checks one object. `remove_sandbox` also removes ACEs for the sandbox SID
/// (revoke); without it (repair) only sandbox-made permissions are reset.
fn check_entry(p: &Path, sid: PSID, sid_str: &str, remove_sandbox: bool, rep: &mut TreeReport) {
    let mut info = match inspect_sd(p, sid) {
        Ok(i) => i,
        Err(e) => {
            rep.errors.push(format!("{e:#}"));
            return;
        }
    };
    // Created by the sandbox with permissions of its own choosing (a creator
    // needs no WRITE_DAC for that): e.g. a protected DACL for ALL APPLICATION
    // PACKAGES or Everyone, an OWNER RIGHTS entry, a deny entry for you, or a
    // NULL DACL. Reset it to what it inherits from its parent.
    if info.low_label && (info.explicit_aces > 0 || info.protected || info.null_dacl) {
        match reset_to_inherited(p) {
            Ok(()) => {
                rep.repaired.push(p.display().to_string());
                match inspect_sd(p, sid) {
                    Ok(i) => info = i,
                    Err(e) => {
                        rep.errors.push(format!("{e:#}"));
                        return;
                    }
                }
            }
            Err(e) => {
                rep.errors.push(format!(
                    "{}: created inside the sandbox with permissions of its own, which could not be reset ({e}); \
                     an administrator can fix it with: takeown /f \"{0}\" /r /d y && icacls \"{0}\" /reset /t",
                    p.display()
                ));
                return;
            }
        }
    }
    if remove_sandbox && info.sandbox_ace {
        // Explicit ACEs are removed; a stale inherited one is recomputed from the
        // (already revoked) parent by SetNamedSecurityInfo.
        let r = set_acl(p, sid_str, 0, REVOKE_ACCESS).and_then(|()| inspect_sd(p, sid));
        match r {
            Ok(i) if !i.sandbox_ace => {}
            Ok(_) => rep.errors.push(format!("{}: still carries an access entry for the sandbox after revoking", p.display())),
            Err(e) => rep.errors.push(format!("{e:#}")),
        }
    }
    if !info.low_label && (info.null_dacl || !info.app_package_aces.is_empty()) {
        // Not created by the sandbox (and it cannot change permissions of what
        // it did not create), so this predates it: report, do not change.
        let who = if info.null_dacl { "everyone (NULL DACL)".to_string() } else { info.app_package_aces.join(", ") };
        rep.warnings.push(format!("{}: already grants access to {who}, which AppContainers (this sandbox included) can still use; left unchanged", p.display()));
    }
}

/// Walks the granted tree (iteratively, never following symlinks/junctions),
/// checking every entry with `check_entry`. Each directory is checked (and
/// repaired) before it is listed, so a sandbox-made directory that locks you
/// out is reset first. There is no entry cap: a partial walk could miss
/// sandbox-made permissions, so a large tree just takes longer.
fn walk_tree(root: &Path, sid_str: &str, remove_sandbox: bool) -> TreeReport {
    let mut rep = TreeReport::default();
    let sid = match string_to_sid(sid_str) {
        Ok(s) => s,
        Err(e) => {
            rep.errors.push(format!("{e:#}"));
            return rep;
        }
    };
    check_entry(root, sid.0, sid_str, remove_sandbox, &mut rep);
    // A single granted file (e.g. an agent's program) has nothing below it to walk.
    let root_is_dir = std::fs::symlink_metadata(root).map(|m| m.is_dir()).unwrap_or(true);
    let mut stack: Vec<(PathBuf, usize)> = if root_is_dir { vec![(root.to_path_buf(), 0)] } else { vec![] };
    while let Some((dir, depth)) = stack.pop() {
        let rd = match std::fs::read_dir(&dir) {
            Ok(r) => r,
            Err(e) => {
                rep.errors.push(format!("{}: cannot list ({e}), not checked", dir.display()));
                continue;
            }
        };
        for e in rd {
            let e = match e {
                Ok(e) => e,
                Err(err) => {
                    rep.errors.push(format!("{}: cannot list ({err})", dir.display()));
                    continue;
                }
            };
            let Ok(ft) = e.file_type() else {
                rep.errors.push(format!("{}: cannot read its type, not checked", e.path().display()));
                continue;
            };
            if ft.is_symlink() {
                continue; // symlinks and junctions: never follow
            }
            let p = e.path();
            check_entry(&p, sid.0, sid_str, remove_sandbox, &mut rep);
            if ft.is_dir() {
                if depth + 1 > REVOKE_SCAN_MAX_DEPTH {
                    rep.errors.push(format!("{}: nested deeper than {REVOKE_SCAN_MAX_DEPTH} levels, not checked", p.display()));
                } else {
                    stack.push((p, depth + 1));
                }
            }
        }
    }
    rep
}

/// Whether `path` itself is a link: a junction, mount point or symbolic link
/// (std reports name-surrogate reparse points as symlinks).
fn is_reparse_point(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

/// The walk result for a granted path that has become a link: nothing below it
/// is examined or changed, because that would follow the link.
fn link_report(path: &Path) -> TreeReport {
    TreeReport {
        warnings: vec![format!("{}: is now a link (junction or symbolic link); it was not followed, and what it points to was left unchanged", path.display())],
        ..Default::default()
    }
}

/// Turns a walk into the Isolator result: Err if anything may remain.
fn tree_result(what: &str, path: &Path, mut errors: Vec<String>, rep: TreeReport) -> Result<AclReport> {
    errors.extend(rep.errors);
    let repaired_count = rep.repaired.len();
    if !errors.is_empty() {
        let fixed = if repaired_count > 0 { format!(" ({repaired_count} sandbox-made permission sets were reset)") } else { String::new() };
        bail!("{what} {} is incomplete{fixed}: {}", path.display(), summarize(&errors));
    }
    let mut warnings = rep.warnings;
    cap_list(&mut warnings);
    let mut repaired = rep.repaired;
    cap_list(&mut repaired);
    Ok(AclReport { repaired, repaired_count, warnings })
}

fn cap_list(v: &mut Vec<String>) {
    const KEEP: usize = 25;
    if v.len() > KEEP {
        let more = v.len() - KEEP;
        v.truncate(KEEP);
        v.push(format!("and {more} more"));
    }
}

fn summarize(errors: &[String]) -> String {
    const SHOW: usize = 10;
    let mut s = errors.iter().take(SHOW).cloned().collect::<Vec<_>>().join("; ");
    if errors.len() > SHOW {
        s.push_str(&format!("; and {} more", errors.len() - SHOW));
    }
    s
}

// ---------------------------------------------------------------- job helpers

/// Live process ids of a job (QueryInformationJobObject(JobObjectBasicProcessIdList)).
fn job_pids(job: HANDLE) -> Result<Vec<u32>> {
    // JOBOBJECT_BASIC_PROCESS_ID_LIST: two u32 counters, then ULONG_PTR ids.
    let hdr = 8 / std::mem::size_of::<usize>();
    let mut cap = 256usize;
    for _ in 0..8 {
        let mut buf = vec![0usize; hdr + cap];
        let bytes = (buf.len() * std::mem::size_of::<usize>()) as u32;
        let ok = unsafe { QueryInformationJobObject(job, JobObjectBasicProcessIdList, buf.as_mut_ptr() as _, bytes, null_mut()) };
        let err = unsafe { GetLastError() };
        let assigned = unsafe { *(buf.as_ptr() as *const u32) } as usize;
        let listed = unsafe { *(buf.as_ptr() as *const u32).add(1) } as usize;
        if ok != 0 && listed >= assigned {
            return Ok(buf[hdr..hdr + listed.min(cap)].iter().map(|p| *p as u32).collect());
        }
        if ok == 0 && err != ERROR_MORE_DATA {
            bail!("QueryInformationJobObject(process list) failed: {}", std::io::Error::from_raw_os_error(err as i32));
        }
        cap = assigned.max(cap * 2) + 16;
    }
    bail!("the sandbox's process list kept growing while it was read")
}

/// Changes only the job's active-process limit, keeping every other limit.
fn set_process_limit(job: HANDLE, limit: u32) -> Result<()> {
    unsafe {
        let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        let size = std::mem::size_of_val(&ext) as u32;
        if QueryInformationJobObject(job, JobObjectExtendedLimitInformation, &mut ext as *mut _ as _, size, null_mut()) == 0 {
            return Err(last_err("QueryInformationJobObject(limits)"));
        }
        ext.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        ext.BasicLimitInformation.ActiveProcessLimit = limit.max(1);
        if SetInformationJobObject(job, JobObjectExtendedLimitInformation, &ext as *const _ as _, size) == 0 {
            return Err(last_err("SetInformationJobObject(process limit)"));
        }
    }
    Ok(())
}

fn is_in_job(h: HANDLE, job: HANDLE) -> Result<bool> {
    let mut r = 0;
    if unsafe { IsProcessInJob(h, job, &mut r) } == 0 {
        return Err(last_err("IsProcessInJob"));
    }
    Ok(r != 0)
}

/// Truncates `s` to at most `max` bytes on a UTF-8 character boundary.
/// Returns whether anything was cut.
fn truncate_utf8(s: &mut String, max: usize) -> bool {
    if s.len() <= max {
        return false;
    }
    let mut cut = max;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
    true
}

// ---------------------------------------------------------------- process info

fn image_path(h: HANDLE) -> Option<String> {
    let mut buf = [0u16; 1024];
    let mut n = buf.len() as u32;
    if unsafe { QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut n) } == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..n as usize]))
}

fn command_line(h: HANDLE) -> Option<String> {
    let mut len = 8192u32;
    for _ in 0..2 {
        let mut buf = vec![0u64; (len as usize + 7) / 8];
        let mut ret = 0u32;
        let st = unsafe { NtQueryInformationProcess(h, PROCESS_COMMAND_LINE_INFORMATION, buf.as_mut_ptr() as _, len, &mut ret) };
        if st >= 0 {
            // UNICODE_STRING { Length: u16, MaximumLength: u16, Buffer: *u16 }
            let us = buf.as_ptr() as *const u8;
            let l = unsafe { *(us as *const u16) } as usize / 2;
            let p = unsafe { *(us.add(8) as *const *const u16) };
            if p.is_null() {
                return None;
            }
            return Some(String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, l) }));
        }
        if ret > len {
            len = ret;
        } else {
            return None;
        }
    }
    None
}

/// Asked by its handle, so it is known of a program that has ended since, too: many end sooner
/// than the monitor gets to them.
fn parent_pid(h: HANDLE) -> Option<u32> {
    // PROCESS_BASIC_INFORMATION: six fields, each as wide as a pointer; the last is the parent.
    let mut info = [0usize; 6];
    let size = std::mem::size_of_val(&info) as u32;
    let st = unsafe { NtQueryInformationProcess(h, PROCESS_BASIC_INFORMATION_CLASS, info.as_mut_ptr() as _, size, null_mut()) };
    (st >= 0).then_some(info[5] as u32)
}

// ---------------------------------------------------------------- isolator

pub struct WindowsIsolator;

impl WindowsIsolator {
    pub fn new() -> Self {
        Self
    }
}

impl Default for WindowsIsolator {
    fn default() -> Self {
        Self::new()
    }
}

impl Isolator for WindowsIsolator {
    fn os(&self) -> &'static str {
        "windows"
    }

    fn capabilities(&self) -> Vec<Capability> {
        use CapStatus::*;
        vec![
            Capability::new("isolation", "AppContainer sandbox", Working, "Each sandbox runs as its own AppContainer: low integrity, no capabilities, no access to your files except folders you grant."),
            Capability::new("isolation", "Job Object limits", Working, "Memory, CPU-rate and process-count limits, optional below-normal priority (low-impact mode); whole process tree killed on terminate."),
            Capability::new("isolation", "Hyper-V / Windows Sandbox VM", Unsupported, "Not used: unavailable on Windows Home, and AppContainer works without admin. Planned as an optional stronger tier on Pro/Enterprise."),
            Capability::new("filesystem", "Filesystem permissions", Working, "Per-folder read or read/write (modify, without permission-changing rights) grants via ACLs for the sandbox SID; everything else is denied by Windows. Revoke also resets files and folders the sandbox created with permissions of its own (for example access for all AppContainers); one that locks you out via OWNER RIGHTS needs an administrator and is reported."),
            Capability::new("filesystem", "File change monitoring", Working, "Creates, modifications, renames and deletes in the workspace and granted folders (ReadDirectoryChangesW)."),
            Capability::new("filesystem", "File read monitoring", Unsupported, "Seeing individual file reads needs a kernel ETW session or minifilter (admin); not in this build."),
            Capability::new("filesystem", "Denied-access logging", Partial, "Windows blocks access outside grants, but the denial itself is only visible when the agent reports it (e.g. tool errors in its output)."),
            Capability::new("process", "Process monitoring", Working, "Every process start/exit in the sandbox, with image path, parent and full command line (job completion port, real time)."),
            Capability::new("process", "Terminal output capture", Working, "The agent's stdout/stderr is captured line by line."),
            Capability::new("process", "Pause / resume / terminate", Working, "Pause freezes the sandbox's job as one unit (sandbox processes cannot resume each other). Where freezing is unavailable it suspends every process, blocks new ones and verifies every thread is held; if that fails the sandbox is terminated instead. Terminate kills the whole job."),
            Capability::new("network", "Network isolation", Working, "AppContainer without network capabilities cannot open sockets to the internet or the LAN."),
            Capability::new("network", "Proxy enforcement (named pipe)", Working, "The only way out is the AgentWarden proxy pipe, so the proxy cannot be bypassed."),
            Capability::new("network", "TCP proxy for third-party agents", NeedsAdmin, "Agents that only speak HTTP(S)_PROXY over TCP need a one-time loopback exemption for the sandbox (UAC prompt)."),
            Capability::new("network", "Windows Firewall rules", Unsupported, "Not needed for AppContainer isolation; not implemented."),
            Capability::new("logging", "Windows Event Log mirror", Working, "High and critical events are mirrored to the Application log (source AgentWarden)."),
            Capability::new("monitoring", "Screen snapshots", Unsupported, "Sandboxed agents in this build are headless; desktop capture of an isolated desktop is planned."),
            Capability::new("monitoring", "Clipboard monitoring", Unsupported, "Not observable without hooks; AppContainer limits clipboard access to foreground windows."),
        ]
    }

    fn create_identity(&self, sandbox_id: &str) -> Result<Identity> {
        let name = format!("agentwarden.{}", sandbox_id.chars().take(40).collect::<String>());
        let w = wide(&name);
        let disp = wide(&format!("AgentWarden sandbox {sandbox_id}"));
        let mut sid: PSID = null_mut();
        unsafe {
            let hr = CreateAppContainerProfile(w.as_ptr(), disp.as_ptr(), disp.as_ptr(), null(), 0, &mut sid);
            if hr < 0 {
                if hr as u32 == 0x800700B7 {
                    // already exists
                    let hr2 = DeriveAppContainerSidFromAppContainerName(w.as_ptr(), &mut sid);
                    if hr2 < 0 {
                        bail!("DeriveAppContainerSidFromAppContainerName failed: 0x{:08x}", hr2 as u32);
                    }
                } else {
                    bail!("CreateAppContainerProfile failed: 0x{:08x}", hr as u32);
                }
            }
            let s = sid_to_string(sid);
            FreeSid(sid);
            Ok(Identity { name, sid: s? })
        }
    }

    fn delete_identity(&self, id: &Identity) -> Result<()> {
        let w = wide(&id.name);
        let hr = unsafe { DeleteAppContainerProfile(w.as_ptr()) };
        if hr < 0 {
            bail!("DeleteAppContainerProfile failed: 0x{:08x}", hr as u32);
        }
        Ok(())
    }

    fn grant(&self, id: &Identity, path: &Path, access: Access) -> Result<()> {
        let mask = match access {
            Access::Write => FILE_MODIFY,
            Access::Read => FILE_READ_EXECUTE,
        };
        // SET_ACCESS replaces any earlier ACE for this SID instead of merging with it,
        // so re-granting also downgrades FILE_ALL_ACCESS ACEs made by older builds.
        set_acl(path, &id.sid, mask, SET_ACCESS)
    }

    fn revoke(&self, id: &Identity, path: &Path) -> Result<AclReport> {
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(AclReport::default()),
            _ => {}
        }
        let mut errors = vec![];
        if let Err(e) = set_acl(path, &id.sid, 0, REVOKE_ACCESS) {
            errors.push(format!("{e:#}"));
        }
        if is_reparse_point(path) {
            // Replaced by a link since it was granted: never follow it (see set_acl).
            return tree_result("revoking the sandbox's access to", path, errors, link_report(path));
        }
        // Then every entry below: leftover sandbox ACEs (older builds granted
        // WRITE_DAC; stale inherited ACEs below protected folders) and objects
        // the sandbox created with permissions of its own choosing.
        let rep = walk_tree(path, &id.sid, true);
        tree_result("revoking the sandbox's access to", path, errors, rep)
    }

    fn repair(&self, id: &Identity, path: &Path) -> Result<AclReport> {
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(AclReport::default()),
            _ => {}
        }
        if is_reparse_point(path) {
            return tree_result("resetting sandbox-made permissions in", path, vec![], link_report(path));
        }
        tree_result("resetting sandbox-made permissions in", path, vec![], walk_tree(path, &id.sid, false))
    }

    fn launch(&self, id: &Identity, spec: LaunchSpec, sink: Sink) -> Result<Arc<dyn RunningAgent>> {
        launch(id, spec, sink).map(|a| a as Arc<dyn RunningAgent>)
    }

    fn loopback_enabled(&self, id: &Identity) -> bool {
        // `CheckNetIsolation LoopbackExempt -s` lists exempted SIDs and works without admin.
        let out = std::process::Command::new("CheckNetIsolation.exe").args(["LoopbackExempt", "-s"]).output();
        match out {
            Ok(o) => String::from_utf8_lossy(&o.stdout).to_ascii_lowercase().contains(&id.sid.to_ascii_lowercase()),
            Err(_) => false,
        }
    }

    fn request_loopback(&self, id: &Identity) -> Result<()> {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;
        let verb = wide("runas");
        let file = wide("CheckNetIsolation.exe");
        let args = wide(&format!("LoopbackExempt -a -p={}", id.sid));
        let r = unsafe { ShellExecuteW(null_mut(), verb.as_ptr(), file.as_ptr(), args.as_ptr(), null(), SW_HIDE) };
        if (r as isize) <= 32 {
            bail!("the administrator prompt was cancelled or failed (code {})", r as isize);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- running agent

struct ProcRec {
    h: H,
    image: Option<String>,
}

/// How a successful pause holds the sandbox until resume.
enum Hold {
    /// The whole job is frozen (preferred).
    Frozen,
    /// Fallback when the job cannot be frozen: a handle to every process that
    /// was suspended (each exactly once, which also pins its PID).
    Suspended(Vec<H>),
}

struct PauseState {
    hold: Hold,
    limit_lowered: bool,
}

pub struct WinAgent {
    pid: u32,
    job: H,
    port: H,
    alive: AtomicBool,
    procs: Mutex<HashMap<u32, ProcRec>>,
    /// The configured active-process limit, restored on resume.
    max_processes: u32,
    /// Some(..) while paused. The mutex also serialises pause/resume/terminate.
    paused: Mutex<Option<PauseState>>,
    /// Set while a (fallback) pause has lowered the process limit to 1, so the
    /// monitor reports refused process starts as an effect of the pause.
    limit_lowered: AtomicBool,
}

impl RunningAgent for WinAgent {
    fn pid(&self) -> u32 {
        self.pid
    }

    fn pause(&self) -> Result<()> {
        let mut st = self.paused.lock().unwrap();
        if st.is_some() {
            return Ok(()); // idempotent: already paused, nothing stacks
        }
        // Preferred: freeze the job as one unit. Atomic, covers processes that
        // start later, and cannot be undone from inside the sandbox.
        let freeze_err = match set_job_frozen(self.job.0, true) {
            Ok(()) => {
                *st = Some(PauseState { hold: Hold::Frozen, limit_lowered: false });
                return Ok(());
            }
            Err(e) => e,
        };
        // Fallback: suspend process by process, then verify.
        let mut suspended = vec![];
        let (r, limit_lowered) = self.pause_by_suspending(&mut suspended);
        match r {
            Ok(()) => {
                *st = Some(PauseState { hold: Hold::Suspended(suspended), limit_lowered });
                Ok(())
            }
            Err(e) => {
                // Fail closed: a process we could not suspend (or that was resumed
                // behind our back) would keep running while the sandbox reports
                // "paused". Kill the whole job instead.
                let (terminated, terminate_error) = if unsafe { TerminateJobObject(self.job.0, TERMINATE_CODE) } != 0 {
                    (true, None)
                } else {
                    (false, Some(std::io::Error::last_os_error().to_string()))
                };
                drop(suspended);
                self.limit_lowered.store(false, Ordering::SeqCst);
                Err(PauseFailed { detail: format!("{e:#} (the job could not be frozen either: {freeze_err:#})"), terminated, terminate_error }.into())
            }
        }
    }

    fn resume(&self) -> Result<()> {
        let mut st = self.paused.lock().unwrap();
        let Some(ps) = st.take() else {
            return Ok(()); // idempotent: not paused
        };
        let mut errors = vec![];
        match &ps.hold {
            Hold::Frozen => {
                if let Err(e) = set_job_frozen(self.job.0, false) {
                    *st = Some(ps); // still frozen: stay paused
                    return Err(e.context("resume failed; the sandbox is still paused"));
                }
            }
            Hold::Suspended(handles) => {
                for h in handles {
                    let r = unsafe { NtResumeProcess(h.0) };
                    if r < 0 && r as u32 != STATUS_PROCESS_IS_TERMINATING {
                        let pid = unsafe { GetProcessId(h.0) };
                        errors.push(format!("pid {pid}: NTSTATUS 0x{:08x}", r as u32));
                    }
                }
            }
        }
        if ps.limit_lowered {
            if let Err(e) = set_process_limit(self.job.0, self.max_processes) {
                errors.push(format!("restoring the process limit: {e:#}"));
            }
            self.limit_lowered.store(false, Ordering::SeqCst);
        }
        if errors.is_empty() {
            Ok(())
        } else {
            bail!("resume incomplete: {}", errors.join("; "))
        }
    }

    fn terminate(&self) -> Result<()> {
        let mut st = self.paused.lock().unwrap();
        if unsafe { TerminateJobObject(self.job.0, TERMINATE_CODE) } == 0 {
            return Err(last_err("TerminateJobObject"));
        }
        // Thaw after the kill was queued, so frozen threads can run their
        // termination (they never return to agent code).
        if matches!(st.as_ref().map(|p| &p.hold), Some(Hold::Frozen)) {
            let _ = set_job_frozen(self.job.0, false);
        }
        *st = None; // the paused processes are gone with the job
        self.limit_lowered.store(false, Ordering::SeqCst);
        Ok(())
    }

    fn alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    fn stats(&self) -> Stats {
        let mut s = Stats::default();
        unsafe {
            let mut acc: JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION = std::mem::zeroed();
            if QueryInformationJobObject(self.job.0, JobObjectBasicAndIoAccountingInformation, &mut acc as *mut _ as _, std::mem::size_of_val(&acc) as u32, null_mut()) != 0 {
                s.active_processes = acc.BasicInfo.ActiveProcesses;
                s.total_processes = acc.BasicInfo.TotalProcesses;
                s.cpu_time_ms = ((acc.BasicInfo.TotalUserTime + acc.BasicInfo.TotalKernelTime) / 10_000) as u64;
                s.io_read_bytes = acc.IoInfo.ReadTransferCount;
                s.io_write_bytes = acc.IoInfo.WriteTransferCount;
            }
            let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            if QueryInformationJobObject(self.job.0, JobObjectExtendedLimitInformation, &mut ext as *mut _ as _, std::mem::size_of_val(&ext) as u32, null_mut()) != 0 {
                s.peak_memory_bytes = ext.PeakJobMemoryUsed as u64;
            }
        }
        let procs = self.procs.lock().unwrap();
        for r in procs.values() {
            let mut pmc: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
            pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
            if unsafe { K32GetProcessMemoryInfo(r.h.0, &mut pmc, pmc.cb) } != 0 {
                s.memory_bytes += pmc.PagefileUsage as u64;
            }
        }
        s
    }
}

impl WinAgent {
    /// Opens `pid` for suspend/resume and checks it really is in this job (the
    /// handle pins the process, so the check cannot race with PID reuse).
    /// Ok(None): the process has exited. Err: it is in the job but cannot be opened.
    fn open_member(&self, pid: u32) -> Result<Option<H>> {
        let access = PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE;
        for attempt in 0..2 {
            let h = unsafe { OpenProcess(access, 0, pid) };
            if h.is_null() {
                let err = std::io::Error::last_os_error();
                if !job_pids(self.job.0)?.contains(&pid) {
                    return Ok(None); // exited between listing and opening
                }
                if attempt == 1 {
                    bail!("pid {pid} is in the sandbox but cannot be opened for suspension ({err})");
                }
                continue; // the PID may just have been reused by a new member: retry once
            }
            let h = H(h);
            return Ok(if is_in_job(h.0, self.job.0)? { Some(h) } else { None });
        }
        unreachable!()
    }

    /// Suspends every process of the job, re-reading the job's own process list
    /// until two consecutive passes find nothing new. Handles of the suspended
    /// processes are pushed to `out` (also on error, so the caller can drop them).
    fn suspend_job(&self, out: &mut Vec<H>) -> Result<()> {
        let mut done: HashSet<u32> = HashSet::new();
        let mut quiet = 0;
        for _ in 0..64 {
            let new: Vec<u32> = job_pids(self.job.0)?.into_iter().filter(|p| !done.contains(p)).collect();
            if new.is_empty() {
                quiet += 1;
                if quiet >= 2 {
                    return Ok(());
                }
                // a process whose creation was already in flight shows up shortly
                std::thread::sleep(Duration::from_millis(15));
                continue;
            }
            quiet = 0;
            for pid in new {
                let Some(h) = self.open_member(pid)? else { continue };
                let st = unsafe { NtSuspendProcess(h.0) };
                if st < 0 && st as u32 != STATUS_PROCESS_IS_TERMINATING {
                    bail!("pid {pid}: NtSuspendProcess failed with NTSTATUS 0x{:08x}", st as u32);
                }
                done.insert(pid);
                out.push(h);
            }
        }
        bail!("new processes kept appearing in the sandbox while it was being paused")
    }

    /// Fallback pause: block new processes, suspend every member, then verify
    /// that every thread is still suspended. Sandbox processes share one SID and
    /// can resume each other, so a member suspended early may have been resumed
    /// by a sibling that was suspended later; the verification catches that and
    /// the caller then fails closed. Returns whether the process limit was lowered.
    fn pause_by_suspending(&self, out: &mut Vec<H>) -> (Result<()>, bool) {
        self.limit_lowered.store(true, Ordering::SeqCst);
        let limit_lowered = set_process_limit(self.job.0, 1).is_ok();
        if !limit_lowered {
            self.limit_lowered.store(false, Ordering::SeqCst);
        }
        let r = self.suspend_job(out).and_then(|()| self.verify_suspended());
        (r, limit_lowered)
    }

    /// Checks that every thread of every job member is suspended (probe:
    /// SuspendThread returns the previous count, then ResumeThread undoes the
    /// probe) and that the member set did not change meanwhile. A process that
    /// is still running would be found here; one that resumed a sibling and then
    /// exited changes the member set. Either way: error.
    fn verify_suspended(&self) -> Result<()> {
        let mut before = job_pids(self.job.0)?;
        before.sort_unstable();
        let members: HashSet<u32> = before.iter().copied().collect();
        let threads = threads_of(&members)?;
        for pid in &members {
            if !threads.iter().any(|(_, p)| p == pid) {
                bail!("pid {pid}: no threads found while verifying the pause");
            }
        }
        for (tid, pid) in threads {
            let t = unsafe { OpenThread(THREAD_SUSPEND_RESUME | THREAD_QUERY_LIMITED_INFORMATION, 0, tid) };
            if t.is_null() {
                bail!("pid {pid} thread {tid}: cannot be opened to verify the pause ({})", std::io::Error::last_os_error());
            }
            let t = H(t);
            if unsafe { GetProcessIdOfThread(t.0) } != pid {
                bail!("pid {pid} thread {tid}: exited while the pause was verified");
            }
            let prev = unsafe { SuspendThread(t.0) };
            if prev == u32::MAX {
                bail!("pid {pid} thread {tid}: SuspendThread failed ({})", std::io::Error::last_os_error());
            }
            unsafe { ResumeThread(t.0) };
            if prev == 0 {
                bail!("pid {pid} thread {tid} was running after the pause (resumed by another sandbox process?)");
            }
        }
        let mut after = job_pids(self.job.0)?;
        after.sort_unstable();
        if after != before {
            bail!("the sandbox's processes changed while the pause was verified");
        }
        Ok(())
    }
}

/// (thread id, owning pid) of every thread of the given processes.
fn threads_of(pids: &HashSet<u32>) -> Result<Vec<(u32, u32)>> {
    let mut out = vec![];
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snap == INVALID_HANDLE_VALUE {
            return Err(last_err("CreateToolhelp32Snapshot(threads)"));
        }
        let snap = H(snap);
        let mut te: THREADENTRY32 = std::mem::zeroed();
        te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        let mut ok = Thread32First(snap.0, &mut te);
        while ok != 0 {
            if pids.contains(&te.th32OwnerProcessID) {
                out.push((te.th32ThreadID, te.th32OwnerProcessID));
            }
            ok = Thread32Next(snap.0, &mut te);
        }
    }
    Ok(out)
}

impl Drop for WinAgent {
    fn drop(&mut self) {
        unsafe { PostQueuedCompletionStatus(self.port.0, MSG_SHUTDOWN, 0, null_mut()) };
    }
}

fn env_block(env: &[(String, String)]) -> Vec<u16> {
    let mut v: Vec<&(String, String)> = env.iter().collect();
    v.sort_by_key(|(k, _)| k.to_ascii_uppercase());
    let mut out = Vec::new();
    for (k, val) in v {
        out.extend(format!("{k}={val}").encode_utf16());
        out.push(0);
    }
    out.push(0);
    out
}

/// The program a command line names, as Windows looks for it: what stands in the first
/// quotation marks, else everything up to the first space.
fn program_of(cmdline: &str) -> &str {
    let c = cmdline.trim_start();
    match c.strip_prefix('"') {
        Some(rest) => rest.split('"').next().unwrap_or(rest),
        None => c.split_whitespace().next().unwrap_or(c),
    }
}

/// Why Windows did not start the agent's program, for the person who typed the command.
fn why_not_started(cmdline: &str, e: &std::io::Error) -> String {
    let program = program_of(cmdline);
    match e.raw_os_error() {
        // file not found, path not found, a name that cannot be one
        Some(2 | 3 | 123) => {
            // C:\Program Files\x.exe without quotation marks ends at the first space.
            let cut = !cmdline.trim_start().starts_with('"') && program.contains('\\') && !program.to_ascii_lowercase().ends_with(".exe") && cmdline.trim().len() > program.len();
            format!("Windows did not find the program {program}.{}", if cut { " A path with a space in it needs quotation marks." } else { "" })
        }
        Some(5) => format!("Windows did not let the sandbox run {program} (access denied). A sandbox runs programs of Windows, and those in folders that it may read."),
        Some(193 | 216) => format!("{program} is not a program that this Windows can start. A script needs the program that runs it in front, for example: python agent.py."),
        Some(740) => format!("{program} wants administrator rights, which an agent in a sandbox never gets."),
        _ => format!("Windows could not start {program}: {e}"),
    }
}

fn launch(id: &Identity, spec: LaunchSpec, sink: Sink) -> Result<Arc<WinAgent>> {
    let sid = string_to_sid(&id.sid).context("sandbox identity")?;
    let sb = spec.sandbox_id.clone();
    unsafe {
        // --- job object with limits + completion port for process events
        let job = CreateJobObjectW(null(), null());
        if job.is_null() {
            return Err(last_err("CreateJobObject"));
        }
        let job = H(job);
        let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_JOB_MEMORY;
        ext.BasicLimitInformation.ActiveProcessLimit = spec.limits.max_processes.max(1);
        ext.JobMemoryLimit = (spec.limits.memory_mb.max(64) * 1024 * 1024) as usize;
        if spec.limits.low_priority {
            // Low-impact mode: every process in the job runs at below-normal priority
            // (the job applies one priority class to all of its processes).
            ext.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_PRIORITY_CLASS;
            ext.BasicLimitInformation.PriorityClass = BELOW_NORMAL_PRIORITY_CLASS;
        }
        if SetInformationJobObject(job.0, JobObjectExtendedLimitInformation, &ext as *const _ as _, std::mem::size_of_val(&ext) as u32) == 0 {
            return Err(last_err("SetInformationJobObject(limits)"));
        }
        if spec.limits.cpu_percent > 0 && spec.limits.cpu_percent < 100 {
            let mut cpu: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION = std::mem::zeroed();
            cpu.ControlFlags = JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
            cpu.Anonymous.CpuRate = spec.limits.cpu_percent * 100;
            SetInformationJobObject(job.0, JobObjectCpuRateControlInformation, &cpu as *const _ as _, std::mem::size_of_val(&cpu) as u32);
        }
        let port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, null_mut(), 0, 1);
        if port.is_null() {
            return Err(last_err("CreateIoCompletionPort"));
        }
        let port = H(port);
        let assoc = JOBOBJECT_ASSOCIATE_COMPLETION_PORT { CompletionKey: job.0, CompletionPort: port.0 };
        if SetInformationJobObject(job.0, JobObjectAssociateCompletionPortInformation, &assoc as *const _ as _, std::mem::size_of_val(&assoc) as u32) == 0 {
            return Err(last_err("SetInformationJobObject(completion port)"));
        }

        // --- stdout/stderr pipe (only this handle is inherited)
        let sa = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: null_mut(), bInheritHandle: 1 };
        let (mut rd, mut wr): (HANDLE, HANDLE) = (null_mut(), null_mut());
        if CreatePipe(&mut rd, &mut wr, &sa, 0) == 0 {
            return Err(last_err("CreatePipe"));
        }
        let rd = H(rd);
        let wr = H(wr);
        SetHandleInformation(rd.0, HANDLE_FLAG_INHERIT, 0);

        // --- AppContainer security capabilities (no capabilities at all)
        let mut caps = SECURITY_CAPABILITIES { AppContainerSid: sid.0, Capabilities: null_mut(), CapabilityCount: 0, Reserved: 0 };
        let mut size = 0usize;
        InitializeProcThreadAttributeList(null_mut(), 2, 0, &mut size);
        let mut attr_buf = vec![0u64; size / 8 + 1];
        let list = attr_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
        if InitializeProcThreadAttributeList(list, 2, 0, &mut size) == 0 {
            return Err(last_err("InitializeProcThreadAttributeList"));
        }
        if UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize, &mut caps as *mut _ as *const c_void, std::mem::size_of::<SECURITY_CAPABILITIES>(), null_mut(), null()) == 0 {
            DeleteProcThreadAttributeList(list);
            return Err(last_err("UpdateProcThreadAttribute(security capabilities)"));
        }
        let handles = [wr.0];
        if UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize, handles.as_ptr() as *const c_void, std::mem::size_of::<HANDLE>(), null_mut(), null()) == 0 {
            DeleteProcThreadAttributeList(list);
            return Err(last_err("UpdateProcThreadAttribute(handle list)"));
        }
        let mut si: STARTUPINFOEXW = std::mem::zeroed();
        si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdOutput = wr.0;
        si.StartupInfo.hStdError = wr.0;
        si.StartupInfo.hStdInput = null_mut();
        si.lpAttributeList = list;

        let mut cmd = wide(&spec.cmdline);
        let cwd = wide_path(&spec.cwd);
        let env = env_block(&spec.env);
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let ok = CreateProcessW(
            null(),
            cmd.as_mut_ptr(),
            null(),
            null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
            env.as_ptr() as *const c_void,
            cwd.as_ptr(),
            &si.StartupInfo,
            &mut pi,
        );
        let create_err = std::io::Error::last_os_error();
        DeleteProcThreadAttributeList(list);
        drop(wr); // our copy of the write end; child holds its own
        if ok == 0 {
            bail!("{}", why_not_started(&spec.cmdline, &create_err));
        }
        let hproc = H(pi.hProcess);
        let hthread = H(pi.hThread);
        if AssignProcessToJobObject(job.0, hproc.0) == 0 {
            TerminateProcess(hproc.0, 1);
            return Err(last_err("AssignProcessToJobObject"));
        }

        let agent = Arc::new(WinAgent {
            pid: pi.dwProcessId,
            job,
            port,
            alive: AtomicBool::new(true),
            procs: Mutex::new(HashMap::new()),
            max_processes: spec.limits.max_processes.max(1),
            paused: Mutex::new(None),
            limit_lowered: AtomicBool::new(false),
        });

        // stdout/stderr reader
        {
            let sink = sink.clone();
            let sb = sb.clone();
            let pid = pi.dwProcessId;
            std::thread::Builder::new().name(format!("out-{sb}")).spawn(move || read_output(rd, pid, &sb, sink))?;
        }
        // process monitor
        {
            let agent2 = Arc::downgrade(&agent);
            let port_h = agent.port.0 as usize;
            let sink = sink.clone();
            let sb = sb.clone();
            std::thread::Builder::new().name(format!("job-{sb}")).spawn(move || monitor_job(port_h as HANDLE, agent2, &sb, sink))?;
        }
        if ResumeThread(hthread.0) == u32::MAX {
            let _ = agent.terminate();
            return Err(last_err("ResumeThread"));
        }
        drop(hproc);
        Ok(agent)
    }
}

fn read_output(rd: H, pid: u32, sb: &str, sink: Sink) {
    let mut buf = [0u8; 8192];
    let mut pending: Vec<u8> = Vec::new();
    let emit = |line: &[u8]| {
        let mut s = String::from_utf8_lossy(line).trim_end_matches(['\r', '\n']).to_string();
        if s.is_empty() {
            return;
        }
        if truncate_utf8(&mut s, 4000) {
            s.push_str(" …[truncated]");
        }
        sink(Draft::new("terminal", "terminal.output", "os-monitor").sandbox(sb).process(ProcInfo { pid, ..Default::default() }).details(json!({ "line": s })));
    };
    loop {
        let mut n = 0u32;
        let ok = unsafe { ReadFile(rd.0, buf.as_mut_ptr(), buf.len() as u32, &mut n, null_mut()) };
        if ok == 0 || n == 0 {
            break;
        }
        pending.extend_from_slice(&buf[..n as usize]);
        while let Some(i) = pending.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = pending.drain(..=i).collect();
            emit(&line);
        }
        if pending.len() > 16_000 {
            emit(&pending);
            pending.clear();
        }
    }
    if !pending.is_empty() {
        emit(&pending);
    }
}

fn monitor_job(port: HANDLE, agent: std::sync::Weak<WinAgent>, sb: &str, sink: Sink) {
    loop {
        let mut msg = 0u32;
        let mut key = 0usize;
        let mut ovl: *mut OVERLAPPED = null_mut();
        let ok = unsafe { GetQueuedCompletionStatus(port, &mut msg, &mut key, &mut ovl, INFINITE) };
        if ok == 0 || msg == MSG_SHUTDOWN {
            return;
        }
        let pid = ovl as usize as u32;
        let Some(agent) = agent.upgrade() else { return };
        match msg {
            JOB_OBJECT_MSG_NEW_PROCESS => {
                let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SUSPEND_RESUME | SYNCHRONIZE;
                let h = unsafe { OpenProcess(access | PROCESS_VM_READ, 0, pid) };
                let h = if h.is_null() { unsafe { OpenProcess(access, 0, pid) } } else { h };
                let mut observed = "full";
                let h = if h.is_null() {
                    // Still in the job? Then it is a sandbox process that refuses to be
                    // opened (e.g. it changed its own DACL): hostile, flag it loudly.
                    if job_pids(agent.job.0).map(|l| l.contains(&pid)).unwrap_or(false) {
                        observed = "uninspectable";
                    } else {
                        observed = "exited before inspection";
                    }
                    None
                } else {
                    let h = H(h);
                    // The handle pins the process; if it is not in our job, the PID
                    // was already reused by an unrelated process: do not report it.
                    if is_in_job(h.0, agent.job.0).unwrap_or(false) {
                        Some(h)
                    } else {
                        observed = "exited before inspection";
                        None
                    }
                };
                let image = h.as_ref().and_then(|h| image_path(h.0));
                let cmdline = h.as_ref().and_then(|h| command_line(h.0));
                let ppid = h.as_ref().and_then(|h| parent_pid(h.0));
                // The program that started it, by the path Windows gives. Only one of this sandbox:
                // the table holds it by its handle, so no other program can have its number.
                let parent = ppid.and_then(|p| agent.procs.lock().unwrap().get(&p).and_then(|r| r.image.clone()));
                let name = image.as_deref().map(|p| p.rsplit('\\').next().unwrap_or(p).to_string()).unwrap_or_else(|| format!("pid {pid}"));
                let mut d = Draft::new("process", "process.start", "os-monitor")
                    .sandbox(sb)
                    .resource(image.clone().unwrap_or_default())
                    .process(ProcInfo { pid, ppid, image: image.clone(), cmdline: cmdline.clone() })
                    .permission("appcontainer:no-capabilities")
                    .details(json!({ "name": name, "observed": observed, "parent": parent }));
                if observed == "uninspectable" {
                    d = d.result("denied").severity(Severity::High).details(json!({
                        "name": name, "observed": observed,
                        "message": "a sandbox process denies the monitor access to itself; pausing this sandbox will terminate it instead",
                    }));
                }
                sink(d);
                if let Some(h) = h {
                    agent.procs.lock().unwrap().insert(pid, ProcRec { h, image });
                }
            }
            JOB_OBJECT_MSG_EXIT_PROCESS | JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS => {
                let rec = agent.procs.lock().unwrap().remove(&pid);
                let mut code = 0u32;
                let image = rec.as_ref().and_then(|r| r.image.clone());
                if let Some(r) = &rec {
                    unsafe { GetExitCodeProcess(r.h.0, &mut code) };
                }
                let abnormal = msg == JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS;
                let denied = code == 0xC000_0022 || code == 5;
                sink(
                    Draft::new("process", "process.exit", "os-monitor")
                        .sandbox(sb)
                        .resource(image.clone().unwrap_or_default())
                        .process(ProcInfo { pid, image, ..Default::default() })
                        .result(if denied { "denied" } else if abnormal { "error" } else { "ok" })
                        .severity(if denied { Severity::Low } else { Severity::Info })
                        .details(json!({ "exit_code": code, "exit_code_hex": format!("0x{code:08X}"), "abnormal": abnormal })),
                );
            }
            JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT => {
                if agent.limit_lowered.load(Ordering::SeqCst) {
                    // Expected effect of a pause, not the configured limit.
                    sink(Draft::new("policy", "policy.limit", "os-monitor").sandbox(sb).result("blocked").severity(Severity::Info).details(json!({ "limit": "paused", "message": "a process start was refused because the sandbox is paused" })));
                } else {
                    sink(Draft::new("policy", "policy.limit", "os-monitor").sandbox(sb).result("blocked").severity(Severity::Medium).details(json!({ "limit": "max_processes", "message": "process-count limit reached; new process creation was refused" })));
                }
            }
            JOB_OBJECT_MSG_JOB_MEMORY_LIMIT | JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT => {
                sink(Draft::new("policy", "policy.limit", "os-monitor").sandbox(sb).process(ProcInfo { pid, ..Default::default() }).result("blocked").severity(Severity::Medium).details(json!({ "limit": "memory", "message": "memory limit reached; allocation refused" })));
            }
            JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO => {
                agent.alive.store(false, Ordering::SeqCst);
                sink(Draft::new("sandbox", "sandbox.exited", "os-monitor").sandbox(sb).details(json!({ "message": "all agent processes have exited" })));
                return;
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------- named pipe security

/// SECURITY_ATTRIBUTES for a named pipe that only this user, SYSTEM and one
/// sandbox AppContainer may open. Includes a low-integrity label so the
/// (low-IL) AppContainer process may write to it.
pub struct PipeSecurity {
    sa: Box<SECURITY_ATTRIBUTES>,
}
unsafe impl Send for PipeSecurity {}
unsafe impl Sync for PipeSecurity {}

impl PipeSecurity {
    pub fn for_appcontainer(appcontainer_sid: &str) -> Result<Self> {
        let user = current_user_sid()?;
        let sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;{user})(A;;GRGW;;;{appcontainer_sid})S:(ML;;NW;;;LW)");
        let w = wide(&sddl);
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) } == 0 {
            return Err(last_err("ConvertStringSecurityDescriptorToSecurityDescriptor"));
        }
        Ok(Self { sa: Box::new(SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 }) })
    }
    pub fn as_ptr(&self) -> *mut c_void {
        &*self.sa as *const SECURITY_ATTRIBUTES as *mut c_void
    }
}

impl Drop for PipeSecurity {
    fn drop(&mut self) {
        unsafe { LocalFree(self.sa.lpSecurityDescriptor as _) };
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_program_that_does_not_start_is_explained_in_plain_words() {
        let said = |cmd: &str, code: i32| super::why_not_started(cmd, &std::io::Error::from_raw_os_error(code));
        assert_eq!(said(r"C:\nope\agent.exe --fast", 2), r"Windows did not find the program C:\nope\agent.exe.");
        assert_eq!(said(r#""C:\my tools\agent.exe" --fast"#, 3), r"Windows did not find the program C:\my tools\agent.exe.");
        assert_eq!(said(r"C:\my tools\agent.exe --fast", 2), r"Windows did not find the program C:\my. A path with a space in it needs quotation marks.");
        assert_eq!(said("agnet --help", 2), "Windows did not find the program agnet.");
        assert!(said(r"C:\a\agent.py", 193).contains("needs the program that runs it in front"));
        assert!(said(r"C:\a\setup.exe", 740).contains("administrator rights"));
        for (cmd, code) in [(r"C:\a\x.exe", 5), ("x", 1450), ("", 2), ("\"", 2)] {
            let s = said(cmd, code);
            assert!(!s.contains("CreateProcess") && !s.is_empty(), "{s}");
        }
    }

    use super::*;

    #[test]
    fn truncate_on_char_boundary() {
        // 'ä' is 2 bytes: byte 4000 falls in the middle of a char for an odd prefix.
        let mut s = format!("x{}", "ä".repeat(3000));
        assert!(!s.is_char_boundary(4000));
        assert!(truncate_utf8(&mut s, 4000));
        assert_eq!(s.len(), 3999);
        let mut e = "🙂".repeat(2000); // 4-byte chars
        assert!(truncate_utf8(&mut e, 4001));
        assert_eq!(e.len(), 4000);
        let mut short = "ok".to_string();
        assert!(!truncate_utf8(&mut short, 4000));
        assert_eq!(short, "ok");
    }

    #[test]
    fn write_mask_cannot_change_permissions() {
        assert_eq!(FILE_MODIFY & (WRITE_DAC | WRITE_OWNER), 0);
        assert_eq!(FILE_READ_EXECUTE & (WRITE_DAC | WRITE_OWNER | FILE_WRITE_DATA | DELETE), 0);
        assert_ne!(FILE_MODIFY & FILE_WRITE_DATA, 0);
        assert_ne!(FILE_MODIFY & DELETE, 0);
        assert_ne!(FILE_MODIFY & FILE_DELETE_CHILD, 0);
    }

    #[test]
    fn job_pid_list_of_fresh_job_is_empty() {
        let job = H(unsafe { CreateJobObjectW(null(), null()) });
        assert!(!job.0.is_null());
        assert!(job_pids(job.0).unwrap().is_empty());
        set_process_limit(job.0, 3).unwrap();
    }

    #[test]
    fn current_process_is_not_in_fresh_job() {
        let job = H(unsafe { CreateJobObjectW(null(), null()) });
        assert!(!is_in_job(unsafe { GetCurrentProcess() }, job.0).unwrap());
    }

    #[test]
    fn grant_and_revoke_tree_on_temp_dir() {
        let root = std::env::temp_dir().join(format!("aw-acl-test-{}", std::process::id()));
        let sub = root.join("sub").join("deeper");
        std::fs::create_dir_all(&sub).unwrap();
        // A syntactically valid AppContainer-style SID that no real process uses.
        let id = Identity { name: "agentwarden.test".into(), sid: "S-1-15-2-11-22-33-44-55-66-77".into() };
        let sid = string_to_sid(&id.sid).unwrap();
        let iso = WindowsIsolator::new();
        iso.grant(&id, &root, Access::Write).unwrap();
        let m = explicit_allow_mask(&root, sid.0).unwrap().expect("explicit ACE on the root");
        assert_eq!(m & (WRITE_DAC | WRITE_OWNER), 0, "write grant must not carry WRITE_DAC/WRITE_OWNER");
        // Simulate an ACE planted below the root (what an older FILE_ALL_ACCESS grant allowed).
        set_acl(&sub, &id.sid, FILE_ALL_ACCESS, GRANT_ACCESS).unwrap();
        assert!(has_explicit_allow(&sub, sid.0).unwrap());
        // Re-granting replaces (SET_ACCESS), it does not merge.
        set_acl(&root, &id.sid, FILE_ALL_ACCESS, GRANT_ACCESS).unwrap();
        iso.grant(&id, &root, Access::Read).unwrap();
        assert_eq!(explicit_allow_mask(&root, sid.0).unwrap().unwrap() & (WRITE_DAC | FILE_WRITE_DATA), 0);
        let rep = iso.revoke(&id, &root).unwrap();
        assert_eq!(rep.repaired_count, 0);
        assert!(!has_explicit_allow(&root, sid.0).unwrap());
        assert!(!has_explicit_allow(&sub, sid.0).unwrap(), "revoke must clean explicit ACEs below the root");
        let _ = std::fs::remove_dir_all(&root);
    }

    fn junction(link: &Path, target: &Path) {
        let st = std::process::Command::new("cmd.exe").arg("/c").arg("mklink").arg("/J").arg(link).arg(target).output().unwrap();
        assert!(st.status.success(), "mklink /J failed: {}", String::from_utf8_lossy(&st.stdout));
    }

    /// Whether `sid` has any allow ACE (explicit or inherited) on `path`.
    fn any_allow(path: &Path, sid: PSID) -> bool {
        let wp = wide_path_long(path);
        unsafe {
            let mut dacl: *mut ACL = null_mut();
            let mut sd: PSECURITY_DESCRIPTOR = null_mut();
            assert_eq!(GetNamedSecurityInfoW(wp.as_ptr(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, null_mut(), null_mut(), &mut dacl, null_mut(), &mut sd), 0);
            let found = aces(dacl).iter().any(|(hdr, _, s)| is_allow(hdr.AceType) && EqualSid(*s, sid) != 0);
            LocalFree(sd as _);
            found
        }
    }

    #[test]
    fn grants_never_follow_links() {
        let base = std::env::temp_dir().join(format!("aw-acl-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("ws");
        let outside = base.join("outside");
        std::fs::create_dir_all(root.join("home")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(root.join("home").join("f.txt"), b"x").unwrap();
        std::fs::write(outside.join("secret.txt"), b"s").unwrap();
        let id = Identity { name: "agentwarden.test".into(), sid: "S-1-15-2-11-22-33-44-55-66-78".into() };
        let sid = string_to_sid(&id.sid).unwrap();
        let iso = WindowsIsolator::new();
        // A junction below the granted folder: the inheritable ACE reaches real
        // children but is not carried through the junction to its target.
        junction(&root.join("link"), &outside);
        iso.grant(&id, &root, Access::Write).unwrap();
        assert!(has_explicit_allow(&root, sid.0).unwrap());
        assert!(any_allow(&root.join("home").join("f.txt"), sid.0), "children inherit the grant");
        assert!(!any_allow(&outside, sid.0), "the grant must not follow a junction below the root");
        assert!(!any_allow(&outside.join("secret.txt"), sid.0));
        iso.revoke(&id, &root).unwrap();
        // The granted folder itself replaced by a junction: refused, target untouched.
        let ws2 = base.join("ws2");
        junction(&ws2, &outside);
        let err = iso.grant(&id, &ws2, Access::Write).unwrap_err();
        assert!(format!("{err:#}").contains("is a link"), "{err:#}");
        assert!(!any_allow(&outside, sid.0), "a junction at the root must not be followed");
        // Revoking and repairing a link leave its target alone and say so.
        let rep = iso.revoke(&id, &ws2).unwrap();
        assert!(rep.warnings.iter().any(|w| w.contains("not followed")));
        assert!(iso.repair(&id, &ws2).unwrap().warnings.iter().any(|w| w.contains("not followed")));
        let _ = std::fs::remove_dir(&ws2);
        let _ = std::fs::remove_dir(root.join("link"));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Previous suspend count of every thread of `pid` (probe: suspend + resume).
    fn suspend_counts(pid: u32) -> Vec<u32> {
        let mut out = vec![];
        unsafe {
            let snap = H(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0));
            let mut te: THREADENTRY32 = std::mem::zeroed();
            te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
            let mut ok = Thread32First(snap.0, &mut te);
            while ok != 0 {
                if te.th32OwnerProcessID == pid {
                    let t = OpenThread(THREAD_SUSPEND_RESUME, 0, te.th32ThreadID);
                    if !t.is_null() {
                        let t = H(t);
                        out.push(SuspendThread(t.0));
                        ResumeThread(t.0);
                    }
                }
                ok = Thread32Next(snap.0, &mut te);
            }
        }
        out
    }

    fn active_limit(job: HANDLE) -> u32 {
        let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of_val(&ext) as u32;
        assert_ne!(unsafe { QueryInformationJobObject(job, JobObjectExtendedLimitInformation, &mut ext as *mut _ as _, size, null_mut()) }, 0);
        ext.BasicLimitInformation.ActiveProcessLimit
    }

    fn job_cpu_100ns(job: HANDLE) -> i64 {
        let mut acc: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { std::mem::zeroed() };
        assert_ne!(unsafe { QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &mut acc as *mut _ as _, std::mem::size_of_val(&acc) as u32, null_mut()) }, 0);
        acc.TotalUserTime + acc.TotalKernelTime
    }

    /// A CPU-bound child (cmd busy loop) in a fresh job, wrapped in a WinAgent. The child ends
    /// with the job's last handle, which `agent` holds: also when a test fails or the test
    /// program is ended, no busy loop is left running on the machine.
    fn busy_agent(limit: u32) -> (WinAgent, std::process::Child) {
        use std::os::windows::io::AsRawHandle;
        use std::os::windows::process::CommandExt;
        let job = H(unsafe { CreateJobObjectW(null(), null()) });
        let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        assert_ne!(unsafe { SetInformationJobObject(job.0, JobObjectExtendedLimitInformation, &ext as *const _ as _, std::mem::size_of_val(&ext) as u32) }, 0);
        set_process_limit(job.0, limit).unwrap();
        let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let child = std::process::Command::new(format!(r"{sysroot}\System32\cmd.exe"))
            .args(["/d", "/c", "for /l %i in (0,0,1) do @rem"])
            .stdout(std::process::Stdio::null())
            .creation_flags(CREATE_SUSPENDED | CREATE_NO_WINDOW) // runs only once it is in the job
            .spawn()
            .unwrap();
        let process = child.as_raw_handle() as HANDLE;
        let in_job = unsafe { AssignProcessToJobObject(job.0, process) } != 0;
        if !in_job {
            unsafe { TerminateProcess(process, 1) };
        }
        assert!(in_job, "the busy child could not be put in its job");
        unsafe { NtResumeProcess(process) };
        let port = H(unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, null_mut(), 0, 1) });
        let agent = WinAgent { pid: child.id(), job, port, alive: AtomicBool::new(true), procs: Mutex::new(HashMap::new()), max_processes: limit, paused: Mutex::new(None), limit_lowered: AtomicBool::new(false) };
        (agent, child)
    }

    /// The record names who started a program, also when that program has ended by then.
    #[test]
    fn the_parent_of_a_program_that_has_ended_is_known() {
        use std::os::windows::io::AsRawHandle;
        use std::os::windows::process::CommandExt;
        let mut child = std::process::Command::new("cmd.exe").args(["/d", "/c", "exit 0"]).creation_flags(CREATE_NO_WINDOW).spawn().unwrap();
        assert_eq!(parent_pid(child.as_raw_handle() as HANDLE), Some(std::process::id()));
        child.wait().unwrap();
        assert_eq!(parent_pid(child.as_raw_handle() as HANDLE), Some(std::process::id()));
        assert_eq!(parent_pid(null_mut()), None);
    }

    /// CPU time the job uses over `ms` milliseconds.
    fn cpu_used(job: HANDLE, ms: u64) -> i64 {
        let a = job_cpu_100ns(job);
        std::thread::sleep(Duration::from_millis(ms));
        job_cpu_100ns(job) - a
    }

    #[test]
    fn a_failing_test_leaves_no_busy_child_running() {
        for frozen in [false, true] {
            let seen = Mutex::new(None);
            let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let (agent, child) = busy_agent(8);
                *seen.lock().unwrap() = Some(child);
                if frozen {
                    agent.pause().unwrap();
                }
                std::panic::resume_unwind(Box::new("a failed check")); // no message in the test's output
            }));
            assert!(failed.is_err());
            let mut child = seen.into_inner().unwrap_or_else(|e| e.into_inner()).unwrap();
            let t = std::time::Instant::now();
            while child.try_wait().unwrap().is_none() {
                assert!(t.elapsed() < Duration::from_secs(5), "the child must end with its job (frozen: {frozen})");
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }

    #[test]
    fn pause_freezes_the_job_and_a_sibling_cannot_undo_it() {
        let (agent, mut child) = busy_agent(8);
        std::thread::sleep(Duration::from_millis(200));
        assert!(cpu_used(agent.job.0, 300) > 0, "the busy child should use CPU");

        agent.pause().unwrap();
        agent.pause().unwrap(); // no-op, must not stack
        assert!(matches!(agent.paused.lock().unwrap().as_ref().unwrap().hold, Hold::Frozen), "the job freeze should be available");
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(cpu_used(agent.job.0, 400), 0, "a frozen job must not run");

        // What a not-yet-paused sibling would do: resume the others.
        let h = H(unsafe { OpenProcess(PROCESS_SUSPEND_RESUME, 0, child.id()) });
        assert!(!h.0.is_null());
        unsafe { NtResumeProcess(h.0) };
        unsafe { NtResumeProcess(h.0) };
        assert_eq!(cpu_used(agent.job.0, 400), 0, "NtResumeProcess must not undo the freeze");

        agent.resume().unwrap();
        assert!(cpu_used(agent.job.0, 400) > 0, "resume thaws the job");
        agent.resume().unwrap(); // no-op
        assert_eq!(active_limit(agent.job.0), 8, "the freeze path leaves the process limit alone");

        // Terminating a frozen job works too.
        agent.pause().unwrap();
        agent.terminate().unwrap();
        let t = std::time::Instant::now();
        while child.try_wait().unwrap().is_none() {
            assert!(t.elapsed() < Duration::from_secs(5), "a frozen job must die on terminate");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn fallback_pause_detects_a_member_resumed_by_a_sibling() {
        let (agent, mut child) = busy_agent(8);
        let mut held = vec![];
        let (r, lowered) = agent.pause_by_suspending(&mut held);
        r.unwrap();
        assert!(lowered && agent.limit_lowered.load(Ordering::SeqCst));
        assert_eq!(held.len(), 1);
        assert_eq!(active_limit(agent.job.0), 1, "no new processes while paused");
        let counts = suspend_counts(child.id());
        assert!(!counts.is_empty() && counts.iter().all(|c| *c == 1), "every thread suspended exactly once: {counts:?}");
        assert!(agent.verify_suspended().is_ok());
        assert_eq!(cpu_used(agent.job.0, 300), 0);

        // A sibling resumes the member behind the daemon's back.
        let h = H(unsafe { OpenProcess(PROCESS_SUSPEND_RESUME, 0, child.id()) });
        unsafe { NtResumeProcess(h.0) };
        let err = agent.verify_suspended().unwrap_err();
        assert!(err.to_string().contains("running"), "{err:#}");

        unsafe { TerminateJobObject(agent.job.0, TERMINATE_CODE) };
        let _ = child.wait();
    }

    #[test]
    fn summarize_caps_list() {
        let v: Vec<String> = (0..15).map(|i| i.to_string()).collect();
        assert!(summarize(&v).ends_with("; and 5 more"));
        let mut w: Vec<String> = (0..30).map(|i| i.to_string()).collect();
        cap_list(&mut w);
        assert_eq!(w.len(), 26);
        assert_eq!(w.last().unwrap(), "and 5 more");
    }

    #[test]
    fn app_package_sid_classification() {
        for (s, want) in [("S-1-15-2-1", true), ("S-1-15-2-2", true), ("S-1-15-2-11-22-33-44-55-66-77", true), ("S-1-15-3-1", true), ("S-1-1-0", false), ("S-1-5-32-544", false), ("S-1-16-4096", false)] {
            let sid = string_to_sid(s).unwrap();
            let (auth, subs) = unsafe { sid_parts(sid.0) };
            assert_eq!(is_app_package_sid(auth, &subs), want, "{s}");
        }
        let low = string_to_sid("S-1-16-4096").unwrap();
        let (auth, subs) = unsafe { sid_parts(low.0) };
        assert_eq!((auth, subs), (16, vec![0x1000]));
    }

    #[test]
    fn long_paths_get_the_verbatim_prefix() {
        let short = Path::new(r"C:\x\y");
        assert_eq!(wide_path_long(short), wide_path(short));
        let long = PathBuf::from(format!(r"C:\{}", "a\\".repeat(150)));
        assert!(String::from_utf16_lossy(&wide_path_long(&long)).starts_with(r"\\?\C:\a\"));
        let unc = PathBuf::from(format!(r"\\srv\share\{}", "a\\".repeat(150)));
        assert!(String::from_utf16_lossy(&wide_path_long(&unc)).starts_with(r"\\?\UNC\srv\share\a\"));
    }

    /// Creates a directory the way an AppContainer agent could: with a security
    /// descriptor of its choosing (a creator needs no WRITE_DAC) and, since
    /// the agent runs at low integrity, a low mandatory label.
    fn create_dir_with_sddl(path: &Path, sddl: &str) {
        let w = wide(sddl);
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        assert_ne!(unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) }, 0, "bad SDDL {sddl}");
        let sa = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
        let wp = wide_path(path);
        let ok = unsafe { CreateDirectoryW(wp.as_ptr(), &sa) };
        unsafe { LocalFree(sd as _) };
        assert_ne!(ok, 0, "CreateDirectory({}) failed: {}", path.display(), std::io::Error::last_os_error());
    }

    #[test]
    fn revoke_resets_sandbox_made_permissions_and_reports_preexisting_ones() {
        let root = std::env::temp_dir().join(format!("aw-acl-made-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let id = Identity { name: "agentwarden.test2".into(), sid: "S-1-15-2-11-22-33-44-55-66-78".into() };
        let sid = string_to_sid(&id.sid).unwrap();
        let user = current_user_sid().unwrap();
        let iso = WindowsIsolator::new();
        iso.grant(&id, &root, Access::Write).unwrap();

        // "Agent-made": protected DACL for ALL APPLICATION PACKAGES and Everyone, low label.
        let made = root.join("made");
        create_dir_with_sddl(&made, &format!("D:P(A;OICI;FA;;;AC)(A;OICI;FA;;;WD)(A;OICI;FA;;;{user})S:(ML;OICI;NW;;;LW)"));
        let before = inspect_sd(&made, sid.0).unwrap();
        assert!(before.low_label && before.protected && !before.app_package_aces.is_empty(), "{before:?}");
        // A user file moved into it keeps access only through what it inherits there.
        std::fs::write(made.join("moved.txt"), b"user data").unwrap();

        // Pre-existing (medium, not sandbox-made) access for all app packages: reported, kept.
        let pre = root.join("pre");
        create_dir_with_sddl(&pre, &format!("D:P(A;OICI;FA;;;{user})(A;OICI;FR;;;AC)"));

        let rep = iso.revoke(&id, &root).unwrap();
        assert_eq!(rep.repaired_count, 1, "{rep:?}");
        assert!(rep.repaired[0].ends_with("made"));
        let after = inspect_sd(&made, sid.0).unwrap();
        assert!(!after.protected && after.explicit_aces == 0 && after.app_package_aces.is_empty() && !after.sandbox_ace, "{after:?}");
        let moved = inspect_sd(&made.join("moved.txt"), sid.0).unwrap();
        assert!(!moved.sandbox_ace && moved.app_package_aces.is_empty(), "{moved:?}");
        assert!(rep.warnings.iter().any(|w| w.contains("pre") && w.contains("S-1-15-2-1")), "{rep:?}");
        assert!(!inspect_sd(&pre, sid.0).unwrap().app_package_aces.is_empty(), "pre-existing ACEs stay");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn repair_unlocks_a_sandbox_made_folder_that_denies_the_user() {
        let root = std::env::temp_dir().join(format!("aw-acl-deny-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let id = Identity { name: "agentwarden.test3".into(), sid: "S-1-15-2-11-22-33-44-55-66-79".into() };
        let user = current_user_sid().unwrap();
        let iso = WindowsIsolator::new();
        iso.grant(&id, &root, Access::Write).unwrap();
        let locked = root.join("locked");
        create_dir_with_sddl(&locked, &format!("D:P(D;OICI;FA;;;{user})(A;OICI;FA;;;{})S:(ML;OICI;NW;;;LW)", id.sid));
        let sid = string_to_sid(&id.sid).unwrap();
        // What the folder carries is checked from its permissions, which holds for every account.
        let before = inspect_sd(&locked, sid.0).unwrap();
        assert!(before.low_label && before.protected && before.explicit_aces == 2, "{before:?}");
        // Whether the deny entry really locks this account out depends on the account: listing
        // a folder asks for backup semantics, so a process whose backup privilege is switched on
        // (an administrator on a CI machine, for example) reads it anyway. Where it bites, the
        // test also proves that the person is locked out before the repair and not after.
        let bites = std::fs::read_dir(&locked).is_err();
        if !bites {
            println!("this account can list the folder despite the deny entry (backup privilege or similar); only the permissions are checked");
        }
        let rep = iso.repair(&id, &root).unwrap();
        assert_eq!(rep.repaired_count, 1, "{rep:?}");
        let after = inspect_sd(&locked, sid.0).unwrap();
        assert!(!after.protected && after.explicit_aces == 0 && !after.null_dacl, "{after:?}");
        assert!(std::fs::read_dir(&locked).is_ok());
        // repair keeps the sandbox's own grant on the root
        assert!(has_explicit_allow(&root, sid.0).unwrap());
        iso.revoke(&id, &root).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }
}

// ---------------------------------------------------------------- Event Log

pub fn event_log(sev: Severity, message: &str) {
    use windows_sys::Win32::System::EventLog::*;
    // Callers decide what is worth mirroring (high/critical events, audit anchors).
    let src = wide("AgentWarden");
    unsafe {
        let h = RegisterEventSourceW(null(), src.as_ptr());
        if h.is_null() {
            return;
        }
        let msg = wide(message);
        let strs = [msg.as_ptr()];
        let ty = if sev >= Severity::Critical {
            EVENTLOG_ERROR_TYPE
        } else if sev >= Severity::High {
            EVENTLOG_WARNING_TYPE
        } else {
            EVENTLOG_INFORMATION_TYPE
        };
        ReportEventW(h, ty, 0, 1000, null_mut(), 1, 0, strs.as_ptr(), null());
        DeregisterEventSource(h);
    }
}
