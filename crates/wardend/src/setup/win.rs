//! Windows-only parts of the easy setup: where the user's personal folders really
//! are (`SHGetKnownFolderPath`, which follows OneDrive and other redirection) and
//! the native "choose a folder" dialog shown on this PC's desktop.
//!
//! The dialog is the shell's IFileOpenDialog in folder mode. windows-sys has no COM
//! interface bindings, so the few methods used here are called through their
//! vtables (slot order from shobjidl_core.h).
use std::ffi::{c_void, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::core::{GUID, HRESULT, PCWSTR, PWSTR};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE};
use windows_sys::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
use windows_sys::Win32::UI::Shell::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

/// What the user did with the folder dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Picked {
    Folder(PathBuf),
    Cancelled,
}

fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

/// Copies a NUL-terminated wide string and frees it with CoTaskMemFree.
unsafe fn take_co_string(p: PWSTR) -> Option<PathBuf> {
    if p.is_null() {
        return None;
    }
    let mut len = 0usize;
    while *p.add(len) != 0 && len < 32_768 {
        len += 1;
    }
    let s = OsString::from_wide(std::slice::from_raw_parts(p, len));
    CoTaskMemFree(p as *const c_void);
    Some(PathBuf::from(s))
}

/// Resolves one of the user's known folders. `id`: documents, downloads, desktop,
/// pictures, music, videos or profile. None if Windows does not know it.
pub fn known_folder(id: &str) -> Option<PathBuf> {
    let guid: GUID = match id {
        "documents" => FOLDERID_Documents,
        "downloads" => FOLDERID_Downloads,
        "desktop" => FOLDERID_Desktop,
        "pictures" => FOLDERID_Pictures,
        "music" => FOLDERID_Music,
        "videos" => FOLDERID_Videos,
        "profile" => FOLDERID_Profile,
        _ => return None,
    };
    unsafe {
        let mut p: PWSTR = null_mut();
        let hr = SHGetKnownFolderPath(&guid, KF_FLAG_DEFAULT as u32, null_mut(), &mut p);
        let path = take_co_string(p); // freed even when the call failed
        if hr < 0 {
            return None;
        }
        path.filter(|p| !p.as_os_str().is_empty())
    }
}

// ---------------------------------------------------------------- COM plumbing

const IID_IFILEOPENDIALOG: GUID = GUID::from_u128(0xd57c7288_d4ad_4768_be02_9d969532d960);
const IID_ISHELLITEM: GUID = GUID::from_u128(0x43826d1e_e718_42ee_bc55_a1e261c37bfe);
/// HRESULT_FROM_WIN32(ERROR_CANCELLED): the user closed the dialog.
const HR_CANCELLED: HRESULT = 0x8007_04C7_u32 as HRESULT;

#[repr(C)]
struct IUnknownVtbl {
    query_interface: usize,
    add_ref: usize,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

/// IFileOpenDialog : IFileDialog : IModalWindow : IUnknown, up to GetResult.
#[repr(C)]
struct IFileDialogVtbl {
    base: IUnknownVtbl,
    show: unsafe extern "system" fn(*mut c_void, HWND) -> HRESULT,
    set_file_types: usize,
    set_file_type_index: usize,
    get_file_type_index: usize,
    advise: usize,
    unadvise: usize,
    set_options: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT,
    get_options: unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT,
    set_default_folder: usize,
    set_folder: unsafe extern "system" fn(*mut c_void, *mut c_void) -> HRESULT,
    get_folder: usize,
    get_current_selection: usize,
    set_file_name: usize,
    get_file_name: usize,
    set_title: unsafe extern "system" fn(*mut c_void, PCWSTR) -> HRESULT,
    set_ok_button_label: unsafe extern "system" fn(*mut c_void, PCWSTR) -> HRESULT,
    set_file_name_label: usize,
    get_result: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
}

/// IShellItem : IUnknown, up to GetDisplayName.
#[repr(C)]
struct IShellItemVtbl {
    base: IUnknownVtbl,
    bind_to_handler: usize,
    get_parent: usize,
    get_display_name: unsafe extern "system" fn(*mut c_void, SIGDN, *mut PWSTR) -> HRESULT,
}

/// Owns one COM interface pointer and releases it on drop.
struct Com(*mut c_void);

impl Com {
    unsafe fn vtbl<T>(&self) -> &T {
        &**(self.0 as *mut *const T)
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { (self.vtbl::<IUnknownVtbl>().release)(self.0) };
        }
    }
}

/// CoInitializeEx / CoUninitialize pair for the calling thread.
struct ComApartment(bool);

impl Drop for ComApartment {
    fn drop(&mut self) {
        if self.0 {
            unsafe { CoUninitialize() };
        }
    }
}

/// A 1x1 top-most tool window in the middle of the screen. It owns the dialog, so
/// the dialog opens centred and above every normal window (the browser included).
struct OwnerWindow(HWND);

impl Drop for OwnerWindow {
    fn drop(&mut self) {
        unsafe { DestroyWindow(self.0) };
    }
}

fn hr_err(what: &str, hr: HRESULT) -> String {
    format!("{what} failed (error 0x{:08X})", hr as u32)
}

/// Makes `hwnd` the foreground window. A background process may not normally take
/// the foreground (the browser has it), so this thread briefly shares the input
/// state of the current foreground window, which Windows allows.
unsafe fn bring_to_front(hwnd: HWND) {
    let fg = GetForegroundWindow();
    let me = GetCurrentThreadId();
    let other = if fg.is_null() { 0 } else { GetWindowThreadProcessId(fg, null_mut()) };
    let attached = other != 0 && other != me && AttachThreadInput(me, other, 1) != 0;
    SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
    BringWindowToTop(hwnd);
    SetForegroundWindow(hwnd);
    if attached {
        AttachThreadInput(me, other, 0);
    }
}

/// Shows the folder dialog and waits for the user. Blocking: run it on a thread of
/// its own (it initialises COM for that thread). `start` is the folder the dialog
/// opens in, if it exists.
pub fn pick_folder(title: &str, ok_label: &str, start: Option<&Path>) -> Result<Picked, String> {
    unsafe {
        let hr = CoInitializeEx(null(), (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32);
        if hr < 0 {
            return Err(hr_err("starting the Windows folder dialog (CoInitializeEx)", hr));
        }
        let _apartment = ComApartment(true);

        let mut raw: *mut c_void = null_mut();
        let hr = CoCreateInstance(&FileOpenDialog, null_mut(), CLSCTX_INPROC_SERVER, &IID_IFILEOPENDIALOG, &mut raw);
        if hr < 0 || raw.is_null() {
            return Err(hr_err("creating the Windows folder dialog", hr));
        }
        let dlg = Com(raw);
        let v = dlg.vtbl::<IFileDialogVtbl>();
        let mut opts = 0u32;
        let hr = (v.get_options)(dlg.0, &mut opts);
        if hr < 0 {
            return Err(hr_err("configuring the folder dialog", hr));
        }
        let hr = (v.set_options)(dlg.0, opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | FOS_NOCHANGEDIR);
        if hr < 0 {
            return Err(hr_err("configuring the folder dialog", hr));
        }
        let t = wide(title);
        (v.set_title)(dlg.0, t.as_ptr());
        let ok = wide(ok_label);
        (v.set_ok_button_label)(dlg.0, ok.as_ptr());
        if let Some(dir) = start.filter(|d| d.is_dir()) {
            let w: Vec<u16> = dir.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
            let mut item: *mut c_void = null_mut();
            if SHCreateItemFromParsingName(w.as_ptr(), null_mut(), &IID_ISHELLITEM, &mut item) >= 0 && !item.is_null() {
                let item = Com(item);
                (v.set_folder)(dlg.0, item.0);
            }
        }

        let cls = wide("STATIC");
        let name = wide("AgentWarden");
        let (sw, sh) = (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
        let owner = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, cls.as_ptr(), name.as_ptr(), WS_POPUP, sw / 2, sh / 3, 1, 1, null_mut(), null_mut(), null_mut(), null());
        if owner.is_null() {
            return Err("could not open a window on this PC's desktop (is AgentWarden running in a desktop session?)".into());
        }
        let owner = OwnerWindow(owner);
        ShowWindow(owner.0, SW_SHOWNOACTIVATE);
        bring_to_front(owner.0);

        // Show() runs the dialog's own message loop on this thread. A helper thread
        // waits for the dialog window to appear and brings it to the front.
        let owner_id = owner.0 as isize;
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done2 = done.clone();
        let helper = std::thread::spawn(move || {
            // The first dialog after start-up can take several seconds to appear.
            let deadline = Instant::now() + Duration::from_secs(30);
            while Instant::now() < deadline && !done2.load(std::sync::atomic::Ordering::Relaxed) {
                let popup = GetWindow(owner_id as HWND, GW_ENABLEDPOPUP);
                if !popup.is_null() && popup != owner_id as HWND && IsWindowVisible(popup) != 0 {
                    bring_to_front(popup);
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let hr = (v.show)(dlg.0, owner.0);
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = helper.join();
        if hr == HR_CANCELLED {
            return Ok(Picked::Cancelled);
        }
        if hr < 0 {
            return Err(hr_err("showing the folder dialog", hr));
        }
        let mut item: *mut c_void = null_mut();
        let hr = (v.get_result)(dlg.0, &mut item);
        if hr < 0 || item.is_null() {
            return Err(hr_err("reading the chosen folder", hr));
        }
        let item = Com(item);
        let mut p: PWSTR = null_mut();
        let hr = (item.vtbl::<IShellItemVtbl>().get_display_name)(item.0, SIGDN_FILESYSPATH, &mut p);
        let path = take_co_string(p);
        if hr < 0 {
            return Err("the chosen item is not a folder on this PC's file system".into());
        }
        path.map(Picked::Folder).ok_or_else(|| "the folder dialog returned no folder".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_folders_resolve_to_real_paths() {
        let profile = known_folder("profile").expect("the user profile folder is always known");
        assert!(profile.is_absolute());
        let docs = known_folder("documents").expect("Documents is always known");
        assert!(docs.is_absolute());
        assert!(known_folder("nonsense").is_none());
        assert!(known_folder("").is_none());
    }
}
