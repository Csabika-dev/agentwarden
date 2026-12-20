//! The Win32 parts: the hidden window that owns the tray icon, the icon and its menu,
//! notifications, message boxes, opening a link, the single-instance lock and the
//! "start with Windows" registry value.
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Registry::*;
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::HiDpi::{GetDpiForSystem, GetSystemMetricsForDpi, SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2};
use windows_sys::Win32::UI::Shell::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::icon::Look;
use crate::look::Entry;

pub fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn copy_wide(dst: &mut [u16], s: &str) {
    let w: Vec<u16> = s.encode_utf16().take(dst.len() - 1).collect();
    dst[..w.len()].copy_from_slice(&w);
    dst[w.len()] = 0;
}

pub fn dpi_aware() {
    unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
}

/// Holds the named mutex for the life of the process. False: another instance holds it.
pub fn single_instance(name: &str) -> bool {
    unsafe {
        let h = CreateMutexW(null(), 0, wide(name).as_ptr());
        !h.is_null() && GetLastError() != ERROR_ALREADY_EXISTS
    }
}

/// The hidden window of the instance with this class name, if one runs.
pub fn find_window(class: &str) -> Option<HWND> {
    let h = unsafe { FindWindowW(wide(class).as_ptr(), null()) };
    (!h.is_null()).then_some(h)
}

pub fn post(hwnd: HWND, msg: u32, wparam: usize) -> bool {
    unsafe { PostMessageW(hwnd, msg, wparam, 0) != 0 }
}

pub fn window_pid(hwnd: HWND) -> u32 {
    let mut pid = 0;
    unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    pid
}

pub fn allow_foreground(pid: u32) {
    unsafe { AllowSetForegroundWindow(pid) };
}

/// A hidden top-level window (never shown). Not a message-only window: those do not get
/// the "TaskbarCreated" broadcast that says the icon must be added again.
pub fn create_window(class: &str, proc_: WNDPROC) -> HWND {
    unsafe {
        let inst = GetModuleHandleW(null());
        let cls = wide(class);
        let wc = WNDCLASSW { lpfnWndProc: proc_, hInstance: inst, lpszClassName: cls.as_ptr(), ..std::mem::zeroed() };
        RegisterClassW(&wc);
        CreateWindowExW(WS_EX_TOOLWINDOW, cls.as_ptr(), wide("AgentWarden").as_ptr(), WS_OVERLAPPED, 0, 0, 0, 0, null_mut(), null_mut(), inst, null())
    }
}

pub fn set_title(hwnd: HWND, s: &str) {
    unsafe { SetWindowTextW(hwnd, wide(s).as_ptr()) };
}

pub fn run_loop() {
    unsafe {
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

pub fn taskbar_created_msg() -> u32 {
    unsafe { RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()) }
}

/// One HICON per look, at the size of small icons on this screen.
pub struct Icons([HICON; 5]);

// Icon handles are plain values that any thread may use.
unsafe impl Send for Icons {}
unsafe impl Sync for Icons {}

impl Icons {
    pub fn new() -> Self {
        let size = unsafe { GetSystemMetricsForDpi(SM_CXSMICON, GetDpiForSystem()) }.clamp(16, 64) as u32;
        Icons([Look::Green, Look::Yellow, Look::Red, Look::Lockdown, Look::Off].map(|l| make_icon(l, size)))
    }

    pub fn get(&self, look: Look) -> HICON {
        self.0[look as usize]
    }
}

impl Drop for Icons {
    fn drop(&mut self) {
        for h in self.0 {
            unsafe { DestroyIcon(h) };
        }
    }
}

fn make_icon(look: Look, size: u32) -> HICON {
    let rgba = crate::icon::draw(look, size);
    unsafe {
        let mut bi: BITMAPINFO = std::mem::zeroed();
        bi.bmiHeader = BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: size as i32,
            biHeight: -(size as i32), // top row first
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            ..std::mem::zeroed()
        };
        let mut bits: *mut core::ffi::c_void = null_mut();
        let color = CreateDIBSection(null_mut(), &bi, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
        if color.is_null() || bits.is_null() {
            return null_mut();
        }
        let px = std::slice::from_raw_parts_mut(bits as *mut u8, rgba.len());
        for (d, s) in px.chunks_mut(4).zip(rgba.chunks(4)) {
            d.copy_from_slice(&[s[2], s[1], s[0], s[3]]);
        }
        let mask = CreateBitmap(size as i32, size as i32, 1, 1, null());
        let info = ICONINFO { fIcon: 1, xHotspot: 0, yHotspot: 0, hbmMask: mask, hbmColor: color };
        let icon = CreateIconIndirect(&info);
        DeleteObject(color);
        DeleteObject(mask);
        icon
    }
}

pub const TRAY_MSG: u32 = WM_APP + 1;

fn nid(hwnd: HWND) -> NOTIFYICONDATAW {
    let mut n: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    n.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    n.hWnd = hwnd;
    n.uID = 1;
    n
}

/// Adds the icon, or updates it when it is there. False while the taskbar is not ready.
pub fn show_icon(hwnd: HWND, icon: HICON, tip: &str, add: bool) -> bool {
    let mut n = nid(hwnd);
    n.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE | NIF_SHOWTIP;
    n.uCallbackMessage = TRAY_MSG;
    n.hIcon = icon;
    copy_wide(&mut n.szTip, tip);
    unsafe {
        if !add {
            return Shell_NotifyIconW(NIM_MODIFY, &n) != 0;
        }
        if Shell_NotifyIconW(NIM_ADD, &n) == 0 {
            return false;
        }
        n.Anonymous.uVersion = NOTIFYICON_VERSION_4;
        Shell_NotifyIconW(NIM_SETVERSION, &n);
        true
    }
}

pub fn remove_icon(hwnd: HWND) {
    let n = nid(hwnd);
    unsafe { Shell_NotifyIconW(NIM_DELETE, &n) };
}

/// A Windows notification from the tray icon. Windows holds it back during focus
/// sessions, presentations and full-screen games.
pub fn notify(hwnd: HWND, title: &str, text: &str, warning: bool) {
    let mut n = nid(hwnd);
    n.uFlags = NIF_INFO;
    copy_wide(&mut n.szInfoTitle, title);
    copy_wide(&mut n.szInfo, text);
    n.dwInfoFlags = (if warning { NIIF_WARNING } else { NIIF_INFO }) | NIIF_RESPECT_QUIET_TIME;
    unsafe { Shell_NotifyIconW(NIM_MODIFY, &n) };
}

/// Shows the menu at the mouse and returns the chosen command id (0: none).
pub fn popup_menu(hwnd: HWND, entries: &[Entry]) -> u16 {
    unsafe {
        let m = CreatePopupMenu();
        for e in entries {
            match e {
                Entry::Separator => {
                    AppendMenuW(m, MF_SEPARATOR, 0, null());
                }
                Entry::Item { id, label, enabled, checked, default } => {
                    let flags = MF_STRING | if *enabled { MF_ENABLED } else { MF_GRAYED } | if *checked { MF_CHECKED } else { 0 };
                    AppendMenuW(m, flags, *id as usize, wide(label).as_ptr());
                    if *default {
                        SetMenuDefaultItem(m, *id as u32, 0);
                    }
                }
            }
        }
        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        // Without this the menu does not close when the person clicks elsewhere.
        SetForegroundWindow(hwnd);
        let id = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY, pt.x, pt.y, 0, hwnd, null());
        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(m);
        id as u16
    }
}

pub fn ask_yes_no(hwnd: HWND, text: &str) -> bool {
    unsafe { MessageBoxW(hwnd, wide(text).as_ptr(), wide("AgentWarden").as_ptr(), MB_YESNO | MB_ICONWARNING | MB_SETFOREGROUND) == IDYES }
}

pub fn open_link(url: &str) {
    unsafe { ShellExecuteW(null_mut(), wide("open").as_ptr(), wide(url).as_ptr(), null(), null(), SW_SHOWNORMAL) };
}

/// A string value under HKEY_CURRENT_USER\<key>.
pub fn reg_get(key: &str, name: &str) -> Option<String> {
    unsafe {
        let mut h: HKEY = null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, wide(key).as_ptr(), 0, KEY_QUERY_VALUE, &mut h) != ERROR_SUCCESS {
            return None;
        }
        let mut buf = vec![0u16; 2048];
        let mut len = (buf.len() * 2) as u32;
        let mut kind = 0;
        let r = RegQueryValueExW(h, wide(name).as_ptr(), null(), &mut kind, buf.as_mut_ptr() as *mut u8, &mut len);
        RegCloseKey(h);
        if r != ERROR_SUCCESS || kind != REG_SZ {
            return None;
        }
        let n = (len as usize / 2).min(buf.len());
        Some(String::from_utf16_lossy(&buf[..n]).trim_end_matches('\0').to_string())
    }
}

/// Sets (Some) or deletes (None) a string value under HKEY_CURRENT_USER\<key>.
pub fn reg_set(key: &str, name: &str, value: Option<&str>) -> Result<(), String> {
    unsafe {
        let mut h: HKEY = null_mut();
        let r = RegCreateKeyExW(HKEY_CURRENT_USER, wide(key).as_ptr(), 0, null(), REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, null(), &mut h, null_mut());
        if r != ERROR_SUCCESS {
            return Err(format!("Windows refused to open the startup settings (error {r})."));
        }
        let r = match value {
            Some(v) => {
                let w = wide(v);
                RegSetValueExW(h, wide(name).as_ptr(), 0, REG_SZ, w.as_ptr() as *const u8, (w.len() * 2) as u32)
            }
            None => match RegDeleteValueW(h, wide(name).as_ptr()) {
                ERROR_FILE_NOT_FOUND => ERROR_SUCCESS,
                r => r,
            },
        };
        RegCloseKey(h);
        if r == ERROR_SUCCESS { Ok(()) } else { Err(format!("Windows refused to change the startup settings (error {r}).")) }
    }
}

#[cfg(test)]
pub fn reg_delete_tree(key: &str) {
    unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, wide(key).as_ptr()) };
    unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, wide(key).as_ptr()) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_value_round_trip_in_a_test_key() {
        // A key of its own under HKCU\Software\AgentWardenTest, deleted afterwards; never the real Run key.
        let key = format!(r"Software\AgentWardenTest\tray-{}", std::process::id());
        assert_eq!(reg_get(&key, "AgentWarden"), None);
        let cmd = r#""C:\Program Files [x]\Agent Wärden\warden-tray.exe" --background"#;
        reg_set(&key, "AgentWarden", Some(cmd)).unwrap();
        assert_eq!(reg_get(&key, "AgentWarden").as_deref(), Some(cmd));
        reg_set(&key, "AgentWarden", None).unwrap();
        assert_eq!(reg_get(&key, "AgentWarden"), None);
        reg_set(&key, "AgentWarden", None).unwrap(); // deleting twice is fine
        reg_delete_tree(&key);
        // Removes HKCU\Software\AgentWardenTest too, unless something else is still in it.
        unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, wide(r"Software\AgentWardenTest").as_ptr()) };
        assert!(reg_get(&key, "AgentWarden").is_none());
    }

    #[test]
    fn icons_can_be_made() {
        let icons = Icons::new();
        for l in [Look::Green, Look::Yellow, Look::Red, Look::Lockdown, Look::Off] {
            assert!(!icons.get(l).is_null(), "{l:?}");
        }
    }
}
