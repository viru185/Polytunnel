//! Small Win32 helpers: console, message boxes, registry, shell (adapted from AutoTyper).

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
use windows_sys::Win32::System::Console::{FreeConsole, GetConsoleProcessList, GetConsoleWindow};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ, RRF_RT_REG_BINARY,
    RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegCloseKey, RegDeleteKeyValueW, RegDeleteKeyW,
    RegDeleteTreeW, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW, RegSetKeyValueW,
};
use windows_sys::Win32::System::SystemInformation::{ComputerNameDnsHostname, GetComputerNameExW};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    MB_ICONERROR, MB_ICONINFORMATION, MB_OK, MB_SETFOREGROUND, MessageBoxW, SW_HIDE, SW_SHOWNORMAL,
    ShowWindow,
};

/// NUL-terminated UTF-16 for Win32 `W` functions.
pub fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

/// The current user's SID as a string (`S-1-5-21-...`). The same with or without elevation.
pub fn current_user_sid() -> io::Result<String> {
    // SAFETY: standard token query. The buffer is u64-aligned (TOKEN_USER holds pointers) and
    // sized as GetTokenInformation asked; the token handle and the SID string are released.
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut len = 0u32;
        GetTokenInformation(token, TokenUser, null_mut(), 0, &mut len);
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), len, &mut len);
        CloseHandle(token);
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let user = &*(buf.as_ptr().cast::<TOKEN_USER>());
        let mut text = null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut text) == 0 {
            return Err(io::Error::last_os_error());
        }
        let units = (0..).take_while(|&i| *text.add(i) != 0).count();
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, units));
        LocalFree(text.cast());
        Ok(sid)
    }
}

pub fn message_box(title: &str, text: &str, error: bool) {
    let icon = if error {
        MB_ICONERROR
    } else {
        MB_ICONINFORMATION
    };
    // SAFETY: both strings are NUL-terminated and outlive the call.
    unsafe {
        MessageBoxW(
            null_mut(),
            wide(text).as_ptr(),
            wide(title).as_ptr(),
            MB_OK | icon | MB_SETFOREGROUND,
        );
    }
}

/// Hides and releases a console window that was created just for this process (for example
/// when the browser starts us to deliver a login callback). A terminal we were started from
/// is left alone.
pub fn hide_own_console() {
    // SAFETY: plain Win32 calls; the list buffer is large enough for the count we pass.
    unsafe {
        let window = GetConsoleWindow();
        if window.is_null() {
            return;
        }
        let mut list = [0u32; 2];
        if GetConsoleProcessList(list.as_mut_ptr(), list.len() as u32) == 1 {
            ShowWindow(window, SW_HIDE);
            FreeConsole();
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Hive {
    CurrentUser,
    LocalMachine,
}

impl Hive {
    fn handle(self) -> HKEY {
        match self {
            Hive::CurrentUser => HKEY_CURRENT_USER,
            Hive::LocalMachine => HKEY_LOCAL_MACHINE,
        }
    }
}

fn check(code: u32, what: &str) -> Result<(), String> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(format!("{what} failed (error {code})"))
    }
}

/// Writes a string value under `HKEY_CURRENT_USER\key` (`name` "" = the default value).
pub fn reg_set_string(key: &str, name: &str, value: &str) -> Result<(), String> {
    let data = wide(value);
    let name = (!name.is_empty()).then(|| wide(name));
    // SAFETY: all strings are NUL-terminated and outlive the call; `data` is `cb` bytes long.
    let code = unsafe {
        RegSetKeyValueW(
            HKEY_CURRENT_USER,
            wide(key).as_ptr(),
            name.as_ref().map_or(null(), |n| n.as_ptr()),
            REG_SZ,
            data.as_ptr().cast(),
            (data.len() * 2) as u32,
        )
    };
    check(code, "writing to the registry")
}

/// Reads a string value (`name` "" = the default value).
pub fn reg_get_string(hive: Hive, key: &str, name: &str) -> Option<String> {
    let key = wide(key);
    let name = (!name.is_empty()).then(|| wide(name));
    let mut buf = vec![0u16; 2048];
    let mut bytes = (buf.len() * 2) as u32;
    // SAFETY: `buf` holds `bytes` bytes; strings are NUL-terminated.
    let code = unsafe {
        RegGetValueW(
            hive.handle(),
            key.as_ptr(),
            name.as_ref().map_or(null(), |n| n.as_ptr()),
            RRF_RT_REG_SZ,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if code != ERROR_SUCCESS {
        return None;
    }
    let units = (bytes as usize / 2).saturating_sub(1);
    Some(String::from_utf16_lossy(&buf[..units.min(buf.len())]))
}

/// Reads a DWORD value.
pub fn reg_get_dword(hive: Hive, key: &str, name: &str) -> Option<u32> {
    let key = wide(key);
    let name = wide(name);
    let mut value = 0u32;
    let mut bytes = 4u32;
    // SAFETY: `value` holds `bytes` (4) bytes; strings are NUL-terminated.
    let code = unsafe {
        RegGetValueW(
            hive.handle(),
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&raw mut value).cast(),
            &mut bytes,
        )
    };
    (code == ERROR_SUCCESS).then_some(value)
}

/// Reads a binary value (at most 64 bytes).
pub fn reg_get_binary(hive: Hive, key: &str, name: &str) -> Option<Vec<u8>> {
    let key = wide(key);
    let name = wide(name);
    let mut buf = [0u8; 64];
    let mut bytes = buf.len() as u32;
    // SAFETY: `buf` holds `bytes` bytes; strings are NUL-terminated.
    let code = unsafe {
        RegGetValueW(
            hive.handle(),
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_BINARY,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    (code == ERROR_SUCCESS).then(|| buf[..(bytes as usize).min(buf.len())].to_vec())
}

/// Deletes `HKEY_CURRENT_USER\key` and everything below it; a missing key is not an error.
pub fn reg_delete_tree(key: &str) {
    let key = wide(key);
    // SAFETY: NUL-terminated strings.
    unsafe {
        RegDeleteTreeW(HKEY_CURRENT_USER, key.as_ptr());
        RegDeleteKeyW(HKEY_CURRENT_USER, key.as_ptr());
    }
}

/// Deletes one value under `HKEY_CURRENT_USER\key`; a missing value is not an error.
pub fn reg_delete_value(key: &str, name: &str) {
    // SAFETY: NUL-terminated strings.
    unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, wide(key).as_ptr(), wide(name).as_ptr()) };
}

/// The names of the subkeys of `key`.
pub fn reg_subkeys(hive: Hive, key: &str) -> Vec<String> {
    let key = wide(key);
    let mut handle: HKEY = null_mut();
    let mut names = Vec::new();
    // SAFETY: valid out-pointers; the buffer holds `len` UTF-16 units; the key is closed.
    unsafe {
        if RegOpenKeyExW(hive.handle(), key.as_ptr(), 0, KEY_READ, &mut handle) != ERROR_SUCCESS {
            return names;
        }
        for index in 0.. {
            let mut buf = [0u16; 256];
            let mut len = buf.len() as u32;
            let rc = RegEnumKeyExW(
                handle,
                index,
                buf.as_mut_ptr(),
                &mut len,
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
            );
            if rc != ERROR_SUCCESS {
                break;
            }
            names.push(String::from_utf16_lossy(&buf[..len as usize]));
        }
        RegCloseKey(handle);
    }
    names
}

/// Opens a URL in the default browser.
pub fn open_url(url: &str) -> Result<(), String> {
    // SAFETY: NUL-terminated strings that outlive the call.
    let result = unsafe {
        ShellExecuteW(
            null_mut(),
            wide("open").as_ptr(),
            wide(url).as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        )
    };
    // ShellExecute reports success with a value above 32.
    if result as usize > 32 {
        Ok(())
    } else {
        Err(format!(
            "cannot open the browser (error {})",
            result as usize
        ))
    }
}

/// The DNS host name of this computer.
pub fn computer_name() -> Option<String> {
    let mut buf = vec![0u16; 256];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` holds `len` UTF-16 units.
    let ok = unsafe { GetComputerNameExW(ComputerNameDnsHostname, buf.as_mut_ptr(), &mut len) };
    (ok != 0).then(|| String::from_utf16_lossy(&buf[..len as usize]))
}

/// Whether the taskbar is light (Windows' "default app mode" can differ from it).
pub fn taskbar_is_light() -> bool {
    reg_get_dword(
        Hive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
        "SystemUsesLightTheme",
    ) == Some(1)
}

/// The size of small icons (the notification area's), in pixels, at the taskbar's DPI: 16 at
/// 100% scaling, 20 at 125%, 24 at 150%... Without a taskbar: at the system's DPI.
pub fn small_icon_size() -> u32 {
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, GetSystemMetrics, SM_CXSMICON};
    // Windows 10 1607 and later; looked up so that older systems use the system metric.
    type DpiForWindow = unsafe extern "system" fn(HWND) -> u32;
    type MetricsForDpi = unsafe extern "system" fn(i32, u32) -> i32;
    // SAFETY: user32 is loaded in every GUI process; the two exports are only called when
    // present, with their documented signatures, and every handle passed is checked.
    unsafe {
        let user32 = GetModuleHandleW(wide("user32.dll").as_ptr());
        if !user32.is_null()
            && let (Some(dpi_for_window), Some(metrics_for_dpi)) = (
                GetProcAddress(user32, c"GetDpiForWindow".as_ptr().cast()),
                GetProcAddress(user32, c"GetSystemMetricsForDpi".as_ptr().cast()),
            )
        {
            let dpi_for_window: DpiForWindow = std::mem::transmute(dpi_for_window);
            let metrics_for_dpi: MetricsForDpi = std::mem::transmute(metrics_for_dpi);
            let taskbar = FindWindowW(wide("Shell_TrayWnd").as_ptr(), null());
            let dpi = if taskbar.is_null() {
                0
            } else {
                dpi_for_window(taskbar)
            };
            if dpi != 0 {
                let size = metrics_for_dpi(SM_CXSMICON, dpi);
                if size > 0 {
                    return size as u32;
                }
            }
        }
        u32::try_from(GetSystemMetrics(SM_CXSMICON))
            .ok()
            .filter(|&s| s > 0)
            .unwrap_or(16)
    }
}

/// The Open dialog for one file; `filter`: pairs of (description, patterns like `*.pem;*.crt`).
/// `None` when cancelled.
pub fn pick_file(title: &str, filter: &[(&str, &str)]) -> Option<std::path::PathBuf> {
    use windows_sys::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_HIDEREADONLY, OFN_NOCHANGEDIR,
        OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };
    let mut filter_text: Vec<u16> = Vec::new();
    for (name, patterns) in filter {
        filter_text.extend(name.encode_utf16());
        filter_text.push(0);
        filter_text.extend(patterns.encode_utf16());
        filter_text.push(0);
    }
    filter_text.push(0);
    let title = wide(title);
    let mut file = vec![0u16; 4096];
    // SAFETY: zeroed is a valid OPENFILENAMEW; every pointer set below outlives the call.
    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = size_of::<OPENFILENAMEW>() as u32;
    ofn.lpstrFilter = filter_text.as_ptr();
    ofn.nFilterIndex = 1;
    ofn.lpstrFile = file.as_mut_ptr();
    ofn.nMaxFile = file.len() as u32;
    ofn.lpstrTitle = title.as_ptr();
    ofn.Flags =
        OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY | OFN_NOCHANGEDIR;
    // SAFETY: `ofn` is filled in as the API documents.
    if unsafe { GetOpenFileNameW(&mut ofn) } == 0 {
        return None;
    }
    let len = file.iter().position(|c| *c == 0).unwrap_or(file.len());
    Some(std::path::PathBuf::from(String::from_utf16_lossy(
        &file[..len],
    )))
}
