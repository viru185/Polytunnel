//! Windows: WinINet's per-user proxy settings for the LAN connection, the ones Windows'
//! proxy settings show as "Use setup script". Changing them tells running programs to read
//! them again.

use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::GlobalFree;
use windows_sys::Win32::Networking::WinInet::{
    INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_OPTION_REFRESH,
    INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_PER_CONN_AUTOCONFIG_URL, INTERNET_PER_CONN_FLAGS,
    INTERNET_PER_CONN_FLAGS_UI, INTERNET_PER_CONN_OPTION_LISTW, INTERNET_PER_CONN_OPTIONW,
    INTERNET_PER_CONN_OPTIONW_0, InternetQueryOptionW, InternetSetOptionW,
    PROXY_TYPE_AUTO_PROXY_URL, PROXY_TYPE_DIRECT,
};

use super::{PAC_ONLY, ProxyBackend, Saved, other_system};

const _: () = assert!(PAC_ONLY == PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL);

pub struct WinInet;

impl ProxyBackend for WinInet {
    fn read(&mut self) -> Result<Saved, String> {
        // FLAGS_UI reports automatic detection as the user set it; older systems only know
        // FLAGS.
        let (flags, autoconfig_url) =
            query(INTERNET_PER_CONN_FLAGS_UI).or_else(|_| query(INTERNET_PER_CONN_FLAGS))?;
        Ok(Saved::Windows {
            flags,
            autoconfig_url,
        })
    }

    fn set_pac(&mut self, url: &str) -> Result<(), String> {
        set(PAC_ONLY, Some(url))
    }

    fn restore(&mut self, saved: &Saved) -> Result<(), String> {
        match saved {
            Saved::Windows {
                flags,
                autoconfig_url,
            } => set(*flags, autoconfig_url.as_deref()),
            _ => Err(other_system()),
        }
    }
}

fn list(options: &mut [INTERNET_PER_CONN_OPTIONW]) -> INTERNET_PER_CONN_OPTION_LISTW {
    INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        // Null: the LAN connection.
        pszConnection: ptr::null_mut(),
        dwOptionCount: options.len() as u32,
        dwOptionError: 0,
        pOptions: options.as_mut_ptr(),
    }
}

/// The flags (asked as `flags_option`) and the automatic configuration address.
fn query(flags_option: u32) -> Result<(u32, Option<String>), String> {
    let mut options = [
        INTERNET_PER_CONN_OPTIONW {
            dwOption: flags_option,
            ..Default::default()
        },
        INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_AUTOCONFIG_URL,
            ..Default::default()
        },
    ];
    let mut list = list(&mut options);
    let mut size = size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32;
    // SAFETY: `list` points at `options`; both outlive the call, which writes the values into
    // `options`.
    let ok = unsafe {
        InternetQueryOptionW(
            ptr::null(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            (&raw mut list).cast(),
            &mut size,
        )
    };
    if ok == 0 {
        return Err(format!(
            "cannot read the proxy settings: {}",
            io::Error::last_os_error()
        ));
    }
    // SAFETY: after a successful query the first value is a number and the second a string
    // WinINet allocated with GlobalAlloc (or null), which is ours to free.
    let (flags, url) = unsafe { (options[0].Value.dwValue, options[1].Value.pszValue) };
    if url.is_null() {
        return Ok((flags, None));
    }
    // SAFETY: a NUL-terminated string from WinINet, freed once and not used afterwards.
    let text = unsafe {
        let text = from_wide(url);
        GlobalFree(url.cast());
        text
    };
    Ok((flags, Some(text).filter(|t| !t.is_empty())))
}

/// Sets the flags and the automatic configuration address (none: empty), then tells running
/// programs.
fn set(flags: u32, url: Option<&str>) -> Result<(), String> {
    let mut wide: Vec<u16> = url.unwrap_or("").encode_utf16().chain([0]).collect();
    let mut options = [
        INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_FLAGS,
            Value: INTERNET_PER_CONN_OPTIONW_0 { dwValue: flags },
        },
        INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_AUTOCONFIG_URL,
            Value: INTERNET_PER_CONN_OPTIONW_0 {
                pszValue: wide.as_mut_ptr(),
            },
        },
    ];
    let list = list(&mut options);
    // SAFETY: `list` points at `options`, whose string is NUL-terminated in `wide`; all
    // outlive the call.
    let ok = unsafe {
        InternetSetOptionW(
            ptr::null(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            (&raw const list).cast(),
            size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        )
    };
    if ok == 0 {
        return Err(format!(
            "cannot change the proxy settings: {}",
            io::Error::last_os_error()
        ));
    }
    // SAFETY: notifications without a buffer.
    unsafe {
        InternetSetOptionW(
            ptr::null(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            ptr::null(),
            0,
        );
        InternetSetOptionW(ptr::null(), INTERNET_OPTION_REFRESH, ptr::null(), 0);
    }
    Ok(())
}

/// # Safety
/// `text` points at a NUL-terminated UTF-16 string.
unsafe fn from_wide(text: *const u16) -> String {
    let mut len = 0;
    // SAFETY: the caller promises a terminating NUL, so every unit up to it is readable.
    unsafe {
        while *text.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(text, len))
    }
}
