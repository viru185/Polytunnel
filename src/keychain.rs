//! Saved passwords and codes, only ever in the operating system's own keychain (ADR 0006):
//! Windows Credential Manager, the macOS keychain, or the Secret Service on Linux (through
//! its `secret-tool` command). Nothing is saved unless the profile asks for it, and nothing
//! is saved anywhere else; without a keychain, saving is off and the window says why.
//!
//! Each secret is one entry, named after its profile and what it is (`office/password`).

use std::collections::HashMap;
use std::sync::Mutex;

use polytunnel_core::Secret;

/// What a saved secret is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Item {
    /// The sign-in password.
    Password,
    /// The authenticator token's secret (base32).
    Otp,
    /// The client certificate's password.
    CertPassword,
    /// The proxy's `user:password` (its user name first, up to the first colon).
    Proxy,
}

impl Item {
    pub const ALL: [Item; 4] = [Item::Password, Item::Otp, Item::CertPassword, Item::Proxy];

    fn key(self) -> &'static str {
        match self {
            Item::Password => "password",
            Item::Otp => "otp",
            Item::CertPassword => "cert-password",
            Item::Proxy => "proxy",
        }
    }
}

/// The entry for the app-wide settings' own secrets (the default proxy's login): profile
/// names cannot start with a space.
pub const APP: &str = " app";

/// The entry name for `profile`'s `item`.
pub fn account(profile: &str, item: Item) -> String {
    format!("{profile}/{}", item.key())
}

/// A place to keep secrets.
pub trait Keychain: Send + Sync {
    /// Its name, for "Saved in ...".
    fn name(&self) -> &'static str;
    /// `Err(why)` when secrets cannot be saved on this computer.
    fn available(&self) -> Result<(), String>;
    fn get(&self, account: &str) -> Result<Option<Secret>, String>;
    fn set(&self, account: &str, secret: &Secret) -> Result<(), String>;
    /// Removing what is not there is not an error.
    fn delete(&self, account: &str) -> Result<(), String>;
}

/// `profile`'s `item`, if it is saved (and the keychain can be read).
pub fn load(keychain: &dyn Keychain, profile: &str, item: Item) -> Option<Secret> {
    keychain
        .get(&account(profile, item))
        .ok()
        .flatten()
        .filter(|s| !s.expose().is_empty())
}

pub fn store(
    keychain: &dyn Keychain,
    profile: &str,
    item: Item,
    secret: &Secret,
) -> Result<(), String> {
    keychain.set(&account(profile, item), secret)
}

pub fn remove(keychain: &dyn Keychain, profile: &str, item: Item) -> Result<(), String> {
    keychain.delete(&account(profile, item))
}

/// Whether `profile` has anything saved.
pub fn has_any(keychain: &dyn Keychain, profile: &str) -> bool {
    Item::ALL
        .iter()
        .any(|item| load(keychain, profile, *item).is_some())
}

/// Removes everything saved for `profile` (when it is deleted).
pub fn forget_profile(keychain: &dyn Keychain, profile: &str) -> Result<(), String> {
    let mut first_error = None;
    for item in Item::ALL {
        if let Err(e) = remove(keychain, profile, item) {
            first_error.get_or_insert(e);
        }
    }
    first_error.map_or(Ok(()), Err)
}

/// Moves everything saved for `old` to `new` (when a profile is renamed).
pub fn rename_profile(keychain: &dyn Keychain, old: &str, new: &str) -> Result<(), String> {
    if old == new {
        return Ok(());
    }
    for item in Item::ALL {
        if let Some(secret) = load(keychain, old, item) {
            store(keychain, new, item, &secret)?;
            remove(keychain, old, item)?;
        }
    }
    Ok(())
}

/// The computer's keychain.
pub fn native() -> Box<dyn Keychain> {
    #[cfg(windows)]
    return Box::new(windows::CredentialManager);
    #[cfg(target_os = "macos")]
    return Box::new(macos::Keychain);
    #[cfg(not(any(windows, target_os = "macos")))]
    return Box::new(secret_tool::SecretTool);
}

/// A keychain in memory, for tests and for computers without one.
#[derive(Default)]
pub struct Memory {
    entries: Mutex<HashMap<String, String>>,
    unavailable: Option<String>,
}

impl Memory {
    /// A keychain that refuses to save, saying `why`.
    pub fn unavailable(why: &str) -> Self {
        Memory {
            entries: Mutex::default(),
            unavailable: Some(why.to_string()),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.lock().map(|e| e.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Keychain for Memory {
    fn name(&self) -> &'static str {
        "memory"
    }

    fn available(&self) -> Result<(), String> {
        self.unavailable.clone().map_or(Ok(()), Err)
    }

    fn get(&self, account: &str) -> Result<Option<Secret>, String> {
        self.available()?;
        let entries = self.entries.lock().map_err(|e| e.to_string())?;
        Ok(entries.get(account).map(|s| Secret::new(s.clone())))
    }

    fn set(&self, account: &str, secret: &Secret) -> Result<(), String> {
        self.available()?;
        let mut entries = self.entries.lock().map_err(|e| e.to_string())?;
        entries.insert(account.to_string(), secret.expose().to_string());
        Ok(())
    }

    fn delete(&self, account: &str) -> Result<(), String> {
        let mut entries = self.entries.lock().map_err(|e| e.to_string())?;
        entries.remove(account);
        Ok(())
    }
}

#[cfg(windows)]
mod windows {
    use std::ptr;

    use polytunnel_core::Secret;
    use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, GetLastError};
    use windows_sys::Win32::Security::Credentials::{
        CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree,
        CredReadW, CredWriteW,
    };
    use zeroize::Zeroize;

    /// Windows Credential Manager ("Windows Credentials", generic entries named
    /// `Polytunnel/<profile>/<item>`), readable only by this Windows user.
    pub struct CredentialManager;

    fn target(account: &str) -> Vec<u16> {
        format!("Polytunnel/{account}")
            .encode_utf16()
            .chain(Some(0))
            .collect()
    }

    fn last_error(what: &str) -> String {
        let code = unsafe { GetLastError() };
        format!(
            "{what} in Windows Credential Manager failed: {}",
            std::io::Error::from_raw_os_error(code as i32)
        )
    }

    impl super::Keychain for CredentialManager {
        fn name(&self) -> &'static str {
            "Windows Credential Manager"
        }

        fn available(&self) -> Result<(), String> {
            Ok(())
        }

        fn get(&self, account: &str) -> Result<Option<Secret>, String> {
            let name = target(account);
            let mut found: *mut CREDENTIALW = ptr::null_mut();
            // SAFETY: `name` is NUL-terminated; `found` is freed with CredFree below.
            let ok = unsafe { CredReadW(name.as_ptr(), CRED_TYPE_GENERIC, 0, &mut found) };
            if ok == 0 {
                return if unsafe { GetLastError() } == ERROR_NOT_FOUND {
                    Ok(None)
                } else {
                    Err(last_error("Reading a saved secret"))
                };
            }
            // SAFETY: CredReadW succeeded, so `found` points to a credential whose blob is
            // `CredentialBlobSize` bytes long.
            let mut bytes = unsafe {
                let credential = &*found;
                let blob = if credential.CredentialBlob.is_null() {
                    Vec::new()
                } else {
                    std::slice::from_raw_parts(
                        credential.CredentialBlob,
                        credential.CredentialBlobSize as usize,
                    )
                    .to_vec()
                };
                CredFree(found as *const _);
                blob
            };
            let text = String::from_utf8(bytes.clone())
                .map_err(|_| "a saved secret is not text".to_string());
            bytes.zeroize();
            text.map(|t| Some(Secret::new(t)))
        }

        fn set(&self, account: &str, secret: &Secret) -> Result<(), String> {
            let mut name = target(account);
            let mut user: Vec<u16> = "Polytunnel".encode_utf16().chain(Some(0)).collect();
            let mut blob = secret.expose().as_bytes().to_vec();
            let credential = CREDENTIALW {
                Flags: 0,
                Type: CRED_TYPE_GENERIC,
                TargetName: name.as_mut_ptr(),
                Comment: ptr::null_mut(),
                LastWritten: unsafe { std::mem::zeroed() },
                CredentialBlobSize: blob.len() as u32,
                CredentialBlob: blob.as_mut_ptr(),
                Persist: CRED_PERSIST_LOCAL_MACHINE,
                AttributeCount: 0,
                Attributes: ptr::null_mut(),
                TargetAlias: ptr::null_mut(),
                UserName: user.as_mut_ptr(),
            };
            // SAFETY: every pointer in `credential` stays valid for the call.
            let ok = unsafe { CredWriteW(&credential, 0) };
            blob.zeroize();
            if ok == 0 {
                return Err(last_error("Saving a secret"));
            }
            Ok(())
        }

        fn delete(&self, account: &str) -> Result<(), String> {
            let name = target(account);
            // SAFETY: `name` is NUL-terminated.
            let ok = unsafe { CredDeleteW(name.as_ptr(), CRED_TYPE_GENERIC, 0) };
            if ok == 0 && unsafe { GetLastError() } != ERROR_NOT_FOUND {
                return Err(last_error("Removing a saved secret"));
            }
            Ok(())
        }
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use polytunnel_core::Secret;
    use security_framework::passwords;

    /// The login keychain, generic passwords of the service "Polytunnel".
    pub struct Keychain;

    const SERVICE: &str = "Polytunnel";
    /// errSecItemNotFound.
    const NOT_FOUND: i32 = -25300;

    impl super::Keychain for Keychain {
        fn name(&self) -> &'static str {
            "the macOS keychain"
        }

        fn available(&self) -> Result<(), String> {
            Ok(())
        }

        fn get(&self, account: &str) -> Result<Option<Secret>, String> {
            match passwords::get_generic_password(SERVICE, account) {
                Ok(bytes) => String::from_utf8(bytes)
                    .map(|t| Some(Secret::new(t)))
                    .map_err(|_| "a saved secret is not text".into()),
                Err(e) if e.code() == NOT_FOUND => Ok(None),
                Err(e) => Err(format!("reading the keychain failed: {e}")),
            }
        }

        fn set(&self, account: &str, secret: &Secret) -> Result<(), String> {
            passwords::set_generic_password(SERVICE, account, secret.expose().as_bytes())
                .map_err(|e| format!("saving in the keychain failed: {e}"))
        }

        fn delete(&self, account: &str) -> Result<(), String> {
            match passwords::delete_generic_password(SERVICE, account) {
                Err(e) if e.code() != NOT_FOUND => {
                    Err(format!("removing from the keychain failed: {e}"))
                }
                _ => Ok(()),
            }
        }
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
mod secret_tool {
    use std::io::Write;
    use std::process::{Command, Stdio};

    use polytunnel_core::Secret;

    /// The desktop's Secret Service (GNOME Keyring, KWallet), through `secret-tool` (in the
    /// libsecret-tools package). The secret goes in on stdin, never on the command line.
    pub struct SecretTool;

    const MISSING: &str = "Can't save: no keychain is available on this computer (install \
                           secret-tool, from the libsecret-tools package)";

    fn command() -> Command {
        let mut command = Command::new("secret-tool");
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn found() -> bool {
        std::env::var_os("PATH").is_some_and(|path| {
            std::env::split_paths(&path).any(|dir| dir.join("secret-tool").is_file())
        })
    }

    impl super::Keychain for SecretTool {
        fn name(&self) -> &'static str {
            "the Secret Service keyring"
        }

        fn available(&self) -> Result<(), String> {
            if found() { Ok(()) } else { Err(MISSING.into()) }
        }

        fn get(&self, account: &str) -> Result<Option<Secret>, String> {
            self.available()?;
            let output = command()
                .args(["lookup", "service", "polytunnel", "account", account])
                .output()
                .map_err(|e| format!("secret-tool: {e}"))?;
            // Not found is exit status 1 with no output.
            if !output.status.success() || output.stdout.is_empty() {
                return Ok(None);
            }
            String::from_utf8(output.stdout)
                .map(|t| Some(Secret::new(t)))
                .map_err(|_| "a saved secret is not text".into())
        }

        fn set(&self, account: &str, secret: &Secret) -> Result<(), String> {
            self.available()?;
            let mut child = command()
                .args([
                    "store",
                    &format!("--label=Polytunnel {account}"),
                    "service",
                    "polytunnel",
                    "account",
                    account,
                ])
                .spawn()
                .map_err(|e| format!("secret-tool: {e}"))?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(secret.expose().as_bytes())
                    .map_err(|e| format!("secret-tool: {e}"))?;
            }
            let output = child
                .wait_with_output()
                .map_err(|e| format!("secret-tool: {e}"))?;
            if output.status.success() {
                Ok(())
            } else {
                Err(format!(
                    "saving in the keyring failed: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ))
            }
        }

        fn delete(&self, account: &str) -> Result<(), String> {
            if self.available().is_err() {
                return Ok(());
            }
            command()
                .args(["clear", "service", "polytunnel", "account", account])
                .output()
                .map(|_| ())
                .map_err(|e| format!("secret-tool: {e}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_secrets_move_and_go_with_them() {
        let keychain = Memory::default();
        let password = Secret::new(["not", "real"].join("-"));
        store(&keychain, "office", Item::Password, &password).unwrap();
        store(&keychain, "office", Item::Otp, &Secret::new("AB".repeat(4))).unwrap();
        store(&keychain, "lab", Item::Password, &Secret::new("x")).unwrap();
        assert!(has_any(&keychain, "office"));
        rename_profile(&keychain, "office", "head office").unwrap();
        assert!(!has_any(&keychain, "office"));
        assert_eq!(
            load(&keychain, "head office", Item::Password)
                .unwrap()
                .expose(),
            password.expose()
        );
        forget_profile(&keychain, "head office").unwrap();
        assert!(!has_any(&keychain, "head office"));
        assert!(has_any(&keychain, "lab"), "other profiles keep theirs");
        assert_eq!(keychain.len(), 1);
    }

    #[test]
    fn without_a_keychain_nothing_is_saved() {
        let keychain = Memory::unavailable("no keychain");
        assert!(store(&keychain, "office", Item::Password, &Secret::new("x")).is_err());
        assert!(load(&keychain, "office", Item::Password).is_none());
        assert_eq!(
            account("office", Item::CertPassword),
            "office/cert-password"
        );
        assert_eq!(account(APP, Item::Proxy), " app/proxy");
    }
}
