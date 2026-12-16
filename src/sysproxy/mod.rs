//! The user's own system proxy: read it, point it at a PAC file, and put it back exactly.
//!
//! Zscaler profiles use this ([`crate::zscaler`]). It runs in the app, as the signed-in user:
//! the service runs as SYSTEM (root) and never touches a user's proxy. Before anything
//! changes, the settings in place go into a small journal ([`Journal`]); disconnecting puts
//! them back from it and removes it, and the tray does the same when it starts after a crash.
//!
//! - Windows: WinINet's per-user settings for the LAN connection (`windows.rs`).
//! - macOS: `networksetup`, for every enabled network service ([`NetworkSetup`]).
//! - Linux: GNOME's `gsettings` ([`Gsettings`]).
//!
//! The macOS and Linux backends only run programs, so they build everywhere; [`native`] picks
//! the one for this system.

mod gsettings;
mod networksetup;
#[cfg(windows)]
mod windows;

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub use gsettings::{Gsettings, NO_GSETTINGS, gvariant_string};
pub use networksetup::{NetworkSetup, auto_proxy, enabled_services};

/// WinINet's `PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL`: the PAC file, and no manual
/// proxy or automatic detection that could win over it.
pub const PAC_ONLY: u32 = 0x1 | 0x4;

/// The proxy settings in place before Polytunnel changed them: what is put back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "system", rename_all = "kebab-case")]
pub enum Saved {
    /// WinINet (the LAN connection): the `PROXY_TYPE_*` flags and the automatic
    /// configuration address.
    Windows {
        flags: u32,
        autoconfig_url: Option<String>,
    },
    /// macOS: each enabled network service's automatic proxy address and whether it was on.
    Mac { services: Vec<MacService> },
    /// GNOME: `mode` and `autoconfig-url` as gsettings prints them (GVariant text), so they
    /// go back unchanged.
    Gnome {
        mode: String,
        autoconfig_url: String,
    },
}

/// One macOS network service's automatic proxy setting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacService {
    pub name: String,
    pub url: Option<String>,
    pub enabled: bool,
}

/// Where the system proxy is read and set.
pub trait ProxyBackend {
    /// The settings in place now.
    fn read(&mut self) -> Result<Saved, String>;
    /// Uses only the PAC file at `url` from now on.
    fn set_pac(&mut self, url: &str) -> Result<(), String>;
    /// Puts back settings [`ProxyBackend::read`] returned.
    fn restore(&mut self, saved: &Saved) -> Result<(), String>;
}

/// The backend for this system.
pub fn native() -> Box<dyn ProxyBackend> {
    #[cfg(windows)]
    {
        Box::new(windows::WinInet)
    }
    #[cfg(target_os = "macos")]
    {
        Box::new(NetworkSetup)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        Box::new(Gsettings)
    }
}

/// What the journal holds while a Zscaler profile is connected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Record {
    /// The profile that is connected.
    pub profile: String,
    /// The PAC address the system uses now.
    pub pac_url: String,
    /// When it was turned on (seconds since 1970).
    pub since_unix: u64,
    /// What to put back.
    pub previous: Saved,
}

/// The journal file: present exactly while Polytunnel's proxy setting may be in place.
pub struct Journal {
    path: PathBuf,
}

impl Journal {
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Journal { path: path.into() }
    }

    /// The user's journal (see [`crate::paths::proxy_journal`]).
    pub fn native() -> Self {
        Self::at(crate::paths::proxy_journal())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The record, while a profile is connected. A record that can't be read is an error, not
    /// "nothing": it may hold the user's own settings, so it is never dropped silently.
    pub fn read(&self) -> Result<Option<Record>, String> {
        match fs::read_to_string(&self.path) {
            Ok(text) => serde_json::from_str(&text).map(Some).map_err(|e| {
                format!(
                    "the saved proxy settings in {} can't be read ({e})",
                    self.path.display()
                )
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("cannot read {}: {e}", self.path.display())),
        }
    }

    fn write(&self, record: &Record) -> Result<(), String> {
        let io = |e: io::Error| format!("cannot save {}: {e}", self.path.display());
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir).map_err(io)?;
        }
        let tmp = self.path.with_extension("tmp");
        let text = serde_json::to_vec_pretty(record).map_err(|e| e.to_string())?;
        fs::write(&tmp, text).map_err(io)?;
        fs::rename(&tmp, &self.path).map_err(io)
    }

    fn remove(&self) -> Result<(), String> {
        match fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("cannot remove {}: {e}", self.path.display())),
        }
    }
}

/// Points the system at `pac_url` for `profile`, recording the settings in place first. When
/// a record exists already (another Zscaler profile, or one a crash left), its settings stay
/// the ones to put back: they are the user's own, not ours. A change that fails half-way is
/// undone.
pub fn turn_on(
    system: &mut dyn ProxyBackend,
    journal: &Journal,
    profile: &str,
    pac_url: &str,
    now_unix: u64,
) -> Result<(), String> {
    let previous = match journal.read()? {
        Some(record) => record.previous,
        None => system.read()?,
    };
    journal.write(&Record {
        profile: profile.to_string(),
        pac_url: pac_url.to_string(),
        since_unix: now_unix,
        previous: previous.clone(),
    })?;
    if let Err(e) = system.set_pac(pac_url) {
        // The record goes only once the settings are back.
        if system.restore(&previous).is_ok() {
            let _ = journal.remove();
        }
        return Err(e);
    }
    Ok(())
}

/// Puts the recorded settings back and removes the record; `None` when nothing was recorded.
/// When they can't be put back, the record stays for the next try.
pub fn turn_off(
    system: &mut dyn ProxyBackend,
    journal: &Journal,
) -> Result<Option<Record>, String> {
    let Some(record) = journal.read()? else {
        return Ok(None);
    };
    system.restore(&record.previous)?;
    journal.remove()?;
    Ok(Some(record))
}

/// The answer to settings saved on another kind of system.
fn other_system() -> String {
    "the saved proxy settings are from another kind of system".into()
}

/// A system proxy in memory, shaped like WinINet's, for tests.
#[cfg(test)]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Memory {
    pub flags: u32,
    pub autoconfig_url: Option<String>,
    /// `set_pac` fails after changing the flags (a change made half-way).
    pub fail_set: bool,
    pub fail_restore: bool,
}

#[cfg(test)]
impl ProxyBackend for Memory {
    fn read(&mut self) -> Result<Saved, String> {
        Ok(Saved::Windows {
            flags: self.flags,
            autoconfig_url: self.autoconfig_url.clone(),
        })
    }

    fn set_pac(&mut self, url: &str) -> Result<(), String> {
        self.flags = PAC_ONLY;
        if self.fail_set {
            return Err("the system refused the change".into());
        }
        self.autoconfig_url = Some(url.to_string());
        Ok(())
    }

    fn restore(&mut self, saved: &Saved) -> Result<(), String> {
        if self.fail_restore {
            return Err("the system refused the change".into());
        }
        let Saved::Windows {
            flags,
            autoconfig_url,
        } = saved
        else {
            return Err(other_system());
        };
        self.flags = *flags;
        self.autoconfig_url.clone_from(autoconfig_url);
        Ok(())
    }
}

#[cfg(test)]
pub(crate) fn temp_journal(name: &str) -> Journal {
    let dir =
        std::env::temp_dir().join(format!("polytunnel-sysproxy-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    Journal::at(dir.join("proxy-journal.json"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAC: &str = "https://pac.example.net/org/proxy.pac";

    /// A manual proxy with automatic detection: what must come back exactly.
    fn users_own() -> Memory {
        Memory {
            flags: 0x1 | 0x2 | 0x8,
            autoconfig_url: Some("https://wpad.example.com/old.pac".into()),
            ..Memory::default()
        }
    }

    #[test]
    fn set_then_restore_round_trips() {
        let journal = temp_journal("round-trip");
        let mut system = users_own();
        let before = system.clone();
        turn_on(&mut system, &journal, "web", PAC, 1_700_000_000).unwrap();
        assert_eq!(system.flags, PAC_ONLY);
        assert_eq!(system.autoconfig_url.as_deref(), Some(PAC));
        let record = journal.read().unwrap().expect("recorded while on");
        assert_eq!(record.profile, "web");
        assert_eq!(record.pac_url, PAC);
        assert_eq!(record.since_unix, 1_700_000_000);

        let off = turn_off(&mut system, &journal).unwrap().expect("was on");
        assert_eq!(off.profile, "web");
        assert_eq!(system, before);
        assert!(!journal.path().exists());
        // Nothing left to do the second time.
        assert_eq!(turn_off(&mut system, &journal).unwrap(), None);
        assert_eq!(system, before);
    }

    #[test]
    fn a_crash_while_connected_is_undone_from_the_journal() {
        let journal = temp_journal("crash");
        let mut system = users_own();
        let before = system.clone();
        turn_on(&mut system, &journal, "web", PAC, 5).unwrap();
        // The app dies here: a new run finds only the system as it is and the journal.
        let mut after_crash = system.clone();
        let journal = Journal::at(journal.path());
        let found = turn_off(&mut after_crash, &journal).unwrap();
        assert_eq!(found.map(|r| r.profile), Some("web".to_string()));
        assert_eq!(after_crash, before);
        assert!(!journal.path().exists());
    }

    #[test]
    fn switching_profiles_keeps_the_users_own_settings() {
        let journal = temp_journal("switch");
        let mut system = users_own();
        let before = system.clone();
        turn_on(&mut system, &journal, "first", PAC, 1).unwrap();
        let other = "https://pac.example.net/other.pac";
        turn_on(&mut system, &journal, "second", other, 2).unwrap();
        assert_eq!(system.autoconfig_url.as_deref(), Some(other));
        assert_eq!(journal.read().unwrap().unwrap().profile, "second");
        turn_off(&mut system, &journal).unwrap();
        assert_eq!(system, before);
    }

    #[test]
    fn a_failed_change_is_undone_and_leaves_no_record() {
        let journal = temp_journal("fail-set");
        let mut system = Memory {
            fail_set: true,
            ..users_own()
        };
        let before = system.clone();
        assert!(turn_on(&mut system, &journal, "web", PAC, 1).is_err());
        assert_eq!(system, before);
        assert!(!journal.path().exists());
    }

    #[test]
    fn settings_that_cannot_be_put_back_stay_recorded() {
        let journal = temp_journal("fail-restore");
        let mut system = users_own();
        turn_on(&mut system, &journal, "web", PAC, 1).unwrap();
        system.fail_restore = true;
        assert!(turn_off(&mut system, &journal).is_err());
        assert!(journal.read().unwrap().is_some());
        system.fail_restore = false;
        assert!(turn_off(&mut system, &journal).unwrap().is_some());
        assert_eq!(system.flags, users_own().flags);
    }

    #[test]
    fn an_unreadable_journal_is_never_overwritten() {
        let journal = temp_journal("garbled");
        fs::create_dir_all(journal.path().parent().unwrap()).unwrap();
        fs::write(journal.path(), "{ not json").unwrap();
        let mut system = users_own();
        assert!(turn_on(&mut system, &journal, "web", PAC, 1).is_err());
        assert!(turn_off(&mut system, &journal).is_err());
        assert_eq!(system, users_own());
        assert_eq!(fs::read_to_string(journal.path()).unwrap(), "{ not json");
    }

    #[test]
    fn records_name_their_system() {
        let record = Record {
            profile: "web".into(),
            pac_url: PAC.into(),
            since_unix: 7,
            previous: Saved::Gnome {
                mode: "'none'".into(),
                autoconfig_url: "''".into(),
            },
        };
        let text = serde_json::to_string(&record).unwrap();
        assert!(text.contains(r#""system":"gnome""#), "{text}");
        assert!(text.contains(r#""pac-url""#), "{text}");
        assert_eq!(serde_json::from_str::<Record>(&text).unwrap(), record);
        // Settings from another kind of system are refused, not misapplied.
        let mut system = Memory::default();
        assert!(system.restore(&record.previous).is_err());
    }
}
