//! Registers Polytunnel as the handler for `globalprotectcallback:` links, for the current
//! user only, so the browser hands GlobalProtect logins to Polytunnel.
//!
//! * Windows: `HKEY_CURRENT_USER\Software\Classes\globalprotectcallback` (takes precedence
//!   over the official app's machine-wide registration for this user).
//! * Linux: a hidden `.desktop` file plus `xdg-mime default`.
//! * macOS: needs an app bundle (comes with the installer); use `--paste` until then.

use crate::cli::UriAction;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// Links go to this Polytunnel executable.
    Polytunnel(String),
    /// Links go to another program (e.g. the official GlobalProtect app).
    Other(String),
    NotRegistered,
    Unsupported,
}

pub fn run(action: UriAction) -> i32 {
    let result = match action {
        UriAction::Register => register().map(|()| {
            "Polytunnel now handles globalprotectcallback: links for your account.".to_string()
        }),
        UriAction::Unregister => unregister().map(|()| {
            "Removed Polytunnel as the handler for globalprotectcallback: links.".to_string()
        }),
        UriAction::Status => Ok(match status() {
            Status::Polytunnel(cmd) => format!("Handled by Polytunnel: {cmd}"),
            Status::Other(cmd) => format!("Handled by another program: {cmd}"),
            Status::NotRegistered => "No program handles globalprotectcallback: links.".into(),
            Status::Unsupported => {
                "Link registration is not available on this platform yet; use --paste.".into()
            }
        }),
    };
    match result {
        Ok(msg) => {
            println!("{msg}");
            0
        }
        Err(e) => {
            eprintln!("polytunnel: {e}");
            1
        }
    }
}

/// Registers if needed. Returns a message to show the user, if anything changed or failed.
pub fn ensure_registered() -> Option<String> {
    match status() {
        Status::Unsupported => None,
        // Ours, maybe in an older form (the console program): bring it up to date quietly.
        Status::Polytunnel(cmd) => {
            if !imp::is_current(&cmd)
                && let Err(e) = register()
            {
                crate::applog::write("WARN", &format!("cannot update the link handler: {e}"));
            }
            None
        }
        Status::Other(_) | Status::NotRegistered => Some(match register() {
            Ok(()) => "Polytunnel now handles globalprotectcallback: links for your account \
                       (the official GlobalProtect app will not receive them; undo with \
                       `polytunnel uri unregister`)."
                .to_string(),
            Err(e) => format!("Could not register the login link handler: {e}"),
        }),
    }
}

/// Removes the registration if it is Polytunnel's (uninstalling); another program's stays.
pub fn unregister_if_ours() -> Result<(), String> {
    match status() {
        Status::Polytunnel(_) => unregister(),
        _ => Ok(()),
    }
}

/// The program links are handed to. On Windows that is the window program `polytunnelw.exe`
/// next to this one when it is there, so no console window flashes up.
#[cfg(any(windows, all(unix, not(target_os = "macos"))))]
fn exe() -> Result<String, String> {
    crate::paths::gui_program()
        .map(|p| p.display().to_string())
        .ok_or_else(|| "cannot find this program's path".to_string())
}

#[cfg(windows)]
mod imp {
    use std::path::Path;

    use super::{Status, exe};
    use crate::win::{Hive, reg_delete_tree, reg_get_string, reg_set_string};

    const KEY: &str = r"Software\Classes\globalprotectcallback";
    const COMMAND: &str = r"Software\Classes\globalprotectcallback\shell\open\command";

    fn command() -> Result<String, String> {
        Ok(format!("\"{}\" --callback \"%1\"", exe()?))
    }

    pub fn register() -> Result<(), String> {
        let command = command()?;
        reg_set_string(KEY, "", "URL:GlobalProtect login callback (Polytunnel)")?;
        reg_set_string(KEY, "URL Protocol", "")?;
        reg_set_string(COMMAND, "", &command)
    }

    /// Whether Polytunnel's registered `cmd` is the one it would write now.
    pub fn is_current(cmd: &str) -> bool {
        command().is_ok_and(|c| c.eq_ignore_ascii_case(cmd))
    }

    /// The program a registered command starts: its quoted first word, else its first word.
    fn program(command: &str) -> &str {
        let command = command.trim_start();
        match command.strip_prefix('"') {
            Some(rest) => rest.split('"').next().unwrap_or_default(),
            None => command.split_whitespace().next().unwrap_or_default(),
        }
    }

    /// Whether `command` starts one of the Polytunnel programs (the console or the window one)
    /// in `dir`.
    fn is_ours(command: &str, dir: &Path) -> bool {
        let program = Path::new(program(command));
        let lower = |p: &Path| {
            p.to_string_lossy()
                .to_ascii_lowercase()
                .trim_end_matches(['\\', '/'])
                .to_string()
        };
        let name = program
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase());
        program.parent().is_some_and(|p| lower(p) == lower(dir))
            && matches!(name.as_deref(), Some("polytunnel.exe" | "polytunnelw.exe"))
    }

    pub fn unregister() -> Result<(), String> {
        reg_delete_tree(KEY);
        Ok(())
    }

    pub fn status() -> Status {
        let here = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf));
        if let Some(cmd) = reg_get_string(Hive::CurrentUser, COMMAND, "") {
            return if here.is_some_and(|dir| is_ours(&cmd, &dir)) {
                Status::Polytunnel(cmd)
            } else {
                Status::Other(cmd)
            };
        }
        match reg_get_string(Hive::LocalMachine, COMMAND, "") {
            Some(cmd) => Status::Other(cmd),
            None => Status::NotRegistered,
        }
    }

    #[cfg(test)]
    mod tests {
        use std::path::Path;

        use super::{is_ours, program};

        const DIR: &str = r"C:\Program Files\Polytunnel";

        #[test]
        fn reads_the_program_out_of_a_command() {
            assert_eq!(
                program(r#""C:\Program Files\Polytunnel\polytunnelw.exe" --callback "%1""#),
                r"C:\Program Files\Polytunnel\polytunnelw.exe"
            );
            assert_eq!(program(r"C:\Tools\gp.exe %1"), r"C:\Tools\gp.exe");
        }

        #[test]
        fn both_polytunnel_programs_in_this_folder_are_ours() {
            for cmd in [
                r#""C:\Program Files\Polytunnel\polytunnelw.exe" --callback "%1""#,
                r#""c:\program files\polytunnel\POLYTUNNEL.EXE" --callback "%1""#,
            ] {
                assert!(is_ours(cmd, Path::new(DIR)), "{cmd}");
            }
        }

        #[test]
        fn other_programs_and_other_folders_are_not() {
            for cmd in [
                r#""C:\Program Files\Palo Alto Networks\GlobalProtect\PanVcrediChecker.exe" "%1""#,
                r#""C:\Old\Polytunnel\polytunnelw.exe" --callback "%1""#,
                r#""C:\Program Files\Polytunnel\polytunnel-daemon.exe" "%1""#,
                r#""C:\Program Files\Polytunnel\sub\polytunnelw.exe" --callback "%1""#,
            ] {
                assert!(!is_ours(cmd, Path::new(DIR)), "{cmd}");
            }
        }
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod imp {
    use std::fs;
    use std::process::Command;

    use super::{Status, exe};

    const DESKTOP: &str = "polytunnel-callback.desktop";
    const MIME: &str = "x-scheme-handler/globalprotectcallback";

    fn desktop_file() -> Result<std::path::PathBuf, String> {
        dirs::data_dir()
            .map(|d| d.join("applications").join(DESKTOP))
            .ok_or_else(|| "cannot find ~/.local/share".to_string())
    }

    pub fn register() -> Result<(), String> {
        let path = desktop_file()?;
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let entry = format!(
            "[Desktop Entry]\nType=Application\nName=Polytunnel login callback\n\
             Exec=\"{}\" --callback %u\nNoDisplay=true\nTerminal=false\nMimeType={MIME};\n",
            exe()?
        );
        fs::write(&path, entry).map_err(|e| e.to_string())?;
        let ok = Command::new("xdg-mime")
            .args(["default", DESKTOP, MIME])
            .status()
            .map_err(|e| format!("cannot run xdg-mime: {e}"))?
            .success();
        if ok {
            Ok(())
        } else {
            Err("xdg-mime failed".into())
        }
    }

    pub fn unregister() -> Result<(), String> {
        let _ = fs::remove_file(desktop_file()?);
        Ok(())
    }

    pub fn is_current(_cmd: &str) -> bool {
        true
    }

    pub fn status() -> Status {
        let current = Command::new("xdg-mime")
            .args(["query", "default", MIME])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        match current.as_str() {
            "" => Status::NotRegistered,
            DESKTOP => Status::Polytunnel(DESKTOP.to_string()),
            other => Status::Other(other.to_string()),
        }
    }
}

#[cfg(not(any(windows, all(unix, not(target_os = "macos")))))]
mod imp {
    use super::Status;

    pub fn register() -> Result<(), String> {
        Err("link registration needs the Polytunnel app bundle; use --paste for now".into())
    }

    pub fn unregister() -> Result<(), String> {
        Ok(())
    }

    pub fn is_current(_cmd: &str) -> bool {
        true
    }

    pub fn status() -> Status {
        Status::Unsupported
    }
}

pub use imp::{register, status, unregister};
