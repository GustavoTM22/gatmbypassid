use anyhow::{anyhow, Context, Result};
use std::process::Command;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Returns true when the current process token is elevated (Administrator).
/// The result is cached because it never changes during the process lifetime.
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        use std::sync::OnceLock;
        static ELEVATED: OnceLock<bool> = OnceLock::new();
        *ELEVATED.get_or_init(|| unsafe {
            use windows::Win32::Foundation::{CloseHandle, HANDLE};
            use windows::Win32::Security::{
                GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
            };
            use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

            let mut token = HANDLE::default();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION::default();
            let mut returned = 0u32;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                Some(&mut elevation as *mut _ as *mut core::ffi::c_void),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut returned,
            )
            .is_ok();
            let _ = CloseHandle(token);
            ok && elevation.TokenIsElevated != 0
        })
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Relaunches the current executable elevated through the UAC prompt.
/// Returns Err("cancelled") if the user cancels the UAC dialog.
#[cfg(windows)]
pub fn relaunch_elevated(extra_args: &str) -> Result<()> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::GetLastError;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let exe = std::env::current_exe().context("resolve current exe")?;
    let exe_w = to_wide(&exe.to_string_lossy());
    let verb_w = to_wide("runas");
    let params_w = to_wide(extra_args);

    let result = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb_w.as_ptr()),
            PCWSTR(exe_w.as_ptr()),
            PCWSTR(params_w.as_ptr()),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    let code = result.0 as isize;
    if code > 32 {
        return Ok(());
    }
    let err = unsafe { GetLastError() };
    if err == windows::Win32::Foundation::ERROR_CANCELLED {
        Err(anyhow!("cancelled"))
    } else {
        Err(anyhow!(
            "ShellExecuteW(runas) failed: code={}, error={}",
            code,
            err.0
        ))
    }
}

#[cfg(windows)]
pub fn show_error(title: &str, message: &str) {
    use windows::core::PCWSTR;
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
    let t = to_wide(title);
    let m = to_wide(message);
    unsafe {
        MessageBoxW(
            None,
            PCWSTR(m.as_ptr()),
            PCWSTR(t.as_ptr()),
            MB_OK | MB_ICONERROR,
        );
    }
}

#[cfg(windows)]
pub fn show_message(title: &str, message: &str) {
    use windows::core::PCWSTR;
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONINFORMATION, MB_OK};
    let t = to_wide(title);
    let m = to_wide(message);
    unsafe {
        MessageBoxW(
            None,
            PCWSTR(m.as_ptr()),
            PCWSTR(t.as_ptr()),
            MB_OK | MB_ICONINFORMATION,
        );
    }
}

#[cfg(not(windows))]
pub fn show_message(_title: &str, _message: &str) {}

/// Creates the auto-reset event used by the tray to receive rotate requests.
/// Returns the raw handle value, or 0 if the event could not be created.
#[cfg(windows)]
pub fn create_rotate_event() -> isize {
    use windows::core::PCWSTR;
    use windows::Win32::System::Threading::CreateEventW;
    let name = to_wide("Local\\GATMBYPASSID_Rotate");
    match unsafe { CreateEventW(None, false, false, PCWSTR(name.as_ptr())) } {
        Ok(handle) => handle.0 as isize,
        Err(_) => 0,
    }
}

/// Signals a running tray instance to rotate identity, avoiding a new UAC prompt.
/// Returns false when no tray is listening (or the event is not accessible).
#[cfg(windows)]
pub fn signal_existing_tray() -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenEventW, SetEvent, EVENT_MODIFY_STATE};
    let name = to_wide("Local\\GATMBYPASSID_Rotate");
    match unsafe { OpenEventW(EVENT_MODIFY_STATE, false, PCWSTR(name.as_ptr())) } {
        Ok(event) => {
            let ok = unsafe { SetEvent(event) }.is_ok();
            unsafe {
                let _ = CloseHandle(event);
            }
            ok
        }
        Err(_) => false,
    }
}

#[cfg(not(windows))]
pub fn create_rotate_event() -> isize {
    0
}

#[cfg(not(windows))]
pub fn signal_existing_tray() -> bool {
    false
}

pub fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "UNKNOWN".to_string())
}

pub fn now_iso() -> String {
    chrono::Utc::now().to_rfc3339()
}

#[allow(dead_code)]
pub fn now_compact() -> String {
    chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string()
}

#[cfg(windows)]
fn powershell_command(script: &str) -> Command {
    let mut cmd = Command::new("powershell");
    cmd.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        script,
    ]);
    // Avoid flashing console windows when launched from the GUI subsystem.
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

#[cfg(not(windows))]
fn powershell_command(script: &str) -> Command {
    let mut cmd = Command::new("powershell");
    cmd.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        script,
    ]);
    cmd
}

pub fn run_powershell_status(script: &str) -> (bool, String, String) {
    match powershell_command(script).output() {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            (out.status.success(), stdout, stderr)
        }
        Err(e) => (false, String::new(), e.to_string()),
    }
}

#[cfg(windows)]
mod winreg {
    use anyhow::{anyhow, Result};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{ERROR_SUCCESS, WIN32_ERROR};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegEnumKeyExW, RegOpenKeyExW,
        RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CLASSES_ROOT, HKEY_CURRENT_CONFIG,
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WRITE, REG_BINARY,
        REG_DWORD, REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE, REG_QWORD, REG_SAM_FLAGS, REG_SZ,
        REG_VALUE_TYPE,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn hive_from_str(hive: &str) -> Result<HKEY> {
        match hive.trim().to_ascii_uppercase().as_str() {
            "HKLM" | "HKEY_LOCAL_MACHINE" => Ok(HKEY_LOCAL_MACHINE),
            "HKCU" | "HKEY_CURRENT_USER" => Ok(HKEY_CURRENT_USER),
            "HKCR" | "HKEY_CLASSES_ROOT" => Ok(HKEY_CLASSES_ROOT),
            "HKU" | "HKEY_USERS" => Ok(HKEY_USERS),
            "HKCC" | "HKEY_CURRENT_CONFIG" => Ok(HKEY_CURRENT_CONFIG),
            other => Err(anyhow!("unsupported registry hive: {other}")),
        }
    }

    fn win32_err(code: WIN32_ERROR, what: &str) -> anyhow::Error {
        anyhow!(
            "{what} failed (win32 error {}): {}",
            code.0,
            std::io::Error::from_raw_os_error(code.0 as i32)
        )
    }

    fn open_key(hive: &str, path: &str, access: REG_SAM_FLAGS) -> Result<HKEY> {
        let root = hive_from_str(hive)?;
        let sub = wide(path);
        let mut key = HKEY::default();
        let rc = unsafe { RegOpenKeyExW(root, PCWSTR(sub.as_ptr()), 0, access, &mut key) };
        if rc != ERROR_SUCCESS {
            return Err(win32_err(rc, &format!("RegOpenKeyExW({path})")));
        }
        Ok(key)
    }

    fn create_key(hive: &str, path: &str) -> Result<HKEY> {
        let root = hive_from_str(hive)?;
        let sub = wide(path);
        let mut key = HKEY::default();
        let rc = unsafe {
            RegCreateKeyExW(
                root,
                PCWSTR(sub.as_ptr()),
                0,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                None,
                &mut key,
                None,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(win32_err(rc, &format!("RegCreateKeyExW({path})")));
        }
        Ok(key)
    }

    fn query_raw(hive: &str, path: &str, name: &str) -> Option<(REG_VALUE_TYPE, Vec<u8>)> {
        let key = open_key(hive, path, KEY_READ).ok()?;
        let value = wide(name);
        let mut ty = REG_VALUE_TYPE::default();
        let mut size: u32 = 0;
        let mut rc = unsafe {
            RegQueryValueExW(
                key,
                PCWSTR(value.as_ptr()),
                None,
                Some(&mut ty),
                None,
                Some(&mut size),
            )
        };
        if rc != ERROR_SUCCESS {
            unsafe { let _ = RegCloseKey(key); }
            return None;
        }
        if size == 0 {
            unsafe { let _ = RegCloseKey(key); }
            return Some((ty, Vec::new()));
        }
        let mut buf = vec![0u8; size as usize];
        let mut size2 = size;
        rc = unsafe {
            RegQueryValueExW(
                key,
                PCWSTR(value.as_ptr()),
                None,
                Some(&mut ty),
                Some(buf.as_mut_ptr()),
                Some(&mut size2),
            )
        };
        unsafe { let _ = RegCloseKey(key); }
        if rc != ERROR_SUCCESS {
            return None;
        }
        buf.truncate(size2 as usize);
        Some((ty, buf))
    }

    fn decode_sz(buf: &[u8]) -> Option<String> {
        if buf.len() < 2 {
            return None;
        }
        let mut units: Vec<u16> = Vec::with_capacity(buf.len() / 2);
        for chunk in buf.chunks_exact(2) {
            units.push(u16::from_le_bytes([chunk[0], chunk[1]]));
        }
        if let Some(end) = units.iter().position(|&c| c == 0) {
            units.truncate(end);
        }
        let text = String::from_utf16_lossy(&units);
        if text.is_empty() { None } else { Some(text) }
    }

    pub fn get_string(hive: &str, path: &str, name: &str) -> Option<String> {
        let (ty, buf) = query_raw(hive, path, name)?;
        if ty != REG_SZ && ty != REG_EXPAND_SZ {
            return None;
        }
        decode_sz(&buf)
    }

    /// Returns a readable representation of any common registry value type.
    /// Used for DHCP client ids (string or binary) and other diagnostic values.
    pub fn get_value_display(hive: &str, path: &str, name: &str) -> Option<String> {
        let (ty, buf) = query_raw(hive, path, name)?;
        if ty == REG_SZ || ty == REG_EXPAND_SZ {
            return decode_sz(&buf);
        }
        if ty == REG_BINARY {
            if buf.is_empty() {
                return None;
            }
            let mut hex = String::with_capacity(buf.len() * 2);
            for b in &buf {
                hex.push_str(&format!("{:02X}", b));
            }
            return Some(hex);
        }
        if ty == REG_DWORD && buf.len() >= 4 {
            return Some(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]).to_string());
        }
        if ty == REG_QWORD && buf.len() >= 8 {
            let v = u64::from_le_bytes([
                buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
            ]);
            return Some(v.to_string());
        }
        None
    }

    pub fn enum_subkeys(hive: &str, path: &str) -> Vec<String> {
        use windows::core::PWSTR;
        let key = match open_key(hive, path, KEY_READ) {
            Ok(k) => k,
            Err(_) => return Vec::new(),
        };
        let mut out = Vec::new();
        let mut index = 0u32;
        loop {
            let mut buf = [0u16; 256];
            let mut len = buf.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(
                    key,
                    index,
                    PWSTR(buf.as_mut_ptr()),
                    &mut len,
                    None,
                    PWSTR::null(),
                    None,
                    None,
                )
            };
            if rc != ERROR_SUCCESS {
                break;
            }
            out.push(String::from_utf16_lossy(&buf[..len as usize]));
            index += 1;
        }
        unsafe {
            let _ = RegCloseKey(key);
        }
        out
    }

    pub fn get_dword(hive: &str, path: &str, name: &str) -> Option<u32> {
        let (ty, buf) = query_raw(hive, path, name)?;
        if ty == REG_DWORD {
            if buf.len() >= 4 {
                return Some(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]));
            }
            return None;
        }
        if ty == REG_QWORD {
            if buf.len() >= 8 {
                let v = u64::from_le_bytes([
                    buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
                ]);
                return u32::try_from(v).ok();
            }
            return None;
        }
        if ty == REG_SZ || ty == REG_EXPAND_SZ {
            let text = get_string(hive, path, name)?;
            return text.trim().parse::<u32>().ok();
        }
        None
    }

    pub fn set_string(hive: &str, path: &str, name: &str, value: &str) -> Result<()> {
        let key = create_key(hive, path)?;
        let value_name = wide(name);
        let data = wide(value);
        let bytes = unsafe {
            std::slice::from_raw_parts(data.as_ptr() as *const u8, data.len() * 2)
        };
        let rc = unsafe {
            RegSetValueExW(
                key,
                PCWSTR(value_name.as_ptr()),
                0,
                REG_SZ,
                Some(bytes),
            )
        };
        unsafe { let _ = RegCloseKey(key); }
        if rc != ERROR_SUCCESS {
            return Err(win32_err(rc, &format!("RegSetValueExW({path}\\{name})")));
        }
        Ok(())
    }

    pub fn set_dword(hive: &str, path: &str, name: &str, value: u32) -> Result<()> {
        let key = create_key(hive, path)?;
        let value_name = wide(name);
        let data = value.to_le_bytes();
        let rc = unsafe {
            RegSetValueExW(
                key,
                PCWSTR(value_name.as_ptr()),
                0,
                REG_DWORD,
                Some(&data),
            )
        };
        unsafe { let _ = RegCloseKey(key); }
        if rc != ERROR_SUCCESS {
            return Err(win32_err(rc, &format!("RegSetValueExW({path}\\{name})")));
        }
        Ok(())
    }

    pub fn delete_value(hive: &str, path: &str, name: &str) -> Result<()> {
        let key = match open_key(hive, path, KEY_WRITE) {
            Ok(k) => k,
            Err(_) => return Ok(()),
        };
        let value_name = wide(name);
        let rc = unsafe { RegDeleteValueW(key, PCWSTR(value_name.as_ptr())) };
        unsafe { let _ = RegCloseKey(key); }
        if rc != ERROR_SUCCESS && rc != windows::Win32::Foundation::ERROR_FILE_NOT_FOUND {
            return Err(win32_err(rc, &format!("RegDeleteValueW({path}\\{name})")));
        }
        Ok(())
    }
}

pub fn reg_get_string(hive: &str, path: &str, name: &str) -> Option<String> {
    #[cfg(windows)]
    {
        winreg::get_string(hive, path, name)
    }
    #[cfg(not(windows))]
    {
        let _ = (hive, path, name);
        None
    }
}

pub fn reg_get_value_display(hive: &str, path: &str, name: &str) -> Option<String> {
    #[cfg(windows)]
    {
        winreg::get_value_display(hive, path, name)
    }
    #[cfg(not(windows))]
    {
        let _ = (hive, path, name);
        None
    }
}

pub fn reg_enum_subkeys(hive: &str, path: &str) -> Vec<String> {
    #[cfg(windows)]
    {
        winreg::enum_subkeys(hive, path)
    }
    #[cfg(not(windows))]
    {
        let _ = (hive, path);
        Vec::new()
    }
}

/// Renames the local computer through the native Win32 API (takes effect on reboot).
#[cfg(windows)]
pub fn set_computer_name(name: &str) -> Result<()> {
    use windows::core::PCWSTR;
    use windows::Win32::System::SystemInformation::{
        ComputerNamePhysicalDnsHostname, SetComputerNameExW,
    };
    let w = to_wide(name);
    unsafe { SetComputerNameExW(ComputerNamePhysicalDnsHostname, PCWSTR(w.as_ptr())) }
        .map_err(|e| anyhow!("SetComputerNameExW({name}) failed: {e}"))
}

#[cfg(not(windows))]
pub fn set_computer_name(_name: &str) -> Result<()> {
    Err(anyhow!("SetComputerNameExW unavailable on this platform"))
}

pub fn reg_set_string(hive: &str, path: &str, name: &str, value: &str) -> Result<()> {
    #[cfg(windows)]
    {
        winreg::set_string(hive, path, name, value)
    }
    #[cfg(not(windows))]
    {
        let _ = (hive, path, name, value);
        Err(anyhow!("registry unavailable on this platform"))
    }
}

pub fn reg_set_dword(hive: &str, path: &str, name: &str, value: u32) -> Result<()> {
    #[cfg(windows)]
    {
        winreg::set_dword(hive, path, name, value)
    }
    #[cfg(not(windows))]
    {
        let _ = (hive, path, name, value);
        Err(anyhow!("registry unavailable on this platform"))
    }
}

pub fn reg_get_dword(hive: &str, path: &str, name: &str) -> Option<u32> {
    #[cfg(windows)]
    {
        winreg::get_dword(hive, path, name)
    }
    #[cfg(not(windows))]
    {
        let _ = (hive, path, name);
        None
    }
}

#[allow(dead_code)]
pub fn reg_delete_value(hive: &str, path: &str, name: &str) -> Result<()> {
    #[cfg(windows)]
    {
        winreg::delete_value(hive, path, name)
    }
    #[cfg(not(windows))]
    {
        let _ = (hive, path, name);
        Ok(())
    }
}

pub fn ensure_dir(path: &std::path::Path) -> Result<()> {
    if !path.exists() {
        std::fs::create_dir_all(path).with_context(|| format!("create dir {}", path.display()))?;
    }
    Ok(())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn native_registry_reads_machine_guid() {
        let guid = reg_get_string("HKLM", "SOFTWARE\\Microsoft\\Cryptography", "MachineGuid")
            .expect("MachineGuid readable with native API");
        assert!(!guid.trim().is_empty());
    }

    #[test]
    fn native_registry_string_and_dword_roundtrip() {
        use windows::core::PCWSTR;
        use windows::Win32::System::Registry::{RegDeleteTreeW, HKEY_CURRENT_USER};

        let path = format!("Software\\GBI-Engine-Test-{}", std::process::id());
        reg_set_string("HKCU", &path, "Text", "valor de prueba ñ").expect("set string");
        assert_eq!(
            reg_get_string("HKCU", &path, "Text").as_deref(),
            Some("valor de prueba ñ")
        );
        reg_set_dword("HKCU", &path, "Number", 1_700_000_000).expect("set dword");
        assert_eq!(reg_get_dword("HKCU", &path, "Number"), Some(1_700_000_000));
        reg_delete_value("HKCU", &path, "Text").expect("delete value");
        assert!(reg_get_string("HKCU", &path, "Text").is_none());

        // cleanup test key
        let sub: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let _ = RegDeleteTreeW(HKEY_CURRENT_USER, PCWSTR(sub.as_ptr()));
        }
        assert!(reg_get_dword("HKCU", &path, "Number").is_none());
    }
}
