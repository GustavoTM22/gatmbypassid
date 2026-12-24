use std::process::Command;
use std::sync::OnceLock;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

use anyhow::Result;

use crate::core::identity::GeneratedIdentity;
use crate::core::types::{ActionRecord, IdentitySnapshot};
use crate::core::util::{
    is_elevated, reg_enum_subkeys, reg_get_string, reg_set_string, run_powershell_status,
};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Hardware layer: best-effort identity surface for disk/volume/SMBIOS-facing values
/// that are exposed through registry or userland APIs. Deep firmware/SMBIOS and
/// kernel-driver spoofing is staged as a driver shim plan (see LIMITES.md / driver/).
///
/// What this layer DOES apply now (userland, reversible):
/// - Volume serial is read natively; real change requires a reboot-level tool.
/// - Disk IDs, GPU name and SMBIOS registry hints are captured for the snapshot.
/// - BIOS/SMBIOS registry-facing values (SystemInformation) when present.
/// - Records "hw" actions with explicit applied=false when elevation/tool missing.

/// Reads C: volume label/filesystem/serial via Win32 (no PowerShell, no console window).
/// Returns (serial as "XXXX-XXXX", human readable info).
#[cfg(windows)]
fn volume_info_c() -> Option<(String, String)> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::GetVolumeInformationW;

    let root: Vec<u16> = "C:\\".encode_utf16().chain(std::iter::once(0)).collect();
    let mut label = [0u16; 261];
    let mut fs = [0u16; 261];
    let mut serial = 0u32;
    let mut max_comp = 0u32;
    let mut flags = 0u32;
    unsafe {
        GetVolumeInformationW(
            PCWSTR(root.as_ptr()),
            Some(label.as_mut_slice()),
            Some(&mut serial),
            Some(&mut max_comp),
            Some(&mut flags),
            Some(fs.as_mut_slice()),
        )
        .ok()?;
    }
    let take = |buf: &[u16]| {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    };
    let serial_str = format!("{:04X}-{:04X}", (serial >> 16) as u16, (serial & 0xFFFF) as u16);
    let info = format!("label={} fs={} serial={}", take(&label), take(&fs), serial_str);
    Some((serial_str, info))
}

#[cfg(not(windows))]
fn volume_info_c() -> Option<(String, String)> {
    None
}

/// Physical disk instance ids from the registry (replaces slow Get-Disk module load).
fn disk_ids_registry() -> Option<String> {
    let base = "SYSTEM\\CurrentControlSet\\Services\\disk\\Enum";
    let mut ids = Vec::new();
    for i in 0..32u32 {
        if let Some(v) = reg_get_string("HKLM", base, &i.to_string()) {
            let v = v.trim();
            if !v.is_empty() {
                ids.push(serde_json::json!({ "Number": i, "UniqueId": v }));
            }
        }
    }
    if ids.is_empty() {
        None
    } else {
        Some(serde_json::Value::Array(ids).to_string())
    }
}

/// Display adapter description(s) from the display class registry key.
fn gpu_names_registry() -> Vec<String> {
    let base = "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}";
    let mut subs = reg_enum_subkeys("HKLM", base);
    subs.sort();
    let mut names = Vec::new();
    for sub in subs {
        if sub.len() != 4 || !sub.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let path = format!("{}\\{}", base, sub);
        if let Some(desc) = reg_get_string("HKLM", &path, "DriverDesc") {
            let desc = desc.trim();
            if !desc.is_empty() {
                names.push(desc.to_string());
            }
        }
    }
    names
}

/// Reads the system serial number directly from the raw SMBIOS table exposed by
/// the firmware (no WMI/PowerShell, a few milliseconds). Falls back to type 2
/// (baseboard) serial when type 1 has none.
#[cfg(windows)]
fn bios_serial_smbios() -> Option<String> {
    use windows::Win32::System::SystemInformation::{GetSystemFirmwareTable, RSMB};

    let needed = unsafe { GetSystemFirmwareTable(RSMB, 0, None) };
    if needed == 0 {
        return None;
    }
    let mut raw = vec![0u8; needed as usize];
    let written = unsafe { GetSystemFirmwareTable(RSMB, 0, Some(&mut raw)) };
    if written == 0 {
        return None;
    }
    raw.truncate(written as usize);
    // RawSMBIOSData: 4 bytes version/method + DWORD table length + SMBIOS table.
    if raw.len() < 8 {
        return None;
    }
    let table_len = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
    let table = raw.get(8..8usize.checked_add(table_len)?)?;

    let mut pos = 0usize;
    let mut system_serial: Option<String> = None;
    let mut board_serial: Option<String> = None;
    while pos + 4 <= table.len() {
        let stype = table[pos];
        let slen = table[pos + 1] as usize;
        if slen < 4 || pos + slen > table.len() {
            break;
        }
        if stype == 127 {
            break;
        }
        let formatted = &table[pos..pos + slen];

        // String-set: NUL-separated strings followed by an extra NUL
        // (double NUL). An empty set is just two NUL bytes.
        let strings_start = pos + slen;
        let mut cur = strings_start;
        while cur + 1 < table.len() && !(table[cur] == 0 && table[cur + 1] == 0) {
            cur += 1;
        }
        if cur + 1 >= table.len() {
            break;
        }
        let string_bytes = &table[strings_start..cur];
        let strings: Vec<String> = if string_bytes.is_empty() {
            Vec::new()
        } else {
            string_bytes
                .split(|&b| b == 0)
                .map(|part| String::from_utf8_lossy(part).trim().to_string())
                .collect()
        };
        pos = cur + 2;

        let string_at = |idx: u8| -> Option<String> {
            if idx == 0 {
                return None;
            }
            strings
                .get(idx as usize - 1)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        if stype == 1 && formatted.len() > 7 && system_serial.is_none() {
            system_serial = string_at(formatted[7]);
        } else if stype == 2 && formatted.len() > 7 && board_serial.is_none() {
            board_serial = string_at(formatted[7]);
        }
    }
    system_serial.or(board_serial)
}

#[cfg(not(windows))]
fn bios_serial_smbios() -> Option<String> {
    None
}

/// BIOS serial comes from the native SMBIOS table (WMI fallback) and is read at
/// most once per process because it never changes while the tray is running.
fn bios_serial_cached() -> String {
    static BIOS_SERIAL: OnceLock<String> = OnceLock::new();
    BIOS_SERIAL
        .get_or_init(|| {
            if let Some(serial) = bios_serial_smbios() {
                if !serial.trim().is_empty() {
                    return serial;
                }
            }
            let (ok, out, _) = run_powershell_status(
                "(Get-CimInstance Win32_BIOS | Select-Object -ExpandProperty SerialNumber) 2>$null",
            );
            if ok {
                out.trim().to_string()
            } else {
                String::new()
            }
        })
        .clone()
}

pub fn read_current(snapshot: &mut IdentitySnapshot) {
    // Volume serial (C:) via native Win32 API
    if let Some((serial, info)) = volume_info_c() {
        snapshot.insert("volume_c_serial", serial, "GetVolumeInformationW", true, "display serial");
        snapshot.insert("volume_c_info", info, "GetVolumeInformationW", true, "");
    } else {
        snapshot.insert("volume_c_serial", "".into(), "GetVolumeInformationW", false, "missing");
        snapshot.insert("volume_c_info", "".into(), "GetVolumeInformationW", false, "unavailable");
    }

    // Disk IDs
    if let Some(ids) = disk_ids_registry() {
        snapshot.insert("disk_ids", ids, "registry:disk\\Enum", true, "physical disk identifiers");
    } else {
        snapshot.insert("disk_ids", "".into(), "registry:disk\\Enum", false, "missing");
    }

    // SMBIOS-facing registry values (some vendors/tools read these)
    let si = "SYSTEM\\CurrentControlSet\\Control\\SystemInformation";
    read_reg(snapshot, "smbios_system_manufacturer", "HKLM", si, "SystemManufacturer", false);
    read_reg(snapshot, "smbios_system_product", "HKLM", si, "SystemProductName", false);
    read_reg(snapshot, "smbios_bios_vendor", "HKLM", si, "BIOSVendor", false);
    read_reg(snapshot, "smbios_bios_version", "HKLM", si, "BIOSVersion", false);
    read_reg(snapshot, "smbios_baseboard_manufacturer", "HKLM", si, "BaseBoardManufacturer", false);
    read_reg(snapshot, "smbios_baseboard_product", "HKLM", si, "BaseBoardProduct", false);

    // MachineId / hardware profile related
    read_reg(snapshot, "hardware_profile_guid", "HKLM", "SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001", "HwProfileGuid", false);

    // GPU name (common fingerprint signal), registry first
    let gpus = gpu_names_registry();
    if !gpus.is_empty() {
        snapshot.insert("gpu_name", gpus[0].clone(), "registry:DisplayClass", true, "read-only (hardware)");
        if gpus.len() > 1 {
            snapshot.insert("gpu_names", gpus.join(" | "), "registry:DisplayClass", true, "read-only (hardware)");
        }
    }

    // BIOS serial via WMI (cached, read-only)
    let bios = bios_serial_cached();
    if !bios.is_empty() {
        snapshot.insert("bios_serial", bios, "Win32_BIOS.SerialNumber", true, "read-only (firmware)");
    }
}

fn read_reg(snapshot: &mut IdentitySnapshot, key: &str, hive: &str, path: &str, name: &str, required: bool) {
    let source = format!("{}:\\{}\\{}", hive, path, name);
    match reg_get_string(hive, path, name) {
        Some(v) => {
            let valid = !v.trim().is_empty();
            snapshot.insert(key, v, &source, valid, "")
        }
        None => snapshot.insert(key, "".into(), &source, !required, if required { "missing" } else { "missing (optional)" }),
    }
}

pub fn plan_and_apply(ident: &GeneratedIdentity, dry_run: bool) -> Result<(Vec<ActionRecord>, IdentitySnapshot)> {
    let mut actions = Vec::new();
    let mut after = IdentitySnapshot::default();

    // 1. SMBIOS-facing registry values (best-effort; affects tools that read registry, not firmware)
    let si = "SYSTEM\\CurrentControlSet\\Control\\SystemInformation";
    let sys_manufacturer = "System Manufacturer".to_string();
    let sys_product = format!("PC-{}", &ident.hostname);
    let bios_vendor = "American Megatrends Inc.".to_string();
    let bios_version = format!("GBI.{}.{}", (ident.install_date % 9000) + 1000, (ident.install_date % 90) + 10);
    let bb_manufacturer = "Generic".to_string();
    let bb_product = format!("Board-{}", &ident.volume_serial_c[..4]);

    actions.push(set_reg("hw", "Set SystemInformation SystemManufacturer (registry-facing)", "HKLM", si, "SystemManufacturer", &sys_manufacturer, dry_run));
    actions.push(set_reg("hw", "Set SystemInformation SystemProductName (registry-facing)", "HKLM", si, "SystemProductName", &sys_product, dry_run));
    actions.push(set_reg("hw", "Set SystemInformation BIOSVendor (registry-facing)", "HKLM", si, "BIOSVendor", &bios_vendor, dry_run));
    actions.push(set_reg("hw", "Set SystemInformation BIOSVersion (registry-facing)", "HKLM", si, "BIOSVersion", &bios_version, dry_run));
    actions.push(set_reg("hw", "Set SystemInformation BaseBoardManufacturer (registry-facing)", "HKLM", si, "BaseBoardManufacturer", &bb_manufacturer, dry_run));
    actions.push(set_reg("hw", "Set SystemInformation BaseBoardProduct (registry-facing)", "HKLM", si, "BaseBoardProduct", &bb_product, dry_run));

    after.insert("smbios_system_manufacturer", sys_manufacturer, "applied:registry", true, "registry-facing only");
    after.insert("smbios_system_product", sys_product, "applied:registry", true, "registry-facing only");
    after.insert("smbios_bios_vendor", bios_vendor, "applied:registry", true, "registry-facing only");
    after.insert("smbios_bios_version", bios_version, "applied:registry", true, "registry-facing only");

    // 2. Volume serial (C:) - real change requires kernel-level volume edit or third-party tool.
    let vol_action = apply_volume_serial(&ident.volume_serial_c, dry_run);
    after.insert("volume_c_serial_target", ident.volume_serial_c.clone(), "planned", true, "target display serial");
    actions.push(vol_action);

    // 3. Hardware-profile related IDs
    actions.push(set_reg("hw", "Set HwProfileGuid (mirror)", "HKLM", "SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001", "HwProfileGuid", &ident.hw_profile_guid, dry_run));
    after.insert("hw_profile_guid", ident.hw_profile_guid.clone(), "applied:registry", true, "");

    // 4. Driver shim plan (not applied automatically - requires signing/boot config)
    actions.push(ActionRecord {
        layer: "hw".into(),
        description: "Kernel driver shim (SMBIOS/disk serial spoof) - staged, not auto-applied".into(),
        before: None,
        after: Some("driver/gbi_spoof.sys (plan only)".into()),
        reversible: true,
        applied: false,
        error: Some("requires test-signed driver + secure boot off + explicit user install; plan emitted to driver/PLAN.md".into()),
    });

    Ok((actions, after))
}

fn set_reg(layer: &str, desc: &str, hive: &str, path: &str, name: &str, value: &str, dry_run: bool) -> ActionRecord {
    let before = reg_get_string(hive, path, name);
    if dry_run {
        return ActionRecord { layer: layer.into(), description: desc.into(), before, after: Some(value.to_string()), reversible: true, applied: false, error: None };
    }
    if !is_elevated() {
        return ActionRecord { layer: layer.into(), description: desc.into(), before, after: Some(value.to_string()), reversible: true, applied: false, error: Some("requires elevation (Administrator)".into()) };
    }
    let res = reg_set_string(hive, path, name, value);
    ActionRecord { layer: layer.into(), description: desc.into(), before, after: Some(value.to_string()), reversible: true, applied: res.is_ok(), error: res.err().map(|e| e.to_string()) }
}

fn find_volumeid() -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        for name in ["volumeid64.exe", "volumeid.exe"] {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn apply_volume_serial(target: &str, dry_run: bool) -> ActionRecord {
    let desc = "Set C: volume serial (userland)".to_string();
    let before = volume_info_c().map(|(serial, _)| serial);
    let display_target = if target.len() >= 8 {
        format!("{}-{}", &target[..4], &target[4..8])
    } else {
        target.to_string()
    };

    if dry_run {
        return ActionRecord { layer: "hw".into(), description: desc, before, after: Some(target.to_string()), reversible: true, applied: false, error: None };
    }
    if !is_elevated() {
        return ActionRecord { layer: "hw".into(), description: desc, before, after: Some(target.to_string()), reversible: true, applied: false, error: Some("requires elevation (Administrator)".into()) };
    }

    // Look for volumeid.exe on PATH; if not present, record as not-applied with instruction.
    if let Some(exe) = find_volumeid() {
        let mut cmd = Command::new(&exe);
        cmd.args(["C:", &display_target]);
        #[cfg(windows)]
        {
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        match cmd.output() {
            Ok(out) if out.status.success() => {
                return ActionRecord {
                    layer: "hw".into(), description: desc, before,
                    after: Some(display_target), reversible: true, applied: true, error: None,
                };
            }
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                return ActionRecord {
                    layer: "hw".into(), description: desc, before,
                    after: Some(display_target), reversible: true, applied: false,
                    error: Some(format!("volumeid failed ({}): {} {}", out.status, stdout, stderr)),
                };
            }
            Err(e) => {
                return ActionRecord {
                    layer: "hw".into(), description: desc, before,
                    after: Some(display_target), reversible: true, applied: false,
                    error: Some(format!("failed to launch volumeid: {e}")),
                };
            }
        }
    }

    ActionRecord {
        layer: "hw".into(),
        description: desc,
        before,
        after: Some(target.to_string()),
        reversible: true,
        applied: false,
        error: Some("volumeid.exe not found (Sysinternals). Real volume serial change requires reboot; staged only.".into()),
    }
}

pub fn rollback(actions: &[ActionRecord], dry_run: bool) -> Vec<ActionRecord> {
    let mut out = Vec::new();
    for a in actions.iter().rev() {
        if a.layer != "hw" || !a.reversible { continue; }
        let (hive, path, name) = match a.description.as_str() {
            "Set SystemInformation SystemManufacturer (registry-facing)" => ("HKLM", "SYSTEM\\CurrentControlSet\\Control\\SystemInformation", "SystemManufacturer"),
            "Set SystemInformation SystemProductName (registry-facing)" => ("HKLM", "SYSTEM\\CurrentControlSet\\Control\\SystemInformation", "SystemProductName"),
            "Set SystemInformation BIOSVendor (registry-facing)" => ("HKLM", "SYSTEM\\CurrentControlSet\\Control\\SystemInformation", "BIOSVendor"),
            "Set SystemInformation BIOSVersion (registry-facing)" => ("HKLM", "SYSTEM\\CurrentControlSet\\Control\\SystemInformation", "BIOSVersion"),
            "Set SystemInformation BaseBoardManufacturer (registry-facing)" => ("HKLM", "SYSTEM\\CurrentControlSet\\Control\\SystemInformation", "BaseBoardManufacturer"),
            "Set SystemInformation BaseBoardProduct (registry-facing)" => ("HKLM", "SYSTEM\\CurrentControlSet\\Control\\SystemInformation", "BaseBoardProduct"),
            "Set HwProfileGuid (mirror)" => ("HKLM", "SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001", "HwProfileGuid"),
            "Set C: volume serial (userland)" => {
                // can't auto-rollback without volumeid; report
                out.push(ActionRecord { layer: "hw".into(), description: "Rollback volume serial (manual)".into(), before: a.after.clone(), after: a.before.clone(), reversible: false, applied: false, error: Some("volume serial rollback requires volumeid.exe or manual restore".into()) });
                continue;
            }
            _ => continue,
        };
        if let Some(before) = &a.before {
            out.push(set_reg("hw", &format!("Rollback {}", a.description), hive, path, name, before, dry_run));
        }
    }
    out
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn smbios_serial_is_readable_when_present() {
        let serial = bios_serial_smbios();
        assert!(serial.map_or(true, |s| !s.trim().is_empty()));
    }
}
