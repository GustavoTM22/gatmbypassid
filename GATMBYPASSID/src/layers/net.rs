use std::sync::OnceLock;

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};

use crate::core::identity::GeneratedIdentity;
use crate::core::rng::SeededRng;
use crate::core::types::{ActionRecord, IdentitySnapshot};
use crate::core::util::{
    is_elevated, reg_delete_value, reg_enum_subkeys, reg_get_string, reg_get_value_display,
    reg_set_string, run_powershell_status, set_computer_name,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetAdapterInfo {
    #[serde(rename = "Name", alias = "name", default, deserialize_with = "de_nullable_string")]
    pub name: String,
    #[serde(rename = "Description", alias = "description", default, deserialize_with = "de_nullable_string")]
    pub description: String,
    #[serde(rename = "Mac", alias = "mac", alias = "MacAddress", default, deserialize_with = "de_nullable_string")]
    pub mac: String,
    #[serde(rename = "InterfaceGuid", alias = "interface_guid", default, deserialize_with = "de_nullable_string")]
    pub interface_guid: String,
    #[serde(rename = "Status", alias = "status", default, deserialize_with = "de_nullable_string")]
    pub status: String,
}

fn de_nullable_string<'de, D>(deserializer: D) -> std::result::Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_default())
}

/// Adapter enumeration loads the NetAdapter PowerShell module (slow), and the
/// adapter list/GUIDs stay stable for the lifetime of the process. Cache it so
/// repeated apply/status/menu operations in the tray are fast.
static ADAPTERS: OnceLock<Vec<NetAdapterInfo>> = OnceLock::new();

pub fn list_adapters() -> Result<Vec<NetAdapterInfo>> {
    if let Some(cached) = ADAPTERS.get() {
        return Ok(cached.clone());
    }
    let adapters = list_adapters_uncached()?;
    let _ = ADAPTERS.set(adapters.clone());
    Ok(adapters)
}

#[cfg(windows)]
unsafe fn pwstr_to_string(p: windows::core::PWSTR) -> String {
    let raw = p.0;
    if raw.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < 32_768 && *raw.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(raw, len))
}

fn mac_bytes_to_string(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join("-")
}

/// Physical NICs sit on a hardware bus; software/virtual adapters (WAN
/// miniports, Wi-Fi Direct, kernel debug, tunnels, Bluetooth PAN) do not.
fn is_physical_adapter(pnp_instance_id: &str, description: &str) -> bool {
    let pnp = pnp_instance_id.trim();
    if !pnp.is_empty() {
        let up = pnp.to_ascii_uppercase();
        return up.starts_with("PCI\\")
            || up.starts_with("USB\\")
            || up.starts_with("SD\\")
            || up.starts_with("ACPI\\");
    }
    let d = description.to_ascii_lowercase();
    ![
        "virtual",
        "wan miniport",
        "kernel debug",
        "ras async",
        "loopback",
        "teredo",
        "6to4",
        "ip-https",
        "pseudo",
        "bluetooth",
        "wi-fi direct",
    ]
    .iter()
    .any(|needle| d.contains(needle))
}

struct RegAdapterCandidate {
    interface_guid: String,
    description: String,
    name: String,
    pnp: String,
}

/// Reads the real interface GUIDs (NetCfgInstanceId) and friendly/PNP data for
/// each network class device. `IP_ADAPTER_ADDRESSES.NetworkGuid` is the network
/// profile GUID and must not be used for driver registry writes.
fn registry_adapter_candidates() -> Vec<RegAdapterCandidate> {
    let cls_base =
        "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";
    let net_base =
        "SYSTEM\\CurrentControlSet\\Control\\Network\\{4d36e972-e325-11ce-bfc1-08002be10318}";
    let mut out = Vec::new();
    let mut subs = reg_enum_subkeys("HKLM", cls_base);
    subs.sort();
    for sub in subs {
        if sub.len() != 4 || !sub.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let cls_path = format!("{}\\{}", cls_base, sub);
        let Some(guid) = reg_get_string("HKLM", &cls_path, "NetCfgInstanceId") else {
            continue;
        };
        let guid = guid.trim().to_string();
        if guid.is_empty() {
            continue;
        }
        let description = reg_get_string("HKLM", &cls_path, "DriverDesc").unwrap_or_default();
        let conn_path = format!("{}\\{}\\Connection", net_base, guid);
        let name = reg_get_string("HKLM", &conn_path, "Name").unwrap_or_default();
        let pnp = reg_get_string("HKLM", &conn_path, "PnpInstanceID").unwrap_or_default();
        out.push(RegAdapterCandidate {
            interface_guid: guid,
            description,
            name,
            pnp,
        });
    }
    out
}

/// Enumerates network adapters through the native IP Helper API (no
/// PowerShell). Keeps only physical hardware NICs and maps them to the same
/// adapter class registry keys used for MAC changes.
#[cfg(windows)]
fn list_adapters_native() -> Option<Vec<NetAdapterInfo>> {
    use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, ERROR_SUCCESS};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::AF_UNSPEC;

    let candidates = registry_adapter_candidates();
    if candidates.is_empty() {
        return None;
    }

    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let family = AF_UNSPEC.0 as u32;

    let mut size: u32 = 0;
    let rc = unsafe { GetAdaptersAddresses(family, flags, None, None, &mut size) };
    if rc == ERROR_NO_DATA.0 {
        return Some(Vec::new());
    }
    if rc != ERROR_BUFFER_OVERFLOW.0 || size == 0 {
        return None;
    }

    // u64 storage guarantees the 8-byte alignment required by the C struct.
    let mut buf: Vec<u64> = vec![0u64; (size as usize + 7) / 8];
    let mut success = false;
    for _ in 0..3 {
        let mut needed = (buf.len() * 8) as u32;
        let rc = unsafe {
            GetAdaptersAddresses(
                family,
                flags,
                None,
                Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut needed,
            )
        };
        if rc == ERROR_SUCCESS.0 {
            success = true;
            break;
        }
        if rc != ERROR_BUFFER_OVERFLOW.0 {
            return None;
        }
        buf = vec![0u64; (needed as usize + 7) / 8];
    }
    if !success {
        return None;
    }

    let mut out = Vec::new();
    let mut cursor = buf.as_mut_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !cursor.is_null() {
        let adapter = unsafe { &*cursor };
        cursor = adapter.Next;

        let mac_len = (adapter.PhysicalAddressLength as usize)
            .min(adapter.PhysicalAddress.len());
        if mac_len < 6 {
            continue;
        }
        let mac = mac_bytes_to_string(&adapter.PhysicalAddress[..mac_len]);
        let description = unsafe { pwstr_to_string(adapter.Description) }
            .trim()
            .to_string();
        let friendly = unsafe { pwstr_to_string(adapter.FriendlyName) }
            .trim()
            .to_string();

        let matched = candidates
            .iter()
            .find(|c| {
                c.description.eq_ignore_ascii_case(&description)
                    && (friendly.is_empty() || c.name.eq_ignore_ascii_case(&friendly))
            })
            .or_else(|| {
                candidates
                    .iter()
                    .find(|c| c.description.eq_ignore_ascii_case(&description))
            });
        let Some(candidate) = matched else {
            continue;
        };
        if !is_physical_adapter(&candidate.pnp, &description) {
            continue;
        }
        let name = if friendly.is_empty() {
            candidate.name.clone()
        } else {
            friendly
        };
        let guid = candidate.interface_guid.clone();
        let status = if adapter.OperStatus == IfOperStatusUp {
            "Up"
        } else {
            "Disconnected"
        };
        out.push(NetAdapterInfo {
            name,
            description,
            mac,
            interface_guid: guid,
            status: status.to_string(),
        });
    }
    Some(out)
}

#[cfg(not(windows))]
fn list_adapters_native() -> Option<Vec<NetAdapterInfo>> {
    None
}

fn list_adapters_uncached() -> Result<Vec<NetAdapterInfo>> {
    // Fast path: native IP Helper enumeration (~1 ms, no subprocess).
    if let Some(native) = list_adapters_native() {
        if !native.is_empty() {
            return Ok(native);
        }
    }

    // Fallback for unusual systems: PowerShell NetAdapter module.
    let ps = r#"
$ErrorActionPreference='Stop';
Get-NetAdapter | Where-Object { $_.HardwareInterface -eq $true -or $_.Virtual -eq $false } | ForEach-Object {
    $guid = '';
    try { $guid = $_.InterfaceGuid } catch { $guid = '' }
    [PSCustomObject]@{
        Name=$_.Name;
        Description=$_.InterfaceDescription;
        Mac=$_.MacAddress;
        InterfaceGuid=$guid;
        Status=$_.Status
    }
} | ConvertTo-Json -Compress
"#;
    let (ok, out, _err) = run_powershell_status(ps);
    if !ok {
        // fallback to wmic-style
        return Ok(Vec::new());
    }
    let trimmed = out.trim();
    if trimmed.is_empty() || trimmed == "null" { return Ok(Vec::new()); }
    // handle single object vs array
    let adapters: Vec<NetAdapterInfo> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).context("parse adapter list")?
    } else {
        let one: NetAdapterInfo = serde_json::from_str(trimmed).context("parse adapter")?;
        vec![one]
    };
    Ok(adapters)
}

/// DHCP client identifiers read directly from the registry (native, no PowerShell).
/// Format: "<interface-guid>=<value>".
pub fn dhcp_client_ids() -> Vec<String> {
    let base = "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces";
    let mut out = Vec::new();
    let mut subs = reg_enum_subkeys("HKLM", base);
    subs.sort();
    for sub in subs {
        let path = format!("{}\\{}", base, sub);
        let value = reg_get_value_display("HKLM", &path, "DhcpClientIdentifier")
            .or_else(|| reg_get_value_display("HKLM", &path, "DhcpClientId"));
        if let Some(v) = value {
            let v = v.trim();
            if !v.is_empty() {
                out.push(format!("{}={}", sub, v));
            }
        }
    }
    out
}

pub fn read_current(snapshot: &mut IdentitySnapshot) {
    // Hostname
    let hostname = crate::core::util::hostname();
    snapshot.insert("hostname", hostname.clone(), "env:COMPUTERNAME", true, "");

    // Active computer name from registry
    if let Some(v) = reg_get_string("HKLM", "SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName", "ComputerName") {
        snapshot.insert("active_computer_name", v, "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName\\ComputerName", true, "");
    } else {
        snapshot.insert("active_computer_name", "".into(), "registry", false, "missing");
    }
    if let Some(v) = reg_get_string("HKLM", "SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName", "ComputerName") {
        snapshot.insert("computer_name", v, "HKLM:\\...\\ComputerName\\ComputerName", true, "");
    }
    if let Some(v) = reg_get_string("HKLM", "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", "Hostname") {
        snapshot.insert("tcpip_hostname", v, "HKLM:\\...\\Tcpip\\Parameters\\Hostname", true, "");
    }
    if let Some(v) = reg_get_string("HKLM", "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", "NV Hostname") {
        snapshot.insert("tcpip_nv_hostname", v, "HKLM:\\...\\Tcpip\\Parameters\\NV Hostname", true, "");
    }
    // NetBIOS / computer description
    if let Some(v) = reg_get_string("HKLM", "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", "NV Hostname") {
        snapshot.insert("netbios", v.chars().take(15).collect(), "derived:NV Hostname", true, "truncated to 15");
    }
    if let Some(v) = reg_get_string("HKLM", "SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "srvcomment") {
        snapshot.insert("computer_description", v, "HKLM:\\...\\LanmanServer\\Parameters\\srvcomment", true, "");
    }

    // MACs
    match list_adapters() {
        Ok(adapters) => {
            for (i, a) in adapters.iter().enumerate() {
                let key = format!("mac_adapter_{}", i);
                let valid = crate::core::identity::validate_mac(&a.mac);
                snapshot.insert(&key, a.mac.clone(), &format!("Get-NetAdapter:{}", a.name), valid, format!("desc={} status={}", a.description, a.status));
                let key2 = format!("adapter_name_{}", i);
                snapshot.insert(&key2, a.name.clone(), "Get-NetAdapter", true, a.interface_guid.clone());
            }
            if adapters.is_empty() {
                snapshot.insert("mac_adapter_0", "".into(), "Get-NetAdapter", false, "no adapters found");
            }
        }
        Err(e) => {
            snapshot.insert("mac_adapter_0", "".into(), "Get-NetAdapter", false, format!("error: {}", e));
        }
    }

    // DHCP client ID per interface (native registry read, best effort)
    for (i, line) in dhcp_client_ids().into_iter().take(4).enumerate() {
        snapshot.insert(&format!("dhcp_client_id_{}", i), line, "HKLM Tcpip Interfaces", true, "");
    }

    // Watchdog value (records the applied identity seed for persistence/watchdog purposes)
    if let Some(v) = reg_get_string("HKLM", "SOFTWARE\\GBI-Engine", "Watchdog") {
        snapshot.insert("watchdog", v, "registry:SOFTWARE\\GBI-Engine\\Watchdog", true, "");
    }
}

pub fn plan_and_apply(
    ident: &GeneratedIdentity,
    dry_run: bool,
    rng: &mut SeededRng,
) -> Result<(Vec<ActionRecord>, IdentitySnapshot)> {
    let mut actions: Vec<ActionRecord> = Vec::new();
    let mut after = IdentitySnapshot::default();

    // 1. Hostname / ComputerName
    let old_hostname = crate::core::util::hostname();
    actions.push(apply_hostname(ident, &old_hostname, dry_run));

    // 2. MAC rotation per physical adapter
    match list_adapters() {
        Ok(adapters) => {
            let physical: Vec<NetAdapterInfo> = adapters
                .into_iter()
                .filter(|a| !a.interface_guid.is_empty() && !a.name.to_lowercase().contains("loopback"))
                .collect();
            if physical.is_empty() {
                actions.push(ActionRecord {
                    layer: "net".into(),
                    description: "MAC rotation: no physical adapters found".into(),
                    before: None,
                    after: None,
                    reversible: true,
                    applied: false,
                    error: Some("no adapters enumerated".into()),
                });
            } else {
                for (idx, adapter) in physical.iter().enumerate() {
                    // derive per-adapter MAC deterministically
                    let mut sub = rng.fork(&format!("mac-{}-{}", idx, adapter.interface_guid));
                    let new_mac = crate::core::identity::random_mac(&mut sub);
                    actions.push(apply_mac(adapter, &new_mac, dry_run));
                    // DHCP client id
                    actions.push(apply_dhcp_client_id(&adapter.interface_guid, &new_mac, dry_run));
                    after.insert(&format!("mac_adapter_{}", idx), new_mac, "applied:Set-NetAdapter", true, format!("adapter={}", adapter.name));
                }
            }
        }
        Err(e) => {
            actions.push(ActionRecord {
                layer: "net".into(),
                description: "Enumerate adapters".into(),
                before: None, after: None, reversible: true, applied: false,
                error: Some(e.to_string()),
            });
        }
    }

    // 3. Computer description
    actions.push(apply_reg_string(
        "net",
        "Set computer description",
        "HKLM", "SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "srvcomment",
        &ident.computer_description, dry_run
    ));

    // 4. Watchdog: record the applied identity seed (persistence/watchdog purposes)
    actions.push(apply_reg_string(
        "net",
        "Set watchdog (identity seed)",
        "HKLM", "SOFTWARE\\GBI-Engine", "Watchdog",
        &ident.seed_hex, dry_run
    ));

    after.insert("hostname", ident.hostname.clone(), "applied:Rename-Computer+registry", true, "effective after reboot");
    after.insert("netbios", ident.netbios.clone(), "applied:registry", true, "");
    after.insert("computer_description", ident.computer_description.clone(), "applied:registry", true, "");
    after.insert("watchdog", ident.seed_hex.clone(), "applied:registry", true, "seed recorded for watchdog");

    Ok((actions, after))
}

fn apply_hostname(ident: &GeneratedIdentity, old: &str, dry_run: bool) -> ActionRecord {
    let desc = format!("Rename computer / hostname to '{}'", ident.hostname);
    if dry_run {
        return ActionRecord {
            layer: "net".into(), description: desc,
            before: Some(old.to_string()), after: Some(ident.hostname.clone()),
            reversible: true, applied: false, error: None,
        };
    }
    if !is_elevated() {
        return ActionRecord {
            layer: "net".into(), description: desc,
            before: Some(old.to_string()), after: Some(ident.hostname.clone()),
            reversible: true, applied: false,
            error: Some("requires elevation (Administrator)".into()),
        };
    }

    // Apply via multiple paths for completeness
    let mut errors: Vec<String> = Vec::new();

    // Registry paths (take effect on reboot)
    let reg_pairs = vec![
        ("SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName", "ComputerName"),
        ("SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName", "ComputerName"),
        ("SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", "Hostname"),
        ("SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", "NV Hostname"),
    ];
    for (path, name) in reg_pairs {
        if let Err(e) = reg_set_string("HKLM", path, name, &ident.hostname) {
            errors.push(format!("{}\\{}: {}", path, name, e));
        }
    }

    // Native Win32 rename (no PowerShell); the registry mirrors above are kept
    // as well so tools that read them directly see the new name before reboot.
    if let Err(e) = set_computer_name(&ident.hostname) {
        errors.push(format!("SetComputerNameExW: {e}"));
    }

    // NetBIOS name follows the hostname (<=15 chars enforced by the generator).
    ActionRecord {
        layer: "net".into(),
        description: desc,
        before: Some(old.to_string()),
        after: Some(ident.hostname.clone()),
        reversible: true,
        applied: errors.is_empty(),
        error: if errors.is_empty() { None } else { Some(errors.join(" | ")) },
    }
}

fn clean_mac(mac: &str) -> String {
    mac.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_uppercase()
}

fn adapter_class_base() -> &'static str {
    "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}"
}

/// Finds the driver class registry key ({4d36e972-...}\NNNN) for an interface GUID.
fn find_adapter_class_key(interface_guid: &str) -> Option<String> {
    let base = adapter_class_base();
    for sub in reg_enum_subkeys("HKLM", base) {
        if !sub.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let path = format!("{}\\{}", base, sub);
        if let Some(guid) = reg_get_string("HKLM", &path, "NetCfgInstanceId") {
            if guid.trim().eq_ignore_ascii_case(interface_guid.trim()) {
                return Some(path);
            }
        }
    }
    None
}

fn apply_mac(adapter: &NetAdapterInfo, new_mac: &str, dry_run: bool) -> ActionRecord {
    let desc = format!("Set MAC on adapter '{}' ({})", adapter.name, adapter.description);
    let clean = clean_mac(new_mac);
    if dry_run {
        return ActionRecord {
            layer: "net".into(), description: desc,
            before: Some(adapter.mac.clone()), after: Some(new_mac.to_string()),
            reversible: true, applied: false, error: None,
        };
    }
    if !is_elevated() {
        return ActionRecord {
            layer: "net".into(), description: desc,
            before: Some(adapter.mac.clone()), after: Some(new_mac.to_string()),
            reversible: true, applied: false,
            error: Some("requires elevation (Administrator)".into()),
        };
    }

    // The PowerShell NetAdapter cmdlet ultimately writes the same `NetworkAddress`
    // REG_SZ value in the driver class key, but loading that module and toggling the
    // adapter down/up is slow. Write the value directly via the native registry API;
    // it is picked up by the miniport on the next reboot (as documented in LIMITES).
    match set_mac_via_registry(&adapter.interface_guid, &clean) {
        Ok(()) => ActionRecord {
            layer: "net".into(), description: desc,
            before: Some(adapter.mac.clone()), after: Some(new_mac.to_string()),
            reversible: true, applied: true, error: None,
        },
        Err(e) => ActionRecord {
            layer: "net".into(), description: desc,
            before: Some(adapter.mac.clone()), after: Some(new_mac.to_string()),
            reversible: true, applied: false,
            error: Some(format!("registry NetworkAddress failed: {e}")),
        },
    }
}

fn set_mac_via_registry(interface_guid: &str, clean_mac: &str) -> Result<()> {
    let key_path = find_adapter_class_key(interface_guid)
        .ok_or_else(|| anyhow!("adapter class key not found for guid {interface_guid}"))?;
    reg_set_string("HKLM", &key_path, "NetworkAddress", clean_mac)
}

fn apply_dhcp_client_id(interface_guid: &str, mac: &str, dry_run: bool) -> ActionRecord {
    let clean = clean_mac(mac);
    let path = format!("SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\{}", interface_guid);
    let desc = format!("Set DHCP Client ID for interface {}", interface_guid);
    let before = reg_get_value_display("HKLM", &path, "DhcpClientId")
        .or_else(|| reg_get_value_display("HKLM", &path, "DhcpClientIdentifier"));
    if dry_run {
        return ActionRecord {
            layer: "net".into(), description: desc,
            before, after: Some(clean.clone()), reversible: true, applied: false, error: None,
        };
    }
    if !is_elevated() {
        return ActionRecord {
            layer: "net".into(), description: desc,
            before, after: Some(clean.clone()), reversible: true, applied: false,
            error: Some("requires elevation (Administrator)".into()),
        };
    }
    // DhcpClientId is REG_BINARY in some cases but REG_SZ also accepted by stack in practice;
    // we set as string for portability and record.
    let res = reg_set_string("HKLM", &path, "DhcpClientId", &clean);
    ActionRecord {
        layer: "net".into(), description: desc,
        before, after: Some(clean), reversible: true,
        applied: res.is_ok(),
        error: res.err().map(|e| e.to_string()),
    }
}

fn apply_reg_string(layer: &str, desc: &str, hive: &str, path: &str, name: &str, value: &str, dry_run: bool) -> ActionRecord {
    let before = reg_get_string(hive, path, name);
    if dry_run {
        return ActionRecord {
            layer: layer.into(), description: desc.into(),
            before, after: Some(value.to_string()), reversible: true, applied: false, error: None,
        };
    }
    if !is_elevated() {
        return ActionRecord {
            layer: layer.into(), description: desc.into(),
            before, after: Some(value.to_string()), reversible: true, applied: false,
            error: Some("requires elevation (Administrator)".into()),
        };
    }
    let res = reg_set_string(hive, path, name, value);
    ActionRecord {
        layer: layer.into(), description: desc.into(),
        before, after: Some(value.to_string()), reversible: true,
        applied: res.is_ok(),
        error: res.err().map(|e| e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::NetAdapterInfo;

    #[test]
    fn parses_powershell_get_netadapter_json() {
        let single = r#"{"Name":"Wi-Fi","Description":"Qualcomm Atheros QCA9377","Mac":"3C-95-09-F1-F4-67","InterfaceGuid":"{352CDC78-A656-414B-A75A-0760241DC53E}","Status":"Up"}"#;
        let one: NetAdapterInfo = serde_json::from_str(single).expect("parse single adapter");
        assert_eq!(one.name, "Wi-Fi");
        assert_eq!(one.mac, "3C-95-09-F1-F4-67");
        assert!(one.interface_guid.contains("352CDC78"));

        let array = r#"[{"Name":"Ethernet","Description":"Realtek","Mac":"A8-1E-84-DC-67-BC","InterfaceGuid":"{5FF6A4D7-5940-4CF8-8930-8E68DD2393C9}","Status":"Disconnected"},{"Name":"Wi-Fi","Description":"Qualcomm","Mac":null,"InterfaceGuid":null,"Status":"Disabled"}]"#;
        let many: Vec<NetAdapterInfo> = serde_json::from_str(array).expect("parse adapter list");
        assert_eq!(many.len(), 2);
        assert_eq!(many[0].description, "Realtek");
        assert_eq!(many[1].name, "Wi-Fi");
        assert_eq!(many[1].mac, "");
        assert_eq!(many[1].interface_guid, "");
    }

    #[cfg(windows)]
    #[test]
    fn native_adapters_have_hardware_guids() {
        let adapters = super::list_adapters_native().expect("native enumeration");
        let unique: std::collections::HashSet<&str> =
            adapters.iter().map(|a| a.interface_guid.as_str()).collect();
        assert_eq!(unique.len(), adapters.len(), "interface GUIDs must be unique");
        for a in &adapters {
            assert_eq!(a.interface_guid.len(), 38, "guid format: {}", a.interface_guid);
            assert_eq!(a.mac.len(), 17, "mac format: {}", a.mac);
            assert!(a.interface_guid.starts_with('{') && a.interface_guid.ends_with('}'));
            assert!(!a.name.is_empty(), "friendly name should be filled");
            assert!(!a.description.is_empty(), "description should be filled");
        }
    }
}

pub fn rollback(actions: &[ActionRecord], dry_run: bool) -> Vec<ActionRecord> {
    let mut out = Vec::new();
    for a in actions.iter().rev() {
        if a.layer != "net" || !a.reversible { continue; }
        if a.description.starts_with("Set MAC on adapter") {
            let Some(before) = &a.before else { continue };
            // Adapter name is embedded in the action description.
            let name = a.description
                .trim_start_matches("Set MAC on adapter '")
                .split('\'').next().unwrap_or("").to_string();
            if name.is_empty() { continue; }
            let rec_desc = format!("Rollback MAC on '{}'", name);
            let rec = if dry_run {
                ActionRecord { layer: "net".into(), description: rec_desc, before: a.after.clone(), after: a.before.clone(), reversible: true, applied: false, error: None }
            } else if !is_elevated() {
                ActionRecord { layer: "net".into(), description: rec_desc, before: a.after.clone(), after: a.before.clone(), reversible: true, applied: false, error: Some("requires elevation".into()) }
            } else {
                let adapter = list_adapters().ok().and_then(|v| {
                    v.into_iter().find(|x| x.name.eq_ignore_ascii_case(&name))
                });
                match adapter {
                    Some(adapter) => {
                        let clean = clean_mac(before);
                        let res = if clean.is_empty() {
                            find_adapter_class_key(&adapter.interface_guid)
                                .ok_or_else(|| anyhow!("adapter class key not found for '{}'", name))
                                .and_then(|p| reg_delete_value("HKLM", &p, "NetworkAddress"))
                        } else {
                            set_mac_via_registry(&adapter.interface_guid, &clean)
                        };
                        ActionRecord {
                            layer: "net".into(), description: rec_desc,
                            before: a.after.clone(), after: a.before.clone(), reversible: true,
                            applied: res.is_ok(),
                            error: res.err().map(|e| e.to_string()),
                        }
                    }
                    None => ActionRecord {
                        layer: "net".into(), description: rec_desc,
                        before: a.after.clone(), after: a.before.clone(), reversible: true,
                        applied: false, error: Some(format!("adapter '{}' not found", name)),
                    },
                }
            };
            out.push(rec);
        } else if a.description.starts_with("Rename computer / hostname") {
            if let Some(before) = &a.before {
                let rec = if dry_run {
                    ActionRecord { layer: "net".into(), description: "Rollback hostname".into(), before: a.after.clone(), after: Some(before.clone()), reversible: true, applied: false, error: None }
                } else if !is_elevated() {
                    ActionRecord { layer: "net".into(), description: "Rollback hostname".into(), before: a.after.clone(), after: Some(before.clone()), reversible: true, applied: false, error: Some("requires elevation".into()) }
                } else {
                    let mut errs = Vec::new();
                    for (path, name) in [
                        ("SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName", "ComputerName"),
                        ("SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName", "ComputerName"),
                        ("SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", "Hostname"),
                        ("SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", "NV Hostname"),
                    ] {
                        if let Err(e) = reg_set_string("HKLM", path, name, before) { errs.push(e.to_string()); }
                    }
                    if let Err(e) = set_computer_name(before) {
                        errs.push(format!("SetComputerNameExW: {e}"));
                    }
                    ActionRecord {
                        layer: "net".into(), description: "Rollback hostname".into(),
                        before: a.after.clone(), after: Some(before.clone()), reversible: true,
                        applied: errs.is_empty(),
                        error: if errs.is_empty() { None } else { Some(errs.join(" | ")) },
                    }
                };
                out.push(rec);
            }
        } else if a.description.starts_with("Set computer description") {
            if let Some(before) = &a.before {
                let rec = apply_reg_string("net", "Rollback computer description", "HKLM", "SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "srvcomment", before, dry_run);
                out.push(rec);
            }
        } else if a.description.starts_with("Set DHCP Client ID") {
            let desc = "Rollback DHCP Client ID".to_string();
            let guid = a.description.split("for interface ").nth(1).map(|s| s.trim().to_string());
            let Some(guid) = guid else {
                out.push(ActionRecord { layer: "net".into(), description: desc, before: a.after.clone(), after: a.before.clone(), reversible: false, applied: false, error: Some("interface GUID missing from action description".into()) });
                continue;
            };
            let rec = if dry_run {
                ActionRecord { layer: "net".into(), description: desc, before: a.after.clone(), after: a.before.clone(), reversible: true, applied: false, error: None }
            } else if !is_elevated() {
                ActionRecord { layer: "net".into(), description: desc, before: a.after.clone(), after: a.before.clone(), reversible: true, applied: false, error: Some("requires elevation".into()) }
            } else {
                let path = format!("SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\{}", guid);
                let res = match &a.before {
                    Some(v) if !v.trim().is_empty() => reg_set_string("HKLM", &path, "DhcpClientId", v.trim()),
                    _ => reg_delete_value("HKLM", &path, "DhcpClientId"),
                };
                ActionRecord {
                    layer: "net".into(), description: desc,
                    before: a.after.clone(), after: a.before.clone(), reversible: true,
                    applied: res.is_ok(), error: res.err().map(|e| e.to_string()),
                }
            };
            out.push(rec);
        } else if a.description.starts_with("Set watchdog") {
            if let Some(before) = &a.before {
                out.push(apply_reg_string("net", "Rollback watchdog", "HKLM", "SOFTWARE\\GBI-Engine", "Watchdog", before, dry_run));
            }
        }
    }
    out
}
