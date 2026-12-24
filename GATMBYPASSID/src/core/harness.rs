use crate::core::identity::GeneratedIdentity;
use crate::core::rng::SeededRng;
use crate::core::types::{HarnessCheck, HarnessReport, HarnessSummary, IdentitySnapshot};
use crate::core::util;
use crate::layers::{net, sys, hw, capsule};

const KEYS: &[&str] = &[
    "hostname",
    "netbios",
    "computer_name",
    "active_computer_name",
    "mac_address",
    "machine_guid",
    "product_id",
    "install_date",
    "registered_owner",
    "registered_org",
    "volume_serial_c",
    "hw_profile_guid",
    "user_agent",
    "locale",
    "timezone",
    "screen",
    "platform_ch",
    "computer_description",
    "dhcp_client_id_0",
    "mac_adapter_0",
];

pub fn collect() -> HarnessReport {
    // Path 1: current system state (layers read_current)
    let mut current = IdentitySnapshot::default();
    net::read_current(&mut current);
    sys::read_current(&mut current);
    hw::read_current(&mut current);
    capsule::read_current(&mut current);

    // Path 2: registry / PowerShell reads
    let reg = registry_snapshot();

    // Path 3: generated identity (seeded generation)
    let master = SeededRng::from_optional(Some("GBI-Harness"));
    let ident = GeneratedIdentity::generate(&master);
    let mut gen = ident.to_snapshot();
    gen.insert("platform_ch", ident.platform_ch.clone(), "generated", true, "");

    let mut checks: Vec<HarnessCheck> = Vec::new();
    let mut identifiers = IdentitySnapshot::default();

    for key in KEYS {
        let (value, source) = lookup(&current, &reg, &gen, key);
        let (valid, reason) = validate_key(key, &value);
        checks.push(HarnessCheck {
            key: key.to_string(),
            value: value.clone(),
            source: source.clone(),
            valid,
            reason: reason.to_string(),
        });
        if !value.trim().is_empty() {
            identifiers.insert(key, value.clone(), &source, valid, reason.to_string());
        }
    }

    let total = checks.len();
    let valid = checks.iter().filter(|c| c.valid).count();
    let invalid = total - valid;
    let missing = checks.iter().filter(|c| c.value.trim().is_empty()).count();
    let summary = HarnessSummary { total, valid, invalid, missing };

    HarnessReport {
        generated_at: util::now_iso(),
        hostname: util::hostname(),
        is_admin: util::is_elevated(),
        identifiers,
        summary,
        checks,
    }
}

fn lookup(
    current: &IdentitySnapshot,
    reg: &IdentitySnapshot,
    gen: &IdentitySnapshot,
    key: &str,
) -> (String, String) {
    if let Some(v) = current.ids.get(key) {
        if !v.value.trim().is_empty() {
            return (v.value.clone(), "current".to_string());
        }
    }
    if let Some(v) = reg.ids.get(key) {
        if !v.value.trim().is_empty() {
            return (v.value.clone(), "registry".to_string());
        }
    }
    if let Some(v) = gen.ids.get(key) {
        if !v.value.trim().is_empty() {
            return (v.value.clone(), "generated".to_string());
        }
    }
    (String::new(), "unavailable".to_string())
}

fn validate_key(key: &str, v: &str) -> (bool, String) {
    if v.trim().is_empty() {
        return (false, "missing value".to_string());
    }
    match key {
        "hostname" => {
            if crate::core::identity::validate_hostname(v) {
                (true, format!("hostname ok ({v})"))
            } else {
                (false, format!("hostname invalid: {v}"))
            }
        }
        "netbios" => {
            if v.len() <= 15 {
                (true, format!("netbios length ok ({})", v.len()))
            } else {
                (false, "netbios longer than 15 chars".to_string())
            }
        }
        "mac_address" | "mac_adapter_0" => {
            if crate::core::identity::validate_mac(v) {
                let hex: String = v.chars().filter(|c| c.is_ascii_hexdigit()).collect();
                if hex.len() >= 6 {
                    (true, "mac format ok (OUI present)".to_string())
                } else {
                    (false, "mac too short".to_string())
                }
            } else {
                (false, "mac invalid (not locally administered unicast)".to_string())
            }
        }
        "machine_guid" | "hw_profile_guid" => {
            if crate::core::identity::validate_guid(v) {
                (true, "guid valid".to_string())
            } else {
                (false, "guid invalid".to_string())
            }
        }
        "product_id" => {
            if crate::core::identity::validate_product_id(v) {
                (true, "product id format ok".to_string())
            } else {
                (false, "product id invalid".to_string())
            }
        }
        "install_date" => match v.parse::<u32>() {
            Ok(n) if (1609459200..=1735689600).contains(&n) => (true, "install date in range".to_string()),
            _ => (false, "install date out of 2021-2025 range".to_string()),
        },
        "volume_serial_c" => {
            let hex: String = v.chars().filter(|c| c.is_ascii_hexdigit()).collect();
            if hex.len() == 8 {
                (true, "volume serial is 8 hex chars".to_string())
            } else {
                (false, "volume serial must be 8 hex chars".to_string())
            }
        }
        "user_agent" => {
            if v.starts_with("Mozilla/5.0") && v.contains("Chrome/") {
                (true, "user agent ok".to_string())
            } else {
                (false, "user agent malformed".to_string())
            }
        }
        "locale" => {
            if v.contains('-') {
                (true, "locale ok".to_string())
            } else {
                (false, "locale malformed".to_string())
            }
        }
        "timezone" => {
            if !v.trim().is_empty() {
                (true, "timezone present".to_string())
            } else {
                (false, "timezone missing".to_string())
            }
        }
        "screen" => {
            let parts: Vec<&str> = v.split('x').collect();
            if parts.len() == 2 {
                if let (Ok(w), Ok(h)) = (parts[0].parse::<u32>(), parts[1].parse::<u32>()) {
                    if w > 0 && h > 0 {
                        (true, "screen WxH ok".to_string())
                    } else {
                        (false, "screen dimensions must be positive".to_string())
                    }
                } else {
                    (false, "screen must be WxH".to_string())
                }
            } else {
                (false, "screen must be WxH".to_string())
            }
        }
        "platform_ch" => {
            if v.contains("Windows") {
                (true, "client hints platform ok".to_string())
            } else {
                (false, "client hints platform missing".to_string())
            }
        }
        _ => (true, "present".to_string()),
    }
}

fn registry_snapshot() -> IdentitySnapshot {
    let mut s = IdentitySnapshot::default();
    let cv = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
    if let Some(v) = util::reg_get_string("HKLM", "SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName", "ComputerName") {
        s.insert("computer_name", v, "registry:ComputerName", true, "");
    }
    if let Some(v) = util::reg_get_string("HKLM", "SOFTWARE\\Microsoft\\Cryptography", "MachineGuid") {
        s.insert("machine_guid", v, "registry:MachineGuid", true, "");
    }
    if let Some(v) = util::reg_get_string("HKLM", cv, "ProductId") {
        s.insert("product_id", v, "registry:ProductId", true, "");
    }
    if let Some(v) = util::reg_get_dword("HKLM", cv, "InstallDate") {
        s.insert("install_date", v.to_string(), "registry:InstallDate", true, "dword");
    }
    if let Some(v) = util::reg_get_string("HKLM", cv, "RegisteredOwner") {
        s.insert("registered_owner", v, "registry:RegisteredOwner", true, "");
    }
    if let Some(v) = util::reg_get_string("HKLM", cv, "RegisteredOrganization") {
        s.insert("registered_org", v, "registry:RegisteredOrganization", true, "");
    }
    if let Some(v) = util::reg_get_string("HKLM", "SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001", "HwProfileGuid") {
        s.insert("hw_profile_guid", v, "registry:HwProfileGuid", true, "");
    }
    if let Some(v) = first_dhcp_client_id() {
        s.insert("dhcp_client_id_0", v, "registry:DhcpClientId", true, "");
    }
    s
}

fn first_dhcp_client_id() -> Option<String> {
    for line in net::dhcp_client_ids() {
        if let Some((_, v)) = line.split_once('=') {
            if !v.trim().is_empty() {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}
