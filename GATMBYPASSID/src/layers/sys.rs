use anyhow::Result;

use crate::core::identity::GeneratedIdentity;
use crate::core::types::{ActionRecord, IdentitySnapshot};
use crate::core::util::{is_elevated, reg_get_string, reg_set_string, reg_set_dword, reg_get_dword};

pub fn read_current(snapshot: &mut IdentitySnapshot) {
    // MachineGuid
    read_reg(snapshot, "machine_guid", "HKLM", "SOFTWARE\\Microsoft\\Cryptography", "MachineGuid", true);
    // ProductId / ProductName / InstallDate / RegisteredOwner / RegisteredOrganization
    let cv = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
    read_reg(snapshot, "product_id", "HKLM", cv, "ProductId", true);
    read_reg(snapshot, "product_name", "HKLM", cv, "ProductName", false);
    read_reg_dword(snapshot, "install_date", "HKLM", cv, "InstallDate");
    read_reg(snapshot, "registered_owner", "HKLM", cv, "RegisteredOwner", false);
    read_reg(snapshot, "registered_org", "HKLM", cv, "RegisteredOrganization", false);
    read_reg(snapshot, "build_lab", "HKLM", cv, "BuildLab", false);
    read_reg(snapshot, "current_build", "HKLM", cv, "CurrentBuild", false);

    // ComputerName (again for completeness)
    read_reg(snapshot, "sys_computer_name", "HKLM", "SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName", "ComputerName", true);

    // HwProfileGuid
    read_reg(snapshot, "hw_profile_guid", "HKLM", "SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001", "HwProfileGuid", true);

    // ProfileGUID (SQM)
    read_reg(snapshot, "sqm_machine_id", "HKLM", "SOFTWARE\\Microsoft\\SQMClient", "MachineId", false);
}

fn read_reg(snapshot: &mut IdentitySnapshot, key: &str, hive: &str, path: &str, name: &str, required: bool) {
    let source = format!("{}:\\{}\\{}", hive, path, name);
    match reg_get_string(hive, path, name) {
        Some(v) => {
            let valid = !v.trim().is_empty();
            snapshot.insert(key, v, &source, valid, "");
        }
        None => {
            snapshot.insert(key, "".into(), &source, !required, if required { "missing" } else { "missing (optional)" });
        }
    }
}

fn read_reg_dword(snapshot: &mut IdentitySnapshot, key: &str, hive: &str, path: &str, name: &str) {
    let source = format!("{}:\\{}\\{}", hive, path, name);
    match reg_get_dword(hive, path, name) {
        Some(v) => snapshot.insert(key, v.to_string(), &source, true, "dword"),
        None => snapshot.insert(key, "".into(), &source, false, "missing"),
    }
}

pub fn plan_and_apply(ident: &GeneratedIdentity, dry_run: bool) -> Result<(Vec<ActionRecord>, IdentitySnapshot)> {
    let mut actions = Vec::new();
    let mut after = IdentitySnapshot::default();

    let cv = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";

    actions.push(set_reg_string("sys", "Set MachineGuid", "HKLM", "SOFTWARE\\Microsoft\\Cryptography", "MachineGuid", &ident.machine_guid, dry_run));
    after.insert("machine_guid", ident.machine_guid.clone(), "applied:registry", true, "");

    actions.push(set_reg_string("sys", "Set ProductId", "HKLM", cv, "ProductId", &ident.product_id, dry_run));
    after.insert("product_id", ident.product_id.clone(), "applied:registry", true, "");

    actions.push(set_reg_dword_action("sys", "Set InstallDate", "HKLM", cv, "InstallDate", ident.install_date, dry_run));
    after.insert("install_date", ident.install_date.to_string(), "applied:registry", true, "");

    actions.push(set_reg_string("sys", "Set RegisteredOwner", "HKLM", cv, "RegisteredOwner", &ident.registered_owner, dry_run));
    after.insert("registered_owner", ident.registered_owner.clone(), "applied:registry", true, "");

    actions.push(set_reg_string("sys", "Set RegisteredOrganization", "HKLM", cv, "RegisteredOrganization", &ident.registered_org, dry_run));
    after.insert("registered_org", ident.registered_org.clone(), "applied:registry", true, "");

    actions.push(set_reg_string("sys", "Set HwProfileGuid", "HKLM", "SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001", "HwProfileGuid", &ident.hw_profile_guid, dry_run));
    after.insert("hw_profile_guid", ident.hw_profile_guid.clone(), "applied:registry", true, "");

    // SQM MachineId (common telemetry correlation id)
    let sqm_id = format!("{{{}}}", ident.machine_guid);
    actions.push(set_reg_string("sys", "Set SQMClient MachineId", "HKLM", "SOFTWARE\\Microsoft\\SQMClient", "MachineId", &sqm_id, dry_run));
    after.insert("sqm_machine_id", sqm_id, "applied:registry", true, "");

    // ComputerName registry mirror (also set by net layer, but kept here for completeness)
    actions.push(set_reg_string("sys", "Set ComputerName (Control)", "HKLM", "SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName", "ComputerName", &ident.hostname, dry_run));

    Ok((actions, after))
}

fn set_reg_string(layer: &str, desc: &str, hive: &str, path: &str, name: &str, value: &str, dry_run: bool) -> ActionRecord {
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

fn set_reg_dword_action(layer: &str, desc: &str, hive: &str, path: &str, name: &str, value: u32, dry_run: bool) -> ActionRecord {
    let before = reg_get_dword(hive, path, name).map(|v| v.to_string());
    if dry_run {
        return ActionRecord { layer: layer.into(), description: desc.into(), before, after: Some(value.to_string()), reversible: true, applied: false, error: None };
    }
    if !is_elevated() {
        return ActionRecord { layer: layer.into(), description: desc.into(), before, after: Some(value.to_string()), reversible: true, applied: false, error: Some("requires elevation (Administrator)".into()) };
    }
    let res = reg_set_dword(hive, path, name, value);
    ActionRecord { layer: layer.into(), description: desc.into(), before, after: Some(value.to_string()), reversible: true, applied: res.is_ok(), error: res.err().map(|e| e.to_string()) }
}

pub fn rollback(actions: &[ActionRecord], dry_run: bool) -> Vec<ActionRecord> {
    let mut out = Vec::new();
    for a in actions.iter().rev() {
        if a.layer != "sys" || !a.reversible { continue; }
        // Only rollback actions we understand (registry sets)
        let (hive, path, name) = match a.description.as_str() {
            "Set MachineGuid" => ("HKLM", "SOFTWARE\\Microsoft\\Cryptography", "MachineGuid"),
            "Set ProductId" => ("HKLM", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "ProductId"),
            "Set RegisteredOwner" => ("HKLM", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "RegisteredOwner"),
            "Set RegisteredOrganization" => ("HKLM", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "RegisteredOrganization"),
            "Set HwProfileGuid" => ("HKLM", "SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001", "HwProfileGuid"),
            "Set SQMClient MachineId" => ("HKLM", "SOFTWARE\\Microsoft\\SQMClient", "MachineId"),
            "Set ComputerName (Control)" => ("HKLM", "SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName", "ComputerName"),
            "Set InstallDate" => {
                if let Some(before) = &a.before {
                    if let Ok(v) = before.parse::<u32>() {
                        out.push(set_reg_dword_action("sys", "Rollback InstallDate", "HKLM", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "InstallDate", v, dry_run));
                    }
                }
                continue;
            }
            _ => continue,
        };
        if let Some(before) = &a.before {
            out.push(set_reg_string("sys", &format!("Rollback {}", a.description), hive, path, name, before, dry_run));
        } else {
            out.push(ActionRecord { layer: "sys".into(), description: format!("Rollback {} (no previous value)", a.description), before: a.after.clone(), after: None, reversible: false, applied: false, error: Some("no previous value captured".into()) });
        }
    }
    out
}
