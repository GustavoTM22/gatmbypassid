use anyhow::Result;
use serde_json::json;

use crate::core::identity::GeneratedIdentity;
use crate::core::rng::{SeededRng, short_id};
use crate::core::types::{ActionRecord, IdentitySnapshot, LayerKind, SnapshotRecord};
use crate::core::util;
use crate::layers::{net, sys, hw, capsule};
use crate::vault::Vault;

pub struct Engine {
    pub dry_run: bool,
    pub json: bool,
    pub quiet: bool,
    pub vault: Vault,
}

impl Engine {
    pub fn new(dry_run: bool, json: bool) -> Result<Self> {
        let vault = Vault::open_default()?;
        Ok(Self {
            dry_run,
            json,
            quiet: false,
            vault,
        })
    }

    /// Engine without console output (used by the tray/background app).
    pub fn new_quiet(dry_run: bool, json: bool) -> Result<Self> {
        let mut engine = Self::new(dry_run, json)?;
        engine.quiet = true;
        Ok(engine)
    }

    pub fn apply(&mut self, seed: Option<&str>, layers: &[String]) -> Result<()> {
        let selected = resolve_layers(layers);
        let master = SeededRng::from_optional(seed);
        let ident = GeneratedIdentity::generate(&master);

        let id = short_id(&master.seed_bytes);
        let seed_hex = master.seed_hex();

        // Read current state for the selected layers (identity_before)
        let mut before = IdentitySnapshot::default();
        for l in &selected {
            match l {
                LayerKind::Net => net::read_current(&mut before),
                LayerKind::Sys => sys::read_current(&mut before),
                LayerKind::Hw => hw::read_current(&mut before),
                LayerKind::Capsule => capsule::read_current(&mut before),
            }
        }

        let mut after = IdentitySnapshot::default();
        let mut actions: Vec<ActionRecord> = Vec::new();
        let rng = master;

        for l in &selected {
            match l {
                LayerKind::Net => {
                    let mut sub = rng.fork("engine-net");
                    match net::plan_and_apply(&ident, self.dry_run, &mut sub) {
                        Ok((mut a, snap)) => {
                            actions.append(&mut a);
                            merge_snapshot(&mut after, snap);
                        }
                        Err(e) => {
                            actions.push(ActionRecord {
                                layer: "net".into(),
                                description: "net layer failed".into(),
                                before: None,
                                after: None,
                                reversible: false,
                                applied: false,
                                error: Some(e.to_string()),
                            });
                        }
                    }
                }
                LayerKind::Sys => {
                    match sys::plan_and_apply(&ident, self.dry_run) {
                        Ok((mut a, snap)) => {
                            actions.append(&mut a);
                            merge_snapshot(&mut after, snap);
                        }
                        Err(e) => {
                            actions.push(ActionRecord {
                                layer: "sys".into(),
                                description: "sys layer failed".into(),
                                before: None,
                                after: None,
                                reversible: false,
                                applied: false,
                                error: Some(e.to_string()),
                            });
                        }
                    }
                }
                LayerKind::Hw => {
                    match hw::plan_and_apply(&ident, self.dry_run) {
                        Ok((mut a, snap)) => {
                            actions.append(&mut a);
                            merge_snapshot(&mut after, snap);
                        }
                        Err(e) => {
                            actions.push(ActionRecord {
                                layer: "hw".into(),
                                description: "hw layer failed".into(),
                                before: None,
                                after: None,
                                reversible: false,
                                applied: false,
                                error: Some(e.to_string()),
                            });
                        }
                    }
                }
                LayerKind::Capsule => {
                    match capsule::plan_and_apply(&ident, self.dry_run) {
                        Ok((mut a, snap)) => {
                            actions.append(&mut a);
                            merge_snapshot(&mut after, snap);
                        }
                        Err(e) => {
                            actions.push(ActionRecord {
                                layer: "capsule".into(),
                                description: "capsule layer failed".into(),
                                before: None,
                                after: None,
                                reversible: false,
                                applied: false,
                                error: Some(e.to_string()),
                            });
                        }
                    }
                }
            }
        }

        // Ensure the target identity is reflected in the after snapshot
        merge_snapshot(&mut after, ident.to_snapshot());

        let action_count = actions.len();
        let layers: Vec<String> = selected.iter().map(|l| l.as_str().to_string()).collect();
        let record = SnapshotRecord {
            id: id.clone(),
            created_at: util::now_iso(),
            seed_hex: seed_hex.clone(),
            hostname: ident.hostname.clone(),
            layers: layers.clone(),
            identity_before: before,
            identity_after: after,
            actions,
            dry_run: self.dry_run,
        };

        if !self.dry_run {
            if let Err(e) = self.vault.save_snapshot(&record) {
                if !self.quiet {
                    eprintln!("ERROR: could not save snapshot {id}: {e}");
                }
            }
        }

        if self.quiet {
            // background/tray mode: no console output
        } else if self.json {
            let obj = json!({
                "snapshot": id,
                "seed_hex": seed_hex,
                "layers": layers,
                "action_count": action_count,
                "dry_run": self.dry_run,
            });
            if let Ok(s) = serde_json::to_string_pretty(&obj) {
                println!("{s}");
            }
        } else {
            println!("Apply: snapshot {} (seed {})", id, seed_hex);
            println!("Layers: {:?}", layers);
            println!("Actions: {}", action_count);
        }
        Ok(())
    }

    pub fn rollback(&mut self, snapshot: Option<&str>) -> Result<()> {
        let rec = match snapshot {
            Some(id) => match self.vault.load_snapshot(id) {
                Ok(r) => r,
                Err(e) => {
                    if !self.quiet {
                        eprintln!("ERROR: load snapshot {id}: {e}");
                    }
                    return Ok(());
                }
            },
            None => match self.vault.latest_snapshot() {
                Ok(Some(r)) => r,
                Ok(None) => {
                    if !self.quiet {
                        println!("No snapshots found in vault");
                    }
                    return Ok(());
                }
                Err(e) => {
                    if !self.quiet {
                        eprintln!("ERROR: {e}");
                    }
                    return Ok(());
                }
            },
        };

        let mut net_acts: Vec<ActionRecord> = Vec::new();
        let mut sys_acts: Vec<ActionRecord> = Vec::new();
        let mut hw_acts: Vec<ActionRecord> = Vec::new();
        let mut cap_acts: Vec<ActionRecord> = Vec::new();
        for a in rec.actions.iter() {
            match a.layer.as_str() {
                "net" => net_acts.push(a.clone()),
                "sys" => sys_acts.push(a.clone()),
                "hw" => hw_acts.push(a.clone()),
                "capsule" => cap_acts.push(a.clone()),
                _ => {}
            }
        }

        let mut recs = Vec::new();
        recs.extend(net::rollback(&net_acts, self.dry_run));
        recs.extend(sys::rollback(&sys_acts, self.dry_run));
        recs.extend(hw::rollback(&hw_acts, self.dry_run));
        recs.extend(capsule::rollback(&cap_acts, self.dry_run));

        if self.quiet {
            // background/tray mode: no console output
        } else if self.json {
            let obj = json!({ "rolled_back": rec.id, "rollback_actions": recs.len() });
            if let Ok(s) = serde_json::to_string_pretty(&obj) {
                println!("{s}");
            }
        } else {
            println!("Rollback to snapshot {}", rec.id);
            println!("Rollback actions: {}", recs.len());
        }
        Ok(())
    }

    pub fn status(&mut self) -> Result<()> {
        let mut cur = IdentitySnapshot::default();
        net::read_current(&mut cur);
        sys::read_current(&mut cur);
        hw::read_current(&mut cur);
        capsule::read_current(&mut cur);

        let snap = self.vault.latest_snapshot().ok().flatten();

        if self.quiet {
            // background/tray mode: no console output
        } else if self.json {
            let latest = snap.as_ref().map(|s| s.id.clone()).unwrap_or_default();
            let obj = json!({
                "hostname": util::hostname(),
                "is_admin": util::is_elevated(),
                "identifiers": cur.ids.len(),
                "snapshots": latest,
            });
            if let Ok(s) = serde_json::to_string_pretty(&obj) {
                println!("{s}");
            }
        } else {
            let latest = snap
                .as_ref()
                .map(|s| s.id.clone())
                .unwrap_or_else(|| "-".to_string());
            println!(
                "Status: hostname={}, identifiers={}, snapshots={}",
                util::hostname(),
                cur.ids.len(),
                latest
            );
        }
        Ok(())
    }

    pub fn list_snapshots(&mut self) -> Result<()> {
        match self.vault.load_manifest() {
            Ok(m) => {
                if self.quiet {
                    // background/tray mode: no console output
                } else if self.json {
                    let obj = json!({ "version": m.version, "snapshots": m.snapshots, "latest": m.latest });
                    if let Ok(s) = serde_json::to_string_pretty(&obj) {
                        println!("{s}");
                    }
                } else {
                    println!("Vault manifest v{}:", m.version);
                    for id in &m.snapshots {
                        println!(" - {}", id);
                    }
                    if let Some(l) = &m.latest {
                        println!("Latest: {}", l);
                    }
                }
            }
            Err(e) => {
                if !self.quiet {
                    eprintln!("ERROR: {e}");
                }
            }
        }
        Ok(())
    }

    pub fn harness(&mut self, out: Option<&str>) -> Result<()> {
        let report = crate::core::harness::collect();
        if self.quiet {
            // background/tray mode: no console output
        } else if self.json {
            if let Ok(s) = serde_json::to_string_pretty(&report) {
                println!("{s}");
            }
        } else {
            println!(
                "Harness: {} identifiers ({} valid, {} invalid, {} missing)",
                report.summary.total, report.summary.valid, report.summary.invalid, report.summary.missing
            );
        }
        if let Some(p) = out {
            if let Ok(s) = serde_json::to_string_pretty(&report) {
                if let Err(e) = std::fs::write(p, s) {
                    if !self.quiet {
                        eprintln!("ERROR: write report {p}: {e}");
                    }
                }
            }
        }
        Ok(())
    }
}

fn resolve_layers(layers: &[String]) -> Vec<LayerKind> {
    let all = vec![LayerKind::Net, LayerKind::Sys, LayerKind::Hw, LayerKind::Capsule];
    if layers.is_empty() {
        return all;
    }
    let mut v: Vec<LayerKind> = Vec::new();
    for s in layers {
        if let Some(l) = LayerKind::from_str_loose(s) {
            if !v.contains(&l) {
                v.push(l);
            }
        }
    }
    if v.is_empty() {
        all
    } else {
        v
    }
}

fn merge_snapshot(dst: &mut IdentitySnapshot, src: IdentitySnapshot) {
    for (k, v) in src.ids {
        dst.ids.insert(k, v);
    }
}
