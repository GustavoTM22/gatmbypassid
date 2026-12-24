use anyhow::{Context, Result};
use serde_json::{json, Value};

use crate::core::identity::GeneratedIdentity;
use crate::core::types::{ActionRecord, IdentitySnapshot};

pub fn profile_root() -> std::path::PathBuf {
    let base = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".to_string());
    std::path::PathBuf::from(base).join("GBI-Browser")
}

pub fn read_current(snapshot: &mut IdentitySnapshot) {
    let root = profile_root();
    if !root.is_dir() {
        snapshot.insert("capsule_root", root.display().to_string(), "LOCALAPPDATA\\GBI-Browser", false, "missing");
        return;
    }
    snapshot.insert("capsule_root", root.display().to_string(), "LOCALAPPDATA\\GBI-Browser", true, "");
    if let Ok(rd) = std::fs::read_dir(&root) {
        for entry in rd.flatten() {
            let file = entry.path().join("preferences.json");
            if file.is_file() {
                if let Ok(text) = std::fs::read_to_string(&file) {
                    if let Ok(v) = serde_json::from_str::<Value>(&text) {
                        if let Some(ua) = v.get("user_agent").and_then(|x| x.as_str()) {
                            if !ua.is_empty() {
                                snapshot.insert("user_agent", ua.to_string(), "capsule profile", true, "");
                            }
                        }
                        if let Some(loc) = v.get("locale").and_then(|x| x.as_str()) {
                            if !loc.is_empty() {
                                snapshot.insert("locale", loc.to_string(), "capsule profile", true, "");
                            }
                        }
                        if let Some(tz) = v.get("timezone").and_then(|x| x.as_str()) {
                            if !tz.is_empty() {
                                snapshot.insert("timezone", tz.to_string(), "capsule profile", true, "");
                            }
                        }
                        if let Some(sc) = v.get("screen").and_then(|x| x.as_str()) {
                            if !sc.is_empty() {
                                snapshot.insert("screen", sc.to_string(), "capsule profile", true, "");
                            }
                        }
                        if let Some(p) = v.get("platform").and_then(|x| x.as_str()) {
                            if !p.is_empty() {
                                snapshot.insert("platform_ch", p.to_string(), "capsule profile", true, "");
                            }
                        }
                    }
                }
            }
        }
    }
}

pub fn plan_and_apply(ident: &GeneratedIdentity, dry_run: bool) -> Result<(Vec<ActionRecord>, IdentitySnapshot)> {
    let mut actions: Vec<ActionRecord> = Vec::new();

    let root = profile_root();
    let dir = root.join(&ident.seed_hex);
    let file = dir.join("preferences.json");

    // Create the profile directory
    let mut created = false;
    if !dry_run {
        std::fs::create_dir_all(&dir).with_context(|| format!("create dir {}", dir.display()))?;
        created = true;
    }
    actions.push(ActionRecord {
        layer: "capsule".into(),
        description: format!("Create capsule browser profile directory '{}'", dir.display()),
        before: None,
        after: Some(dir.display().to_string()),
        reversible: true,
        applied: created,
        error: None,
    });

    // Write preferences.json with UA / locale / timezone / resolution / client hints
    let prefs = json!({
        "user_agent": ident.user_agent,
        "locale": ident.locale,
        "timezone": ident.timezone,
        "screen": format!("{}x{}", ident.screen_w, ident.screen_h),
        "platform": ident.platform_ch,
    });
    let text = serde_json::to_string_pretty(&prefs)?;
    let mut written = false;
    if !dry_run {
        std::fs::write(&file, text).with_context(|| format!("write {}", file.display()))?;
        written = true;
    }
    actions.push(ActionRecord {
        layer: "capsule".into(),
        description: format!("Write capsule profile preferences '{}'", file.display()),
        before: None,
        after: Some(file.display().to_string()),
        reversible: true,
        applied: written,
        error: None,
    });

    // After snapshot: target identity (capsule values from the generated identity)
    let mut after = ident.to_snapshot();
    after.insert("platform_ch", ident.platform_ch.clone(), "capsule profile", true, "");

    Ok((actions, after))
}

pub fn rollback(actions: &[ActionRecord], dry_run: bool) -> Vec<ActionRecord> {
    let mut out = Vec::new();
    for a in actions.iter().rev() {
        if a.layer != "capsule" || !a.reversible {
            continue;
        }
        if a.description.starts_with("Write capsule profile preferences") {
            if let Some(f) = &a.after {
                let path = std::path::Path::new(f);
                let (applied, error) = if dry_run {
                    (false, None)
                } else if !path.exists() {
                    (true, None)
                } else {
                    match std::fs::remove_file(path) {
                        Ok(()) => (true, None),
                        Err(e) => (false, Some(e.to_string())),
                    }
                };
                out.push(ActionRecord {
                    layer: "capsule".into(),
                    description: format!("Remove capsule profile preferences file '{}'", f),
                    before: a.after.clone(),
                    after: None,
                    reversible: false,
                    applied,
                    error,
                });
            }
        } else if a.description.starts_with("Create capsule browser profile directory") {
            if let Some(dir) = &a.after {
                let path = std::path::Path::new(dir);
                let (applied, error) = if dry_run {
                    (false, None)
                } else if !path.exists() {
                    (true, None)
                } else {
                    match std::fs::remove_dir_all(path) {
                        Ok(()) => (true, None),
                        Err(e) => (false, Some(e.to_string())),
                    }
                };
                out.push(ActionRecord {
                    layer: "capsule".into(),
                    description: format!("Remove capsule browser profile directory '{}'", dir),
                    before: a.after.clone(),
                    after: None,
                    reversible: false,
                    applied,
                    error,
                });
            }
        }
    }
    out
}
