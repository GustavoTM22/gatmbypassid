use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LayerKind {
    Net,
    Sys,
    Hw,
    Capsule,
}

impl LayerKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            LayerKind::Net => "net",
            LayerKind::Sys => "sys",
            LayerKind::Hw => "hw",
            LayerKind::Capsule => "capsule",
        }
    }
    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "net" | "network" => Some(LayerKind::Net),
            "sys" | "system" => Some(LayerKind::Sys),
            "hw" | "hardware" | "driver" => Some(LayerKind::Hw),
            "capsule" | "browser" => Some(LayerKind::Capsule),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdValue {
    pub key: String,
    pub value: String,
    pub source: String,
    pub valid: bool,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct IdentitySnapshot {
    pub ids: BTreeMap<String, IdValue>,
}

impl IdentitySnapshot {
    pub fn insert(&mut self, key: &str, value: String, source: &str, valid: bool, note: impl Into<String>) {
        self.ids.insert(
            key.to_string(),
            IdValue {
                key: key.to_string(),
                value,
                source: source.to_string(),
                valid,
                note: note.into(),
            },
        );
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionRecord {
    pub layer: String,
    pub description: String,
    pub before: Option<String>,
    pub after: Option<String>,
    pub reversible: bool,
    pub applied: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotRecord {
    pub id: String,
    pub created_at: String,
    pub seed_hex: String,
    pub hostname: String,
    pub layers: Vec<String>,
    pub identity_before: IdentitySnapshot,
    pub identity_after: IdentitySnapshot,
    pub actions: Vec<ActionRecord>,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultManifest {
    pub version: u32,
    pub created_at: String,
    pub host_fingerprint: String,
    pub snapshots: Vec<String>, // snapshot ids, newest last
    pub latest: Option<String>,
}

impl Default for VaultManifest {
    fn default() -> Self {
        Self {
            version: 1,
            created_at: chrono::Utc::now().to_rfc3339(),
            host_fingerprint: String::new(),
            snapshots: Vec::new(),
            latest: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessReport {
    pub generated_at: String,
    pub hostname: String,
    pub is_admin: bool,
    pub identifiers: IdentitySnapshot,
    pub summary: HarnessSummary,
    pub checks: Vec<HarnessCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessCheck {
    pub key: String,
    pub value: String,
    pub source: String,
    pub valid: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HarnessSummary {
    pub total: usize,
    pub valid: usize,
    pub invalid: usize,
    pub missing: usize,
}
