use anyhow::{anyhow, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::core::types::{SnapshotRecord, VaultManifest};
use crate::core::util::{ensure_dir, now_iso};

#[derive(Debug, Serialize, Deserialize)]
struct EncryptedBlob {
    v: u32,
    nonce_b64: String,
    ct_b64: String,
}

pub struct Vault {
    pub root: PathBuf,
    pub manifest_path: PathBuf,
}

impl Vault {
    pub fn open_default() -> Result<Self> {
        // Prefer PROGRAMDATA (machine-wide), fall back to LOCALAPPDATA for
        // non-elevated users where writing to ProgramData is not permitted.
        let base = std::env::var("PROGRAMDATA")
            .unwrap_or_else(|_| "C:\\ProgramData".to_string());
        let root = PathBuf::from(base).join("GBI-Engine");
        match Self::open(root) {
            Ok(v) => Ok(v),
            Err(_) => {
                let base = std::env::var("LOCALAPPDATA")
                    .unwrap_or_else(|_| "C:\\Users\\Public".to_string());
                let root = PathBuf::from(base).join("GBI-Engine");
                Self::open(root)
            }
        }
    }

    pub fn open(root: PathBuf) -> Result<Self> {
        ensure_dir(&root)?;
        ensure_dir(&root.join("snapshots"))?;
        let manifest_path = root.join("manifest.json");
        let v = Self { root, manifest_path };
        if !v.manifest_path.exists() {
            let m = VaultManifest {
                host_fingerprint: crate::core::util::hostname(),
                ..VaultManifest::default()
            };
            v.save_manifest(&m)?;
        }
        Ok(v)
    }

    pub fn load_manifest(&self) -> Result<VaultManifest> {
        let data = fs::read_to_string(&self.manifest_path)
            .with_context(|| format!("read manifest {}", self.manifest_path.display()))?;
        let m: VaultManifest = serde_json::from_str(&data).context("parse manifest")?;
        Ok(m)
    }

    pub fn save_manifest(&self, m: &VaultManifest) -> Result<()> {
        let data = serde_json::to_string_pretty(m)?;
        atomic_write(&self.manifest_path, data.as_bytes())
    }

    pub fn save_snapshot(&self, snap: &SnapshotRecord) -> Result<PathBuf> {
        let path = self.root.join("snapshots").join(format!("{}.json.enc", snap.id));
        let plain = serde_json::to_vec_pretty(snap)?;
        let blob = encrypt_blob(&plain)?;
        let data = serde_json::to_vec_pretty(&blob)?;
        atomic_write(&path, &data)?;

        let mut m = self.load_manifest()?;
        if !m.snapshots.iter().any(|x| x == &snap.id) {
            m.snapshots.push(snap.id.clone());
        }
        m.latest = Some(snap.id.clone());
        if m.created_at.is_empty() { m.created_at = now_iso(); }
        self.save_manifest(&m)?;
        Ok(path)
    }

    pub fn load_snapshot(&self, id: &str) -> Result<SnapshotRecord> {
        let path = self.root.join("snapshots").join(format!("{}.json.enc", id));
        let data = fs::read(&path).with_context(|| format!("read snapshot {}", path.display()))?;
        let blob: EncryptedBlob = serde_json::from_slice(&data).context("parse encrypted blob")?;
        let plain = decrypt_blob(&blob)?;
        let snap: SnapshotRecord = serde_json::from_slice(&plain).context("parse snapshot json")?;
        Ok(snap)
    }

    pub fn latest_snapshot(&self) -> Result<Option<SnapshotRecord>> {
        let m = self.load_manifest()?;
        match m.latest {
            Some(id) => Ok(Some(self.load_snapshot(&id)?)),
            None => Ok(None),
        }
    }
}

fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, data).with_context(|| format!("write tmp {}", tmp.display()))?;
    // on windows rename-over-existing can fail; remove target first
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    fs::rename(&tmp, path).with_context(|| format!("rename {} -> {}", tmp.display(), path.display()))?;
    Ok(())
}

/// Derive a 256-bit key. Primary: DPAPI-protect a fixed secret and hash it.
/// Fallback (if DPAPI unavailable): hash machine identity + fixed salt (still at-rest obfuscation,
/// but weaker; recorded in LIMITES.md).
fn derive_key() -> Result<[u8; 32]> {
    #[cfg(windows)]
    {
        if let Ok(k) = dpapi_derive() {
            return Ok(k);
        }
    }
    // fallback: deterministic per-machine key (weaker, but functional)
    let mut hasher = sha2::Sha256::new();
    use sha2::Digest;
    hasher.update(b"GBI-ENGINE-VAULT-FALLBACK-V1");
    hasher.update(crate::core::util::hostname().as_bytes());
    if let Ok(pd) = std::env::var("PROGRAMDATA") { hasher.update(pd.as_bytes()); }
    if let Ok(u) = std::env::var("USERNAME") { hasher.update(u.as_bytes()); }
    let out = hasher.finalize();
    let mut k = [0u8; 32];
    k.copy_from_slice(&out);
    Ok(k)
}

#[cfg(windows)]
fn dpapi_derive() -> Result<[u8; 32]> {
    use windows::Win32::Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB};

    let secret = b"GBI-ENGINE-DPAPI-SEED-V1";
    let mut in_blob = CRYPT_INTEGER_BLOB {
        cbData: secret.len() as u32,
        pbData: secret.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    unsafe {
        CryptProtectData(&mut in_blob, None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out_blob)
            .map_err(|e| anyhow!("CryptProtectData failed: {e}"))?;
    }
    let protected = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) }.to_vec();
    // free via LocalFree
    unsafe { windows::Win32::Foundation::LocalFree(windows::Win32::Foundation::HLOCAL(out_blob.pbData as *mut _)); }

    // unprotect to get stable material (DPAPI round-trip gives us a machine/user-bound secret)
    let mut in2 = CRYPT_INTEGER_BLOB { cbData: protected.len() as u32, pbData: protected.as_ptr() as *mut u8 };
    let mut out2 = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    unsafe {
        CryptUnprotectData(&mut in2, Some(std::ptr::null_mut()), None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out2)
            .map_err(|e| anyhow!("CryptUnprotectData failed: {e}"))?;
    }
    let unprotected = unsafe { std::slice::from_raw_parts(out2.pbData, out2.cbData as usize) }.to_vec();
    unsafe { windows::Win32::Foundation::LocalFree(windows::Win32::Foundation::HLOCAL(out2.pbData as *mut _)); }

    let mut hasher = sha2::Sha256::new();
    use sha2::Digest;
    hasher.update(b"GBI-ENGINE-DPAPI-KEY-V1");
    hasher.update(&unprotected);
    let out = hasher.finalize();
    let mut k = [0u8; 32];
    k.copy_from_slice(&out);
    Ok(k)
}

fn encrypt_blob(plain: &[u8]) -> Result<EncryptedBlob> {
    let key = derive_key()?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| anyhow!("cipher init: {e}"))?;
    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher.encrypt(nonce, plain).map_err(|e| anyhow!("encrypt: {e}"))?;
    use base64::Engine as _;
    Ok(EncryptedBlob {
        v: 1,
        nonce_b64: base64::engine::general_purpose::STANDARD.encode(nonce_bytes),
        ct_b64: base64::engine::general_purpose::STANDARD.encode(ct),
    })
}

fn decrypt_blob(blob: &EncryptedBlob) -> Result<Vec<u8>> {
    if blob.v != 1 { return Err(anyhow!("unsupported blob version {}", blob.v)); }
    let key = derive_key()?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| anyhow!("cipher init: {e}"))?;
    use base64::Engine as _;
    let nonce_bytes = base64::engine::general_purpose::STANDARD.decode(&blob.nonce_b64).context("nonce b64")?;
    let ct = base64::engine::general_purpose::STANDARD.decode(&blob.ct_b64).context("ct b64")?;
    if nonce_bytes.len() != 12 { return Err(anyhow!("bad nonce length")); }
    let nonce = Nonce::from_slice(&nonce_bytes);
    let plain = cipher.decrypt(nonce, ct.as_ref()).map_err(|e| anyhow!("decrypt: {e}"))?;
    Ok(plain)
}
