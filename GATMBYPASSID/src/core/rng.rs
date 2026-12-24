use anyhow::{anyhow, Result};
use rand::{RngCore, SeedableRng};
use rand::rngs::StdRng;
use sha2::{Digest, Sha256};

/// Deterministic RNG derived from a user seed (any string) or OS entropy.
pub struct SeededRng {
    pub seed_bytes: [u8; 32],
    pub rng: StdRng,
}

impl SeededRng {
    pub fn from_optional(seed: Option<&str>) -> Self {
        let seed_bytes = match seed {
            Some(s) if !s.trim().is_empty() => derive_seed(s.trim().as_bytes()),
            _ => {
                let mut b = [0u8; 32];
                // mix OS entropy with time for uniqueness
                rand::rngs::OsRng.fill_bytes(&mut b);
                let t = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
                    .to_le_bytes();
                for (i, x) in t.iter().enumerate() {
                    b[i % 32] ^= *x;
                }
                derive_seed(&b)
            }
        };
        let rng = StdRng::from_seed(seed_bytes);
        Self { seed_bytes, rng }
    }

    pub fn seed_hex(&self) -> String {
        hex::encode(self.seed_bytes)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.rng.next_u64()
    }

    pub fn fill(&mut self, buf: &mut [u8]) {
        self.rng.fill_bytes(buf);
    }

    pub fn gen_range_u32(&mut self, start: u32, end: u32) -> u32 {
        if end <= start { return start; }
        let span = end - start;
        (self.rng.next_u32() % span) + start
    }

    pub fn choose<'a, T>(&mut self, items: &'a [T]) -> Result<&'a T> {
        if items.is_empty() {
            return Err(anyhow!("cannot choose from empty slice"));
        }
        let idx = (self.rng.next_u32() as usize) % items.len();
        Ok(&items[idx])
    }

    /// Derive a namespaced sub-RNG so layers don't interfere.
    pub fn fork(&self, label: &str) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(self.seed_bytes);
        hasher.update(label.as_bytes());
        let out = hasher.finalize();
        let mut seed_bytes = [0u8; 32];
        seed_bytes.copy_from_slice(&out);
        let rng = StdRng::from_seed(seed_bytes);
        Self { seed_bytes, rng }
    }
}

pub fn derive_seed(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"GBI-ENGINE-SEED-V1:");
    hasher.update(input);
    let out = hasher.finalize();
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&out);
    seed
}

pub fn short_id(seed: &[u8; 32]) -> String {
    hex::encode(&seed[..6])
}
