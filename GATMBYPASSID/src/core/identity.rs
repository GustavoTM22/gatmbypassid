use crate::core::rng::SeededRng;
use crate::core::types::IdentitySnapshot;

/// A fully generated identity to apply.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct GeneratedIdentity {
    pub seed_hex: String,
    pub hostname: String,
    pub netbios: String,
    pub computer_description: String,
    pub mac_address: String, // AA:BB:CC:DD:EE:FF
    pub machine_guid: String,
    pub product_id: String,
    pub install_date: u32,
    pub registered_owner: String,
    pub registered_org: String,
    pub volume_serial_c: String, // 8 hex chars
    pub hw_profile_guid: String,
    pub pc_name_registry: String,
    pub active_computer_name: String,
    // capsule
    pub user_agent: String,
    pub locale: String,
    pub timezone: String,
    pub screen_w: u32,
    pub screen_h: u32,
    pub platform_ch: String,
    pub dnt: bool,
}

const ADJECTIVES: &[&str] = &[
    "NOVA","ORION","ATLAS","VISTA","DELTA","POLAR","EMBER","CIRRUS","SOLAR","LUNAR",
    "MESA","RIDGE","CANYON","CEDAR","MAPLE","SIERRA","OAK","PINE","RIVER","STONE",
];
const NOUNS: &[&str] = &[
    "DESK","NODE","WORK","CORE","BASE","STUDIO","UNIT","LAB","STATION","PORT",
    "FORGE","HUB","EDGE","POINT","NEST","FIELD","BEAM","ARC","FRAME","GRID",
];
const OWNERS: &[&str] = &[
    "Alex Morgan","Jordan Lee","Casey Taylor","Riley Parker","Morgan Quinn",
    "Sam Carter","Jamie Brooks","Taylor Reed","Drew Bailey","Avery Clark",
];
const ORGS: &[&str] = &[
    "Personal","Home","Workgroup","Local","Studio","Private","",
];
const LOCALES: &[(&str, &str)] = &[
    ("en-US", "Eastern Standard Time"),
    ("en-US", "Pacific Standard Time"),
    ("en-GB", "GMT Standard Time"),
    ("es-ES", "Romance Standard Time"),
    ("es-MX", "Central Standard Time (Mexico)"),
    ("fr-FR", "Romance Standard Time"),
    ("de-DE", "W. Europe Standard Time"),
    ("pt-BR", "E. South America Standard Time"),
];
const SCREENS: &[(u32, u32)] = &[
    (1920,1080),(1366,768),(1536,864),(1440,900),(1600,900),(2560,1440),(1680,1050),(1280,720),
];
const CHROME_VERS: &[&str] = &["122.0.0.0","123.0.0.0","124.0.0.0","125.0.0.0","126.0.0.0","131.0.0.0","133.0.0.0"];

impl GeneratedIdentity {
    pub fn generate(master: &SeededRng) -> Self {
        let mut r = master.fork("identity");
        let adj = r.choose(ADJECTIVES).unwrap();
        let noun = r.choose(NOUNS).unwrap();
        let num = r.gen_range_u32(10, 999);
        // Windows hostnames are limited to 15 characters (NetBIOS compatible).
        let suffix = format!("-{}", num);
        let raw_base = format!("{}-{}", adj, noun);
        let max_base = 15usize.saturating_sub(suffix.len());
        let base = if raw_base.len() > max_base {
            raw_base[..max_base].trim_end_matches('-')
        } else {
            raw_base.as_str()
        };
        let hostname = format!("{}{}", base, suffix);
        let netbios = hostname.chars().take(15).collect::<String>().to_uppercase();

        let mac_address = random_mac(&mut r);
        let machine_guid = random_guid(&mut r);
        let hw_profile_guid = format!("{{{}}}", random_guid(&mut r));
        let product_id = random_product_id(&mut r);
        // install date: between 2021-01-01 and 2025-12-31
        let base: u32 = 1609459200; // 2021-01-01
        let span: u32 = 157680000;  // ~5 years
        let install_date = base + (r.next_u64() as u32 % span);

        let registered_owner = r.choose(OWNERS).unwrap().to_string();
        let registered_org = r.choose(ORGS).unwrap().to_string();
        let mut vol = [0u8; 4];
        r.fill(&mut vol);

        let (locale, timezone) = (*r.choose(LOCALES).unwrap()).clone();
        let (sw, sh) = *r.choose(SCREENS).unwrap();
        let chrome_ver = (*r.choose(CHROME_VERS).unwrap()).to_string();
        let user_agent = format!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{} Safari/537.36",
            chrome_ver
        );
        let platform_ch = "\"Windows\"".to_string();

        Self {
            seed_hex: master.seed_hex(),
            hostname: hostname.clone(),
            netbios,
            computer_description: format!("{} workstation", noun.to_lowercase()),
            mac_address,
            machine_guid,
            product_id,
            install_date,
            registered_owner,
            registered_org,
            volume_serial_c: format!("{:04X}{:04X}", u16::from_be_bytes([vol[0], vol[1]]), u16::from_be_bytes([vol[2], vol[3]])),
            hw_profile_guid,
            pc_name_registry: hostname.clone(),
            active_computer_name: hostname.clone(),
            user_agent,
            locale: locale.to_string(),
            timezone: timezone.to_string(),
            screen_w: sw,
            screen_h: sh,
            platform_ch,
            dnt: r.next_u64() % 2 == 0,
        }
    }

    pub fn to_snapshot(&self) -> IdentitySnapshot {
        let mut s = IdentitySnapshot::default();
        s.insert("hostname", self.hostname.clone(), "generated", true, "target hostname");
        s.insert("netbios", self.netbios.clone(), "generated", true, "target NetBIOS (<=15 chars)");
        s.insert("mac_address", self.mac_address.clone(), "generated", true, "locally administered unicast MAC");
        s.insert("machine_guid", self.machine_guid.clone(), "generated", true, "HKLM\\...\\Cryptography MachineGuid");
        s.insert("product_id", self.product_id.clone(), "generated", true, "Windows ProductId format");
        s.insert("install_date", self.install_date.to_string(), "generated", true, "unix epoch seconds");
        s.insert("registered_owner", self.registered_owner.clone(), "generated", true, "");
        s.insert("registered_org", self.registered_org.clone(), "generated", true, "");
        s.insert("volume_serial_c", self.volume_serial_c.clone(), "generated", true, "target C: volume serial (display)");
        s.insert("hw_profile_guid", self.hw_profile_guid.clone(), "generated", true, "HwProfileGuid");
        s.insert("user_agent", self.user_agent.clone(), "generated", true, "capsule UA");
        s.insert("locale", self.locale.clone(), "generated", true, "capsule locale");
        s.insert("timezone", self.timezone.clone(), "generated", true, "capsule timezone");
        s.insert("screen", format!("{}x{}", self.screen_w, self.screen_h), "generated", true, "capsule screen");
        s
    }
}

/// Locally administered, unicast MAC (x2/x6/xA/xE in second nibble).
pub fn random_mac(r: &mut SeededRng) -> String {
    let mut b = [0u8; 6];
    r.fill(&mut b);
    b[0] = (b[0] & 0b1111_1100) | 0b0000_0010; // clear multicast, set local
    format!("{:02X}-{:02X}-{:02X}-{:02X}-{:02X}-{:02X}", b[0], b[1], b[2], b[3], b[4], b[5])
}

pub fn random_guid(r: &mut SeededRng) -> String {
    let mut b = [0u8; 16];
    r.fill(&mut b);
    // version 4
    b[6] = (b[6] & 0x0F) | 0x40;
    // variant 10xx
    b[8] = (b[8] & 0x3F) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],b[1],b[2],b[3], b[4],b[5], b[6],b[7], b[8],b[9], b[10],b[11],b[12],b[13],b[14],b[15]
    )
}

pub fn random_product_id(r: &mut SeededRng) -> String {
    // Common Windows-like format: 00331-10000-00001-AAOEM (not a real key, just an identifier shape)
    let a = r.gen_range_u32(10000, 99999);
    let b = r.gen_range_u32(10000, 99999);
    let c = r.gen_range_u32(10000, 99999);
    let d = r.gen_range_u32(10000, 99999);
    format!("{:05}-{:05}-{:05}-{:05}", a, b, c, d)
}

pub fn validate_mac(s: &str) -> bool {
    let cleaned: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if cleaned.len() != 12 { return false; }
    let bytes: Vec<u8> = (0..12).step_by(2).filter_map(|i| u8::from_str_radix(&cleaned[i..i+2], 16).ok()).collect();
    if bytes.len() != 6 { return false; }
    let is_multicast = bytes[0] & 0x01 == 1;
    let is_local = bytes[0] & 0x02 == 2;
    !is_multicast && is_local
}

pub fn validate_guid(s: &str) -> bool {
    let t = s.trim().trim_matches('{').trim_matches('}');
    let parts: Vec<&str> = t.split('-').collect();
    if parts.len() != 5 { return false; }
    let lens = [8,4,4,4,12];
    for (p, l) in parts.iter().zip(lens.iter()) {
        if p.len() != *l || !p.chars().all(|c| c.is_ascii_hexdigit()) { return false; }
    }
    // version nibble
    let version = parts[2].chars().next().unwrap_or('0');
    let variant = parts[3].chars().next().unwrap_or('0');
    matches!(version, '1'..='5') && matches!(variant, '8'|'9'|'a'|'b'|'A'|'B')
}

pub fn validate_product_id(s: &str) -> bool {
    let parts: Vec<&str> = s.trim().split('-').collect();
    parts.len() == 4 && parts.iter().all(|p| p.len() == 5 && p.chars().all(|c| c.is_ascii_digit()))
}

pub fn validate_hostname(s: &str) -> bool {
    let len = s.len();
    if len < 1 || len > 15 { return false; }
    s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') && !s.starts_with('-') && !s.ends_with('-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_hostnames_always_fit_netbios_limit() {
        for i in 0..500u32 {
            let master = SeededRng::from_optional(Some(&format!("hostname-test-{i}")));
            let ident = GeneratedIdentity::generate(&master);
            assert!(
                validate_hostname(&ident.hostname),
                "invalid generated hostname: {}",
                ident.hostname
            );
            assert!(ident.hostname.len() <= 15);
            assert!(ident.netbios.len() <= 15);
            assert!(validate_product_id(&ident.product_id));
            assert!(validate_mac(&ident.mac_address));
            assert!(validate_guid(&ident.machine_guid));
            assert!(validate_guid(&ident.hw_profile_guid));
        }
    }
}
