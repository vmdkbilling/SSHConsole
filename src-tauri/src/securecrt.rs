//! Import sessions from a SecureCRT configuration folder.
//!
//! SecureCRT keeps one `.ini` file per session under `Config\Sessions`, with
//! a subfolder per session folder. Saved passwords are decrypted here and
//! moved into Windows Credential Manager; they are never written to disk in
//! plain text.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, KeyInit};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tauri::State;

use crate::store::SessionEntry;
use crate::{creds, AppState};

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ImportSummary {
    pub imported: usize,
    pub passwords: usize,
    pub unsupported: Vec<String>,
    pub password_errors: Vec<String>,
    pub skipped: Vec<String>,
}

// ---------------------------------------------------------------------------
// .ini parsing
// ---------------------------------------------------------------------------

/// Parses `S:"Name"=value` style lines into a map keyed by `S:Name`.
/// Multi-line binary (`B:`) and list (`Z:`) values keep only their first line,
/// which is all the import needs.
pub fn parse_ini(text: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for raw in text.lines() {
        let line = raw.trim_end_matches('\r').trim_start_matches('\u{feff}');
        let b = line.as_bytes();
        if b.len() < 5 || b[1] != b':' || b[2] != b'"' {
            continue;
        }
        let t = b[0] as char;
        if !matches!(t, 'S' | 'D' | 'B' | 'Z') {
            continue;
        }
        let rest = &line[3..];
        if let Some(end) = rest.find("\"=") {
            let key = &rest[..end];
            let val = &rest[end + 2..];
            map.insert(format!("{t}:{key}"), val.to_string());
        }
    }
    map
}

fn dword(map: &HashMap<String, String>, key: &str) -> Option<u32> {
    map.get(key).and_then(|v| u32::from_str_radix(v.trim(), 16).ok())
}

// ---------------------------------------------------------------------------
// Password decryption
// ---------------------------------------------------------------------------

fn aes256_cbc_decrypt(key: &[u8], iv: &[u8], ct: &[u8]) -> Result<Vec<u8>, String> {
    if ct.is_empty() || ct.len() % 16 != 0 || iv.len() != 16 {
        return Err("bad ciphertext length".into());
    }
    let cipher = aes::Aes256::new_from_slice(key).map_err(|_| "bad key length".to_string())?;
    let mut prev = iv.to_vec();
    let mut out = Vec::with_capacity(ct.len());
    for chunk in ct.chunks(16) {
        let mut block = GenericArray::clone_from_slice(chunk);
        cipher.decrypt_block(&mut block);
        for i in 0..16 {
            out.push(block[i] ^ prev[i]);
        }
        prev = chunk.to_vec();
    }
    Ok(out)
}

fn blowfish_cbc_decrypt(key: &[u8], ct: &[u8]) -> Result<Vec<u8>, String> {
    if ct.is_empty() || ct.len() % 8 != 0 {
        return Err("bad ciphertext length".into());
    }
    let cipher: blowfish::Blowfish =
        blowfish::Blowfish::new_from_slice(key).map_err(|_| "bad key length".to_string())?;
    let mut prev = vec![0u8; 8];
    let mut out = Vec::with_capacity(ct.len());
    for chunk in ct.chunks(8) {
        let mut block = GenericArray::clone_from_slice(chunk);
        cipher.decrypt_block(&mut block);
        for i in 0..8 {
            out.push(block[i] ^ prev[i]);
        }
        prev = chunk.to_vec();
    }
    Ok(out)
}

/// `S:"Password V2"=02:<hex>` or `03:<hex>` (SecureCRT 7.3.3 and later).
pub fn decrypt_v2(value: &str, passphrase: &str) -> Result<String, String> {
    let (prefix, hexpart) = value.trim().split_once(':').ok_or("unknown format")?;
    let data = hex::decode(hexpart.trim()).map_err(|_| "not hex".to_string())?;
    let (key, iv, ct): (Vec<u8>, Vec<u8>, &[u8]) = match prefix {
        "02" => (
            Sha256::digest(passphrase.as_bytes()).to_vec(),
            vec![0u8; 16],
            &data[..],
        ),
        "03" => {
            if data.len() <= 16 {
                return Err("ciphertext too short".into());
            }
            let (salt, ct) = data.split_at(16);
            let mut kdf = [0u8; 48];
            bcrypt_pbkdf::bcrypt_pbkdf(passphrase, salt, 16, &mut kdf)
                .map_err(|e| format!("needs the SecureCRT configuration passphrase ({e:?})"))?;
            (kdf[..32].to_vec(), kdf[32..].to_vec(), ct)
        }
        other => return Err(format!("unsupported format {other}")),
    };
    let pt = aes256_cbc_decrypt(&key, &iv, ct)?;
    if pt.len() < 4 {
        return Err("decrypted data too short".into());
    }
    let len = u32::from_le_bytes([pt[0], pt[1], pt[2], pt[3]]) as usize;
    if pt.len() < 4 + len + 32 {
        return Err("wrong configuration passphrase".into());
    }
    let pw = &pt[4..4 + len];
    let digest = &pt[4 + len..4 + len + 32];
    if Sha256::digest(pw).as_slice() != digest {
        return Err("wrong configuration passphrase".into());
    }
    String::from_utf8(pw.to_vec()).map_err(|_| "password is not valid UTF-8".to_string())
}

const V1_KEY1: [u8; 16] = [
    0x24, 0xA6, 0x3D, 0xDE, 0x5B, 0xD3, 0xB3, 0x82, 0x9C, 0x7E, 0x06, 0xF4, 0x08, 0x16, 0xAA, 0x07,
];
const V1_KEY2: [u8; 16] = [
    0x5F, 0xB0, 0x45, 0xA2, 0x94, 0x17, 0xD9, 0x16, 0xC6, 0xC6, 0xA2, 0xFF, 0x06, 0x41, 0x82, 0xB7,
];

/// `S:"Password"=u<hex>` (older SecureCRT versions).
pub fn decrypt_v1(value: &str) -> Result<String, String> {
    let v = value.trim();
    let v = v.strip_prefix('u').unwrap_or(v);
    let data = hex::decode(v).map_err(|_| "not hex".to_string())?;
    if data.len() <= 8 || data.len() % 8 != 0 {
        return Err("ciphertext too short".into());
    }
    let outer = blowfish_cbc_decrypt(&V1_KEY1, &data)?;
    let inner = &outer[4..outer.len() - 4];
    let padded = blowfish_cbc_decrypt(&V1_KEY2, inner)?;
    let mut end = None;
    let mut i = 0;
    while i + 1 < padded.len() {
        if padded[i] == 0 && padded[i + 1] == 0 {
            end = Some(i);
            break;
        }
        i += 2;
    }
    let end = end.ok_or("no terminator")?;
    let units: Vec<u16> = padded[..end]
        .chunks(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16(&units).map_err(|_| "password is not valid UTF-16".to_string())
}

// ---------------------------------------------------------------------------
// Walking the folder
// ---------------------------------------------------------------------------

struct Found {
    entry: SessionEntry,
    password: Option<Result<String, String>>,
}

fn walk(dir: &Path, rel: &str, passphrase: &str, out: &mut Vec<Found>, skipped: &mut Vec<String>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        skipped.push(format!("{}: cannot read folder", dir.display()));
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let path = e.path();
        let name = e.file_name().to_string_lossy().to_string();
        if path.is_dir() {
            let sub = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
            walk(&path, &sub, passphrase, out, skipped);
            continue;
        }
        let Some(stem) = name.strip_suffix(".ini").or_else(|| name.strip_suffix(".INI")) else {
            continue;
        };
        if stem == "__FolderData__" || (rel.is_empty() && stem == "Default") {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            skipped.push(format!("{rel}/{name}: cannot read file"));
            continue;
        };
        let map = parse_ini(&String::from_utf8_lossy(&bytes));

        let protocol = map
            .get("S:Protocol Name")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| "SSH2".into());
        let is_ssh2 = protocol.eq_ignore_ascii_case("ssh2");
        let host = map.get("S:Hostname").cloned().unwrap_or_default().trim().to_string();
        let port = if is_ssh2 {
            dword(&map, "D:[SSH2] Port").unwrap_or(22)
        } else {
            dword(&map, "D:Port").unwrap_or(0)
        };
        let key_path = map
            .get("S:Identity Filename V2")
            .map(|v| v.split("::").next().unwrap_or("").trim().to_string())
            .unwrap_or_default();

        let password = match (map.get("S:Password V2"), map.get("S:Password")) {
            (Some(v2), _) if !v2.trim().is_empty() => Some(decrypt_v2(v2, passphrase)),
            (_, Some(v1)) if !v1.trim().is_empty() => Some(decrypt_v1(v1)),
            _ => None,
        };

        out.push(Found {
            entry: SessionEntry {
                name: stem.to_string(),
                folder: rel.to_string(),
                protocol: if is_ssh2 { "ssh2".into() } else { protocol.to_lowercase() },
                host,
                port: u16::try_from(port).unwrap_or(22),
                username: map.get("S:Username").cloned().unwrap_or_default().trim().to_string(),
                key_path,
                ..Default::default()
            },
            password,
        });
    }
}

#[tauri::command]
pub fn default_securecrt_path() -> String {
    let candidates: Vec<PathBuf> = [std::env::var("APPDATA").ok()]
        .into_iter()
        .flatten()
        .map(|a| PathBuf::from(a).join("VanDyke").join("Config").join("Sessions"))
        .collect();
    candidates
        .into_iter()
        .find(|p| p.is_dir())
        .map(|p| p.display().to_string())
        .unwrap_or_default()
}

#[tauri::command]
pub async fn import_securecrt(
    state: State<'_, AppState>,
    path: String,
    passphrase: Option<String>,
    import_passwords: bool,
) -> Result<ImportSummary, String> {
    let root = PathBuf::from(path.trim());
    if !root.is_dir() {
        return Err(format!("{} is not a folder", root.display()));
    }
    let passphrase = passphrase.unwrap_or_default();
    let mut found = Vec::new();
    let mut summary = ImportSummary::default();
    walk(&root, "", &passphrase, &mut found, &mut summary.skipped);
    if found.is_empty() {
        return Err("No SecureCRT session files (.ini) were found in that folder.".into());
    }

    let entries: Vec<SessionEntry> = found
        .iter()
        .map(|f| {
            let mut e = f.entry.clone();
            e.save_password = import_passwords && matches!(f.password, Some(Ok(_)));
            e
        })
        .collect();
    let stored = state.store.merge_imported(entries)?;

    for (f, s) in found.iter().zip(stored.iter()) {
        let label = if s.folder.is_empty() {
            s.name.clone()
        } else {
            format!("{}/{}", s.folder, s.name)
        };
        if s.protocol != "ssh2" {
            summary.unsupported.push(format!("{label} ({})", s.protocol));
        }
        if import_passwords {
            match &f.password {
                Some(Ok(pw)) => match creds::set(&s.id, pw) {
                    Ok(()) => summary.passwords += 1,
                    Err(e) => summary.password_errors.push(format!("{label}: {e}")),
                },
                Some(Err(e)) => summary.password_errors.push(format!("{label}: {e}")),
                None => {}
            }
        }
    }
    summary.imported = stored.len();
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Vectors made with the reference implementation
    // (github.com/HyperSine/how-does-SecureCRT-encrypt-password).
    #[test]
    fn v2_empty_passphrase() {
        let v = "02:72ab3f5d94b5227fff73a02d9471ff2a66e481aee5d2d6ff563f3f43c074152caa679fe243adfb44f51ae9cea7c3e0c471dcd91ff73dffd5d5acb3b0cfc0ae29";
        assert_eq!(decrypt_v2(v, "").unwrap(), "S3cret-Pässword!");
    }

    #[test]
    fn v2_with_passphrase() {
        let v = "02:c1b0b96e63f048b2ddd2d1317b343b8215e02ac302e2d844a6ea0cdab47af4969762b644223531a66c3b449818a9e848d973dae535ac31b87ec1598203f7cf58";
        assert_eq!(decrypt_v2(v, "my config pass").unwrap(), "hunter2");
        assert!(decrypt_v2(v, "wrong").is_err());
    }

    #[test]
    fn v1_blowfish() {
        let v = "ue70080a522d5441055b95e8060c943a7a7e624a10ea659fa0cc663e6393be614";
        assert_eq!(decrypt_v1(v).unwrap(), "router#pw");
    }

    #[test]
    fn parses_session_ini() {
        let ini = "\u{feff}S:\"Protocol Name\"=SSH2\r\nS:\"Hostname\"=192.223.11.230\r\nS:\"Username\"=root\r\nD:\"[SSH2] Port\"=000008cd\r\nB:\"Blob\"=00000004\r\n 01 02 03 04\r\n";
        let m = parse_ini(ini);
        assert_eq!(m.get("S:Hostname").unwrap(), "192.223.11.230");
        assert_eq!(m.get("S:Username").unwrap(), "root");
        assert_eq!(dword(&m, "D:[SSH2] Port"), Some(2253));
        assert_eq!(m.get("S:Protocol Name").unwrap(), "SSH2");
    }
}
