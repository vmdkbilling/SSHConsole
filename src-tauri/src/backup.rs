//! Encrypted backup and restore of everything SSHConsole knows: sessions,
//! folders, settings, trusted host keys and saved passwords.
//!
//! The backup is one JSON file whose payload is encrypted with AES-256-GCM.
//! The key comes from the user's passphrase through Argon2id (64 MiB, 3
//! passes), so guessing the passphrase is slow. Without the passphrase the
//! file cannot be opened, and saved passwords are only ever in plain text
//! in memory.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use tauri::State;

use crate::store::Data;
use crate::{creds, AppState};

const FORMAT: &str = "sshconsole-backup";
const ARGON_M_KIB: u32 = 64 * 1024;
const ARGON_T: u32 = 3;
const ARGON_P: u32 = 1;

/// The file on disk. Everything secret is inside `ciphertext`.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Envelope {
    format: String,
    version: u32,
    kdf: String,
    m_kib: u32,
    t: u32,
    p: u32,
    salt: String,
    nonce: String,
    ciphertext: String,
}

/// What gets encrypted.
#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct Payload {
    app_version: String,
    exported_at_unix: u64,
    data: Data,
    known_hosts: String,
    /// Session id -> saved password.
    passwords: HashMap<String, String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupSummary {
    pub sessions: usize,
    pub passwords: usize,
    pub host_keys: usize,
}

fn derive_key(passphrase: &str, salt: &[u8], m: u32, t: u32, p: u32) -> Result<[u8; 32], String> {
    let params = Params::new(m, t, p, Some(32)).map_err(|e| format!("bad backup parameters: {e}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| format!("key derivation failed: {e}"))?;
    Ok(key)
}

fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf).map_err(|e| format!("no secure random numbers: {e}"))?;
    Ok(buf)
}

fn count_host_keys(text: &str) -> usize {
    text.lines()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .count()
}

#[tauri::command]
pub async fn export_backup(
    state: State<'_, AppState>,
    path: String,
    passphrase: String,
) -> Result<BackupSummary, String> {
    if passphrase.chars().count() < 8 {
        return Err("Use a passphrase of at least 8 characters.".into());
    }
    let data = state.store.snapshot();
    let mut passwords = HashMap::new();
    for s in data.sessions.iter().filter(|s| s.save_password) {
        if let Some(pw) = creds::get(&s.id) {
            passwords.insert(s.id.clone(), pw);
        }
    }
    let known_hosts = std::fs::read_to_string(state.ssh.known_hosts_path()).unwrap_or_default();
    let summary = BackupSummary {
        sessions: data.sessions.len(),
        passwords: passwords.len(),
        host_keys: count_host_keys(&known_hosts),
    };
    let payload = Payload {
        app_version: env!("CARGO_PKG_VERSION").into(),
        exported_at_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        data,
        known_hosts,
        passwords,
    };
    let plain = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;

    let salt: [u8; 16] = random()?;
    let nonce: [u8; 12] = random()?;
    let envelope = tauri::async_runtime::spawn_blocking(move || -> Result<Envelope, String> {
        let key = derive_key(&passphrase, &salt, ARGON_M_KIB, ARGON_T, ARGON_P)?;
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "bad key".to_string())?;
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce), plain.as_ref())
            .map_err(|_| "encryption failed".to_string())?;
        Ok(Envelope {
            format: FORMAT.into(),
            version: 1,
            kdf: "argon2id".into(),
            m_kib: ARGON_M_KIB,
            t: ARGON_T,
            p: ARGON_P,
            salt: B64.encode(salt),
            nonce: B64.encode(nonce),
            ciphertext: B64.encode(ct),
        })
    })
    .await
    .map_err(|e| e.to_string())??;

    let json = serde_json::to_string_pretty(&envelope).map_err(|e| e.to_string())?;
    std::fs::write(&path, json).map_err(|e| format!("Could not write {path}: {e}"))?;
    Ok(summary)
}

/// `mode` is "replace" (make this PC match the backup) or "merge" (add and
/// update sessions from the backup, keep everything else).
#[tauri::command]
pub async fn restore_backup(
    state: State<'_, AppState>,
    path: String,
    passphrase: String,
    mode: String,
) -> Result<BackupSummary, String> {
    let text = std::fs::read_to_string(&path).map_err(|e| format!("Could not read {path}: {e}"))?;
    let env: Envelope =
        serde_json::from_str(&text).map_err(|_| "This is not an SSHConsole backup file.".to_string())?;
    if env.format != FORMAT || env.kdf != "argon2id" {
        return Err("This is not an SSHConsole backup file.".into());
    }
    if env.version > 1 {
        return Err("This backup was made by a newer SSHConsole. Update SSHConsole first.".into());
    }
    let bad = |_| "The backup file is damaged.".to_string();
    let salt = B64.decode(&env.salt).map_err(bad)?;
    let nonce = B64.decode(&env.nonce).map_err(bad)?;
    let ct = B64.decode(&env.ciphertext).map_err(bad)?;
    if nonce.len() != 12 {
        return Err("The backup file is damaged.".into());
    }
    let (m, t, p) = (env.m_kib, env.t, env.p);

    let plain = tauri::async_runtime::spawn_blocking(move || -> Result<Vec<u8>, String> {
        let key = derive_key(&passphrase, &salt, m, t, p)?;
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "bad key".to_string())?;
        cipher
            .decrypt(Nonce::from_slice(&nonce), ct.as_ref())
            .map_err(|_| "Wrong passphrase, or the backup file is damaged.".to_string())
    })
    .await
    .map_err(|e| e.to_string())??;

    let payload: Payload = serde_json::from_slice(&plain).map_err(|_| "The backup file is damaged.".to_string())?;
    let summary = BackupSummary {
        sessions: payload.data.sessions.len(),
        passwords: payload.passwords.len(),
        host_keys: count_host_keys(&payload.known_hosts),
    };

    let kh_path = state.ssh.known_hosts_path().clone();
    if mode == "replace" {
        // Forget passwords of sessions that are not in the backup.
        let keep: Vec<String> = payload.data.sessions.iter().map(|s| s.id.clone()).collect();
        for s in state.store.snapshot().sessions {
            if !keep.contains(&s.id) {
                creds::delete(&s.id);
            }
        }
        state.store.replace_all(payload.data)?;
        std::fs::write(&kh_path, &payload.known_hosts).map_err(|e| e.to_string())?;
    } else {
        state.store.merge_restored(payload.data)?;
        let mut current = std::fs::read_to_string(&kh_path).unwrap_or_default();
        let existing: Vec<String> = current.lines().map(|l| l.trim().to_string()).collect();
        for line in payload.known_hosts.lines() {
            let l = line.trim();
            if !l.is_empty() && !existing.iter().any(|e| e == l) {
                if !current.is_empty() && !current.ends_with('\n') {
                    current.push('\n');
                }
                current.push_str(l);
                current.push('\n');
            }
        }
        std::fs::write(&kh_path, current).map_err(|e| e.to_string())?;
    }

    let mut failures = Vec::new();
    for (id, pw) in &payload.passwords {
        if let Err(e) = creds::set(id, pw) {
            failures.push(e);
            let _ = state.store.set_save_password(id, false);
        }
    }
    if !failures.is_empty() {
        return Err(format!(
            "Sessions were restored, but {} password(s) could not be saved to Credential Manager: {}",
            failures.len(),
            failures.join("; ")
        ));
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_wrong_passphrase() {
        let salt = [7u8; 16];
        let nonce = [9u8; 12];
        // Small parameters keep the test fast; the format stores them.
        let key = derive_key("correct horse", &salt, 1024, 1, 1).unwrap();
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let ct = cipher.encrypt(Nonce::from_slice(&nonce), b"hello".as_ref()).unwrap();
        let back = cipher.decrypt(Nonce::from_slice(&nonce), ct.as_ref()).unwrap();
        assert_eq!(back, b"hello");

        let wrong = derive_key("wrong horse", &salt, 1024, 1, 1).unwrap();
        let cipher = Aes256Gcm::new_from_slice(&wrong).unwrap();
        assert!(cipher.decrypt(Nonce::from_slice(&nonce), ct.as_ref()).is_err());
    }
}
