//! The SFTP button: opens WinSCP already logged in to the same server.
//!
//! The password is handed over through a short-lived temporary file
//! (WinSCP's /passwordsfromfiles switch) so it never appears on a command
//! line, and the file is deleted a few seconds later.

use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use tauri::State;

use crate::store::SessionEntry;
use crate::{creds, AppState};

fn find_winscp(configured: &str) -> Option<PathBuf> {
    let configured = configured.trim();
    if !configured.is_empty() {
        let p = PathBuf::from(configured);
        return if p.is_file() { Some(p) } else { None };
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    for var in ["ProgramFiles(x86)", "ProgramFiles", "ProgramW6432"] {
        if let Ok(base) = std::env::var(var) {
            candidates.push(PathBuf::from(base).join("WinSCP").join("WinSCP.exe"));
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        candidates.push(PathBuf::from(local).join("Programs").join("WinSCP").join("WinSCP.exe"));
    }
    candidates.into_iter().find(|p| p.is_file())
}

/// WinSCP only reads PuTTY .ppk keys. Use the key itself if it is a .ppk,
/// otherwise a .ppk copy saved next to it (e.g. `id_ecdsa` -> `id_ecdsa.ppk`).
fn winscp_key(path: &str) -> Option<String> {
    let path = path.trim();
    let p = PathBuf::from(path);
    if p.extension().map(|e| e.eq_ignore_ascii_case("ppk")).unwrap_or(false) {
        return Some(path.to_string());
    }
    [PathBuf::from(format!("{path}.ppk")), p.with_extension("ppk")]
        .into_iter()
        .find(|c| c.is_file())
        .map(|c| c.display().to_string())
}

fn host_for_url(host: &str) -> String {
    let h = host.trim();
    if h.contains(':') && !h.starts_with('[') {
        format!("[{h}]") // IPv6 literal
    } else {
        h.to_string()
    }
}

#[tauri::command]
pub async fn open_winscp(
    state: State<'_, AppState>,
    session: SessionEntry,
    tab_id: Option<String>,
) -> Result<Option<String>, String> {
    let settings = state.store.settings();
    let exe = find_winscp(&settings.winscp_path).ok_or_else(|| {
        "WinSCP was not found. Install it, or set its location in Settings.".to_string()
    })?;
    if session.host.trim().is_empty() {
        return Err("This session has no host name.".into());
    }
    let port = if session.port == 0 { 22 } else { session.port };

    // Prefer the password the open tab logged in with, then a saved one.
    let mut password = None;
    if let Some(tab) = tab_id.as_deref() {
        password = state.ssh.tab_password(tab).await;
    }
    if password.is_none() && session.save_password {
        password = creds::get(&session.id);
    }

    let mut cmd = Command::new(exe);
    cmd.arg(format!("sftp://{}:{}/", host_for_url(&session.host), port));
    if !session.username.trim().is_empty() {
        cmd.arg(format!("/username={}", session.username.trim()));
    }
    let mut temp_file = None;
    if let Some(pw) = password {
        let path = std::env::temp_dir().join(format!("sshconsole-{}.txt", uuid::Uuid::new_v4()));
        std::fs::write(&path, pw.as_bytes()).map_err(|e| e.to_string())?;
        cmd.arg(format!("/password={}", path.display()));
        cmd.arg("/passwordsfromfiles");
        temp_file = Some(path);
    }
    let mut note = None;
    if !session.key_path.trim().is_empty() {
        match winscp_key(&session.key_path) {
            Some(ppk) => {
                cmd.arg(format!("/privatekey={ppk}"));
            }
            None => {
                let key = session.key_path.trim();
                note = Some(format!(
                    "WinSCP can only use keys in PuTTY's .ppk format, and {key} is not one.\n\n\
                     To fix it once: in WinSCP choose Tools > Run PuTTYgen, click Load and open \
                     {key}, then click Save private key and save it as\n{key}.ppk\n\n\
                     SSHConsole will then hand that .ppk to WinSCP automatically."
                ));
            }
        }
    }
    if !session.name.trim().is_empty() {
        cmd.arg(format!("/sessionname={}", session.name.trim()));
    }

    let spawned = cmd.spawn();
    if let Some(path) = temp_file {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(20));
            let _ = std::fs::remove_file(path);
        });
    }
    spawned
        .map(|_| note)
        .map_err(|e| format!("Could not start WinSCP: {e}"))
}
