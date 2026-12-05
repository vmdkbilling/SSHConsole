//! Saved sessions, folders and settings, kept as JSON in the app's config
//! folder (%APPDATA%\com.vmdkbilling.sshconsole\sessions.json).
//! Passwords are never written here; see `creds`.

use std::path::PathBuf;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tauri::State;

use crate::{creds, AppState};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SessionEntry {
    pub id: String,
    pub name: String,
    /// Folder path using "/" separators; "" is the top level.
    pub folder: String,
    /// "ssh2" for sessions this app can open. Imported telnet/serial/etc.
    /// sessions keep their original protocol name so they are not lost.
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    /// Optional private key file (OpenSSH, PEM, PKCS#8 or PuTTY .ppk).
    pub key_path: String,
    /// "pq-preferred", "pq-only" or "legacy".
    pub kex_policy: String,
    /// True when a password for this session is in Credential Manager.
    pub save_password: bool,
    pub notes: String,
}

impl Default for SessionEntry {
    fn default() -> Self {
        SessionEntry {
            id: String::new(),
            name: String::new(),
            folder: String::new(),
            protocol: "ssh2".into(),
            host: String::new(),
            port: 22,
            username: String::new(),
            key_path: String::new(),
            kex_policy: "pq-preferred".into(),
            save_password: false,
            notes: String::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub winscp_path: String,
    pub font_family: String,
    pub font_size: u32,
    pub scrollback: u32,
    pub copy_on_select: bool,
    pub right_click_paste: bool,
    /// Ask before pasting text that contains line breaks.
    pub confirm_multiline_paste: bool,
    /// "light" (white background, the default) or "dark".
    pub terminal_theme: String,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            winscp_path: String::new(),
            font_family: "Cascadia Mono, Consolas, 'Courier New', monospace".into(),
            font_size: 14,
            scrollback: 10000,
            copy_on_select: true,
            right_click_paste: true,
            confirm_multiline_paste: true,
            terminal_theme: "light".into(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Data {
    pub sessions: Vec<SessionEntry>,
    /// Folders that exist even when empty.
    pub folders: Vec<String>,
    pub settings: Settings,
}

pub struct Store {
    file: PathBuf,
    data: Mutex<Data>,
}

pub fn normalize_folder(f: &str) -> String {
    f.replace('\\', "/")
        .split('/')
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("/")
}

fn in_folder(folder: &str, root: &str) -> bool {
    folder == root || folder.starts_with(&format!("{root}/"))
}

impl Store {
    pub fn load(dir: PathBuf) -> Store {
        let file = dir.join("sessions.json");
        let mut data: Data = std::fs::read_to_string(&file)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        for s in data.sessions.iter_mut() {
            if s.port == 0 {
                s.port = 22;
            }
            if s.kex_policy.is_empty() {
                s.kex_policy = "pq-preferred".into();
            }
            if s.protocol.is_empty() {
                s.protocol = "ssh2".into();
            }
            s.folder = normalize_folder(&s.folder);
        }
        Store {
            file,
            data: Mutex::new(data),
        }
    }

    fn save(&self, data: &Data) -> Result<(), String> {
        let json = serde_json::to_string_pretty(data).map_err(|e| e.to_string())?;
        let tmp = self.file.with_extension("json.tmp");
        std::fs::write(&tmp, json).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &self.file).map_err(|e| e.to_string())
    }

    fn with<T>(&self, f: impl FnOnce(&mut Data) -> T) -> Result<T, String> {
        let mut data = self.data.lock().map_err(|_| "state lock poisoned".to_string())?;
        let out = f(&mut data);
        self.save(&data)?;
        Ok(out)
    }

    pub fn snapshot(&self) -> Data {
        self.data.lock().map(|d| d.clone()).unwrap_or_default()
    }

    pub fn settings(&self) -> Settings {
        self.snapshot().settings
    }

    pub fn get(&self, id: &str) -> Option<SessionEntry> {
        self.snapshot().sessions.into_iter().find(|s| s.id == id)
    }

    pub fn upsert(&self, mut session: SessionEntry) -> Result<SessionEntry, String> {
        if session.id.is_empty() {
            session.id = uuid::Uuid::new_v4().to_string();
        }
        if session.port == 0 {
            session.port = 22;
        }
        session.folder = normalize_folder(&session.folder);
        self.with(|d| {
            if let Some(existing) = d.sessions.iter_mut().find(|s| s.id == session.id) {
                *existing = session.clone();
            } else {
                d.sessions.push(session.clone());
            }
            session
        })
    }

    pub fn set_save_password(&self, id: &str, saved: bool) -> Result<(), String> {
        self.with(|d| {
            if let Some(s) = d.sessions.iter_mut().find(|s| s.id == id) {
                s.save_password = saved;
            }
        })
    }

    /// Replace everything with restored data.
    pub fn replace_all(&self, new: Data) -> Result<(), String> {
        self.with(|d| *d = new)
    }

    /// Add or update restored sessions (matched by id) and folders, keeping
    /// current settings and any sessions the backup doesn't know about.
    pub fn merge_restored(&self, new: Data) -> Result<(), String> {
        self.with(|d| {
            for s in new.sessions {
                if let Some(existing) = d.sessions.iter_mut().find(|e| e.id == s.id) {
                    *existing = s;
                } else {
                    d.sessions.push(s);
                }
            }
            for f in new.folders {
                if !d.folders.contains(&f) {
                    d.folders.push(f);
                }
            }
        })
    }

    /// Insert or update imported sessions, matching on folder + name so a
    /// second import updates rather than duplicates. Returns the stored
    /// entries (with their ids) in the same order.
    pub fn merge_imported(&self, incoming: Vec<SessionEntry>) -> Result<Vec<SessionEntry>, String> {
        self.with(|d| {
            let mut out = Vec::with_capacity(incoming.len());
            for mut s in incoming {
                s.folder = normalize_folder(&s.folder);
                if let Some(existing) = d
                    .sessions
                    .iter_mut()
                    .find(|e| e.folder == s.folder && e.name == s.name)
                {
                    s.id = existing.id.clone();
                    // Keep the user's choices that the import doesn't know about.
                    s.kex_policy = existing.kex_policy.clone();
                    s.notes = existing.notes.clone();
                    s.save_password = s.save_password || existing.save_password;
                    *existing = s.clone();
                } else {
                    s.id = uuid::Uuid::new_v4().to_string();
                    d.sessions.push(s.clone());
                }
                if !s.folder.is_empty() && !d.folders.contains(&s.folder) {
                    d.folders.push(s.folder.clone());
                }
                out.push(s);
            }
            out
        })
    }
}

type CmdResult<T> = Result<T, String>;

#[tauri::command]
pub fn get_state(state: State<'_, AppState>) -> Data {
    state.store.snapshot()
}

#[tauri::command]
pub fn save_session(state: State<'_, AppState>, session: SessionEntry) -> CmdResult<SessionEntry> {
    let f = normalize_folder(&session.folder);
    let saved = state.store.upsert(session)?;
    if !f.is_empty() {
        state.store.with(|d| {
            if !d.folders.contains(&f) {
                d.folders.push(f.clone());
            }
        })?;
    }
    Ok(saved)
}

#[tauri::command]
pub fn delete_session(state: State<'_, AppState>, id: String) -> CmdResult<()> {
    creds::delete(&id);
    state.store.with(|d| d.sessions.retain(|s| s.id != id))
}

#[tauri::command]
pub fn save_settings(state: State<'_, AppState>, settings: Settings) -> CmdResult<()> {
    state.store.with(|d| d.settings = settings)
}

#[tauri::command]
pub fn add_folder(state: State<'_, AppState>, path: String) -> CmdResult<()> {
    let p = normalize_folder(&path);
    if p.is_empty() {
        return Err("Folder name is empty".into());
    }
    state.store.with(|d| {
        if !d.folders.contains(&p) {
            d.folders.push(p);
        }
    })
}

#[tauri::command]
pub fn rename_folder(state: State<'_, AppState>, from: String, to: String) -> CmdResult<()> {
    let from = normalize_folder(&from);
    let to = normalize_folder(&to);
    if from.is_empty() || to.is_empty() {
        return Err("Folder name is empty".into());
    }
    let remap = |f: &str| -> String {
        if f == from {
            to.clone()
        } else {
            format!("{}{}", to, &f[from.len()..])
        }
    };
    state.store.with(|d| {
        for s in d.sessions.iter_mut() {
            if in_folder(&s.folder, &from) {
                s.folder = remap(&s.folder);
            }
        }
        for f in d.folders.iter_mut() {
            if in_folder(f, &from) {
                *f = remap(f);
            }
        }
        d.folders.sort();
        d.folders.dedup();
    })
}

/// Deletes a folder, its subfolders and every session inside them.
#[tauri::command]
pub fn delete_folder(state: State<'_, AppState>, path: String) -> CmdResult<()> {
    let p = normalize_folder(&path);
    if p.is_empty() {
        return Err("Cannot delete the top level".into());
    }
    let doomed: Vec<String> = state
        .store
        .snapshot()
        .sessions
        .iter()
        .filter(|s| in_folder(&s.folder, &p))
        .map(|s| s.id.clone())
        .collect();
    for id in &doomed {
        creds::delete(id);
    }
    state.store.with(|d| {
        d.sessions.retain(|s| !in_folder(&s.folder, &p));
        d.folders.retain(|f| !in_folder(f, &p));
    })
}

/// Save (Some) or forget (None) the password for a session.
#[tauri::command]
pub fn set_session_password(
    state: State<'_, AppState>,
    id: String,
    password: Option<String>,
) -> CmdResult<()> {
    match password {
        Some(pw) => {
            creds::set(&id, &pw)?;
            state.store.set_save_password(&id, true)
        }
        None => {
            creds::delete(&id);
            state.store.set_save_password(&id, false)
        }
    }
}
