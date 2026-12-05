//! Saved passwords, stored in Windows Credential Manager under the
//! "SSHConsole" service, one entry per session id. Windows encrypts them
//! with the user's login.

const SERVICE: &str = "SSHConsole";

pub fn set(session_id: &str, password: &str) -> Result<(), String> {
    let entry = keyring::Entry::new(SERVICE, session_id).map_err(|e| e.to_string())?;
    entry.set_password(password).map_err(|e| e.to_string())
}

pub fn get(session_id: &str) -> Option<String> {
    let entry = keyring::Entry::new(SERVICE, session_id).ok()?;
    entry.get_password().ok()
}

pub fn delete(session_id: &str) {
    if let Ok(entry) = keyring::Entry::new(SERVICE, session_id) {
        let _ = entry.delete_credential();
    }
}
