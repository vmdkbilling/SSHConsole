// Hide the console window in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod backup;
mod creds;
mod securecrt;
mod ssh;
mod store;
mod winscp;

use std::sync::Arc;

use tauri::Manager;

/// Shared application state, available to every command.
pub struct AppState {
    pub ssh: ssh::SshManager,
    pub store: Arc<store::Store>,
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .setup(|app| {
            let dir = app.path().app_config_dir()?;
            std::fs::create_dir_all(&dir)?;
            let store = Arc::new(store::Store::load(dir.clone()));
            let ssh = ssh::SshManager::new(dir.join("known_hosts"));
            app.manage(AppState { ssh, store });
            Ok(())
        })
        .on_window_event(|window, event| {
            // Close every SSH session cleanly before the window goes away.
            if let tauri::WindowEvent::CloseRequested { .. } = event {
                let mgr = window.state::<AppState>().ssh.clone();
                tauri::async_runtime::block_on(async move {
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), mgr.disconnect_all()).await;
                });
            }
        })
        .invoke_handler(tauri::generate_handler![
            store::get_state,
            store::save_session,
            store::delete_session,
            store::save_settings,
            store::add_folder,
            store::rename_folder,
            store::delete_folder,
            store::set_session_password,
            ssh::ssh_connect,
            ssh::ssh_write,
            ssh::ssh_resize,
            ssh::ssh_disconnect,
            ssh::answer_prompt,
            ssh::host_keys,
            ssh::clear_host_key,
            securecrt::default_securecrt_path,
            securecrt::import_securecrt,
            winscp::open_winscp,
            backup::export_backup,
            backup::restore_backup,
        ])
        .run(tauri::generate_context!())
        .expect("error while running SSHConsole");
}
