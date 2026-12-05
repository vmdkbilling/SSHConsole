# SSHConsole

A tabbed SSH terminal for Windows with post-quantum key exchange built in. It's meant as a replacement for SecureCRT.

- **Post-quantum by default.** Every connection tries `mlkem768x25519-sha256` first, then `sntrup761x25519-sha512`. Each tab shows a **PQ** or **Classical** badge, and the status bar shows the negotiated key exchange, cipher and host key.
- **SSH is built in.** The SSH client is compiled into the app, using the [russh](https://github.com/Eugeny/russh) library. Nothing else needs to be installed.
- **Passwords work.** It supports password and keyboard-interactive logins, optionally saved in Windows Credential Manager. It also supports private keys: OpenSSH, PEM, PKCS#8 and PuTTY `.ppk`, including encrypted ones.
- **SecureCRT import.** Point it at SecureCRT's `Sessions` folder and it brings over your folders, hosts, ports, usernames, key files and saved passwords.
- **One-click SFTP.** The **SFTP** button opens WinSCP already logged in to the server in the current tab.
- **Session manager.** Sessions are organized in folders, with a filter box, drag and drop, and right-click menus.

## Download

Every push to `main` builds Windows binaries on GitHub Actions. Open the **Actions** tab, select the latest successful run, and download **SSHConsole-windows**. It contains:

- `SSHConsole_x.y.z_x64_en-US.msi`: the Windows installer
- `SSHConsole_x.y.z_x64-setup.exe`: an alternative installer
- `SSHConsole-portable.exe`: runs without installing

Pushing a tag such as `v0.1.0` also publishes these files as a GitHub Release.

The binaries are not code-signed. The first time you run one, Windows SmartScreen shows a warning. Click **More info**, then **Run anyway**.

## Key exchange policies (per session)

| Policy | Key exchange offered |
|---|---|
| Post-quantum preferred (default) | ML-KEM and sntrup761 hybrids first, then curve25519, ECDH and DH group exchange |
| Post-quantum only | ML-KEM and sntrup761 hybrids only. Refuses any server that can't do them. |
| Legacy compatible | Everything above, plus SHA-1 DH groups, AES-CBC and HMAC-SHA1, for old network gear |

## Importing from SecureCRT

1. Click **Import SecureCRT**.
2. Choose the `Sessions` folder. By default it is `%APPDATA%\VanDyke\Config\Sessions`. If you moved SecureCRT's configuration folder, choose that location instead, for example `D:\VanDykeSettings\Sessions`.
3. If you set a configuration passphrase in SecureCRT, enter it. Otherwise leave the field blank.

Saved passwords are decrypted and stored in Windows Credential Manager under the `SSHConsole` service. They are never written to disk in plain text. Importing again updates existing sessions instead of creating duplicates.

Telnet and serial sessions are imported so that nothing is lost, but they are marked as not supported yet.

## Keyboard and mouse

| Action | Shortcut |
|---|---|
| Copy | Select text (copy on select), or Ctrl+Shift+C |
| Paste | Right-click, Ctrl+Shift+V or Shift+Insert |
| Next / previous tab | Ctrl+Tab / Ctrl+Shift+Tab |
| Close tab | Ctrl+Shift+W, or middle-click the tab |
| Open in WinSCP | Ctrl+Shift+S |
| Filter sessions | Ctrl+Shift+F |
| Reconnect a closed tab | Press Enter in it |

## Where things are stored

- Sessions and settings: `%APPDATA%\com.vmdkbilling.sshconsole\sessions.json`
- Trusted host keys: `%APPDATA%\com.vmdkbilling.sshconsole\known_hosts`, in OpenSSH format
- Passwords: Windows Credential Manager, under the `SSHConsole` service

## Backup and moving to a new PC

Click **Backup**, then **Create backup...**. This writes one `.sshcbackup` file containing:

- your sessions and folders
- your settings
- your trusted host keys
- your saved passwords

The file is encrypted with AES-256-GCM, using a key derived from your passphrase with Argon2id. Keep the passphrase safe: without it, nobody can open the backup, including you.

To restore on the new PC, install SSHConsole and click **Backup**, then **Restore from backup...**. Saved passwords go straight back into Credential Manager.

## Building locally

You need Node.js 20 or later, a Rust stable toolchain, and the Visual Studio C++ build tools.

```
npm install
npx tauri icon app-icon.png
npx tauri build
```

`npx tauri dev` runs the app with live reload.
