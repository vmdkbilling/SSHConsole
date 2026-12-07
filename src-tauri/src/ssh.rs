//! The built-in SSH client: one russh connection per terminal tab.
//!
//! Key exchange is post-quantum first (ML-KEM hybrid, then sntrup761), with
//! a per-session policy that controls whether classical fallbacks are
//! allowed. The negotiated algorithms are reported to the UI so every tab can
//! show whether it is post-quantum protected.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use russh::client::{self, AuthResult, KeyboardInteractiveAuthResponse};
use russh::keys::{known_hosts, Algorithm, EcdsaCurve, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate};
use russh::{cipher, kex, mac, ChannelMsg, ChannelWriteHalf, Disconnect, MethodKind, MethodSet, Preferred};
use serde::Serialize;
use tauri::ipc::Channel;
use tauri::State;
use tokio::sync::{oneshot, Mutex};

use crate::store::SessionEntry;
use crate::{creds, AppState};

// ---------------------------------------------------------------------------
// Events sent to the UI over a per-tab channel
// ---------------------------------------------------------------------------

#[derive(Clone, Serialize)]
pub struct PromptField {
    pub label: String,
    pub echo: bool,
}

#[derive(Clone, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum SshEvent {
    Status {
        message: String,
    },
    /// Terminal output, base64 encoded so binary data survives.
    Data {
        b64: String,
    },
    /// Negotiated algorithms (sent after every key exchange).
    Kex {
        kex: String,
        cipher: String,
        mac: String,
        host_key: String,
        pq: bool,
    },
    /// The backend needs an answer from the user (see `answer_prompt`).
    Prompt {
        id: u64,
        kind: String,
        title: String,
        message: String,
        fields: Vec<PromptField>,
    },
    Banner {
        text: String,
    },
    /// How the user was authenticated, e.g. "Private key" or "Password".
    Auth {
        method: String,
    },
    Connected,
    Closed {
        reason: String,
    },
    Error {
        message: String,
    },
}

type PromptMap = Arc<std::sync::Mutex<HashMap<u64, oneshot::Sender<Option<Vec<String>>>>>>;

#[derive(Clone)]
struct Prompter {
    map: PromptMap,
    next: Arc<AtomicU64>,
    chan: Channel<SshEvent>,
}

impl Prompter {
    /// Ask the user something and wait for the answer. `None` means cancelled.
    async fn ask(
        &self,
        kind: &str,
        title: &str,
        message: &str,
        fields: Vec<PromptField>,
    ) -> Option<Vec<String>> {
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        if let Ok(mut m) = self.map.lock() {
            m.insert(id, tx);
        }
        let _ = self.chan.send(SshEvent::Prompt {
            id,
            kind: kind.into(),
            title: title.into(),
            message: message.into(),
            fields,
        });
        rx.await.ok().flatten()
    }
}

fn field(label: &str, echo: bool) -> PromptField {
    PromptField {
        label: label.into(),
        echo,
    }
}

// ---------------------------------------------------------------------------
// Connection manager
// ---------------------------------------------------------------------------

struct Conn {
    handle: Mutex<client::Handle<Client>>,
    writer: Mutex<ChannelWriteHalf<client::Msg>>,
    /// Password that authenticated this connection, kept in memory only so
    /// the SFTP button can log WinSCP in without asking again.
    password: Option<String>,
}

#[derive(Clone)]
pub struct SshManager {
    conns: Arc<Mutex<HashMap<String, Arc<Conn>>>>,
    cancelled: Arc<Mutex<HashSet<String>>>,
    prompts: PromptMap,
    next_prompt: Arc<AtomicU64>,
    known_hosts: PathBuf,
}

impl SshManager {
    pub fn new(known_hosts: PathBuf) -> Self {
        SshManager {
            conns: Arc::new(Mutex::new(HashMap::new())),
            cancelled: Arc::new(Mutex::new(HashSet::new())),
            prompts: Arc::new(std::sync::Mutex::new(HashMap::new())),
            next_prompt: Arc::new(AtomicU64::new(1)),
            known_hosts,
        }
    }

    fn prompter(&self, chan: Channel<SshEvent>) -> Prompter {
        Prompter {
            map: self.prompts.clone(),
            next: self.next_prompt.clone(),
            chan,
        }
    }

    async fn get(&self, tab: &str) -> Option<Arc<Conn>> {
        self.conns.lock().await.get(tab).cloned()
    }

    /// Send a clean SSH disconnect to every open connection (used when the
    /// app is closing).
    pub async fn disconnect_all(&self) {
        let conns: Vec<Arc<Conn>> = self.conns.lock().await.drain().map(|(_, c)| c).collect();
        for c in conns {
            let h = c.handle.lock().await;
            let _ = h
                .disconnect(Disconnect::ByApplication, "SSHConsole closed", "en")
                .await;
        }
        // Give the connection tasks a moment to put the messages on the wire.
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    pub fn known_hosts_path(&self) -> &PathBuf {
        &self.known_hosts
    }

    /// Password used by a live tab, if it logged in with one.
    pub async fn tab_password(&self, tab: &str) -> Option<String> {
        self.get(tab).await.and_then(|c| c.password.clone())
    }
}

// ---------------------------------------------------------------------------
// Algorithm policy
// ---------------------------------------------------------------------------

const PQ_KEX: &[kex::Name] = &[
    kex::MLKEM768X25519_SHA256,
    kex::SNTRUP761X25519_SHA512,
    kex::SNTRUP761X25519_SHA512_OPENSSH,
    kex::MLKEM1024NISTP384_SHA384,
    kex::MLKEM768NISTP256_SHA256,
];

const CLASSICAL_KEX: &[kex::Name] = &[
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::ECDH_SHA2_NISTP521,
    kex::ECDH_SHA2_NISTP384,
    kex::ECDH_SHA2_NISTP256,
    kex::DH_GEX_SHA256,
    kex::DH_G18_SHA512,
    kex::DH_G16_SHA512,
    kex::DH_G14_SHA256,
];

/// Old network gear (older Junos, OOB consoles) may only speak these.
const LEGACY_KEX: &[kex::Name] = &[kex::DH_G14_SHA1, kex::DH_GEX_SHA1, kex::DH_G1_SHA1];

const EXT_KEX: &[kex::Name] = &[
    kex::EXTENSION_SUPPORT_AS_CLIENT,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
];

const MODERN_CIPHERS: &[cipher::Name] = &[
    cipher::CHACHA20_POLY1305,
    cipher::AES_256_GCM,
    cipher::AES_128_GCM,
    cipher::AES_256_CTR,
    cipher::AES_192_CTR,
    cipher::AES_128_CTR,
];

const LEGACY_CIPHERS: &[cipher::Name] = &[cipher::AES_256_CBC, cipher::AES_192_CBC, cipher::AES_128_CBC];

const MODERN_MACS: &[mac::Name] = &[
    mac::HMAC_SHA512_ETM,
    mac::HMAC_SHA256_ETM,
    mac::HMAC_SHA512,
    mac::HMAC_SHA256,
];

const LEGACY_MACS: &[mac::Name] = &[mac::HMAC_SHA1_ETM, mac::HMAC_SHA1];

fn preferred_for(policy: &str) -> Preferred {
    let mut kexes: Vec<kex::Name> = PQ_KEX.to_vec();
    let mut ciphers: Vec<cipher::Name> = MODERN_CIPHERS.to_vec();
    let mut macs: Vec<mac::Name> = MODERN_MACS.to_vec();
    match policy {
        "pq-only" => {}
        "legacy" => {
            kexes.extend_from_slice(CLASSICAL_KEX);
            kexes.extend_from_slice(LEGACY_KEX);
            ciphers.extend_from_slice(LEGACY_CIPHERS);
            macs.extend_from_slice(LEGACY_MACS);
        }
        _ => kexes.extend_from_slice(CLASSICAL_KEX),
    }
    kexes.extend_from_slice(EXT_KEX);
    Preferred {
        kex: Cow::Owned(kexes),
        cipher: Cow::Owned(ciphers),
        mac: Cow::Owned(macs),
        ..Preferred::DEFAULT
    }
}

/// Host key algorithms, most preferred first: post-quantum hybrid
/// signatures, then P-384/P-521 and RSA (the NSA's interim choices), then
/// Ed25519 and P-256.
fn host_key_preference() -> Vec<Algorithm> {
    vec![
        Algorithm::MlDsa87P384,
        Algorithm::MlDsa44Ed25519,
        Algorithm::Ecdsa { curve: EcdsaCurve::NistP384 },
        Algorithm::Ecdsa { curve: EcdsaCurve::NistP521 },
        Algorithm::Rsa { hash: Some(HashAlg::Sha512) },
        Algorithm::Rsa { hash: Some(HashAlg::Sha256) },
        Algorithm::Ed25519,
        Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 },
        Algorithm::Rsa { hash: None },
    ]
}

fn key_type_of(a: &Algorithm) -> String {
    match a {
        Algorithm::Rsa { .. } => "ssh-rsa".to_string(),
        other => other.to_string(),
    }
}

/// Like OpenSSH: for a server we already trust, ask first for the key types
/// we have saved for it (so no new "unknown host key" prompt); for a new
/// server, use the preference order above.
fn host_key_order(known_types: &[String]) -> Vec<Algorithm> {
    let (mut first, rest): (Vec<Algorithm>, Vec<Algorithm>) = host_key_preference()
        .into_iter()
        .partition(|a| known_types.iter().any(|k| *k == key_type_of(a)));
    first.extend(rest);
    first
}

fn is_pq(kex_name: &str) -> bool {
    kex_name.starts_with("mlkem") || kex_name.starts_with("sntrup")
}

// ---------------------------------------------------------------------------
// russh handler: host key checks, banners, negotiated algorithms
// ---------------------------------------------------------------------------

struct Client {
    host: String,
    port: u16,
    known_hosts: PathBuf,
    prompter: Prompter,
    chan: Channel<SshEvent>,
}

fn host_label(host: &str, port: u16) -> String {
    if port == 22 {
        host.to_string()
    } else {
        format!("[{host}]:{port}")
    }
}

/// Remove known_hosts lines recorded for this host so a replaced key can be learned.
fn forget_host(path: &PathBuf, host: &str, port: u16) -> std::io::Result<()> {
    let label = host_label(host, port);
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(_) => return Ok(()),
    };
    let kept: Vec<&str> = text
        .lines()
        .filter(|line| {
            let hosts = line.split(' ').next().unwrap_or("");
            !hosts.split(',').any(|h| h == label)
        })
        .collect();
    let mut out = kept.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    std::fs::write(path, out)
}

impl Client {
    async fn verify(&mut self, key: &PublicKey) -> Result<bool, russh::Error> {
        let fp = key.fingerprint(HashAlg::Sha256).to_string();
        let algo = key.algorithm().to_string();
        let label = host_label(&self.host, self.port);

        let changed = match known_hosts::check_known_hosts_path(&self.host, self.port, key, &self.known_hosts) {
            Ok(true) => return Ok(true),
            Ok(false) => false,
            Err(russh::keys::Error::KeyChanged { .. }) => true,
            Err(e) => {
                let _ = self.chan.send(SshEvent::Status {
                    message: format!("Could not read known hosts file: {e}"),
                });
                false
            }
        };

        let (kind, title, message) = if changed {
            (
                "hostkey-changed",
                "WARNING: host key has changed",
                format!(
                    "The {algo} host key for {label} is different from the one you trusted before.\n\n\
                     This can mean someone is intercepting the connection, or the server was \
                     reinstalled or had its keys replaced.\n\nNew fingerprint:\n{fp}\n\n\
                     Only continue if you know why the key changed."
                ),
            )
        } else {
            (
                "hostkey-new",
                "Unknown host key",
                format!(
                    "{label} is not in your trusted hosts yet.\n\nKey type: {algo}\nFingerprint:\n{fp}\n\n\
                     Check the fingerprint against the server (ssh-keygen -lf /etc/ssh/ssh_host_*_key.pub) \
                     before trusting it."
                ),
            )
        };

        // Answers: ["save"] = trust and remember, ["once"] = trust this time only.
        let answer = self.prompter.ask(kind, title, &message, vec![]).await;
        match answer.as_ref().and_then(|v| v.first()).map(|s| s.as_str()) {
            Some("save") => {
                if changed {
                    let _ = forget_host(&self.known_hosts, &self.host, self.port);
                }
                if let Err(e) =
                    known_hosts::learn_known_hosts_path(&self.host, self.port, key, &self.known_hosts)
                {
                    let _ = self.chan.send(SshEvent::Status {
                        message: format!("Could not save host key: {e}"),
                    });
                }
                Ok(true)
            }
            Some("once") => Ok(true),
            _ => Ok(false),
        }
    }
}

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                let key = key.clone();
                self.verify(&key).await
            }
            PublicKeyOrCertificate::Certificate(_) => {
                let _ = self.chan.send(SshEvent::Error {
                    message: "The server presented a host certificate, which is not supported yet.".into(),
                });
                Ok(false)
            }
        }
    }

    async fn auth_banner(&mut self, banner: &str, _session: &mut client::Session) -> Result<(), Self::Error> {
        let _ = self.chan.send(SshEvent::Banner {
            text: banner.to_string(),
        });
        Ok(())
    }

    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &russh::Names,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let kex_name = AsRef::<str>::as_ref(&names.kex).to_string();
        let _ = self.chan.send(SshEvent::Kex {
            pq: is_pq(&kex_name),
            kex: kex_name,
            cipher: AsRef::<str>::as_ref(&names.client_cipher).to_string(),
            mac: AsRef::<str>::as_ref(&names.client_mac).to_string(),
            host_key: names.key.to_string(),
        });
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Connecting and authenticating
// ---------------------------------------------------------------------------

fn es(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn allows(methods: &Option<MethodSet>, kind: MethodKind) -> bool {
    match methods {
        None => true,
        Some(m) => m.contains(&kind),
    }
}

fn describe_methods(methods: &Option<MethodSet>) -> String {
    match methods {
        None => "unknown".into(),
        Some(m) => m
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", "),
    }
}

async fn load_key(path: &str, prompter: &Prompter) -> Result<PrivateKey, String> {
    match russh::keys::load_secret_key(path, None) {
        Ok(k) => Ok(k),
        Err(russh::keys::Error::KeyIsEncrypted) => {
            for attempt in 0..3 {
                let msg = if attempt == 0 {
                    format!("Passphrase for {path}")
                } else {
                    format!("Wrong passphrase. Passphrase for {path}")
                };
                let answer = prompter
                    .ask("passphrase", "Key passphrase", &msg, vec![field("Passphrase", false)])
                    .await
                    .ok_or_else(|| "Cancelled".to_string())?;
                let pp = answer.into_iter().next().unwrap_or_default();
                if let Ok(k) = russh::keys::load_secret_key(path, Some(&pp)) {
                    return Ok(k);
                }
            }
            Err("Could not decrypt the private key".into())
        }
        Err(e) => Err(format!("Could not load private key {path}: {e}")),
    }
}

/// Keyboard-interactive login. Answers a single "Password:" prompt with
/// `password` when given; anything else is shown to the user.
async fn keyboard_interactive(
    h: &mut client::Handle<Client>,
    user: &str,
    password: Option<&str>,
    prompter: &Prompter,
    methods: &mut Option<MethodSet>,
) -> Result<bool, String> {
    let mut resp = h
        .authenticate_keyboard_interactive_start(user, None::<String>)
        .await
        .map_err(es)?;
    let mut password_used = false;
    for _ in 0..12 {
        match resp {
            KeyboardInteractiveAuthResponse::Success => return Ok(true),
            KeyboardInteractiveAuthResponse::Failure { remaining_methods, .. } => {
                *methods = Some(remaining_methods);
                return Ok(false);
            }
            KeyboardInteractiveAuthResponse::InfoRequest {
                name,
                instructions,
                prompts,
            } => {
                let answers: Vec<String> = if prompts.is_empty() {
                    Vec::new()
                } else if prompts.len() == 1
                    && !prompts[0].echo
                    && !password_used
                    && password.is_some()
                    && prompts[0].prompt.to_lowercase().contains("password")
                {
                    password_used = true;
                    vec![password.unwrap_or_default().to_string()]
                } else {
                    let title = if name.trim().is_empty() {
                        "Login".to_string()
                    } else {
                        name.clone()
                    };
                    let fields = prompts.iter().map(|p| field(p.prompt.trim(), p.echo)).collect();
                    match prompter.ask("kbdint", &title, instructions.trim(), fields).await {
                        Some(v) => v,
                        None => return Ok(false),
                    }
                };
                resp = h
                    .authenticate_keyboard_interactive_respond(answers)
                    .await
                    .map_err(es)?;
            }
        }
    }
    Ok(false)
}

/// Returns the password that worked, if a password was used.
async fn authenticate(
    h: &mut client::Handle<Client>,
    s: &SessionEntry,
    user: &str,
    store: &crate::store::Store,
    prompter: &Prompter,
    chan: &Channel<SshEvent>,
) -> Result<(bool, Option<String>, String), String> {
    let mut methods: Option<MethodSet> = None;

    // 1. Public key, if the session has one.
    if !s.key_path.trim().is_empty() {
        let key = load_key(s.key_path.trim(), prompter).await?;
        let hash = h.best_supported_rsa_hash().await.map_err(es)?.flatten();
        match h
            .authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), hash))
            .await
            .map_err(es)?
        {
            AuthResult::Success => return Ok((true, None, "Private key".into())),
            AuthResult::Failure { remaining_methods, .. } => {
                let _ = chan.send(SshEvent::Status {
                    message: "Server refused the key; trying password.".into(),
                });
                methods = Some(remaining_methods);
            }
        }
    }

    // 2. Password (saved, then prompted), via "password" or keyboard-interactive.
    let mut next_pw = if s.save_password { creds::get(&s.id) } else { None };
    let mut used_saved = next_pw.is_some();
    for attempt in 0..3 {
        if !allows(&methods, MethodKind::Password) && !allows(&methods, MethodKind::KeyboardInteractive) {
            return Err(format!(
                "The server does not accept passwords for {user}. It accepts: {}",
                describe_methods(&methods)
            ));
        }

        let mut save_after = false;
        let from_saved = next_pw.is_some();
        let pw = match next_pw.take() {
            Some(p) => p,
            None => {
                let msg = if attempt == 0 && !used_saved {
                    format!("{user}@{}", s.host)
                } else {
                    format!("Access denied. Try again for {user}@{}", s.host)
                };
                let answer = prompter
                    .ask("password", "Password", &msg, vec![field("Password", false)])
                    .await;
                let Some(answer) = answer else {
                    return Ok((false, None, String::new()));
                };
                // answer[0] = password, answer[1] = "1" to save it.
                save_after = answer.get(1).map(|v| v == "1").unwrap_or(false);
                answer.into_iter().next().unwrap_or_default()
            }
        };

        let mut ok = false;
        let mut via_kbdint = false;
        if allows(&methods, MethodKind::Password) {
            match h.authenticate_password(user, pw.clone()).await.map_err(es)? {
                AuthResult::Success => ok = true,
                AuthResult::Failure { remaining_methods, .. } => methods = Some(remaining_methods),
            }
        }
        if !ok && allows(&methods, MethodKind::KeyboardInteractive) {
            ok = keyboard_interactive(h, user, Some(&pw), prompter, &mut methods).await?;
            via_kbdint = ok;
        }

        if ok {
            if save_after && !s.id.is_empty() {
                creds::set(&s.id, &pw)?;
                let _ = store.set_save_password(&s.id, true);
            }
            let mut method = String::from(if from_saved { "Saved password" } else { "Password" });
            if via_kbdint {
                method.push_str(" (keyboard-interactive)");
            }
            return Ok((true, Some(pw), method));
        }
        if used_saved {
            let _ = chan.send(SshEvent::Status {
                message: "Saved password was rejected.".into(),
            });
            used_saved = false;
        }
    }
    Ok((false, None, String::new()))
}

async fn run_session(
    mgr: SshManager,
    store: Arc<crate::store::Store>,
    tab: String,
    s: SessionEntry,
    cols: u32,
    rows: u32,
    chan: Channel<SshEvent>,
) -> Result<(), String> {
    if !s.protocol.eq_ignore_ascii_case("ssh2") && !s.protocol.is_empty() {
        return Err(format!(
            "This session uses {}, which SSHConsole does not support yet.",
            s.protocol
        ));
    }
    let host = s.host.trim().to_string();
    if host.is_empty() {
        return Err("No host name set for this session.".into());
    }
    let port = if s.port == 0 { 22 } else { s.port };
    let prompter = mgr.prompter(chan.clone());

    let _ = chan.send(SshEvent::Status {
        message: format!("Connecting to {host}:{port} ..."),
    });

    let known_types: Vec<String> = stored_keys(&mgr.known_hosts, &host, port)
        .into_iter()
        .map(|k| k.algorithm)
        .collect();
    let mut preferred = preferred_for(&s.kex_policy);
    preferred.key = Cow::Owned(host_key_order(&known_types));

    let config = client::Config {
        preferred,
        keepalive_interval: Some(Duration::from_secs(30)),
        keepalive_max: 4,
        nodelay: true,
        ..Default::default()
    };
    let handler = Client {
        host: host.clone(),
        port,
        known_hosts: mgr.known_hosts.clone(),
        prompter: prompter.clone(),
        chan: chan.clone(),
    };

    let connecting = client::connect(Arc::new(config), (host.as_str(), port), handler);
    let mut handle = match tokio::time::timeout(Duration::from_secs(25), connecting).await {
        Err(_) => return Err(format!("Timed out connecting to {host}:{port}")),
        Ok(Err(e)) => {
            let text = e.to_string();
            let hint = if s.kex_policy == "pq-only" && text.to_lowercase().contains("algo") {
                "\r\nThe server may not support post-quantum key exchange. Edit the session and set \
                 Key exchange to \"Post-quantum preferred\" to allow a classical fallback."
            } else if text.to_lowercase().contains("algo") {
                "\r\nIf this is older network equipment, edit the session and set Key exchange to \
                 \"Legacy compatible\"."
            } else {
                ""
            };
            return Err(format!("Connection failed: {text}{hint}"));
        }
        Ok(Ok(h)) => h,
    };

    let user = if s.username.trim().is_empty() {
        let answer = prompter
            .ask("username", "Username", &format!("Log in to {host} as:"), vec![field("Username", true)])
            .await
            .ok_or_else(|| "Cancelled".to_string())?;
        answer.into_iter().next().unwrap_or_default()
    } else {
        s.username.trim().to_string()
    };

    let (ok, password, method) = authenticate(&mut handle, &s, &user, &store, &prompter, &chan).await?;
    if !ok {
        let _ = handle.disconnect(Disconnect::ByApplication, "Session closed by user", "en").await;
        return Err("Authentication failed.".into());
    }

    let channel = handle.channel_open_session().await.map_err(es)?;
    channel
        .request_pty(false, "xterm-256color", cols.max(1), rows.max(1), 0, 0, &[])
        .await
        .map_err(es)?;
    channel.request_shell(false).await.map_err(es)?;
    let (mut reader, writer) = channel.split();

    let conn = Arc::new(Conn {
        handle: Mutex::new(handle),
        writer: Mutex::new(writer),
        password,
    });

    // The tab may have been closed while we were connecting.
    if mgr.cancelled.lock().await.remove(&tab) {
        let h = conn.handle.lock().await;
        let _ = h.disconnect(Disconnect::ByApplication, "Session closed by user", "en").await;
        return Ok(());
    }
    mgr.conns.lock().await.insert(tab.clone(), conn.clone());
    let _ = chan.send(SshEvent::Auth { method });
    let _ = chan.send(SshEvent::Connected);

    let mut reason = String::from("Connection closed.");
    loop {
        match reader.wait().await {
            Some(ChannelMsg::Data { data }) => {
                let _ = chan.send(SshEvent::Data { b64: B64.encode(&data[..]) });
            }
            Some(ChannelMsg::ExtendedData { data, .. }) => {
                let _ = chan.send(SshEvent::Data { b64: B64.encode(&data[..]) });
            }
            Some(ChannelMsg::ExitStatus { exit_status }) => {
                reason = format!("Session ended (exit status {exit_status}).");
            }
            Some(ChannelMsg::Close) | None => break,
            Some(_) => {}
        }
    }

    {
        let mut map = mgr.conns.lock().await;
        if map.get(&tab).map(|c| Arc::ptr_eq(c, &conn)).unwrap_or(false) {
            map.remove(&tab);
        }
    }
    {
        let h = conn.handle.lock().await;
        let _ = h.disconnect(Disconnect::ByApplication, "Session closed by user", "en").await;
    }
    let _ = chan.send(SshEvent::Closed { reason });
    Ok(())
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn ssh_connect(
    state: State<'_, AppState>,
    tab_id: String,
    session: SessionEntry,
    cols: u32,
    rows: u32,
    on_event: Channel<SshEvent>,
) -> Result<(), String> {
    let mgr = state.ssh.clone();
    let store = state.store.clone();
    mgr.cancelled.lock().await.remove(&tab_id);
    tauri::async_runtime::spawn(async move {
        let chan = on_event.clone();
        if let Err(message) = run_session(mgr, store, tab_id, session, cols, rows, on_event).await {
            let _ = chan.send(SshEvent::Error { message });
            let _ = chan.send(SshEvent::Closed {
                reason: "Not connected.".into(),
            });
        }
    });
    Ok(())
}

#[tauri::command]
pub async fn ssh_write(state: State<'_, AppState>, tab_id: String, data: String) -> Result<(), String> {
    let conn = state.ssh.get(&tab_id).await.ok_or_else(|| "Not connected".to_string())?;
    let writer = conn.writer.lock().await;
    writer.data_bytes(data.into_bytes()).await.map_err(es)
}

#[tauri::command]
pub async fn ssh_resize(state: State<'_, AppState>, tab_id: String, cols: u32, rows: u32) -> Result<(), String> {
    if let Some(conn) = state.ssh.get(&tab_id).await {
        let writer = conn.writer.lock().await;
        writer
            .window_change(cols.max(1), rows.max(1), 0, 0)
            .await
            .map_err(es)?;
    }
    Ok(())
}

#[tauri::command]
pub async fn ssh_disconnect(state: State<'_, AppState>, tab_id: String) -> Result<(), String> {
    let conn = state.ssh.conns.lock().await.remove(&tab_id);
    match conn {
        Some(conn) => {
            let h = conn.handle.lock().await;
            let _ = h.disconnect(Disconnect::ByApplication, "Session closed by user", "en").await;
        }
        None => {
            state.ssh.cancelled.lock().await.insert(tab_id);
        }
    }
    Ok(())
}

#[tauri::command]
pub fn answer_prompt(state: State<'_, AppState>, id: u64, response: Option<Vec<String>>) -> Result<(), String> {
    let sender = state
        .ssh
        .prompts
        .lock()
        .map_err(|_| "lock poisoned".to_string())?
        .remove(&id);
    if let Some(tx) = sender {
        let _ = tx.send(response);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Saved host keys (right-click > Clear host key)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub struct StoredHostKey {
    pub algorithm: String,
    pub fingerprint: String,
}

fn stored_keys(path: &PathBuf, host: &str, port: u16) -> Vec<StoredHostKey> {
    let label = host_label(host, port);
    let text = std::fs::read_to_string(path).unwrap_or_default();
    text.lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let hosts = parts.next()?;
            if !hosts.split(',').any(|h| h == label) {
                return None;
            }
            let algorithm = parts.next()?.to_string();
            let data = parts.next().unwrap_or("");
            let fingerprint = PublicKey::from_openssh(&format!("{algorithm} {data}"))
                .map(|k| k.fingerprint(HashAlg::Sha256).to_string())
                .unwrap_or_else(|_| "(unreadable)".into());
            Some(StoredHostKey { algorithm, fingerprint })
        })
        .collect()
}

#[tauri::command]
pub fn host_keys(state: State<'_, AppState>, host: String, port: u16) -> Vec<StoredHostKey> {
    let port = if port == 0 { 22 } else { port };
    stored_keys(&state.ssh.known_hosts, host.trim(), port)
}

/// Forget the trusted host key(s) for a server. Returns how many were removed.
#[tauri::command]
pub fn clear_host_key(state: State<'_, AppState>, host: String, port: u16) -> Result<usize, String> {
    let port = if port == 0 { 22 } else { port };
    let n = stored_keys(&state.ssh.known_hosts, host.trim(), port).len();
    forget_host(&state.ssh.known_hosts, host.trim(), port).map_err(es)?;
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_host_keeps_its_saved_key_type() {
        let order = host_key_order(&["ssh-ed25519".to_string()]);
        assert_eq!(order[0], Algorithm::Ed25519);
        assert_eq!(order.len(), host_key_preference().len());
    }

    #[test]
    fn known_rsa_host_uses_rsa_sha2() {
        let order = host_key_order(&["ssh-rsa".to_string()]);
        assert_eq!(order[0], Algorithm::Rsa { hash: Some(HashAlg::Sha512) });
    }

    #[test]
    fn new_host_prefers_p384_over_ed25519() {
        let order = host_key_order(&[]);
        let pos = |a: &Algorithm| order.iter().position(|x| x == a).unwrap();
        assert!(pos(&Algorithm::Ecdsa { curve: EcdsaCurve::NistP384 }) < pos(&Algorithm::Ed25519));
        assert_eq!(key_type_of(&Algorithm::Ecdsa { curve: EcdsaCurve::NistP384 }), "ecdsa-sha2-nistp384");
    }
}
