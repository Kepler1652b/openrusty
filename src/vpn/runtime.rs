use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread;
use std::time::Duration;

use async_channel::Receiver;
use dialog::{DialogBox, backends::Zenity};
use zeroize::Zeroize;

use crate::credentials::{CredentialPolicy, CredentialStore, Credentials};
use crate::profiles::VpnProfile;

use super::events::ManagementEvent;
use super::manager::VpnManager;
use super::state::VpnState;

const COMMAND_POLL_INTERVAL: Duration = Duration::from_millis(150);
const MAX_LOG_LINES: usize = 160;

#[derive(Debug, Clone)]
pub struct VpnRuntimeUpdate {
    pub state: VpnState,
    pub active_profile_id: Option<String>,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub logs: Vec<String>,
    pub notice: Option<String>,
    pub notice_is_error: bool,
}

enum VpnCommand {
    Connect(VpnProfile, CredentialPolicy),
    Disconnect,
    Shutdown,
}

/// Thread-safe command handle used by the GPUI entity.
/// Blocking process and socket operations stay on one dedicated worker thread.
pub struct VpnRuntime {
    command_tx: Sender<VpnCommand>,
}

impl VpnRuntime {
    /// Start the VPN worker and return its command handle and async update stream.
    pub fn start() -> io::Result<(Self, Receiver<VpnRuntimeUpdate>)> {
        let (command_tx, command_rx) = mpsc::channel();
        let (update_tx, update_rx) = async_channel::unbounded();

        let panic_updates = update_tx.clone();
        thread::Builder::new()
            .name("openrusty-vpn-worker".to_string())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    worker_loop(command_rx, update_tx);
                }));
                if result.is_err() {
                    let mut logs = VecDeque::new();
                    push_log(&mut logs, "VPN worker panicked; OpenVPN process ownership is being unwound.");
                    let _ = publish(
                        &panic_updates,
                        VpnState::Failed {
                            reason: "VPN worker terminated unexpectedly. Restart OpenRusty before reconnecting.".to_string(),
                        },
                        None,
                        0,
                        0,
                        &logs,
                        Some("The VPN worker stopped unexpectedly.".to_string()),
                        true,
                    );
                }
            })?;

        Ok((Self { command_tx }, update_rx))
    }

    pub fn connect(
        &self,
        profile: VpnProfile,
        credential_policy: CredentialPolicy,
    ) -> Result<(), String> {
        self.command_tx
            .send(VpnCommand::Connect(profile, credential_policy))
            .map_err(|error| format!("VPN worker is unavailable: {error}"))
    }

    pub fn disconnect(&self) -> Result<(), String> {
        self.command_tx
            .send(VpnCommand::Disconnect)
            .map_err(|error| format!("VPN worker is unavailable: {error}"))
    }
}

impl Drop for VpnRuntime {
    fn drop(&mut self) {
        let _ = self.command_tx.send(VpnCommand::Shutdown);
    }
}

fn push_log(logs: &mut VecDeque<String>, message: impl Into<String>) {
    if logs.len() >= MAX_LOG_LINES {
        logs.pop_front();
    }
    logs.push_back(message.into());
}

/// Request credentials with Zenity from the VPN worker thread, never the GPUI thread.
fn prompt_auth_credentials(prompt: &str) -> Result<Option<(String, String)>, String> {
    let backend = Zenity::new();
    let username_prompt = format!("{prompt}\n\nEnter your VPN username.");
    let username = dialog::Input::new(username_prompt)
        .title("OpenRusty — VPN authentication")
        .show_with(&backend)
        .map_err(|error| format!("Could not open username dialog: {error}"))?;
    let Some(mut username) = username else {
        return Ok(None);
    };

    let password = match dialog::Password::new("Enter your VPN password.")
        .title("OpenRusty — VPN authentication")
        .show_with(&backend)
    {
        Ok(Some(password)) => password,
        Ok(None) => {
            username.zeroize();
            return Ok(None);
        }
        Err(error) => {
            username.zeroize();
            return Err(format!("Could not open password dialog: {error}"));
        }
    };
    Ok(Some((username, password)))
}

fn prompt_secret(prompt: &str, title: &str) -> Result<Option<String>, String> {
    let backend = Zenity::new();
    dialog::Password::new(prompt)
        .title(title)
        .show_with(&backend)
        .map_err(|error| format!("Could not open password dialog: {error}"))
}

/// Respond to OpenVPN management PASSWORD notifications. Never log credential values.
fn handle_password_request(
    manager: &mut VpnManager,
    prompt: &str,
    profile_id: &str,
    policy: CredentialPolicy,
    session_credentials: &mut HashMap<String, Credentials>,
    credential_store: &CredentialStore,
    logs: &mut VecDeque<String>,
) -> (String, bool) {
    if prompt.starts_with("Need 'Auth' username/password") {
        if prompt.contains(" SC:") {
            push_log(
                logs,
                "Server requested a challenge/OTP response; challenge flow is not implemented.",
            );
            let _ = manager.disconnect();
            return ("This VPN requires a two-factor/challenge response. That flow is not implemented yet.".to_string(), true);
        }
        let loaded = match policy {
            CredentialPolicy::AskEveryTime => Ok(None),
            CredentialPolicy::Session => Ok(session_credentials.remove(profile_id)),
            CredentialPolicy::Secure => credential_store.load(profile_id),
        };
        let credentials = match loaded {
            Ok(Some(credentials)) => Some(credentials),
            Ok(None) => match prompt_auth_credentials(prompt) {
                Ok(Some((username, password))) => {
                    let credentials = Credentials::new(username, password);
                    let save_result = match policy {
                        CredentialPolicy::AskEveryTime => Ok(()),
                        CredentialPolicy::Session => {
                            // The cache takes ownership after the current request is submitted.
                            Ok(())
                        }
                        CredentialPolicy::Secure => credential_store.save(profile_id, &credentials),
                    };
                    if let Err(error) = save_result {
                        push_log(logs, format!("Secure credential storage failed: {error}"));
                        let _ = manager.disconnect();
                        return (
                            format!("Could not save credentials securely: {error}"),
                            true,
                        );
                    }
                    Some(credentials)
                }
                Ok(None) => {
                    let _ = manager.disconnect();
                    push_log(logs, "VPN authentication cancelled by user.");
                    return (
                        "Authentication cancelled; VPN connection stopped.".to_string(),
                        true,
                    );
                }
                Err(error) => {
                    let _ = manager.disconnect();
                    push_log(logs, format!("Credential dialog failed: {error}"));
                    return (
                        format!(
                            "Could not request VPN credentials: {error}. Install zenity and retry."
                        ),
                        true,
                    );
                }
            },
            Err(error) => {
                push_log(logs, format!("Could not access saved credentials: {error}"));
                let _ = manager.disconnect();
                return (
                    format!(
                        "Could not access the desktop keyring: {error}. Unlock or configure your Secret Service, then retry."
                    ),
                    true,
                );
            }
        };
        if let Some(credentials) = credentials {
            let result =
                manager.provide_auth_credentials(credentials.username(), credentials.password());
            match result {
                Ok(()) => {
                    if policy == CredentialPolicy::Session {
                        session_credentials.insert(profile_id.to_string(), credentials);
                    }
                    push_log(
                        logs,
                        "VPN authentication credentials submitted; values were not logged.",
                    );
                    (
                        "Credentials submitted. Waiting for server authentication…".to_string(),
                        false,
                    )
                }
                Err(error) => {
                    if policy == CredentialPolicy::Secure {
                        let _ = credential_store.delete(profile_id);
                    }
                    push_log(
                        logs,
                        format!("Could not submit authentication credentials: {error:#}"),
                    );
                    let _ = manager.disconnect();
                    (format!("Could not submit VPN credentials: {error:#}"), true)
                }
            }
        } else {
            ("No credentials were supplied.".to_string(), true)
        }
    } else if prompt.starts_with("Need 'Auth' username") {
        let backend = Zenity::new();
        let result = dialog::Input::new("Enter your VPN username.")
            .title("OpenRusty — VPN authentication")
            .show_with(&backend)
            .map_err(|error| error.to_string());
        match result {
            Ok(Some(mut username)) => {
                let result = manager.provide_auth_username(&username);
                username.zeroize();
                match result {
                    Ok(()) => (
                        "Username submitted. Waiting for authentication…".to_string(),
                        false,
                    ),
                    Err(error) => {
                        let _ = manager.disconnect();
                        (format!("Could not submit VPN username: {error:#}"), true)
                    }
                }
            }
            Ok(None) => {
                let _ = manager.disconnect();
                (
                    "Authentication cancelled; VPN connection stopped.".to_string(),
                    true,
                )
            }
            Err(error) => {
                let _ = manager.disconnect();
                (
                    format!("Could not open username dialog: {error}. Install zenity and retry."),
                    true,
                )
            }
        }
    } else if prompt.starts_with("Need 'Private Key' password") {
        match prompt_secret(
            "Enter the passphrase for your VPN private key.",
            "OpenRusty — private key passphrase",
        ) {
            Ok(Some(mut password)) => {
                let result = manager.provide_private_key_password(&password);
                password.zeroize();
                match result {
                    Ok(()) => ("Private-key passphrase submitted.".to_string(), false),
                    Err(error) => {
                        let _ = manager.disconnect();
                        (
                            format!("Could not submit private-key passphrase: {error:#}"),
                            true,
                        )
                    }
                }
            }
            Ok(None) => {
                let _ = manager.disconnect();
                (
                    "Private-key authentication cancelled; connection stopped.".to_string(),
                    true,
                )
            }
            Err(error) => {
                let _ = manager.disconnect();
                (
                    format!(
                        "Could not open private-key dialog: {error}. Install zenity and retry."
                    ),
                    true,
                )
            }
        }
    } else if prompt.starts_with("Verification Failed") {
        session_credentials.remove(profile_id);
        if policy == CredentialPolicy::Secure {
            let _ = credential_store.delete(profile_id);
        }
        push_log(
            logs,
            "OpenVPN reported that supplied credentials were rejected.",
        );
        (
            "OpenVPN rejected the credentials. Check them; automatic re-prompt is enabled."
                .to_string(),
            true,
        )
    } else {
        push_log(
            logs,
            format!("Unsupported OpenVPN password request: {prompt}"),
        );
        let _ = manager.disconnect();
        (
            "OpenVPN requested an unsupported credential type; connection stopped.".to_string(),
            true,
        )
    }
}

fn publish(
    updates: &async_channel::Sender<VpnRuntimeUpdate>,
    state: VpnState,
    active_profile_id: Option<String>,
    bytes_in: u64,
    bytes_out: u64,
    logs: &VecDeque<String>,
    notice: Option<String>,
    notice_is_error: bool,
) -> bool {
    updates
        .send_blocking(VpnRuntimeUpdate {
            state,
            active_profile_id,
            bytes_in,
            bytes_out,
            logs: logs.iter().cloned().collect(),
            notice,
            notice_is_error,
        })
        .is_ok()
}

fn worker_loop(
    commands: mpsc::Receiver<VpnCommand>,
    updates: async_channel::Sender<VpnRuntimeUpdate>,
) {
    let mut manager = VpnManager::default();
    let credential_store = CredentialStore::new();
    let mut session_credentials: HashMap<String, Credentials> = HashMap::new();
    let mut active_credential_policy = CredentialPolicy::AskEveryTime;
    let mut active_profile_id: Option<String> = None;
    let mut bytes_in = 0_u64;
    let mut bytes_out = 0_u64;
    let mut logs = VecDeque::new();
    let mut notice: Option<String> = None;
    let mut notice_is_error = false;
    let mut last_state = manager.state().clone();

    loop {
        match commands.recv_timeout(COMMAND_POLL_INTERVAL) {
            Ok(VpnCommand::Connect(profile, credential_policy)) => {
                if manager.is_running() {
                    notice = Some("An OpenVPN session is already running.".to_string());
                    notice_is_error = true;
                } else {
                    active_profile_id = Some(profile.id.clone());
                    active_credential_policy = credential_policy;
                    notice = Some(format!("Starting {}…", profile.name));
                    notice_is_error = false;
                    push_log(&mut logs, format!("Starting profile: {}", profile.name));

                    if !publish(
                        &updates,
                        VpnState::Starting,
                        active_profile_id.clone(),
                        bytes_in,
                        bytes_out,
                        &logs,
                        notice.clone(),
                        notice_is_error,
                    ) {
                        break;
                    }

                    match manager.connect(&profile) {
                        Ok(()) => {
                            notice = Some(format!("Connecting to {}…", profile.name));
                            notice_is_error = false;
                            push_log(
                                &mut logs,
                                "OpenVPN process started; waiting for tunnel initialization.",
                            );
                        }
                        Err(error) => {
                            notice = Some(format!("Connection failed: {error:#}"));
                            notice_is_error = true;
                            push_log(&mut logs, format!("Connection failed: {error:#}"));
                            if !manager.is_running() {
                                active_profile_id = None;
                            }
                        }
                    }

                    last_state = manager.state().clone();
                    if !publish(
                        &updates,
                        last_state.clone(),
                        active_profile_id.clone(),
                        bytes_in,
                        bytes_out,
                        &logs,
                        notice.clone(),
                        notice_is_error,
                    ) {
                        break;
                    }
                }
            }
            Ok(VpnCommand::Disconnect) => {
                if manager.is_running() {
                    push_log(&mut logs, "Disconnect requested.");
                    if !publish(
                        &updates,
                        VpnState::Disconnecting,
                        active_profile_id.clone(),
                        bytes_in,
                        bytes_out,
                        &logs,
                        Some("Disconnecting…".to_string()),
                        false,
                    ) {
                        break;
                    }

                    match manager.disconnect() {
                        Ok(()) => {
                            notice = Some("VPN disconnected.".to_string());
                            notice_is_error = false;
                            push_log(&mut logs, "VPN disconnected.");
                        }
                        Err(error) => {
                            notice = Some(format!("Disconnection error: {error:#}"));
                            notice_is_error = true;
                            push_log(&mut logs, format!("Disconnection error: {error:#}"));
                        }
                    }
                    active_profile_id = None;
                } else {
                    notice = Some("There is no active VPN process.".to_string());
                    notice_is_error = false;
                }

                last_state = manager.state().clone();
                if !publish(
                    &updates,
                    last_state.clone(),
                    active_profile_id.clone(),
                    bytes_in,
                    bytes_out,
                    &logs,
                    notice.clone(),
                    notice_is_error,
                ) {
                    break;
                }
            }
            Ok(VpnCommand::Shutdown) => {
                if manager.is_running() {
                    let _ = manager.disconnect();
                }
                break;
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                if manager.is_running() {
                    let _ = manager.disconnect();
                }
                break;
            }
        }

        if manager.is_running() {
            match manager.poll_events() {
                Ok(events) => {
                    let mut changed = !events.is_empty();

                    for event in events {
                        match event {
                            ManagementEvent::Log { flags, message, .. } => {
                                push_log(&mut logs, format!("[{flags}] {message}"));
                            }
                            ManagementEvent::ByteCount {
                                bytes_in: incoming,
                                bytes_out: outgoing,
                            } => {
                                if incoming != bytes_in || outgoing != bytes_out {
                                    bytes_in = incoming;
                                    bytes_out = outgoing;
                                }
                            }
                            ManagementEvent::Password(prompt) => {
                                let profile_id = active_profile_id.as_deref().unwrap_or_default();
                                let (message, is_error) = handle_password_request(
                                    &mut manager,
                                    &prompt,
                                    profile_id,
                                    active_credential_policy,
                                    &mut session_credentials,
                                    &credential_store,
                                    &mut logs,
                                );
                                notice = Some(message);
                                notice_is_error = is_error;
                            }
                            ManagementEvent::NeedOk(prompt) | ManagementEvent::NeedStr(prompt) => {
                                notice = Some(
                                    "OpenVPN requires interactive confirmation or input; this is not supported yet.".to_string(),
                                );
                                notice_is_error = true;
                                push_log(&mut logs, format!("Interactive request: {prompt}"));
                            }
                            ManagementEvent::Fatal(message) => {
                                push_log(&mut logs, format!("FATAL: {message}"));
                            }
                            ManagementEvent::Hold(message) => {
                                push_log(&mut logs, format!("HOLD: {message}"));
                            }
                            ManagementEvent::Info(message) => {
                                push_log(&mut logs, format!("INFO: {message}"));
                            }
                            ManagementEvent::Unknown { kind, payload } => {
                                push_log(&mut logs, format!("{kind}: {payload}"));
                            }
                            ManagementEvent::State(_) => {}
                        }
                    }

                    let current_state = manager.state().clone();
                    if current_state != last_state {
                        match &current_state {
                            VpnState::Connected { .. } => {
                                notice = Some("VPN tunnel connected successfully.".to_string());
                                notice_is_error = false;
                                push_log(&mut logs, "VPN tunnel connected.");
                            }
                            VpnState::Reconnecting { reason } => {
                                notice = Some(
                                    reason
                                        .clone()
                                        .unwrap_or_else(|| "Reconnecting to VPN…".to_string()),
                                );
                                notice_is_error = false;
                                push_log(&mut logs, "OpenVPN is reconnecting.");
                            }
                            VpnState::Failed { reason } => {
                                notice = Some(format!("VPN failed: {reason}"));
                                notice_is_error = true;
                                push_log(&mut logs, format!("VPN failed: {reason}"));
                            }
                            VpnState::Disconnected => {
                                notice = Some("OpenVPN disconnected.".to_string());
                                notice_is_error = false;
                            }
                            _ => {}
                        }
                        last_state = current_state.clone();
                        changed = true;
                    }

                    if !manager.is_running() {
                        active_profile_id = None;
                    }

                    if changed
                        && !publish(
                            &updates,
                            current_state,
                            active_profile_id.clone(),
                            bytes_in,
                            bytes_out,
                            &logs,
                            notice.clone(),
                            notice_is_error,
                        )
                    {
                        break;
                    }
                }
                Err(error) => {
                    notice = Some(format!(
                        "Could not poll OpenVPN management events: {error:#}"
                    ));
                    notice_is_error = true;
                    push_log(&mut logs, notice.clone().unwrap_or_default());
                    if !publish(
                        &updates,
                        manager.state().clone(),
                        active_profile_id.clone(),
                        bytes_in,
                        bytes_out,
                        &logs,
                        notice.clone(),
                        notice_is_error,
                    ) {
                        break;
                    }
                }
            }
        }
    }
}
