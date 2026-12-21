use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};

use crate::profiles::VpnProfile;

use super::events::{ManagementEvent, OpenVpnStateEvent};
use super::management::ManagementClient;
use super::process::OpenVpnProcess;
use super::state::{OpenVpnPhase, VpnState};

const MANAGEMENT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

struct Session {
    // Drop the socket client before the child process.
    management: ManagementClient,
    process: OpenVpnProcess,
    profile_id: String,
}

/// Owns one OpenVPN client process and its management connection.
/// Call its methods from a background worker, not directly on the GPUI UI thread.
pub struct VpnManager {
    openvpn_binary: PathBuf,
    session: Option<Session>,
    state: VpnState,
}

impl Default for VpnManager {
    fn default() -> Self {
        Self::new("openvpn")
    }
}

impl VpnManager {
    pub fn new(openvpn_binary: impl Into<PathBuf>) -> Self {
        Self {
            openvpn_binary: openvpn_binary.into(),
            session: None,
            state: VpnState::Disconnected,
        }
    }

    pub fn state(&self) -> &VpnState {
        &self.state
    }

    pub fn active_profile_id(&self) -> Option<&str> {
        self.session
            .as_ref()
            .map(|session| session.profile_id.as_str())
    }

    pub fn provide_auth_credentials(&mut self, username: &str, password: &str) -> Result<()> {
        let session = self.session.as_mut().context("no active OpenVPN session")?;
        session
            .management
            .send_auth_credentials(username, password)
            .context("could not send VPN authentication credentials")
    }

    pub fn provide_auth_username(&mut self, username: &str) -> Result<()> {
        let session = self.session.as_mut().context("no active OpenVPN session")?;
        session
            .management
            .send_auth_username(username)
            .context("could not send VPN authentication username")
    }

    pub fn provide_private_key_password(&mut self, password: &str) -> Result<()> {
        let session = self.session.as_mut().context("no active OpenVPN session")?;
        session
            .management
            .send_private_key_password(password)
            .context("could not send private-key passphrase")
    }

    pub fn is_running(&self) -> bool {
        self.session.is_some()
    }

    /// Spawn OpenVPN in management-hold mode, subscribe to events, then release it.
    pub fn connect(&mut self, profile: &VpnProfile) -> Result<()> {
        if self.session.is_some() {
            bail!("an OpenVPN session is already running");
        }

        self.state = VpnState::Starting;

        let mut process = match OpenVpnProcess::spawn(&self.openvpn_binary, profile) {
            Ok(process) => process,
            Err(error) => {
                self.state = VpnState::Failed {
                    reason: format!("could not start OpenVPN: {error:#}"),
                };
                return Err(error);
            }
        };

        let started = Instant::now();
        let management = loop {
            if let Some(status) = process
                .try_wait()
                .context("could not check OpenVPN process status")?
            {
                let reason = format!(
                    "OpenVPN exited before its management socket became ready (status: {status})"
                );
                self.state = VpnState::Failed {
                    reason: reason.clone(),
                };
                bail!(reason);
            }

            match ManagementClient::connect(process.socket_path()) {
                Ok(client) => break client,
                Err(_) if started.elapsed() < MANAGEMENT_CONNECT_TIMEOUT => {
                    thread::sleep(Duration::from_millis(100));
                }
                Err(error) => {
                    let reason = format!("could not connect to OpenVPN management socket: {error}");
                    let _ = process.kill();
                    let _ = process.wait();
                    self.state = VpnState::Failed {
                        reason: reason.clone(),
                    };
                    return Err(anyhow!(reason));
                }
            }
        };

        let mut management = management;
        if let Err(error) = management
            .subscribe()
            .and_then(|()| management.release_hold())
        {
            let _ = process.kill();
            let _ = process.wait();
            self.state = VpnState::Failed {
                reason: format!("could not initialize management interface: {error}"),
            };
            return Err(error).context("could not initialize OpenVPN management interface");
        }

        self.session = Some(Session {
            management,
            process,
            profile_id: profile.id.clone(),
        });
        self.state = VpnState::Connecting;

        Ok(())
    }

    /// Return all notifications received since the previous poll and update state.
    pub fn poll_events(&mut self) -> Result<Vec<ManagementEvent>> {
        let events = match self.session.as_ref() {
            Some(session) => session.management.drain_events(),
            None => return Ok(Vec::new()),
        };

        for event in &events {
            self.apply_event(event);
        }

        let exit_status = match self.session.as_mut() {
            Some(session) => session
                .process
                .try_wait()
                .context("could not check OpenVPN process status")?,
            None => None,
        };

        if let Some(status) = exit_status {
            // Taking the session closes the management socket and cleans up its
            // private runtime directory. The process has already exited.
            self.session.take();

            if status.success() {
                self.state = VpnState::Disconnected;
            } else {
                self.state = VpnState::Failed {
                    reason: format!("OpenVPN exited with status {status}"),
                };
            }
        }

        Ok(events)
    }

    pub fn disconnect(&mut self) -> Result<()> {
        let Some(mut session) = self.session.take() else {
            self.state = VpnState::Disconnected;
            return Ok(());
        };

        self.state = VpnState::Disconnecting;
        let _ = session.management.terminate();

        let deadline = Instant::now() + SHUTDOWN_TIMEOUT;
        loop {
            if session
                .process
                .try_wait()
                .context("could not check OpenVPN process status during shutdown")?
                .is_some()
            {
                break;
            }

            if Instant::now() >= deadline {
                session
                    .process
                    .kill()
                    .context("could not force-stop OpenVPN")?;
                break;
            }

            thread::sleep(Duration::from_millis(100));
        }

        let _ = session.process.wait();
        drop(session);
        self.state = VpnState::Disconnected;
        Ok(())
    }

    fn apply_event(&mut self, event: &ManagementEvent) {
        match event {
            ManagementEvent::State(state) => self.apply_state_event(state),
            ManagementEvent::Fatal(message) => {
                self.state = VpnState::Failed {
                    reason: message.clone(),
                };
            }
            _ => {}
        }
    }

    fn apply_state_event(&mut self, event: &OpenVpnStateEvent) {
        self.state = match &event.phase {
            OpenVpnPhase::Initial => VpnState::Starting,
            OpenVpnPhase::Connected => VpnState::Connected {
                local_ip: event.local_ip.clone(),
                remote: event.remote.clone(),
            },
            OpenVpnPhase::Reconnecting => VpnState::Reconnecting {
                reason: event.description.clone(),
            },
            OpenVpnPhase::Exiting => VpnState::Disconnecting,
            OpenVpnPhase::Connecting
            | OpenVpnPhase::Wait
            | OpenVpnPhase::Auth
            | OpenVpnPhase::GetConfig
            | OpenVpnPhase::AssignIp
            | OpenVpnPhase::AddRoutes
            | OpenVpnPhase::Resolve
            | OpenVpnPhase::TcpConnect
            | OpenVpnPhase::AuthPending => VpnState::Connecting,
            OpenVpnPhase::Unknown(_) => self.state.clone(),
        };
    }

    /// The binary can be overridden for testing or non-standard installations.
    pub fn set_openvpn_binary(&mut self, path: impl AsRef<Path>) -> Result<()> {
        if self.session.is_some() {
            bail!("cannot change the OpenVPN executable while a session is active");
        }
        self.openvpn_binary = path.as_ref().to_path_buf();
        Ok(())
    }
}
