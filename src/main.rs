mod credentials;
mod preferences;
pub mod profiles;
mod tray;
pub mod vpn;

use std::collections::VecDeque;
use std::process::Command as SystemCommand;
use std::thread;
use std::time::{Duration, Instant};
use uuid::Uuid;

use gpui::{
    Animation, AnimationExt, App, AppContext, Bounds, Context, InteractiveElement, IntoElement,
    MouseButton, ParentElement, QuitMode, Render, ResizeEdge, StatefulInteractiveElement, Styled,
    TaskExt, Window, WindowBounds, WindowDecorations, WindowOptions, div, px, rgb, size,
};

use anyhow::anyhow;
use dialog::{DialogBox, backends::Zenity};
use gpui_platform::application;
use rfd::AsyncFileDialog;

use credentials::{CredentialPolicy, CredentialStore};
use preferences::{PreferencesStore, UiPreferences};
use profiles::{MAX_PROFILE_SIZE_BYTES, ProfileStore, ProxyEndpoint, VpnProfile, parse_ovpn};
use tray::{TrayAction, start_tray};
use vpn::{VpnRuntime, VpnRuntimeUpdate, VpnState};

const BG: u32 = 0x0B0F19;
const SIDEBAR: u32 = 0x111827;
const PANEL: u32 = 0x171F2E;
const PANEL_BORDER: u32 = 0x293548;
const TEXT: u32 = 0xF1F5F9;
const MUTED: u32 = 0x94A3B8;
const GREEN: u32 = 0x22C55E;
const BLUE: u32 = 0x3B82F6;
const RED: u32 = 0xF87171;
const AMBER: u32 = 0xF59E0B;

#[derive(Debug, Clone, Copy)]
enum ConfigField {
    Verbosity,
    DataCiphers,
    DataCipherFallback,
    AuthRetry,
    AuthNoCache,
    AuthDigest,
    TlsVersionMin,
    TlsCipher,
    TlsCiphersuites,
    RemoteCertTls,
    ConnectTimeout,
    ConnectRetry,
    ConnectRetryMax,
    ResolvRetry,
    Ping,
    PingRestart,
    PersistKey,
    PersistTun,
    TunMtu,
    Mssfix,
    Fragment,
    SendBuffer,
    ReceiveBuffer,
    TxQueueLength,
    RedirectGateway,
    RouteNoPull,
    ExplicitExitNotify,
    AllowCompression,
    Compression,
    HttpProxy,
    SocksProxy,
}

impl ConfigField {
    fn is_toggle(self) -> bool {
        matches!(
            self,
            Self::AuthNoCache
                | Self::RemoteCertTls
                | Self::PersistKey
                | Self::PersistTun
                | Self::RedirectGateway
                | Self::RouteNoPull
        )
    }

    fn label(self) -> &'static str {
        match self {
            Self::Verbosity => "Verbosity",
            Self::DataCiphers => "Data ciphers",
            Self::DataCipherFallback => "Data-cipher fallback",
            Self::AuthRetry => "Authentication retry",
            Self::AuthNoCache => "Do not cache credentials",
            Self::AuthDigest => "Authentication digest",
            Self::TlsVersionMin => "Minimum TLS version",
            Self::TlsCipher => "TLS 1.2 cipher list",
            Self::TlsCiphersuites => "TLS 1.3 cipher suites",
            Self::RemoteCertTls => "Require a server certificate",
            Self::ConnectTimeout => "Connect timeout (seconds)",
            Self::ConnectRetry => "Connect retry interval",
            Self::ConnectRetryMax => "Maximum connect retries",
            Self::ResolvRetry => "DNS resolution retry",
            Self::Ping => "Ping interval",
            Self::PingRestart => "Ping restart timeout",
            Self::PersistKey => "Persist key",
            Self::PersistTun => "Persist TUN interface",
            Self::TunMtu => "TUN MTU",
            Self::Mssfix => "MSS fix",
            Self::Fragment => "UDP fragment size",
            Self::SendBuffer => "Socket send buffer",
            Self::ReceiveBuffer => "Socket receive buffer",
            Self::TxQueueLength => "Transmit queue length",
            Self::RedirectGateway => "Redirect default gateway",
            Self::RouteNoPull => "Ignore pushed routes",
            Self::ExplicitExitNotify => "Explicit exit notification",
            Self::AllowCompression => "Compression policy",
            Self::Compression => "Legacy compression mode",
            Self::HttpProxy => "HTTP proxy (host:port)",
            Self::SocksProxy => "SOCKS proxy (host:port)",
        }
    }
}

struct OpenVpnApp {
    selected_page: &'static str,
    profiles: Vec<VpnProfile>,
    profile_search_query: String,
    selected_profile_id: Option<String>,
    active_profile_id: Option<String>,
    store: ProfileStore,
    vpn_runtime: VpnRuntime,
    vpn_state: VpnState,
    bytes_in: u64,
    bytes_out: u64,
    logs: Vec<String>,
    notice: Option<(String, bool)>,
    preferences: UiPreferences,
    preferences_store: PreferencesStore,
    credential_store: CredentialStore,
    tray_available: bool,
    log_filter: &'static str,
    log_search_query: String,
    logs_cleared_after: Option<String>,
    traffic_in_rates: VecDeque<u64>,
    traffic_out_rates: VecDeque<u64>,
    last_rate_sample: Instant,
    last_bytes_in: u64,
    last_bytes_out: u64,
    download_rate: u64,
    upload_rate: u64,
    connected_since: Option<Instant>,
}

impl OpenVpnApp {
    fn new(
        store: ProfileStore,
        preferences_store: PreferencesStore,
        tray_actions: Option<async_channel::Receiver<TrayAction>>,
        cx: &mut Context<Self>,
    ) -> Self {
        let (profiles, notice) = match store.load() {
            Ok(profiles) => (profiles, None),
            Err(error) => (
                Vec::new(),
                Some((format!("Could not load profiles: {error:#}"), true)),
            ),
        };

        let (vpn_runtime, updates) =
            VpnRuntime::start().expect("Could not start the VPN worker thread");

        cx.spawn(async move |this, cx| {
            while let Ok(update) = updates.recv().await {
                if this
                    .update(cx, |app, cx| app.apply_runtime_update(update, cx))
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();

        let tray_available = false;

        if let Some(tray_actions) = tray_actions {
            cx.spawn(async move |this, cx| {
                while let Ok(action) = tray_actions.recv().await {
                    let result = this.update(cx, |app, cx| match action {
                        TrayAction::Ready => {
                            app.tray_available = true;
                            cx.notify();
                        }
                        TrayAction::Show => {
                            // GPUI 0.3 exposes application-level activation. The app
                            // was hidden with App::hide(), so activation reveals it.
                            cx.activate(true);
                        }
                        TrayAction::ToggleConnection => app.toggle_connection(cx),
                        TrayAction::Quit => {
                            if !matches!(app.vpn_state, VpnState::Disconnected) {
                                let _ = app.vpn_runtime.disconnect();
                            }
                            cx.quit();
                        }
                    });
                    if result.is_err() {
                        break;
                    }
                }
            })
            .detach();
        }

        let preferences = preferences_store.load().unwrap_or_default();

        Self {
            selected_page: "Dashboard",
            profiles,
            profile_search_query: String::new(),
            selected_profile_id: None,
            active_profile_id: None,
            store,
            vpn_runtime,
            vpn_state: VpnState::Disconnected,
            bytes_in: 0,
            bytes_out: 0,
            logs: Vec::new(),
            notice,
            preferences,
            preferences_store,
            credential_store: CredentialStore::new(),
            tray_available,
            log_filter: "All",
            log_search_query: String::new(),
            logs_cleared_after: None,
            traffic_in_rates: VecDeque::new(),
            traffic_out_rates: VecDeque::new(),
            last_rate_sample: Instant::now(),
            last_bytes_in: 0,
            last_bytes_out: 0,
            download_rate: 0,
            upload_rate: 0,
            connected_since: None,
        }
    }

    fn apply_runtime_update(&mut self, update: VpnRuntimeUpdate, cx: &mut Context<Self>) {
        let was_connected = matches!(self.vpn_state, VpnState::Connected { .. });
        let is_connected = matches!(update.state, VpnState::Connected { .. });

        let notification = match &update.state {
            VpnState::Connected { .. } if !was_connected => {
                Some(("VPN connected", "Your OpenVPN tunnel is active."))
            }
            VpnState::Failed { reason } => Some(("VPN connection failed", reason.as_str())),
            VpnState::Disconnected if was_connected => {
                Some(("VPN disconnected", "Your OpenVPN tunnel has closed."))
            }
            _ => None,
        };

        if self.preferences.show_notifications {
            if let Some((title, body)) = notification {
                let title = title.to_string();
                let body = body.to_string();
                let _ = thread::Builder::new()
                    .name("openrusty-notification".into())
                    .spawn(move || {
                        let _ = SystemCommand::new("notify-send")
                            .arg("--app-name=OpenRusty")
                            .arg(title)
                            .arg(body)
                            .status();
                    });
            }
        }

        if is_connected && !was_connected {
            self.connected_since = Some(Instant::now());
        } else if !is_connected {
            self.connected_since = None;
        }

        let elapsed = self.last_rate_sample.elapsed().as_secs_f64().max(0.001);
        self.download_rate =
            (update.bytes_in.saturating_sub(self.last_bytes_in) as f64 / elapsed) as u64;
        self.upload_rate =
            (update.bytes_out.saturating_sub(self.last_bytes_out) as f64 / elapsed) as u64;

        self.last_bytes_in = update.bytes_in;
        self.last_bytes_out = update.bytes_out;
        self.last_rate_sample = Instant::now();

        push_sample(&mut self.traffic_in_rates, self.download_rate);
        push_sample(&mut self.traffic_out_rates, self.upload_rate);

        self.vpn_state = update.state;
        self.active_profile_id = update.active_profile_id;
        self.bytes_in = update.bytes_in;
        self.bytes_out = update.bytes_out;
        self.logs = update.logs;
        if let Some(message) = update.notice {
            self.notice = Some((message, update.notice_is_error));
        }
        cx.notify();
    }

    fn navigation_item(
        &self,
        label: &'static str,
        icon: &'static str,
        active: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let background = if active { 0x253247 } else { SIDEBAR };
        let foreground = if active { TEXT } else { MUTED };

        div()
            .id(label)
            .flex()
            .items_center()
            .gap_3()
            .w_full()
            .px_3()
            .py_3()
            .rounded_lg()
            .bg(rgb(background))
            .text_color(rgb(foreground))
            .cursor_pointer()
            .hover(|style| style.bg(rgb(PANEL)))
            .on_click(cx.listener(move |app, _, _, cx| {
                app.selected_page = label;
                cx.notify();
            }))
            .child(icon)
            .child(label)
    }

    fn stat_card(
        title: &'static str,
        value: String,
        description: &'static str,
    ) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .gap_3()
            .flex_1()
            .p_4()
            .rounded_lg()
            .bg(rgb(PANEL))
            .border_1()
            .border_color(rgb(PANEL_BORDER))
            .child(div().text_sm().text_color(rgb(MUTED)).child(title))
            .child(div().text_2xl().text_color(rgb(TEXT)).child(value))
            .child(div().text_xs().text_color(rgb(MUTED)).child(description))
    }

    fn request_connect(&mut self, cx: &mut Context<Self>) {
        let Some(selected_id) = self.selected_profile_id.as_deref() else {
            self.notice = Some(("Select a VPN profile before connecting.".to_string(), true));
            cx.notify();
            return;
        };

        let Some(profile) = self
            .profiles
            .iter()
            .find(|profile| profile.id == selected_id)
            .cloned()
        else {
            self.notice = Some((
                "The selected VPN profile no longer exists.".to_string(),
                true,
            ));
            self.selected_profile_id = None;
            cx.notify();
            return;
        };

        self.vpn_state = VpnState::Starting;
        self.notice = Some((format!("Starting {}…", profile.name), false));
        if let Err(error) = self
            .vpn_runtime
            .connect(profile, self.preferences.credential_policy)
        {
            self.vpn_state = VpnState::Failed {
                reason: error.clone(),
            };
            self.notice = Some((error, true));
        }
        cx.notify();
    }

    fn request_disconnect(&mut self, cx: &mut Context<Self>) {
        self.vpn_state = VpnState::Disconnecting;
        self.notice = Some(("Disconnecting…".to_string(), false));
        if let Err(error) = self.vpn_runtime.disconnect() {
            self.vpn_state = VpnState::Failed {
                reason: error.clone(),
            };
            self.notice = Some((error, true));
        }
        cx.notify();
    }

    fn toggle_connection(&mut self, cx: &mut Context<Self>) {
        if matches!(&self.vpn_state, VpnState::Disconnecting) {
            return;
        }

        let tunnel_may_be_active = self.active_profile_id.is_some()
            || matches!(
                &self.vpn_state,
                VpnState::Starting
                    | VpnState::Connecting
                    | VpnState::Connected { .. }
                    | VpnState::Reconnecting { .. }
            );

        if tunnel_may_be_active {
            self.request_disconnect(cx);
        } else {
            self.request_connect(cx);
        }
    }

    fn select_profile(&mut self, profile_id: String, profile_name: String, cx: &mut Context<Self>) {
        self.selected_profile_id = Some(profile_id);
        self.notice = Some((format!("{profile_name} selected."), false));
        cx.notify();
    }

    fn remove_profile(&mut self, profile_id: String, cx: &mut Context<Self>) {
        if self.active_profile_id.as_deref() == Some(profile_id.as_str()) {
            self.notice = Some((
                "Disconnect this profile before removing it.".to_string(),
                true,
            ));
            cx.notify();
            return;
        }

        let updated_profiles: Vec<VpnProfile> = self
            .profiles
            .iter()
            .filter(|profile| profile.id != profile_id)
            .cloned()
            .collect();
        if updated_profiles.len() == self.profiles.len() {
            return;
        }

        match self.store.save(&updated_profiles) {
            Ok(()) => {
                self.profiles = updated_profiles;
                if self.selected_profile_id.as_deref() == Some(profile_id.as_str()) {
                    self.selected_profile_id = None;
                }
                self.notice = match self.credential_store.delete(&profile_id) {
                    Ok(()) => Some((
                        "Profile and any saved credentials removed successfully.".to_string(),
                        false,
                    )),
                    Err(error) => Some((
                        format!(
                            "Profile removed, but saved credentials could not be deleted: {error}"
                        ),
                        true,
                    )),
                };
            }
            Err(error) => {
                self.notice = Some((format!("Could not remove profile: {error:#}"), true))
            }
        }
        cx.notify();
    }

    fn import_profile(&mut self, cx: &mut Context<Self>) {
        let store = self.store.clone();
        cx.spawn(async move |this, cx| {
            let selected_file = AsyncFileDialog::new()
                .set_title("Import OpenVPN profile")
                .add_filter("OpenVPN configuration", &["ovpn"])
                .pick_file()
                .await;
            let Some(file) = selected_file else {
                return;
            };

            let path = file.path().to_path_buf();
            let bytes = file.read().await;
            let result = if bytes.len() > MAX_PROFILE_SIZE_BYTES {
                Err(anyhow!("Configuration exceeds the 4 MiB import limit"))
            } else {
                match String::from_utf8(bytes) {
                    Ok(contents) => parse_ovpn(&path, &contents),
                    Err(error) => Err(anyhow!("Configuration is not valid UTF-8: {error}")),
                }
            };

            let _ = this.update(cx, |app, cx| {
                match result {
                    Ok(profile) => {
                        let duplicate = app
                            .profiles
                            .iter()
                            .any(|existing| existing.source_path == profile.source_path);
                        if duplicate {
                            app.notice =
                                Some(("This profile is already imported.".to_string(), true));
                        } else {
                            let profile_name = profile.name.clone();
                            let mut updated_profiles = app.profiles.clone();
                            updated_profiles.push(profile);
                            match store.save(&updated_profiles) {
                                Ok(()) => {
                                    app.profiles = updated_profiles;
                                    app.notice = Some((
                                        format!("{profile_name} imported successfully."),
                                        false,
                                    ));
                                }
                                Err(error) => {
                                    app.notice =
                                        Some((format!("Could not save profile: {error:#}"), true))
                                }
                            }
                        }
                    }
                    Err(error) => app.notice = Some((format!("Import failed: {error:#}"), true)),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn prompt_profile_search(&mut self, cx: &mut Context<Self>) {
        let current = self.profile_search_query.clone();
        let (tx, rx) = async_channel::bounded::<Result<Option<String>, String>>(1);

        if let Err(error) = thread::Builder::new()
            .name("openrusty-profile-search".into())
            .spawn(move || {
                let prompt = format!(
                    "Search profiles by name, category or server. Current query: {current}"
                );
                let result = dialog::Input::new(prompt)
                    .title("OpenRusty — Search profiles")
                    .show_with(&Zenity::new())
                    .map_err(|error| error.to_string());
                let _ = tx.send_blocking(result);
            })
        {
            self.notice = Some((format!("Could not open profile search: {error}"), true));
            cx.notify();
            return;
        }

        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(query))) = rx.recv().await {
                let _ = this.update(cx, |app, cx| {
                    app.profile_search_query = query.trim().to_string();
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn toggle_profile_favorite(&mut self, profile_id: String, cx: &mut Context<Self>) {
        let mut updated = self.profiles.clone();

        let Some(profile) = updated.iter_mut().find(|profile| profile.id == profile_id) else {
            return;
        };

        profile.favorite = !profile.favorite;
        let is_favorite = profile.favorite;

        match self.store.save(&updated) {
            Ok(()) => {
                let message = if is_favorite {
                    "Profile added to favorites."
                } else {
                    "Profile removed from favorites."
                };

                self.profiles = updated;
                self.notice = Some((message.to_string(), false));
            }
            Err(error) => {
                self.notice = Some((format!("Could not update favorite: {error:#}"), true));
            }
        }

        cx.notify();
    }
    fn duplicate_profile(&mut self, profile_id: String, cx: &mut Context<Self>) {
        let Some(mut duplicate) = self
            .profiles
            .iter()
            .find(|profile| profile.id == profile_id)
            .cloned()
        else {
            return;
        };

        duplicate.id = Uuid::new_v4().to_string();
        duplicate.name = format!("{} (copy)", duplicate.name);
        duplicate.favorite = false;

        let mut updated = self.profiles.clone();
        updated.push(duplicate.clone());

        match self.store.save(&updated) {
            Ok(()) => {
                self.profiles = updated;
                self.selected_profile_id = Some(duplicate.id);
                self.notice = Some(("Profile duplicated. Its settings are independent; it still references the original .ovpn file.".to_string(), false));
            }
            Err(error) => {
                self.notice = Some((format!("Could not duplicate profile: {error:#}"), true));
            }
        }
        cx.notify();
    }

    fn prompt_profile_rename(&mut self, profile_id: String, cx: &mut Context<Self>) {
        let Some(profile) = self
            .profiles
            .iter()
            .find(|profile| profile.id == profile_id)
        else {
            return;
        };
        let current_name = profile.name.clone();
        let (tx, rx) = async_channel::bounded::<Result<Option<String>, String>>(1);

        if let Err(error) = thread::Builder::new()
            .name("openrusty-profile-rename".into())
            .spawn(move || {
                let prompt =
                    format!("Enter a display name for this profile. Current name: {current_name}");
                let result = dialog::Input::new(prompt)
                    .title("OpenRusty — Rename profile")
                    .show_with(&Zenity::new())
                    .map_err(|error| error.to_string());
                let _ = tx.send_blocking(result);
            })
        {
            self.notice = Some((format!("Could not open rename dialog: {error}"), true));
            cx.notify();
            return;
        }

        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(name))) = rx.recv().await {
                let name = name.trim().to_string();
                let _ = this.update(cx, |app, cx| {
                    if name.is_empty() || name.len() > 80 || name.chars().any(|ch| ch.is_control())
                    {
                        app.notice = Some((
                            "Profile name must contain 1–80 printable characters.".to_string(),
                            true,
                        ));
                        cx.notify();
                        return;
                    }

                    let mut updated = app.profiles.clone();
                    let Some(profile) = updated.iter_mut().find(|profile| profile.id == profile_id)
                    else {
                        return;
                    };
                    profile.name = name;
                    match app.store.save(&updated) {
                        Ok(()) => {
                            app.profiles = updated;
                            app.notice = Some(("Profile renamed.".to_string(), false));
                        }
                        Err(error) => {
                            app.notice =
                                Some((format!("Could not rename profile: {error:#}"), true))
                        }
                    }
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn prompt_profile_category(&mut self, profile_id: String, cx: &mut Context<Self>) {
        let Some(profile) = self
            .profiles
            .iter()
            .find(|profile| profile.id == profile_id)
        else {
            return;
        };
        let current_category = profile.category.clone();
        let (tx, rx) = async_channel::bounded::<Result<Option<String>, String>>(1);

        if let Err(error) = thread::Builder::new()
            .name("openrusty-profile-category".into())
            .spawn(move || {
                let prompt = format!("Enter a category (for example Work, Personal or Lab). Current category: {current_category}");
                let result = dialog::Input::new(prompt)
                    .title("OpenRusty — Profile category")
                    .show_with(&Zenity::new())
                    .map_err(|error| error.to_string());
                let _ = tx.send_blocking(result);
            })
        {
            self.notice = Some((format!("Could not open category dialog: {error}"), true));
            cx.notify();
            return;
        }

        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(category))) = rx.recv().await {
                let category = category.trim().to_string();
                let _ = this.update(cx, |app, cx| {
                    if category.is_empty()
                        || category.len() > 40
                        || category.chars().any(|ch| ch.is_control())
                    {
                        app.notice = Some((
                            "Category must contain 1–40 printable characters.".to_string(),
                            true,
                        ));
                        cx.notify();
                        return;
                    }

                    let mut updated = app.profiles.clone();
                    let Some(profile) = updated.iter_mut().find(|profile| profile.id == profile_id)
                    else {
                        return;
                    };
                    profile.category = category;
                    match app.store.save(&updated) {
                        Ok(()) => {
                            app.profiles = updated;
                            app.notice = Some(("Profile category updated.".to_string(), false));
                        }
                        Err(error) => {
                            app.notice =
                                Some((format!("Could not update category: {error:#}"), true))
                        }
                    }
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn export_selected_profile(&mut self, cx: &mut Context<Self>) {
        let Some(profile) = self.selected_profile() else {
            self.notice = Some(("Select a profile to export.".to_string(), true));
            cx.notify();
            return;
        };
        let source = profile.source_path.clone();
        let filename = source
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("profile.ovpn")
            .to_string();

        cx.spawn(async move |this, cx| {
            if let Some(destination) = AsyncFileDialog::new()
                .set_title("Export OpenVPN configuration")
                .set_file_name(filename)
                .save_file()
                .await
            {
                let destination = destination.path().to_path_buf();
                let result = thread::spawn(move || std::fs::copy(&source, &destination))
                    .join()
                    .map_err(|_| "Profile export worker panicked".to_string())
                    .and_then(|result| result.map_err(|error| error.to_string()));

                let _ = this.update(cx, |app, cx| {
                    app.notice = Some(match result {
                        Ok(_) => (
                            "Configuration exported. If it references external certificates or keys, copy those dependencies too.".to_string(),
                            false,
                        ),
                        Err(error) => (format!("Profile export failed: {error}"), true),
                    });
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn selected_profile(&self) -> Option<&VpnProfile> {
        let id = self.selected_profile_id.as_deref()?;
        self.profiles.iter().find(|profile| profile.id == id)
    }

    fn config_value(&self, field: ConfigField) -> String {
        let Some(profile) = self.selected_profile() else {
            return "—".to_string();
        };
        let options = &profile.options;
        match field {
            ConfigField::Verbosity => options.verbosity.to_string(),
            ConfigField::DataCiphers => options.data_ciphers.clone(),
            ConfigField::DataCipherFallback => display_optional(&options.data_ciphers_fallback),
            ConfigField::AuthRetry => options.auth_retry.clone(),
            ConfigField::AuthNoCache => on_off(options.auth_nocache),
            ConfigField::AuthDigest => display_optional(&options.auth_digest),
            ConfigField::TlsVersionMin => display_optional(&options.tls_version_min),
            ConfigField::TlsCipher => display_optional(&options.tls_cipher),
            ConfigField::TlsCiphersuites => display_optional(&options.tls_ciphersuites),
            ConfigField::RemoteCertTls => on_off(options.remote_cert_tls.is_some()),
            ConfigField::ConnectTimeout => display_optional_num(options.connect_timeout),
            ConfigField::ConnectRetry => display_optional_num(options.connect_retry),
            ConfigField::ConnectRetryMax => display_optional_num(options.connect_retry_max),
            ConfigField::ResolvRetry => display_optional(&options.resolv_retry),
            ConfigField::Ping => display_optional_num(options.ping),
            ConfigField::PingRestart => display_optional_num(options.ping_restart),
            ConfigField::PersistKey => on_off(options.persist_key),
            ConfigField::PersistTun => on_off(options.persist_tun),
            ConfigField::TunMtu => display_optional_num(options.tun_mtu),
            ConfigField::Mssfix => display_optional_num(options.mssfix),
            ConfigField::Fragment => display_optional_num(options.fragment),
            ConfigField::SendBuffer => display_optional_num(options.sndbuf),
            ConfigField::ReceiveBuffer => display_optional_num(options.rcvbuf),
            ConfigField::TxQueueLength => display_optional_num(options.txqueuelen),
            ConfigField::RedirectGateway => on_off(options.redirect_gateway),
            ConfigField::RouteNoPull => on_off(options.route_nopull),
            ConfigField::ExplicitExitNotify => display_optional_num(options.explicit_exit_notify),
            ConfigField::AllowCompression => options.allow_compression.clone(),
            ConfigField::Compression => display_optional(&options.compression),
            ConfigField::HttpProxy => display_proxy(&options.http_proxy),
            ConfigField::SocksProxy => display_proxy(&options.socks_proxy),
        }
    }

    fn config_description(field: ConfigField) -> &'static str {
        match field {
            ConfigField::Verbosity => "OpenVPN log verbosity, 0–11. Your current default is 4.",
            ConfigField::DataCiphers => {
                "Colon-separated cipher negotiation list. Current default preserves your legacy server compatibility."
            }
            ConfigField::DataCipherFallback => {
                "Fallback cipher for peers that do not support cipher negotiation. Leave empty unless required."
            }
            ConfigField::AuthRetry => {
                "Behavior when username/password authentication fails: interact, nointeract, or none."
            }
            ConfigField::AuthNoCache => {
                "Ask OpenVPN not to retain authentication credentials in its internal cache."
            }
            ConfigField::AuthDigest => "Digest algorithm for --auth, for example SHA256.",
            ConfigField::TlsVersionMin => "Minimum TLS version: 1.0, 1.1, 1.2, or 1.3.",
            ConfigField::TlsCipher => "TLS 1.2 cipher list (OpenSSL cipher-list syntax).",
            ConfigField::TlsCiphersuites => "TLS 1.3 ciphersuites (OpenSSL ciphersuite syntax).",
            ConfigField::RemoteCertTls => {
                "Append --remote-cert-tls server to require a server-purpose certificate."
            }
            ConfigField::ConnectTimeout => {
                "Seconds allowed for one TCP connection attempt. Empty means use the profile."
            }
            ConfigField::ConnectRetry => "Seconds between connection attempts.",
            ConfigField::ConnectRetryMax => "Maximum connection retry count.",
            ConfigField::ResolvRetry => "DNS retry interval in seconds or 'infinite'.",
            ConfigField::Ping => "Send keepalive pings at this interval in seconds.",
            ConfigField::PingRestart => {
                "Restart if no authenticated packets are received within this interval."
            }
            ConfigField::PersistKey => "Keep key material across restarts.",
            ConfigField::PersistTun => "Keep the TUN/TAP device open across restarts.",
            ConfigField::TunMtu => "Set tunnel MTU.",
            ConfigField::Mssfix => "Set TCP MSS fix value.",
            ConfigField::Fragment => {
                "UDP datagram fragmentation size. Legacy option; generally avoid when possible."
            }
            ConfigField::SendBuffer => "Socket send buffer size in bytes.",
            ConfigField::ReceiveBuffer => "Socket receive buffer size in bytes.",
            ConfigField::TxQueueLength => "TUN/TAP transmit queue length.",
            ConfigField::RedirectGateway => "Redirect the default IPv4 route through the VPN.",
            ConfigField::RouteNoPull => "Ignore pushed routes from the server.",
            ConfigField::ExplicitExitNotify => {
                "Send an explicit exit notification (primarily for UDP)."
            }
            ConfigField::AllowCompression => "Compression policy: no (recommended), asym, or yes.",
            ConfigField::Compression => {
                "Legacy --compress mode. Compression can weaken VPN security; keep disabled unless the server requires it."
            }
            ConfigField::HttpProxy => {
                "HTTP proxy endpoint, formatted as host:port. Credentials are not stored here."
            }
            ConfigField::SocksProxy => "SOCKS proxy endpoint, formatted as host:port.",
        }
    }

    fn config_row(
        &self,
        field: ConfigField,
        title: &'static str,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let value = self.config_value(field);
        let description = Self::config_description(field);
        let action_label = if field.is_toggle() { "Toggle" } else { "Edit" };

        div()
            .id(format!("config-row-{title}"))
            .flex()
            .items_center()
            .justify_between()
            .gap_3()
            .w_full()
            .p_3()
            .rounded_lg()
            .bg(rgb(PANEL))
            .border_1()
            .border_color(rgb(PANEL_BORDER))
            .hover(|style| style.bg(rgb(0x1D293B)))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .flex_1()
                    .child(div().text_sm().text_color(rgb(TEXT)).child(title))
                    .child(div().text_xs().text_color(rgb(MUTED)).child(description)),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(if value == "ON" { GREEN } else { BLUE }))
                            .child(value),
                    )
                    .child(
                        div()
                            .px_3()
                            .py_2()
                            .rounded_md()
                            .bg(rgb(0x263449))
                            .text_color(rgb(TEXT))
                            .text_xs()
                            .child(action_label),
                    ),
            )
            .cursor_pointer()
            .on_click(cx.listener(move |app, _, _, cx| {
                if field.is_toggle() {
                    app.toggle_config_field(field, cx);
                } else {
                    app.prompt_config_field(field, cx);
                }
            }))
    }

    fn config_page(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(profile) = self.selected_profile() else {
            return div()
                .flex()
                .flex_col()
                .gap_3()
                .child(
                    div()
                        .text_2xl()
                        .text_color(rgb(TEXT))
                        .child("Configuration"),
                )
                .child(
                    div()
                        .p_4()
                        .rounded_lg()
                        .bg(rgb(PANEL))
                        .text_sm()
                        .text_color(rgb(MUTED))
                        .child("Select a VPN profile first. Open Profiles and choose Configure."),
                )
                .into_any_element();
        };

        let profile_name = profile.name.clone();
        let source_path = profile.source_path.display().to_string();
        let base_protocol = profile.protocol.as_deref().unwrap_or("not specified");
        let base_device = profile.device.as_deref().unwrap_or("not specified");
        let base_remotes = if profile.remotes.is_empty() {
            "No remote endpoint detected".to_string()
        } else {
            profile
                .remotes
                .iter()
                .map(|remote| {
                    let port = remote
                        .port
                        .map(|value| value.to_string())
                        .unwrap_or_else(|| "default".to_string());
                    let protocol = remote.protocol.as_deref().unwrap_or(base_protocol);
                    format!("{}:{} ({protocol})", remote.host, port)
                })
                .collect::<Vec<_>>()
                .join(" · ")
        };

        let mut rows = Vec::new();
        let groups: [(&str, &[ConfigField]); 5] = [
            (
                "Connection & authentication",
                &[
                    ConfigField::Verbosity,
                    ConfigField::AuthRetry,
                    ConfigField::AuthNoCache,
                    ConfigField::AuthDigest,
                    ConfigField::ConnectTimeout,
                    ConfigField::ConnectRetry,
                    ConfigField::ConnectRetryMax,
                    ConfigField::ResolvRetry,
                ],
            ),
            (
                "Cryptography & TLS",
                &[
                    ConfigField::DataCiphers,
                    ConfigField::DataCipherFallback,
                    ConfigField::TlsVersionMin,
                    ConfigField::TlsCipher,
                    ConfigField::TlsCiphersuites,
                    ConfigField::RemoteCertTls,
                ],
            ),
            (
                "Keepalive & reliability",
                &[
                    ConfigField::Ping,
                    ConfigField::PingRestart,
                    ConfigField::PersistKey,
                    ConfigField::PersistTun,
                    ConfigField::ExplicitExitNotify,
                ],
            ),
            (
                "Networking & performance",
                &[
                    ConfigField::TunMtu,
                    ConfigField::Mssfix,
                    ConfigField::Fragment,
                    ConfigField::SendBuffer,
                    ConfigField::ReceiveBuffer,
                    ConfigField::TxQueueLength,
                    ConfigField::RedirectGateway,
                    ConfigField::RouteNoPull,
                ],
            ),
            (
                "Proxy & compression",
                &[
                    ConfigField::HttpProxy,
                    ConfigField::SocksProxy,
                    ConfigField::AllowCompression,
                    ConfigField::Compression,
                ],
            ),
        ];

        for (group_title, fields) in groups {
            let group_rows = fields
                .iter()
                .map(|field| {
                    let title = field.label();
                    self.config_row(*field, title, cx).into_any_element()
                })
                .collect::<Vec<_>>();

            rows.push(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(div().text_lg().text_color(rgb(TEXT)).child(group_title))
                    .children(group_rows)
                    .into_any_element(),
            );
        }

        let notice = self
            .notice
            .as_ref()
            .map(|(message, is_error)| {
                div()
                    .p_3()
                    .rounded_md()
                    .bg(rgb(PANEL))
                    .text_color(rgb(if *is_error { RED } else { GREEN }))
                    .text_sm()
                    .child(message.clone())
                    .into_any_element()
            })
            .unwrap_or_else(|| div().into_any_element());

        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(div().text_2xl().text_color(rgb(TEXT)).child("OpenVPN configuration"))
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(rgb(MUTED))
                                    .child(format!("Profile: {profile_name}")),
                            ),
                    )
                    .child(
                        div()
                            .id("open-profile-source")
                            .px_3()
                            .py_2()
                            .rounded_md()
                            .bg(rgb(BLUE))
                            .text_color(rgb(TEXT))
                            .cursor_pointer()
                            .on_click(cx.listener(move |app, _, _, cx| {
                                app.open_selected_profile_source(cx);
                            }))
                            .child("Advanced .ovpn editor"),
                    ),
            )
            .child(
                div()
                    .p_3()
                    .rounded_lg()
                    .bg(rgb(PANEL))
                    .border_1()
                    .border_color(rgb(PANEL_BORDER))
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(div().text_xs().text_color(rgb(MUTED)).child(format!("Base protocol: {base_protocol} · Device: {base_device}")))
                    .child(div().text_xs().text_color(rgb(TEXT)).child(format!("Remote endpoints: {base_remotes}")))
                    .child(div().text_xs().text_color(rgb(MUTED)).child(format!("Source: {source_path}"))),
            )
            .child(
                div()
                    .p_3()
                    .rounded_lg()
                    .bg(rgb(0x17263B))
                    .border_1()
                    .border_color(rgb(PANEL_BORDER))
                    .text_xs()
                    .text_color(rgb(MUTED))
                    .child(
                        "The controls below add validated command-line overrides after --config. Unknown directives and certificate references remain in the original .ovpn file. Changes apply on the next connection."
                    ),
            )
            .child(notice)
            .children(rows)
            .into_any_element()
    }

    fn prompt_config_field(&mut self, field: ConfigField, cx: &mut Context<Self>) {
        if self.selected_profile().is_none() {
            self.notice = Some(("Select a profile before editing options.".to_string(), true));
            cx.notify();
            return;
        }

        let prompt = format!(
            "{}\nCurrent value: {}\n\nEnter the new value. Leave empty to clear optional values.",
            field.label(),
            self.config_value(field),
        );
        let (tx, rx) = async_channel::bounded::<Result<Option<String>, String>>(1);

        if let Err(error) = thread::Builder::new()
            .name("openrusty-config-dialog".into())
            .spawn(move || {
                let result = dialog::Input::new(prompt)
                    .title("OpenRusty — OpenVPN option")
                    .show_with(&Zenity::new())
                    .map_err(|error| error.to_string());
                let _ = tx.send_blocking(result);
            })
        {
            self.notice = Some((
                format!("Could not start configuration dialog: {error}"),
                true,
            ));
            cx.notify();
            return;
        }

        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(value))) = rx.recv().await {
                let _ = this.update(cx, |app, cx| {
                    app.commit_config_value(field, value, cx);
                });
            }
        })
        .detach();
    }

    fn toggle_config_field(&mut self, field: ConfigField, cx: &mut Context<Self>) {
        self.apply_config_change(field, None, true, cx);
    }

    fn commit_config_value(&mut self, field: ConfigField, value: String, cx: &mut Context<Self>) {
        self.apply_config_change(field, Some(value), false, cx);
    }

    fn apply_config_change(
        &mut self,
        field: ConfigField,
        value: Option<String>,
        toggle: bool,
        cx: &mut Context<Self>,
    ) {
        let Some(selected_id) = self.selected_profile_id.clone() else {
            self.notice = Some(("Select a profile first.".to_string(), true));
            cx.notify();
            return;
        };

        let mut updated = self.profiles.clone();
        let Some(profile) = updated.iter_mut().find(|profile| profile.id == selected_id) else {
            self.notice = Some(("Selected profile no longer exists.".to_string(), true));
            cx.notify();
            return;
        };

        let options = &mut profile.options;
        let result: anyhow::Result<()> = (|| {
            match field {
                ConfigField::Verbosity => {
                    options.verbosity = parse_value::<u8>(&value, "verbosity")?
                }
                ConfigField::DataCiphers => {
                    options.data_ciphers = required_text(&value, "data ciphers")?
                }
                ConfigField::DataCipherFallback => {
                    options.data_ciphers_fallback = optional_text(value)
                }
                ConfigField::AuthRetry => options.auth_retry = required_text(&value, "auth retry")?,
                ConfigField::AuthNoCache => {
                    options.auth_nocache = if toggle {
                        !options.auth_nocache
                    } else {
                        parse_bool(&value)?
                    }
                }
                ConfigField::AuthDigest => options.auth_digest = optional_text(value),
                ConfigField::TlsVersionMin => options.tls_version_min = optional_text(value),
                ConfigField::TlsCipher => options.tls_cipher = optional_text(value),
                ConfigField::TlsCiphersuites => options.tls_ciphersuites = optional_text(value),
                ConfigField::RemoteCertTls => {
                    let enabled = if toggle {
                        options.remote_cert_tls.is_none()
                    } else {
                        parse_bool(&value)?
                    };
                    options.remote_cert_tls = enabled.then(|| "server".to_string());
                }
                ConfigField::ConnectTimeout => {
                    options.connect_timeout = parse_optional::<u32>(value, "connect timeout")?
                }
                ConfigField::ConnectRetry => {
                    options.connect_retry = parse_optional::<u32>(value, "connect retry")?
                }
                ConfigField::ConnectRetryMax => {
                    options.connect_retry_max = parse_optional::<u32>(value, "connect retry max")?
                }
                ConfigField::ResolvRetry => options.resolv_retry = optional_text(value),
                ConfigField::Ping => options.ping = parse_optional::<u32>(value, "ping")?,
                ConfigField::PingRestart => {
                    options.ping_restart = parse_optional::<u32>(value, "ping restart")?
                }
                ConfigField::PersistKey => {
                    options.persist_key = if toggle {
                        !options.persist_key
                    } else {
                        parse_bool(&value)?
                    }
                }
                ConfigField::PersistTun => {
                    options.persist_tun = if toggle {
                        !options.persist_tun
                    } else {
                        parse_bool(&value)?
                    }
                }
                ConfigField::TunMtu => options.tun_mtu = parse_optional::<u16>(value, "TUN MTU")?,
                ConfigField::Mssfix => options.mssfix = parse_optional::<u16>(value, "MSS fix")?,
                ConfigField::Fragment => {
                    options.fragment = parse_optional::<u16>(value, "fragment")?
                }
                ConfigField::SendBuffer => {
                    options.sndbuf = parse_optional::<u32>(value, "send buffer")?
                }
                ConfigField::ReceiveBuffer => {
                    options.rcvbuf = parse_optional::<u32>(value, "receive buffer")?
                }
                ConfigField::TxQueueLength => {
                    options.txqueuelen = parse_optional::<u32>(value, "TX queue length")?
                }
                ConfigField::RedirectGateway => {
                    options.redirect_gateway = if toggle {
                        !options.redirect_gateway
                    } else {
                        parse_bool(&value)?
                    }
                }
                ConfigField::RouteNoPull => {
                    options.route_nopull = if toggle {
                        !options.route_nopull
                    } else {
                        parse_bool(&value)?
                    }
                }
                ConfigField::ExplicitExitNotify => {
                    options.explicit_exit_notify =
                        parse_optional::<u8>(value, "explicit exit notify")?
                }
                ConfigField::AllowCompression => {
                    options.allow_compression = required_text(&value, "compression policy")?
                }
                ConfigField::Compression => options.compression = optional_text(value),
                ConfigField::HttpProxy => options.http_proxy = parse_proxy(value)?,
                ConfigField::SocksProxy => options.socks_proxy = parse_proxy(value)?,
            }
            options.validate()?;
            Ok(())
        })();

        if let Err(error) = result {
            self.notice = Some((format!("Invalid option: {error:#}"), true));
            cx.notify();
            return;
        }

        match self.store.save(&updated) {
            Ok(()) => {
                self.profiles = updated;
                self.notice = Some((
                    format!(
                        "{} updated. It will apply on the next connection.",
                        field.label()
                    ),
                    false,
                ));
            }
            Err(error) => {
                self.notice = Some((format!("Could not save profile options: {error:#}"), true));
            }
        }
        cx.notify();
    }

    fn open_selected_profile_source(&mut self, cx: &mut Context<Self>) {
        let Some(profile) = self.selected_profile() else {
            self.notice = Some(("Select a profile first.".to_string(), true));
            cx.notify();
            return;
        };
        let path = profile.source_path.clone();

        let (tx, rx) = async_channel::bounded::<Result<(), String>>(1);
        let _ = thread::Builder::new()
            .name("openrusty-profile-editor".into())
            .spawn(move || {
                let result = SystemCommand::new("xdg-open")
                    .arg(&path)
                    .status()
                    .map_err(|error| error.to_string())
                    .and_then(|status| {
                        if status.success() {
                            Ok(())
                        } else {
                            Err(format!("xdg-open exited with {status}"))
                        }
                    });
                let _ = tx.send_blocking(result);
            });

        cx.spawn(async move |this, cx| {
            if let Ok(result) = rx.recv().await {
                let _ = this.update(cx, |app, cx| {
                    app.notice = Some(match result {
                        Ok(()) => (
                            "Opened original .ovpn file in the default editor.".to_string(),
                            false,
                        ),
                        Err(error) => (format!("Could not open .ovpn file: {error}"), true),
                    });
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn preference_row(
        &self,
        title: &'static str,
        description: &'static str,
        enabled: bool,
        id: &'static str,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        div()
            .id(id)
            .flex()
            .items_center()
            .justify_between()
            .gap_3()
            .p_3()
            .rounded_lg()
            .bg(rgb(PANEL))
            .border_1()
            .border_color(rgb(PANEL_BORDER))
            .cursor_pointer()
            .hover(|style| style.bg(rgb(0x1D293B)))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .flex_1()
                    .child(div().text_sm().text_color(rgb(TEXT)).child(title))
                    .child(div().text_xs().text_color(rgb(MUTED)).child(description)),
            )
            .child(
                div()
                    .px_3()
                    .py_2()
                    .rounded_md()
                    .bg(rgb(if enabled { 0x14532D } else { 0x334155 }))
                    .text_color(rgb(if enabled { GREEN } else { MUTED }))
                    .text_xs()
                    .child(if enabled { "ON" } else { "OFF" }),
            )
            .on_click(cx.listener(move |app, _, _, cx| {
                match id {
                    "setting-reduced-motion" => {
                        app.preferences.reduce_motion = !app.preferences.reduce_motion
                    }
                    "setting-close-to-tray" => {
                        app.preferences.close_to_tray = !app.preferences.close_to_tray
                    }
                    "setting-notifications" => {
                        app.preferences.show_notifications = !app.preferences.show_notifications
                    }
                    _ => {}
                }
                match app.preferences_store.save(&app.preferences) {
                    Ok(()) => app.notice = Some(("Preferences saved.".to_string(), false)),
                    Err(error) => {
                        app.notice = Some((format!("Could not save preferences: {error:#}"), true))
                    }
                }
                cx.notify();
            }))
    }

    fn credential_policy_row(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let current = self.preferences.credential_policy;
        div()
            .id("credential-policy-selector")
            .flex()
            .items_center()
            .justify_between()
            .p_3()
            .rounded_lg()
            .bg(rgb(PANEL))
            .border_1()
            .border_color(rgb(PANEL_BORDER))
            .cursor_pointer()
            .hover(|style| style.bg(rgb(0x1D293B)))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .flex_1()
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(TEXT))
                            .child("VPN credential storage"),
                    )
                    .child(div().text_xs().text_color(rgb(MUTED)).child(match current {
                        CredentialPolicy::AskEveryTime => {
                            "Do not retain credentials after authentication."
                        }
                        CredentialPolicy::Session => {
                            "Keep credentials in memory until OpenRusty exits."
                        }
                        CredentialPolicy::Secure => {
                            "Use the Linux desktop Secret Service. No plaintext fallback."
                        }
                    })),
            )
            .child(
                div()
                    .px_3()
                    .py_2()
                    .rounded_md()
                    .bg(rgb(0x1E3A5F))
                    .text_color(rgb(BLUE))
                    .text_xs()
                    .child(current.label()),
            )
            .on_click(cx.listener(|app, _, _, cx| {
                let previous = app.preferences.credential_policy;
                let next = previous.next();
                if previous == CredentialPolicy::Secure && next == CredentialPolicy::AskEveryTime {
                    let mut failures = Vec::new();
                    for profile in &app.profiles {
                        if let Err(error) = app.credential_store.delete(&profile.id) {
                            failures.push(format!("{}: {error}", profile.name));
                        }
                    }
                    if !failures.is_empty() {
                        app.notice = Some((
                            format!(
                                "Could not disable persistent storage completely: {}",
                                failures.join("; ")
                            ),
                            true,
                        ));
                        cx.notify();
                        return;
                    }
                }
                app.preferences.credential_policy = next;
                match app.preferences_store.save(&app.preferences) {
                    Ok(()) => {
                        app.notice = Some((
                            format!(
                                "Credential policy: {}.",
                                app.preferences.credential_policy.label()
                            ),
                            false,
                        ))
                    }
                    Err(error) => {
                        app.notice =
                            Some((format!("Could not save credential policy: {error:#}"), true))
                    }
                }
                cx.notify();
            }))
    }

    fn credential_manager_row(
        &self,
        profile_id: String,
        profile_name: String,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let store = self.credential_store;
        let label = profile_name.clone();
        div()
            .flex()
            .items_center()
            .justify_between()
            .p_3()
            .rounded_lg()
            .bg(rgb(PANEL))
            .border_1()
            .border_color(rgb(PANEL_BORDER))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .flex_1()
                    .child(div().text_sm().text_color(rgb(TEXT)).child(profile_name))
                    .child(div().text_xs().text_color(rgb(MUTED)).child("Remove any saved username/password for this profile from the desktop keyring.")),
            )
            .child(
div()
    .id("remove-saved-credentials")
    .px_3()
    .py_2()
    .rounded_md()
    .bg(rgb(0x7F1D1D))
    .text_color(rgb(RED))
    .text_xs()
    .child("Remove saved")
    .cursor_pointer()
    .on_click(cx.listener(move |app, _, _, cx| {
                        match store.delete(&profile_id) {
                            Ok(()) => app.notice = Some((format!("Saved credentials removed for {label}."), false)),
                            Err(error) => app.notice = Some((format!("Could not remove credentials: {error}"), true)),
                        }
                        cx.notify();
                    })),
            )
    }

    fn settings_page(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let credential_rows = if self.profiles.is_empty() {
            vec![
                div()
                    .text_xs()
                    .text_color(rgb(MUTED))
                    .child("Import a VPN profile to manage its saved credentials.")
                    .into_any_element(),
            ]
        } else {
            self.profiles
                .iter()
                .map(|profile| {
                    self.credential_manager_row(profile.id.clone(), profile.name.clone(), cx)
                        .into_any_element()
                })
                .collect::<Vec<_>>()
        };
        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(div().text_2xl().text_color(rgb(TEXT)).child("Settings"))
            .child(
                div()
                    .text_sm()
                    .text_color(rgb(MUTED))
                    .child("Application behavior and accessibility preferences."),
            )
            .child(self.preference_row(
                "Reduced motion",
                "Disable decorative animations and use immediate state changes.",
                self.preferences.reduce_motion,
                "setting-reduced-motion",
                cx,
            ))
            .child(self.preference_row(
                "Close button minimizes to tray",
                if self.tray_available {
                    "Keep OpenRusty running in the system tray instead of exiting."
                } else {
                    "System tray is unavailable in this session; closing exits the application."
                },
                self.preferences.close_to_tray,
                "setting-close-to-tray",
                cx,
            ))
            .child(self.preference_row(
                "Desktop notifications",
                "Enable connection notifications when notification support is available.",
                self.preferences.show_notifications,
                "setting-notifications",
                cx,
            ))
            .child(self.credential_policy_row(cx))
            .child(div().text_base().text_color(rgb(TEXT)).child("Credential Manager"))
            .child(div().text_xs().text_color(rgb(MUTED)).child("Remove credentials saved for individual VPN profiles. Secrets are held by your desktop keyring, never profiles.json."))
            .children(credential_rows)
            .child(
                div()
                    .p_3()
                    .rounded_lg()
                    .bg(rgb(PANEL))
                    .text_xs()
                    .text_color(rgb(MUTED))
                    .child("OpenVPN command-line options are configured per profile in Configuration. Advanced directives remain in the original .ovpn file."),
            )
    }

    fn traffic_page(&self) -> impl IntoElement {
        let download_bars = traffic_bars(&self.traffic_in_rates, BLUE);
        let upload_bars = traffic_bars(&self.traffic_out_rates, 0xA78BFA);
        let uptime = self
            .connected_since
            .map(|started| format_duration(started.elapsed()))
            .unwrap_or_else(|| "—".to_string());

        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(div().text_2xl().text_color(rgb(TEXT)).child("Traffic"))
            .child(
                div()
                    .text_sm()
                    .text_color(rgb(MUTED))
                    .child("Live byte counters from the OpenVPN management interface."),
            )
            .child(
                div()
                    .flex()
                    .gap_3()
                    .child(Self::stat_card(
                        "Download total",
                        format_bytes(self.bytes_in),
                        "Received through tunnel",
                    ))
                    .child(Self::stat_card(
                        "Upload total",
                        format_bytes(self.bytes_out),
                        "Sent through tunnel",
                    ))
                    .child(Self::stat_card(
                        "Session duration",
                        uptime,
                        "Current connection",
                    )),
            )
            .child(traffic_chart_card(
                "Download rate",
                format!("{}/s", format_bytes(self.download_rate)),
                download_bars,
            ))
            .child(traffic_chart_card(
                "Upload rate",
                format!("{}/s", format_bytes(self.upload_rate)),
                upload_bars,
            ))
    }

    fn set_log_filter(&mut self, filter: &'static str, cx: &mut Context<Self>) {
        self.log_filter = filter;
        cx.notify();
    }

    fn prompt_log_search(&mut self, cx: &mut Context<Self>) {
        let current = self.log_search_query.clone();
        let (tx, rx) = async_channel::bounded::<Result<Option<String>, String>>(1);
        let _ = thread::Builder::new()
            .name("openrusty-log-search".into())
            .spawn(move || {
                let prompt = format!("Filter logs by text. Current query: {current}");
                let result = dialog::Input::new(prompt)
                    .title("OpenRusty — Search logs")
                    .show_with(&Zenity::new())
                    .map_err(|error| error.to_string());
                let _ = tx.send_blocking(result);
            });

        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(query))) = rx.recv().await {
                let _ = this.update(cx, |app, cx| {
                    app.log_search_query = query;
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn clear_log_view(&mut self, cx: &mut Context<Self>) {
        self.logs_cleared_after = self.logs.last().cloned();
        self.notice = Some((
            "Log view cleared. New events will continue to appear.".to_string(),
            false,
        ));
        cx.notify();
    }

    fn export_logs(&mut self, cx: &mut Context<Self>) {
        let content = self.logs.join("\n");
        cx.spawn(async move |this, cx| {
            if let Some(file) = AsyncFileDialog::new()
                .set_title("Export OpenRusty logs")
                .set_file_name("openrusty.log")
                .save_file()
                .await
            {
                let path = file.path().to_path_buf();
                let result = thread::spawn(move || std::fs::write(&path, content))
                    .join()
                    .map_err(|_| "Log export worker panicked".to_string())
                    .and_then(|result| result.map_err(|error| error.to_string()));
                let _ = this.update(cx, |app, cx| {
                    app.notice = Some(match result {
                        Ok(()) => ("Logs exported successfully.".to_string(), false),
                        Err(error) => (format!("Log export failed: {error}"), true),
                    });
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn profile_row(&self, profile: &VpnProfile, cx: &mut Context<Self>) -> impl IntoElement {
        let selected = self.selected_profile_id.as_deref() == Some(profile.id.as_str());
        let active = self.active_profile_id.as_deref() == Some(profile.id.as_str());
        let profile_id = profile.id.clone();
        let select_id = profile.id.clone();
        let select_name = profile.name.clone();
        let remove_id = profile.id.clone();
        let config_profile_id = profile.id.clone();
        let favorite_id = profile.id.clone();
        let duplicate_id = profile.id.clone();
        let rename_id = profile.id.clone();
        let category_id = profile.id.clone();
        let favorite_label = if profile.favorite { "★" } else { "☆" };
        let category = profile.category.clone();

        let endpoint_summary = if profile.remotes.is_empty() {
            "No remote endpoint detected".to_string()
        } else {
            profile
                .remotes
                .iter()
                .map(|remote| {
                    let port = remote
                        .port
                        .map(|port| port.to_string())
                        .unwrap_or_else(|| "default".to_string());
                    format!("{}:{}", remote.host, port)
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        let protocol = profile
            .protocol
            .clone()
            .unwrap_or_else(|| "Unknown".to_string());
        let device = profile
            .device
            .clone()
            .unwrap_or_else(|| "Unknown".to_string());
        let source_path = profile.source_path.display().to_string();
        let background = if active {
            0x1D3A32
        } else if selected {
            0x1D3047
        } else {
            PANEL
        };

        let profile_badge = if active {
            div()
                .text_xs()
                .text_color(rgb(GREEN))
                .child("ACTIVE")
                .into_any_element()
        } else if selected {
            div()
                .text_xs()
                .text_color(rgb(BLUE))
                .child("SELECTED")
                .into_any_element()
        } else {
            div().into_any_element()
        };

        let row = div()
            .id(format!("profile-row-{profile_id}"))
            .flex()
            .items_center()
            .justify_between()
            .gap_3()
            .w_full()
            .p_4()
            .rounded_lg()
            .bg(rgb(background))
            .border_1()
            .border_color(rgb(PANEL_BORDER))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .flex_1()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(rgb(TEXT))
                                    .child(profile.name.clone()),
                            )
                            .child(profile_badge),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(MUTED))
                            .child(endpoint_summary),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child(format!("{protocol} · {device}")),
                    )
                    .child(
                        div()
                            .id(format!("category-{profile_id}"))
                            .text_xs()
                            .text_color(rgb(BLUE))
                            .cursor_pointer()
                            .hover(|style| style.text_color(rgb(TEXT)))
                            .on_click(cx.listener(move |app, _, _, cx| {
                                app.prompt_profile_category(category_id.clone(), cx);
                            }))
                            .child(format!("Group: {category} · edit")),
                    )
                    .child(div().text_xs().text_color(rgb(MUTED)).child(source_path)),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .id(format!("favorite-{profile_id}"))
                            .px_2()
                            .py_2()
                            .rounded_md()
                            .bg(rgb(0x263449))
                            .text_color(rgb(AMBER))
                            .cursor_pointer()
                            .on_click(cx.listener(move |app, _, _, cx| {
                                app.toggle_profile_favorite(favorite_id.clone(), cx);
                            }))
                            .child(favorite_label),
                    )
                    .child(
                        div()
                            .id(format!("rename-{profile_id}"))
                            .px_3()
                            .py_2()
                            .rounded_md()
                            .bg(rgb(0x263449))
                            .text_color(rgb(TEXT))
                            .cursor_pointer()
                            .on_click(cx.listener(move |app, _, _, cx| {
                                app.prompt_profile_rename(rename_id.clone(), cx);
                            }))
                            .child("Rename"),
                    )
                    .child(
                        div()
                            .id(format!("duplicate-{profile_id}"))
                            .px_3()
                            .py_2()
                            .rounded_md()
                            .bg(rgb(0x263449))
                            .text_color(rgb(TEXT))
                            .cursor_pointer()
                            .on_click(cx.listener(move |app, _, _, cx| {
                                app.duplicate_profile(duplicate_id.clone(), cx);
                            }))
                            .child("Copy"),
                    )
                    .child(
                        div()
                            .id(format!("select-{profile_id}"))
                            .px_3()
                            .py_2()
                            .rounded_md()
                            .bg(rgb(BLUE))
                            .text_color(rgb(TEXT))
                            .cursor_pointer()
                            .on_click(cx.listener(move |app, _, _, cx| {
                                app.select_profile(select_id.clone(), select_name.clone(), cx);
                            }))
                            .child(if selected { "Selected" } else { "Select" }),
                    )
                    .child(
                        div()
                            .id(format!("configure-{profile_id}"))
                            .px_3()
                            .py_2()
                            .rounded_md()
                            .bg(rgb(0x263449))
                            .text_color(rgb(TEXT))
                            .cursor_pointer()
                            .on_click(cx.listener(move |app, _, _, cx| {
                                app.selected_profile_id = Some(config_profile_id.clone());
                                app.selected_page = "Configuration";
                                app.notice = Some((
                                    "Configuration changes apply the next time this profile connects.".to_string(),
                                    false,
                                ));
                                cx.notify();
                            }))
                            .child("Configure"),
                    )
                    .child(
                        div()
                            .id(format!("remove-{profile_id}"))
                            .px_3()
                            .py_2()
                            .rounded_md()
                            .bg(rgb(0x3B2530))
                            .text_color(rgb(RED))
                            .cursor_pointer()
                            .on_click(cx.listener(move |app, _, _, cx| {
                                app.remove_profile(remove_id.clone(), cx);
                            }))
                            .child("Remove"),
                    ),
            );

        if self.preferences.reduce_motion {
            row.into_any_element()
        } else {
            row.with_animation(
                format!("profile-enter-{profile_id}"),
                Animation::new(Duration::from_millis(180)),
                |element, progress| element.opacity(progress),
            )
            .into_any_element()
        }
    }

    fn profiles_page(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let query = self.profile_search_query.to_ascii_lowercase();
        let filtered_profiles: Vec<&VpnProfile> = self
            .profiles
            .iter()
            .filter(|profile| {
                query.is_empty()
                    || profile.name.to_ascii_lowercase().contains(&query)
                    || profile.category.to_ascii_lowercase().contains(&query)
                    || profile
                        .remotes
                        .iter()
                        .any(|remote| remote.host.to_ascii_lowercase().contains(&query))
            })
            .collect();
        let count = filtered_profiles.len();
        let mut profile_rows = Vec::new();
        for profile in filtered_profiles {
            profile_rows.push(self.profile_row(profile, cx).into_any_element());
        }
        if profile_rows.is_empty() {
            profile_rows.push(
                div()
                    .p_6()
                    .rounded_lg()
                    .bg(rgb(PANEL))
                    .border_1()
                    .border_color(rgb(PANEL_BORDER))
                    .flex()
                    .flex_col()
                    .gap_2()
                    .items_center()
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(TEXT))
                            .child("No profiles imported"),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(MUTED))
                            .child("Import an existing OpenVPN configuration to get started."),
                    )
                    .into_any_element(),
            );
        }
        let notice_element = self
            .notice
            .as_ref()
            .map(|(message, is_error)| {
                div()
                    .p_3()
                    .rounded_md()
                    .bg(rgb(PANEL))
                    .text_color(rgb(if *is_error { RED } else { GREEN }))
                    .text_sm()
                    .child(message.clone())
                    .into_any_element()
            })
            .unwrap_or_else(|| div().into_any_element());

        div()
            .flex()
            .flex_col()
            .gap_5()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(div().text_2xl().text_color(rgb(TEXT)).child("VPN Profiles"))
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(rgb(MUTED))
                                    .child(format!("{count} imported profiles")),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(action_chip(
                                "profile-search",
                                if self.profile_search_query.is_empty() {
                                    "Search"
                                } else {
                                    "Clear search"
                                },
                                cx.listener(|app, _, _, cx| {
                                    if app.profile_search_query.is_empty() {
                                        app.prompt_profile_search(cx);
                                    } else {
                                        app.profile_search_query.clear();
                                        cx.notify();
                                    }
                                }),
                            ))
                            .child(action_chip(
                                "profile-export",
                                "Export selected",
                                cx.listener(|app, _, _, cx| app.export_selected_profile(cx)),
                            ))
                            .child(
                                div()
                                    .id("import-profile")
                                    .px_4()
                                    .py_3()
                                    .rounded_md()
                                    .bg(rgb(BLUE))
                                    .text_color(rgb(TEXT))
                                    .cursor_pointer()
                                    .hover(|style| style.bg(rgb(0x2563EB)))
                                    .on_click(cx.listener(|app, _, _, cx| app.import_profile(cx)))
                                    .child("+ Import .ovpn"),
                            ),
                    ),
            )
            .child(notice_element)
            .child(div().flex().flex_col().gap_3().children(profile_rows))
    }

    fn dashboard(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let selected_profile = self
            .selected_profile_id
            .as_ref()
            .and_then(|id| self.profiles.iter().find(|profile| &profile.id == id))
            .map(|profile| profile.name.clone())
            .unwrap_or_else(|| "No profile selected".to_string());

        let (state_label, state_color) = match &self.vpn_state {
            VpnState::Connected { .. } => ("Connected", GREEN),
            VpnState::Failed { .. } => ("Failed", RED),
            VpnState::Starting => ("Starting", AMBER),
            VpnState::Connecting => ("Connecting", AMBER),
            VpnState::Reconnecting { .. } => ("Reconnecting", AMBER),
            VpnState::Disconnecting => ("Disconnecting", AMBER),
            VpnState::Disconnected => ("Disconnected", MUTED),
        };

        let connection_details = match &self.vpn_state {
            VpnState::Connected { local_ip, remote } => format!(
                "Tunnel IP: {} · Remote: {}",
                local_ip.as_deref().unwrap_or("unknown"),
                remote.as_deref().unwrap_or("unknown"),
            ),
            VpnState::Failed { reason } => reason.clone(),
            VpnState::Reconnecting { reason } => reason
                .clone()
                .unwrap_or_else(|| "Re-establishing tunnel".to_string()),
            _ => format!("Selected profile: {selected_profile}"),
        };

        let (button_label, button_color) = if matches!(&self.vpn_state, VpnState::Disconnecting) {
            ("Disconnecting…", 0x475569)
        } else if self.active_profile_id.is_some()
            || matches!(
                &self.vpn_state,
                VpnState::Starting
                    | VpnState::Connecting
                    | VpnState::Connected { .. }
                    | VpnState::Reconnecting { .. }
            )
        {
            ("Disconnect", 0xB45309)
        } else {
            ("Connect", BLUE)
        };
        let profile_count = self.profiles.len().to_string();
        let notice_element = self
            .notice
            .as_ref()
            .map(|(message, is_error)| {
                div()
                    .p_3()
                    .rounded_md()
                    .bg(rgb(PANEL))
                    .text_sm()
                    .text_color(rgb(if *is_error { RED } else { GREEN }))
                    .child(message.clone())
                    .into_any_element()
            })
            .unwrap_or_else(|| div().into_any_element());
        let latest_log = self
            .logs
            .last()
            .cloned()
            .unwrap_or_else(|| "No OpenVPN events yet.".to_string());

        let is_live = matches!(
            &self.vpn_state,
            VpnState::Connected { .. } | VpnState::Connecting | VpnState::Reconnecting { .. }
        );
        let indicator = div().size(px(12.0)).rounded_full().bg(rgb(state_color));
        let indicator = if is_live && !self.preferences.reduce_motion {
            indicator
                .with_animation(
                    "vpn-status-pulse",
                    Animation::new(Duration::from_millis(1400)).repeat(),
                    |element, progress| {
                        let pulse = 0.52 + 0.48 * (progress * std::f32::consts::TAU).sin().abs();
                        element.opacity(pulse)
                    },
                )
                .into_any_element()
        } else {
            indicator.into_any_element()
        };

        div()
            .flex()
            .flex_col()
            .gap_5()
            .child(div().text_2xl().text_color(rgb(TEXT)).child("Dashboard"))
            .child(
                div()
                    .text_sm()
                    .text_color(rgb(MUTED))
                    .child("Manage your VPN connections."),
            )
            .child(notice_element)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_4()
                    .p_6()
                    .rounded_lg()
                    .bg(rgb(PANEL))
                    .border_1()
                    .border_color(rgb(PANEL_BORDER))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(indicator)
                            .child(div().text_lg().text_color(rgb(TEXT)).child(state_label)),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(MUTED))
                            .child(connection_details),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .child(
                                div()
                                    .id("connection-toggle")
                                    .px_4()
                                    .py_2()
                                    .rounded_md()
                                    .bg(rgb(button_color))
                                    .text_color(rgb(TEXT))
                                    .cursor_pointer()
                                    .on_click(
                                        cx.listener(|app, _, _, cx| app.toggle_connection(cx)),
                                    )
                                    .child(button_label),
                            )
                            .child(
                                div()
                                    .id("dashboard-manage-profiles")
                                    .px_4()
                                    .py_2()
                                    .rounded_md()
                                    .bg(rgb(0x334155))
                                    .text_color(rgb(TEXT))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|app, _, _, cx| {
                                        app.selected_page = "Profiles";
                                        cx.notify();
                                    }))
                                    .child("Manage Profiles"),
                            ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .gap_3()
                    .child(Self::stat_card(
                        "Download",
                        format_bytes(self.bytes_in),
                        "Received from VPN",
                    ))
                    .child(Self::stat_card(
                        "Upload",
                        format_bytes(self.bytes_out),
                        "Sent through VPN",
                    ))
                    .child(Self::stat_card(
                        "Profiles",
                        profile_count,
                        "Available configurations",
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .text_lg()
                            .text_color(rgb(TEXT))
                            .child("Recent activity"),
                    )
                    .child(
                        div()
                            .p_3()
                            .rounded_lg()
                            .bg(rgb(PANEL))
                            .text_sm()
                            .text_color(rgb(MUTED))
                            .child(latest_log),
                    ),
            )
    }

    fn logs_page(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let query = self.log_search_query.to_ascii_lowercase();
        let clear_index = self
            .logs_cleared_after
            .as_ref()
            .and_then(|marker| self.logs.iter().rposition(|line| line == marker));

        let rows: Vec<_> = self
            .logs
            .iter()
            .enumerate()
            .filter(|(index, line)| {
                if clear_index.is_some_and(|cleared| *index <= cleared) {
                    return false;
                }

                let line_upper = line.to_ascii_uppercase();
                let level_matches = match self.log_filter {
                    "Error" => line_upper.contains("ERROR") || line_upper.contains("FATAL"),
                    "Warning" => line_upper.contains("WARN"),
                    "Info" => {
                        !(line_upper.contains("ERROR")
                            || line_upper.contains("FATAL")
                            || line_upper.contains("WARN"))
                    }
                    _ => true,
                };

                level_matches && (query.is_empty() || line.to_ascii_lowercase().contains(&query))
            })
            .map(|(_, line)| line)
            .rev()
            .take(250)
            .map(|line| {
                let upper = line.to_ascii_uppercase();
                let color = if upper.contains("ERROR") || upper.contains("FATAL") {
                    RED
                } else if upper.contains("WARN") {
                    AMBER
                } else if upper.contains("CONNECTED") || upper.contains("SUCCESS") {
                    GREEN
                } else {
                    MUTED
                };

                div()
                    .w_full()
                    .p_2()
                    .border_b_1()
                    .border_color(rgb(PANEL_BORDER))
                    .text_sm()
                    .text_color(rgb(color))
                    .child(line.clone())
                    .into_any_element()
            })
            .collect();

        let query_label = if self.log_search_query.is_empty() {
            "Search".to_string()
        } else {
            format!("Search: {}", self.log_search_query)
        };

        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_2xl()
                                    .text_color(rgb(TEXT))
                                    .child("Connection Logs"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(MUTED))
                                    .child(format!("{} events · newest first", rows.len())),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .child(action_chip(
                                "log-search",
                                query_label,
                                cx.listener(|app, _, _, cx| app.prompt_log_search(cx)),
                            ))
                            .child(action_chip(
                                "log-export",
                                "Export",
                                cx.listener(|app, _, _, cx| app.export_logs(cx)),
                            ))
                            .child(action_chip(
                                "log-clear",
                                "Clear view",
                                cx.listener(|app, _, _, cx| app.clear_log_view(cx)),
                            )),
                    ),
            )
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(filter_chip(
                        "log-filter-all",
                        "All",
                        self.log_filter == "All",
                        cx.listener(|app, _, _, cx| app.set_log_filter("All", cx)),
                    ))
                    .child(filter_chip(
                        "log-filter-info",
                        "Info",
                        self.log_filter == "Info",
                        cx.listener(|app, _, _, cx| app.set_log_filter("Info", cx)),
                    ))
                    .child(filter_chip(
                        "log-filter-warning",
                        "Warning",
                        self.log_filter == "Warning",
                        cx.listener(|app, _, _, cx| app.set_log_filter("Warning", cx)),
                    ))
                    .child(filter_chip(
                        "log-filter-error",
                        "Error",
                        self.log_filter == "Error",
                        cx.listener(|app, _, _, cx| app.set_log_filter("Error", cx)),
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .p_3()
                    .rounded_lg()
                    .bg(rgb(PANEL))
                    .border_1()
                    .border_color(rgb(PANEL_BORDER))
                    .children(rows),
            )
    }

    fn placeholder_page(&self, page: &'static str) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(div().text_2xl().text_color(rgb(TEXT)).child(page))
            .child(
                div()
                    .text_sm()
                    .text_color(rgb(MUTED))
                    .child("This section will be implemented in a later stage."),
            )
    }
}

fn push_sample(history: &mut VecDeque<u64>, value: u64) {
    const MAX_SAMPLES: usize = 48;
    history.push_back(value);
    while history.len() > MAX_SAMPLES {
        history.pop_front();
    }
}

fn format_duration(duration: Duration) -> String {
    let seconds = duration.as_secs();
    let hours = seconds / 3600;
    let minutes = (seconds % 3600) / 60;
    let seconds = seconds % 60;
    format!("{hours:02}:{minutes:02}:{seconds:02}")
}

fn display_optional(value: &Option<String>) -> String {
    value
        .clone()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "Not set".to_string())
}

fn display_optional_num<T: std::fmt::Display>(value: Option<T>) -> String {
    value
        .map(|value| value.to_string())
        .unwrap_or_else(|| "Not set".to_string())
}

fn on_off(enabled: bool) -> String {
    if enabled {
        "ON".to_string()
    } else {
        "OFF".to_string()
    }
}

fn display_proxy(proxy: &Option<ProxyEndpoint>) -> String {
    proxy
        .as_ref()
        .map(|proxy| format!("{}:{}", proxy.host, proxy.port))
        .unwrap_or_else(|| "Not set".to_string())
}

fn required_text(value: &Option<String>, name: &str) -> anyhow::Result<String> {
    let value = value.as_deref().unwrap_or("").trim();
    anyhow::ensure!(!value.is_empty(), "{name} cannot be empty");
    Ok(value.to_string())
}

fn optional_text(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn parse_value<T: std::str::FromStr>(value: &Option<String>, name: &str) -> anyhow::Result<T>
where
    T::Err: std::fmt::Display,
{
    let value = required_text(value, name)?;
    value
        .parse::<T>()
        .map_err(|error| anyhow!("{name}: {error}"))
}

fn parse_optional<T: std::str::FromStr>(
    value: Option<String>,
    name: &str,
) -> anyhow::Result<Option<T>>
where
    T::Err: std::fmt::Display,
{
    match optional_text(value) {
        Some(value) => value
            .parse::<T>()
            .map(Some)
            .map_err(|error| anyhow!("{name}: {error}")),
        None => Ok(None),
    }
}

fn parse_bool(value: &Option<String>) -> anyhow::Result<bool> {
    match value
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        other => anyhow::bail!("expected true/false, on/off or yes/no; got '{other}'"),
    }
}

fn parse_proxy(value: Option<String>) -> anyhow::Result<Option<ProxyEndpoint>> {
    let Some(value) = optional_text(value) else {
        return Ok(None);
    };
    let (host, port) = value
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("proxy must be formatted as host:port"))?;
    let proxy = ProxyEndpoint {
        host: host.trim().to_string(),
        port: port
            .trim()
            .parse::<u16>()
            .map_err(|error| anyhow!("invalid proxy port: {error}"))?,
    };
    proxy.validate()?;
    Ok(Some(proxy))
}

fn traffic_bars(values: &VecDeque<u64>, color: u32) -> impl IntoElement {
    let max_value = values.iter().copied().max().unwrap_or(1).max(1);
    let mut bars = Vec::new();

    for (index, value) in values.iter().enumerate() {
        let height = ((*value as f64 / max_value as f64) * 72.0).max(3.0) as f32;
        bars.push(
            div()
                .id(format!("traffic-bar-{color}-{index}"))
                .w(px(7.0))
                .h(px(height))
                .rounded_sm()
                .bg(rgb(color))
                .into_any_element(),
        );
    }

    if bars.is_empty() {
        bars.push(
            div()
                .w(px(7.0))
                .h(px(3.0))
                .rounded_sm()
                .bg(rgb(color))
                .into_any_element(),
        );
    }

    div()
        .flex()
        .items_end()
        .gap(px(3.0))
        .h(px(82.0))
        .w_full()
        .children(bars)
}

fn traffic_chart_card(
    title: &'static str,
    value: String,
    bars: impl IntoElement,
) -> impl IntoElement {
    div()
        .flex()
        .flex_col()
        .gap_3()
        .p_4()
        .rounded_lg()
        .bg(rgb(PANEL))
        .border_1()
        .border_color(rgb(PANEL_BORDER))
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(div().text_sm().text_color(rgb(MUTED)).child(title))
                .child(div().text_sm().text_color(rgb(TEXT)).child(value)),
        )
        .child(bars)
}

fn action_chip(
    id: &'static str,
    label: impl Into<String>,
    on_click: impl Fn(&gpui::ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .px_3()
        .py_2()
        .rounded_md()
        .bg(rgb(0x263449))
        .text_color(rgb(TEXT))
        .text_xs()
        .cursor_pointer()
        .hover(|style| style.bg(rgb(0x34445E)))
        .on_click(on_click)
        .child(label.into())
}

fn filter_chip(
    id: &'static str,
    label: &'static str,
    selected: bool,
    on_click: impl Fn(&gpui::ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .px_3()
        .py_2()
        .rounded_md()
        .bg(rgb(if selected { 0x1D4ED8 } else { 0x263449 }))
        .text_color(rgb(TEXT))
        .text_xs()
        .cursor_pointer()
        .on_click(on_click)
        .child(label)
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn window_action_button(
    id: &'static str,
    label: &'static str,
    hover_background: u32,
    action: impl Fn(&mut Window) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .size(px(32.0))
        .rounded_md()
        .flex()
        .items_center()
        .justify_center()
        .text_sm()
        .text_color(rgb(TEXT))
        .cursor_pointer()
        .hover(move |style| style.bg(rgb(hover_background)))
        .on_click(move |_, window, _| action(window))
        .child(label)
}

fn resize_handle(id: &'static str, edge: ResizeEdge) -> impl IntoElement {
    let handle = match edge {
        ResizeEdge::Top => div()
            .id(id)
            .absolute()
            .top_0()
            .left(px(8.0))
            .right(px(8.0))
            .h(px(6.0)),
        ResizeEdge::Bottom => div()
            .id(id)
            .absolute()
            .bottom_0()
            .left(px(8.0))
            .right(px(8.0))
            .h(px(6.0)),
        ResizeEdge::Left => div()
            .id(id)
            .absolute()
            .left_0()
            .top(px(8.0))
            .bottom(px(8.0))
            .w(px(6.0)),
        ResizeEdge::Right => div()
            .id(id)
            .absolute()
            .right_0()
            .top(px(8.0))
            .bottom(px(8.0))
            .w(px(6.0)),
        ResizeEdge::TopLeft => div().id(id).absolute().top_0().left_0().size(px(10.0)),
        ResizeEdge::TopRight => div().id(id).absolute().top_0().right_0().size(px(10.0)),
        ResizeEdge::BottomLeft => div().id(id).absolute().bottom_0().left_0().size(px(10.0)),
        ResizeEdge::BottomRight => div().id(id).absolute().bottom_0().right_0().size(px(10.0)),
    };

    handle
        .bg(rgb(BG))
        .on_mouse_down(MouseButton::Left, move |_, window, _| {
            window.start_window_resize(edge);
        })
}

impl Render for OpenVpnApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // Client-side decorations let OpenRusty draw its own title bar and controls.
        // The narrow resize hit areas below delegate resizing to the Linux compositor.
        window.set_client_inset(px(6.0));
        window.set_window_title("OpenRusty — OpenVPN Client");

        let selected_page = self.selected_page;
        let page_element = match selected_page {
            "Dashboard" => self.dashboard(cx).into_any_element(),
            "Profiles" => self.profiles_page(cx).into_any_element(),
            "Configuration" => self.config_page(cx).into_any_element(),
            "Traffic" => self.traffic_page().into_any_element(),
            "Logs" => self.logs_page(cx).into_any_element(),
            "Settings" => self.settings_page(cx).into_any_element(),
            other => self.placeholder_page(other).into_any_element(),
        };

        let page_content = if self.preferences.reduce_motion {
            div().child(page_element).into_any_element()
        } else {
            div()
                .child(page_element)
                .with_animation(
                    format!("page-enter-{selected_page}"),
                    Animation::new(Duration::from_millis(220)),
                    |element, progress| element.opacity(progress),
                )
                .into_any_element()
        };

        div()
            .relative()
            .flex()
            .flex_col()
            .size_full()
            .bg(rgb(BG))
            .text_color(rgb(TEXT))
            .border_1()
            .border_color(rgb(PANEL_BORDER))
            // --------------------------------------------------
            // CUSTOM TITLE BAR / WINDOW CHROME
            // --------------------------------------------------
            .child(
                div()
                    .flex()
                    .items_center()
                    .w_full()
                    .h(px(48.0))
                    .px_3()
                    .gap_3()
                    .bg(rgb(0x101827))
                    .border_b_1()
                    .border_color(rgb(PANEL_BORDER))
                    // This region is draggable. Controls are outside it, so they
                    // cannot accidentally start a window-move operation.
                    .child(
                        div()
                            .id("window-drag-region")
                            .flex()
                            .flex_1()
                            .h_full()
                            .items_center()
                            .gap_3()
                            .on_mouse_down(MouseButton::Left, |_, window, _| {
                                window.start_window_move();
                            })
                            .child(
                                div()
                                    .size(px(28.0))
                                    .rounded_md()
                                    .bg(rgb(BLUE))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_color(rgb(TEXT))
                                    .child("V"),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_0()
                                    .child(div().text_sm().text_color(rgb(TEXT)).child("OpenRusty"))
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb(MUTED))
                                            .child("OPENVPN DESKTOP CLIENT"),
                                    ),
                            ),
                    )
                    // Minimize
                    .child(window_action_button(
                        "window-minimize",
                        "−",
                        0x263449,
                        |window| window.minimize_window(),
                    ))
                    // Maximize / restore
                    .child(window_action_button(
                        "window-maximize",
                        "□",
                        0x263449,
                        |window| window.zoom_window(),
                    ))
                    // Fullscreen
                    .child(window_action_button(
                        "window-fullscreen",
                        "⛶",
                        0x263449,
                        |window| window.toggle_fullscreen(),
                    ))
                    // Close: optionally keep the VPN runtime alive in the tray.
                    .child(
                        div()
                            .id("window-close")
                            .size(px(32.0))
                            .rounded_md()
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_sm()
                            .text_color(rgb(TEXT))
                            .cursor_pointer()
                            .hover(|style| style.bg(rgb(0xB42336)))
                            .on_click(cx.listener(|app, _, window, cx| {
                                if app.preferences.close_to_tray && app.tray_available {
                                    // Hide the application, not just this window, so
                                    // the KSNI tray service can show it again.
                                    cx.hide();
                                } else {
                                    window.remove_window();
                                }
                            }))
                            .child("×"),
                    ),
            )
            // --------------------------------------------------
            // APPLICATION BODY
            // --------------------------------------------------
            .child(
                div()
                    .flex()
                    .flex_1()
                    .min_h(px(0.0))
                    .w_full()
                    // Sidebar remains fixed while the page content scrolls.
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .w(px(220.0))
                            .h_full()
                            .p_4()
                            .gap_6()
                            .bg(rgb(SIDEBAR))
                            .border_r_1()
                            .border_color(rgb(PANEL_BORDER))
                            .child(div().text_xs().text_color(rgb(MUTED)).child("WORKSPACE"))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_2()
                                    .child(self.navigation_item(
                                        "Dashboard",
                                        "◫",
                                        selected_page == "Dashboard",
                                        cx,
                                    ))
                                    .child(self.navigation_item(
                                        "Profiles",
                                        "▤",
                                        selected_page == "Profiles",
                                        cx,
                                    ))
                                    .child(self.navigation_item(
                                        "Configuration",
                                        "⚙",
                                        selected_page == "Configuration",
                                        cx,
                                    ))
                                    .child(self.navigation_item(
                                        "Traffic",
                                        "↗",
                                        selected_page == "Traffic",
                                        cx,
                                    ))
                                    .child(self.navigation_item(
                                        "Logs",
                                        "≡",
                                        selected_page == "Logs",
                                        cx,
                                    ))
                                    .child(self.navigation_item(
                                        "Settings",
                                        "⚙",
                                        selected_page == "Settings",
                                        cx,
                                    )),
                            )
                            .child(
                                div()
                                    .mt_auto()
                                    .text_xs()
                                    .text_color(rgb(MUTED))
                                    .child("OpenRusty v0.1.0"),
                            ),
                    )
                    // Main content column.
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_w(px(0.0))
                            .min_h(px(0.0))
                            .h_full()
                            .p_6()
                            .gap_5()
                            .child(
                                div()
                                    .flex()
                                    .justify_between()
                                    .items_center()
                                    .child(
                                        div()
                                            .text_sm()
                                            .text_color(rgb(MUTED))
                                            .child("VPN CLIENT / OVERVIEW"),
                                    )
                                    .child(
                                        div()
                                            .px_3()
                                            .py_2()
                                            .rounded_md()
                                            .bg(rgb(PANEL))
                                            .text_sm()
                                            .text_color(rgb(MUTED))
                                            .child(format!("Engine: {}", self.vpn_state)),
                                    ),
                            )
                            // One bounded scroll viewport for each page. This makes
                            // long profile lists, logs and dashboard sections reachable
                            // without moving the title bar or sidebar.
                            .child(
                                div()
                                    .id("page-scroll")
                                    .flex_1()
                                    .min_h(px(0.0))
                                    .w_full()
                                    .overflow_y_scroll()
                                    .child(page_content),
                            ),
                    ),
            )
            // --------------------------------------------------
            // CLIENT-SIDE WINDOW RESIZE HIT AREAS
            // --------------------------------------------------
            // These are transparent 6–10 px strips. The Linux compositor performs
            // the actual resize, so resizing works under both Wayland and X11.
            .child(resize_handle("resize-top", ResizeEdge::Top))
            .child(resize_handle("resize-bottom", ResizeEdge::Bottom))
            .child(resize_handle("resize-left", ResizeEdge::Left))
            .child(resize_handle("resize-right", ResizeEdge::Right))
            .child(resize_handle("resize-top-left", ResizeEdge::TopLeft))
            .child(resize_handle("resize-top-right", ResizeEdge::TopRight))
            .child(resize_handle("resize-bottom-left", ResizeEdge::BottomLeft))
            .child(resize_handle(
                "resize-bottom-right",
                ResizeEdge::BottomRight,
            ))
    }
}

fn main() {
    let store = ProfileStore::new().expect("Could not initialize profile storage");
    let preferences_store = PreferencesStore::new().expect("Could not initialize UI preferences");

    let tray_actions = match start_tray() {
        Ok(receiver) => Some(receiver),
        Err(error) => {
            eprintln!("OpenRusty system tray unavailable: {error:#}");
            None
        }
    };

    application()
        .with_quit_mode(QuitMode::LastWindowClosed)
        .run(move |cx: &mut App| {
            let bounds = Bounds::centered(None, size(px(1180.0), px(780.0)), cx);
            let store = store.clone();
            let preferences_store = preferences_store.clone();
            let tray_actions = tray_actions.clone();

            cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    titlebar: None,
                    window_decorations: Some(WindowDecorations::Client),
                    is_movable: true,
                    app_owns_titlebar_drag: true,
                    is_resizable: true,
                    is_minimizable: true,
                    window_min_size: Some(size(px(860.0), px(560.0))),
                    ..Default::default()
                },
                move |_, cx| {
                    cx.new(move |cx| OpenVpnApp::new(store, preferences_store, tray_actions, cx))
                },
            )
            .detach_and_log_err(cx);

            cx.activate(true);
        });
}
