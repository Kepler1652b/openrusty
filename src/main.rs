pub mod profiles;
pub mod vpn;

use gpui::{
    App, AppContext, Bounds, Context, InteractiveElement, IntoElement, MouseButton, ParentElement,
    QuitMode, Render, ResizeEdge, StatefulInteractiveElement, Styled, TaskExt, Window,
    WindowBounds, WindowDecorations, WindowOptions, div, px, rgb, size,
};

use anyhow::anyhow;
use gpui_platform::application;
use rfd::AsyncFileDialog;

use profiles::{MAX_PROFILE_SIZE_BYTES, ProfileStore, VpnProfile, parse_ovpn};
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

struct OpenVpnApp {
    selected_page: &'static str,
    profiles: Vec<VpnProfile>,
    selected_profile_id: Option<String>,
    active_profile_id: Option<String>,
    store: ProfileStore,
    vpn_runtime: VpnRuntime,
    vpn_state: VpnState,
    bytes_in: u64,
    bytes_out: u64,
    logs: Vec<String>,
    notice: Option<(String, bool)>,
}

impl OpenVpnApp {
    fn new(store: ProfileStore, cx: &mut Context<Self>) -> Self {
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

        Self {
            selected_page: "Dashboard",
            profiles,
            selected_profile_id: None,
            active_profile_id: None,
            store,
            vpn_runtime,
            vpn_state: VpnState::Disconnected,
            bytes_in: 0,
            bytes_out: 0,
            logs: Vec::new(),
            notice,
        }
    }

    fn apply_runtime_update(&mut self, update: VpnRuntimeUpdate, cx: &mut Context<Self>) {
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
        if let Err(error) = self.vpn_runtime.connect(profile) {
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
                self.notice = Some(("Profile removed successfully.".to_string(), false));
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

    fn profile_row(&self, profile: &VpnProfile, cx: &mut Context<Self>) -> impl IntoElement {
        let selected = self.selected_profile_id.as_deref() == Some(profile.id.as_str());
        let active = self.active_profile_id.as_deref() == Some(profile.id.as_str());
        let profile_id = profile.id.clone();
        let select_id = profile.id.clone();
        let select_name = profile.name.clone();
        let remove_id = profile.id.clone();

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

        div()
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
                    .child(div().text_xs().text_color(rgb(MUTED)).child(source_path)),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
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
            )
    }

    fn profiles_page(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let count = self.profiles.len();
        let mut profile_rows = Vec::new();
        for profile in &self.profiles {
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
                            .child(div().size(px(12.0)).rounded_full().bg(rgb(state_color)))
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

    fn logs_page(&self) -> impl IntoElement {
        let rows: Vec<_> = self
            .logs
            .iter()
            .rev()
            .take(100)
            .map(|line| {
                div()
                    .w_full()
                    .p_2()
                    .border_b_1()
                    .border_color(rgb(PANEL_BORDER))
                    .text_sm()
                    .text_color(rgb(MUTED))
                    .child(line.clone())
                    .into_any_element()
            })
            .collect();

        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .text_2xl()
                    .text_color(rgb(TEXT))
                    .child("Connection Logs"),
            )
            .child(
                div()
                    .text_sm()
                    .text_color(rgb(MUTED))
                    .child("Most recent OpenVPN management events appear first."),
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
        let page_content = match selected_page {
            "Dashboard" => self.dashboard(cx).into_any_element(),
            "Profiles" => self.profiles_page(cx).into_any_element(),
            "Logs" => self.logs_page().into_any_element(),
            other => self.placeholder_page(other).into_any_element(),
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
                    // Close
                    .child(window_action_button(
                        "window-close",
                        "×",
                        0xB42336,
                        |window| window.remove_window(),
                    )),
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

    application()
        .with_quit_mode(QuitMode::LastWindowClosed)
        .run(move |cx: &mut App| {
            let bounds = Bounds::centered(None, size(px(1100.0), px(720.0)), cx);
            let store = store.clone();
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
                move |_, cx| cx.new(move |cx| OpenVpnApp::new(store, cx)),
            )
            .detach_and_log_err(cx);
            cx.activate(true);
        });
}
