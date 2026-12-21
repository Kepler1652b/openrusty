pub mod profiles;
pub mod vpn;

use gpui::{
    App, AppContext, Bounds, Context, InteractiveElement, IntoElement, ParentElement, QuitMode,
    Render, StatefulInteractiveElement, Styled, TaskExt, Window, WindowBounds, WindowOptions, div,
    px, rgb, size,
};
use gpui_platform::application;
use rfd::AsyncFileDialog;

use anyhow::anyhow;

use profiles::{MAX_PROFILE_SIZE_BYTES, ProfileStore, VpnProfile, parse_ovpn};

// --------------------------------------------------
// THEME
// --------------------------------------------------

const BG: u32 = 0x0B0F19;
const SIDEBAR: u32 = 0x111827;
const PANEL: u32 = 0x171F2E;
const PANEL_BORDER: u32 = 0x293548;

const TEXT: u32 = 0xF1F5F9;
const MUTED: u32 = 0x94A3B8;

const GREEN: u32 = 0x22C55E;
const BLUE: u32 = 0x3B82F6;
const RED: u32 = 0xF87171;

// --------------------------------------------------
// APPLICATION
// --------------------------------------------------

struct OpenVpnApp {
    selected_page: &'static str,

    profiles: Vec<VpnProfile>,

    selected_profile_id: Option<String>,

    store: ProfileStore,

    // (message, is_error)
    notice: Option<(String, bool)>,
}

impl OpenVpnApp {
    fn new(store: ProfileStore) -> Self {
        let (profiles, notice) = match store.load() {
            Ok(profiles) => (profiles, None),

            Err(error) => (
                Vec::new(),
                Some((format!("Could not load profiles: {error:#}"), true)),
            ),
        };

        Self {
            selected_page: "Dashboard",
            profiles,
            selected_profile_id: None,
            store,
            notice,
        }
    }

    // --------------------------------------------------
    // NAVIGATION
    // --------------------------------------------------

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

    // --------------------------------------------------
    // STATISTICS CARD
    // --------------------------------------------------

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

    // --------------------------------------------------
    // PROFILE SELECTION
    // --------------------------------------------------

    fn select_profile(&mut self, profile_id: String, profile_name: String, cx: &mut Context<Self>) {
        self.selected_profile_id = Some(profile_id);

        self.notice = Some((
            format!("{profile_name} selected. VPN connection is not implemented yet."),
            false,
        ));

        cx.notify();
    }

    // --------------------------------------------------
    // PROFILE DELETION
    // --------------------------------------------------

    fn remove_profile(&mut self, profile_id: String, cx: &mut Context<Self>) {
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
                self.notice = Some((format!("Could not remove profile: {error:#}"), true));
            }
        }

        cx.notify();
    }

    // --------------------------------------------------
    // PROFILE IMPORT
    // --------------------------------------------------

    fn import_profile(&mut self, cx: &mut Context<Self>) {
        let store = self.store.clone();

        // Start an asynchronous task.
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

            // Read file contents asynchronously.
            let bytes = file.read().await;

            let result = if bytes.len() > MAX_PROFILE_SIZE_BYTES {
                Err(anyhow!("Configuration exceeds the 4 MiB import limit"))
            } else {
                match String::from_utf8(bytes) {
                    Ok(contents) => parse_ovpn(&path, &contents),

                    Err(error) => Err(anyhow!("Configuration is not valid UTF-8: {error}")),
                }
            };

            // Return to the application entity.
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
                                        Some((format!("Could not save profile: {error:#}"), true));
                                }
                            }
                        }
                    }

                    Err(error) => {
                        app.notice = Some((format!("Import failed: {error:#}"), true));
                    }
                }

                cx.notify();
            });
        })
        .detach();
    }

    // --------------------------------------------------
    // PROFILE ROW
    // --------------------------------------------------

    fn profile_row(&self, profile: &VpnProfile, cx: &mut Context<Self>) -> impl IntoElement {
        let selected = self.selected_profile_id.as_deref() == Some(profile.id.as_str());

        let profile_id = profile.id.clone();

        let select_id = profile.id.clone();
        let select_name = profile.name.clone();

        let remove_id = profile.id.clone();

        let background = if selected { 0x1D3047 } else { PANEL };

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
            // Profile information
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .flex_1()
                    .child(
                        div()
                            .text_base()
                            .text_color(rgb(TEXT))
                            .child(profile.name.clone()),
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
            // Actions
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    // Select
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
                    // Remove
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

    // --------------------------------------------------
    // PROFILES PAGE
    // --------------------------------------------------

    fn profiles_page(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let count = self.profiles.len();

        // Build profile row elements.
        let mut profile_rows = Vec::new();

        for profile in &self.profiles {
            profile_rows.push(self.profile_row(profile, cx).into_any_element());
        }

        // Empty state.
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
                            .text_base()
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

        // Import feedback.
        let notice_element = match self.notice.clone() {
            Some((message, is_error)) => {
                let foreground = if is_error { RED } else { GREEN };

                div()
                    .p_3()
                    .rounded_md()
                    .bg(rgb(PANEL))
                    .text_color(rgb(foreground))
                    .text_sm()
                    .child(message)
                    .into_any_element()
            }

            None => div().into_any_element(),
        };

        div()
            .flex()
            .flex_col()
            .gap_5()
            // Page heading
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
                    // Import button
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
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.import_profile(cx);
                            }))
                            .child("+ Import .ovpn"),
                    ),
            )
            .child(notice_element)
            // Profiles list
            .child(div().flex().flex_col().gap_3().children(profile_rows))
    }

    // --------------------------------------------------
    // DASHBOARD
    // --------------------------------------------------

    fn dashboard(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let selected_profile = self
            .selected_profile_id
            .as_ref()
            .and_then(|id| self.profiles.iter().find(|profile| &profile.id == id))
            .map(|profile| profile.name.clone())
            .unwrap_or_else(|| "No profile selected".to_string());

        let profile_count = self.profiles.len().to_string();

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
            // Connection panel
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
                            .child(div().size(px(12.0)).rounded_full().bg(rgb(MUTED)))
                            .child(div().text_lg().text_color(rgb(TEXT)).child("Disconnected")),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(MUTED))
                            .child(format!("Selected profile: {selected_profile}")),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            // Not connected to the VPN engine yet.
                            .child(
                                div()
                                    .px_4()
                                    .py_2()
                                    .rounded_md()
                                    .bg(rgb(0x334155))
                                    .text_color(rgb(MUTED))
                                    .child("Connect — Coming soon"),
                            )
                            // Manage profiles.
                            .child(
                                div()
                                    .id("manage-profiles")
                                    .px_4()
                                    .py_2()
                                    .rounded_md()
                                    .bg(rgb(BLUE))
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
            .child(Self::stat_card(
                "Download",
                "0 B".to_string(),
                "Total received",
            ))
            .child(Self::stat_card("Upload", "0 B".to_string(), "Total sent"))
            .child(Self::stat_card(
                "Profiles",
                profile_count,
                "Available configurations",
            ))
    }

    // --------------------------------------------------
    // PLACEHOLDER PAGES
    // --------------------------------------------------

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

// --------------------------------------------------
// GPUI RENDER
// --------------------------------------------------

impl Render for OpenVpnApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let selected_page = self.selected_page;

        let page_content = match selected_page {
            "Dashboard" => self.dashboard(cx).into_any_element(),

            "Profiles" => self.profiles_page(cx).into_any_element(),

            other => self.placeholder_page(other).into_any_element(),
        };

        div()
            .flex()
            .size_full()
            .bg(rgb(BG))
            .text_color(rgb(TEXT))
            // Sidebar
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
                    // Branding
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(
                                div()
                                    .size(px(36.0))
                                    .rounded_lg()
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
                                    .child(div().text_lg().text_color(rgb(TEXT)).child("OpenRusty"))
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb(MUTED))
                                            .child("OpenVPN Client"),
                                    ),
                            ),
                    )
                    // Navigation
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
                            .child(self.navigation_item("Logs", "≡", selected_page == "Logs", cx))
                            .child(self.navigation_item(
                                "Settings",
                                "⚙",
                                selected_page == "Settings",
                                cx,
                            )),
                    )
                    // Footer
                    .child(
                        div()
                            .mt_auto()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child("OpenRusty v0.1.0"),
                    ),
            )
            // Main content
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .h_full()
                    .p_6()
                    .gap_5()
                    // Top header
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
                                    .child("Engine: Not started"),
                            ),
                    )
                    .child(page_content),
            )
    }
}

// --------------------------------------------------
// ENTRY POINT
// --------------------------------------------------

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
                    ..Default::default()
                },
                move |_, cx| cx.new(|_| OpenVpnApp::new(store)),
            )
            .detach_and_log_err(cx);

            cx.activate(true);
        });
}
