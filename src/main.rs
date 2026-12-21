use gpui::{
    App,
    AppContext,
    Bounds,
    Context,
    InteractiveElement,
    StatefulInteractiveElement,
    IntoElement,
    ParentElement,
    QuitMode,
    Render,
    Styled,
    TaskExt,
    Window,
    WindowBounds,
    WindowOptions,
    div,
    px,
    rgb,
    size,
};

use gpui_platform::application;

// --------------------------------------------------
// Theme
// --------------------------------------------------

const BG: u32 = 0x0B0F19;
const SIDEBAR: u32 = 0x111827;
const PANEL: u32 = 0x171F2E;
const PANEL_BORDER: u32 = 0x293548;

const TEXT: u32 = 0xF1F5F9;
const MUTED: u32 = 0x94A3B8;

const GREEN: u32 = 0x22C55E;
const BLUE: u32 = 0x3B82F6;

// --------------------------------------------------
// Application
// --------------------------------------------------

struct OpenVpnApp {
    selected_page: &'static str,
}

impl OpenVpnApp {
    fn new() -> Self {
        Self {
            selected_page: "Dashboard",
        }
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
        value: &'static str,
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

    fn dashboard(&self) -> impl IntoElement {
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
                            .child(div().size(px(12.0)).rounded_full().bg(rgb(GREEN)))
                            .child(div().text_lg().text_color(rgb(TEXT)).child("Disconnected")),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(MUTED))
                            .child("No active VPN tunnel. Select a profile to get started."),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .child(
                                div()
                                    .px_4()
                                    .py_2()
                                    .rounded_md()
                                    .bg(rgb(BLUE))
                                    .text_color(rgb(TEXT))
                                    .cursor_pointer()
                                    .child("Connect"),
                            )
                            .child(
                                div()
                                    .px_4()
                                    .py_2()
                                    .rounded_md()
                                    .bg(rgb(0x334155))
                                    .text_color(rgb(TEXT))
                                    .child("Manage Profiles"),
                            ),
                    ),
            )
            // Statistics
            .child(
                div()
                    .flex()
                    .gap_3()
                    .child(Self::stat_card("Download", "0 B", "Total received"))
                    .child(Self::stat_card("Upload", "0 B", "Total sent"))
                    .child(Self::stat_card("Uptime", "00:00:00", "Connection duration")),
            )
            // Profile section
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(div().text_lg().text_color(rgb(TEXT)).child("VPN Profiles"))
                    .child(
                        div()
                            .p_4()
                            .rounded_lg()
                            .bg(rgb(PANEL))
                            .border_1()
                            .border_color(rgb(PANEL_BORDER))
                            .text_color(rgb(MUTED))
                            .text_sm()
                            .child("No profiles imported yet."),
                    ),
            )
    }
}

// --------------------------------------------------
// GPUI Render
// --------------------------------------------------

impl Render for OpenVpnApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let selected_page = self.selected_page;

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
                                    .child(div().text_lg().text_color(rgb(TEXT)).child("OpenVPN"))
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb(MUTED))
                                            .child("Desktop Client"),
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
                            .child("OpenVPN GUI v0.1.0"),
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
                    .child(if selected_page == "Dashboard" {
                        self.dashboard().into_any_element()
                    } else {
                        div()
                            .flex()
                            .flex_col()
                            .gap_3()
                            .child(div().text_2xl().text_color(rgb(TEXT)).child(selected_page))
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(rgb(MUTED))
                                    .child("This section will be implemented in a later phase."),
                            )
                            .into_any_element()
                    }),
            )
    }
}

// --------------------------------------------------
// Entry point
// --------------------------------------------------

fn main() {
    application()
        .with_quit_mode(QuitMode::LastWindowClosed)
        .run(|cx: &mut App| {
            let bounds = Bounds::centered(None, size(px(1100.0), px(720.0)), cx);

            cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    ..Default::default()
                },
                |_, cx| cx.new(|_| OpenVpnApp::new()),
            )
            .detach_and_log_err(cx);

            cx.activate(true);
        });
}
