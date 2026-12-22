use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};
use async_channel::Receiver;
use tray_icon::{
    Icon, TrayIconBuilder,
    menu::{Menu, MenuEvent, MenuItem},
};

#[derive(Debug, Clone, Copy)]
pub enum TrayAction {
    Ready,
    Show,
    ToggleConnection,
    Quit,
}

/// Start the Linux StatusNotifierItem tray service. With the `ksni` backend,
/// tray-icon owns its D-Bus service thread and does not require a GTK main loop.
pub fn start_tray() -> Result<Receiver<TrayAction>> {
    let (tx, rx) = async_channel::unbounded();

    thread::Builder::new()
        .name("openrusty-tray".into())
        .spawn(move || {
            let show = MenuItem::with_id("show", "Open OpenRusty", true, None);
            let toggle = MenuItem::with_id("toggle", "Connect / Disconnect", true, None);
            let quit = MenuItem::with_id("quit", "Quit OpenRusty", true, None);

            let show_id = show.id().clone();
            let toggle_id = toggle.id().clone();
            let quit_id = quit.id().clone();

            let menu = match Menu::with_items(&[&show, &toggle, &quit]) {
                Ok(menu) => menu,
                Err(error) => {
                    eprintln!("OpenRusty tray menu could not be created: {error}");
                    return;
                }
            };

            let icon = match make_icon() {
                Ok(icon) => icon,
                Err(error) => {
                    eprintln!("OpenRusty tray icon could not be created: {error:#}");
                    return;
                }
            };

            let _tray = match TrayIconBuilder::new()
                .with_tooltip("OpenRusty — OpenVPN Client")
                .with_icon(icon)
                .with_menu(Box::new(menu))
                .build()
            {
                Ok(tray) => tray,
                Err(error) => {
                    eprintln!("OpenRusty system tray is unavailable: {error}");
                    return;
                }
            };

            if tx.send_blocking(TrayAction::Ready).is_err() {
                return;
            }

            loop {
                let mut disconnected = false;

                while let Ok(event) = MenuEvent::receiver().try_recv() {
                    let action = if event.id == show_id {
                        Some(TrayAction::Show)
                    } else if event.id == toggle_id {
                        Some(TrayAction::ToggleConnection)
                    } else if event.id == quit_id {
                        Some(TrayAction::Quit)
                    } else {
                        None
                    };

                    if let Some(action) = action {
                        if tx.send_blocking(action).is_err() {
                            disconnected = true;
                            break;
                        }
                    }
                }

                if disconnected {
                    break;
                }

                thread::sleep(Duration::from_millis(120));
            }
        })
        .context("Could not start the tray worker thread")?;

    Ok(rx)
}

fn make_icon() -> Result<Icon> {
    const SIZE: usize = 32;
    let mut rgba = vec![0u8; SIZE * SIZE * 4];

    for y in 0..SIZE {
        for x in 0..SIZE {
            let index = (y * SIZE + x) * 4;
            let in_shield = (8..24).contains(&x)
                && y >= 5
                && y <= 25
                && (y < 20 || (x as isize - 16).abs() <= (25 - y) as isize);

            let (r, g, b) = if in_shield {
                (239, 246, 255)
            } else {
                (37, 99, 235)
            };

            rgba[index] = r;
            rgba[index + 1] = g;
            rgba[index + 2] = b;
            rgba[index + 3] = 255;
        }
    }

    Icon::from_rgba(rgba, SIZE as u32, SIZE as u32).context("Invalid OpenRusty tray icon data")
}
