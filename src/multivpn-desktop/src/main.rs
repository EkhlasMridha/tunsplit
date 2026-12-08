//! TunSplit desktop application (unprivileged).
#![cfg_attr(not(test), windows_subsystem = "windows")]

mod a11y;
mod app;
mod connect;
mod creds;
mod fonts;
mod import;
mod ovpn_import;
mod pages;
mod service;
mod store;
mod theme;
mod tray;
mod winnet;

#[cfg(test)]
mod ui_tests;

use std::sync::Arc;

use eframe::egui;

fn main() -> eframe::Result<()> {
    let (rgba, w, h) = tray::icon_rgba();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("TunSplit")
            .with_app_id("TunSplit")
            .with_inner_size([1060.0, 700.0])
            .with_min_inner_size([820.0, 520.0])
            .with_icon(Arc::new(egui::IconData { rgba, width: w, height: h })),
        ..Default::default()
    };
    eframe::run_native(
        "TunSplit",
        options,
        Box::new(|cc| {
            #[cfg(windows)]
            {
                use raw_window_handle::{HasWindowHandle, RawWindowHandle};
                if let Ok(h) = cc.window_handle() {
                    if let RawWindowHandle::Win32(w) = h.as_raw() {
                        tray::set_hwnd(w.hwnd.get());
                    }
                }
            }
            let mut app = app::App::new(store::Store::default_location(), true);
            service::spawn_poller(app.service.clone(), cc.egui_ctx.clone());
            let (tx, rx) = std::sync::mpsc::channel();
            match tray::TrayHandle::new(&cc.egui_ctx, tx) {
                Ok(t) => {
                    app.tray = Some(t);
                    app.tray_rx = Some(rx);
                }
                Err(e) => app.log_line(format!("Notification-area icon unavailable: {e}")),
            }
            Ok(Box::new(app))
        }),
    )
}
