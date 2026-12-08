//! Settings and About.

use eframe::egui::{self, RichText};

use crate::app::{ok_color, warn_color, App};
use crate::store::ThemeChoice;

/// Where the bundled OpenConnect engine is expected, next to the executable.
pub fn engine_path() -> Option<std::path::PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let p = exe.parent()?.join("openconnect").join("openconnect.exe");
    p.exists().then_some(p)
}

impl App {
    pub fn settings_page(&mut self, ui: &mut egui::Ui) {
        ui.heading("Settings");
        ui.add_space(8.0);
        let before = self.settings.clone();
        egui::Grid::new("settings").num_columns(2).spacing([16.0, 10.0]).show(ui, |ui| {
            ui.label("Appearance");
            ui.horizontal(|ui| {
                ui.radio_value(&mut self.settings.theme, ThemeChoice::System, "Follow Windows");
                ui.radio_value(&mut self.settings.theme, ThemeChoice::Light, "Light");
                ui.radio_value(&mut self.settings.theme, ThemeChoice::Dark, "Dark");
            });
            ui.end_row();

            ui.label("Closing the window");
            ui.vertical(|ui| {
                ui.radio_value(&mut self.settings.close_to_tray, true, "Keep running in the notification area");
                ui.radio_value(&mut self.settings.close_to_tray, false, "Exit the application");
            });
            ui.end_row();

            ui.label("When the app exits");
            ui.vertical(|ui| {
                ui.checkbox(&mut self.settings.keep_vpns_on_exit, "Keep VPN connections running");
                ui.label(RichText::new("Connections belong to the background service, so they can stay up without this window.").weak().small());
            });
            ui.end_row();

            ui.label("Startup");
            ui.checkbox(&mut self.settings.start_minimized, "Start minimized to the notification area");
            ui.end_row();
        });
        if self.settings != before {
            self.save_settings();
        }

        ui.add_space(16.0);
        ui.label(RichText::new("About").size(16.0).strong());
        egui::Grid::new("about").num_columns(2).spacing([16.0, 6.0]).show(ui, |ui| {
            ui.label("Version");
            ui.label(env!("CARGO_PKG_VERSION"));
            ui.end_row();
            ui.label("Profiles file");
            ui.monospace(self.store.config_path().display().to_string());
            ui.end_row();
            ui.label("VPN engine");
            match engine_path() {
                Some(p) => ui.label(RichText::new(format!("OpenConnect found: {}", p.display())).color(ok_color())),
                None => ui.label(RichText::new("OpenConnect engine not bundled in this build").color(warn_color())),
            };
            ui.end_row();
            ui.label("Background service");
            ui.label(match self.service_state() {
                crate::service::ServiceState::Running { version, .. } => format!("Running (version {version})"),
                _ => "Not running".into(),
            });
            ui.end_row();
            ui.label("License");
            ui.label("GPL-3.0-or-later. See THIRD_PARTY_LICENSES.md for bundled components.");
            ui.end_row();
        });
    }
}
