//! Use the Windows UI fonts that are already on the machine.
//!
//! Segoe UI gives a native look; Segoe UI Symbol covers glyphs the egui
//! default fonts lack (●, ↓, ↑, ⚠ …). Fonts are read from the system at
//! runtime, never bundled. If they are missing, egui's defaults remain.

use std::sync::Arc;

use eframe::egui::{self, FontData, FontDefinitions, FontFamily};

pub fn install(ctx: &egui::Context) {
    let dir = std::env::var_os("WINDIR").map(std::path::PathBuf::from).unwrap_or_else(|| r"C:\Windows".into()).join("Fonts");
    let mut fonts = FontDefinitions::default();
    let mut load = |name: &str, file: &str| -> bool {
        match std::fs::read(dir.join(file)) {
            Ok(bytes) => {
                fonts.font_data.insert(name.to_owned(), Arc::new(FontData::from_owned(bytes)));
                true
            }
            Err(_) => false,
        }
    };
    let ui = load("segoe-ui", "segoeui.ttf");
    let sym = load("segoe-symbol", "seguisym.ttf");
    let mono = load("consolas", "consola.ttf");
    let prop = fonts.families.entry(FontFamily::Proportional).or_default();
    if ui {
        prop.insert(0, "segoe-ui".into());
    }
    if sym {
        prop.push("segoe-symbol".into());
    }
    let monos = fonts.families.entry(FontFamily::Monospace).or_default();
    if mono {
        monos.insert(0, "consolas".into());
    }
    if sym {
        monos.push("segoe-symbol".into());
    }
    ctx.set_fonts(fonts);
}
