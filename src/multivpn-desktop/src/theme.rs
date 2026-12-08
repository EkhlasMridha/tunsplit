//! The TunSplit look: brand colours and widget styling for the light and
//! dark themes. The same colours are used for the icon and the installer
//! artwork (tools/xtask), so keep them in step.

use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke, Theme};

pub const INK: Color32 = Color32::from_rgb(0x0B, 0x15, 0x30);
#[allow(dead_code)] // palette reference (icon gradient end)
pub const NAVY: Color32 = Color32::from_rgb(0x15, 0x3E, 0x6E);
pub const TEAL: Color32 = Color32::from_rgb(0x2D, 0xD4, 0xBF);
/// Teal dark enough for text and fills on a light background.
pub const TEAL_DEEP: Color32 = Color32::from_rgb(0x0D, 0x8A, 0x7C);
#[allow(dead_code)] // palette reference (second lane in the icon)
pub const AMBER: Color32 = Color32::from_rgb(0xFB, 0xBF, 0x24);
pub const MIST: Color32 = Color32::from_rgb(0xE8, 0xF0, 0xF8);

const fn rgb(r: u8, g: u8, b: u8) -> Color32 {
    Color32::from_rgb(r, g, b)
}

/// The accent for the current theme.
pub fn accent(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode { TEAL } else { TEAL_DEEP }
}

pub fn install(ctx: &egui::Context) {
    ctx.style_mut_of(Theme::Dark, |s| style(s, true));
    ctx.style_mut_of(Theme::Light, |s| style(s, false));
}

fn style(s: &mut egui::Style, dark: bool) {
    // Page titles (ui.heading) match the dashboard title.
    s.text_styles.insert(egui::TextStyle::Heading, egui::FontId::proportional(22.0));
    let sp = &mut s.spacing;
    sp.item_spacing = egui::vec2(8.0, 7.0);
    sp.button_padding = egui::vec2(12.0, 5.0);
    sp.interact_size.y = 26.0;
    sp.window_margin = Margin::same(16);
    sp.menu_margin = Margin::same(8);

    let v = &mut s.visuals;
    let (acc, panel, window, field, faint, line) = if dark {
        (TEAL, rgb(0x0F, 0x1A, 0x2E), rgb(0x14, 0x22, 0x3B), rgb(0x0A, 0x12, 0x24), rgb(0x15, 0x23, 0x3C), rgb(0x24, 0x36, 0x55))
    } else {
        (TEAL_DEEP, rgb(0xF5, 0xF7, 0xFB), Color32::WHITE, Color32::WHITE, rgb(0xEE, 0xF2, 0xF7), rgb(0xD8, 0xE0, 0xEB))
    };
    v.panel_fill = panel;
    v.window_fill = window;
    v.extreme_bg_color = field;
    v.faint_bg_color = faint;
    v.window_stroke = Stroke::new(1.0_f32, line);
    v.hyperlink_color = acc;
    v.text_cursor.stroke.color = acc;
    v.window_corner_radius = CornerRadius::same(12);
    v.menu_corner_radius = CornerRadius::same(8);
    v.selection.bg_fill = if dark { rgb(0x17, 0x4E, 0x57) } else { rgb(0xD3, 0xF2, 0xEC) };
    v.selection.stroke = Stroke::new(1.0_f32, if dark { TEAL } else { rgb(0x0B, 0x5E, 0x55) });

    let (idle, hover, press) = if dark {
        (rgb(0x1C, 0x2C, 0x48), rgb(0x25, 0x3A, 0x5D), rgb(0x2C, 0x46, 0x6E))
    } else {
        (rgb(0xE8, 0xED, 0xF4), rgb(0xDC, 0xE5, 0xEF), rgb(0xCD, 0xDA, 0xE8))
    };
    let w = &mut v.widgets;
    w.noninteractive.bg_stroke = Stroke::new(1.0_f32, line);
    w.noninteractive.bg_fill = panel;
    for (wv, fill) in [(&mut w.inactive, idle), (&mut w.hovered, hover), (&mut w.active, press), (&mut w.open, hover)] {
        wv.weak_bg_fill = fill;
        wv.bg_fill = fill;
    }
    // A hairline so text fields stand out from the page in light mode.
    w.inactive.bg_stroke = Stroke::new(1.0_f32, if dark { rgb(0x26, 0x3A, 0x5A) } else { line });
    w.hovered.bg_stroke = Stroke::new(1.0_f32, acc.gamma_multiply(0.7));
    w.active.bg_stroke = Stroke::new(1.0_f32, acc);
    for wv in [&mut w.noninteractive, &mut w.inactive, &mut w.hovered, &mut w.active, &mut w.open] {
        wv.corner_radius = CornerRadius::same(7);
    }
}

/// The main action of a screen: filled with the accent colour.
pub fn primary_button(ui: &egui::Ui, text: &str) -> egui::Button<'static> {
    let on = if ui.visuals().dark_mode { INK } else { Color32::WHITE };
    egui::Button::new(RichText::new(text.to_string()).strong().color(on)).fill(accent(ui)).corner_radius(CornerRadius::same(7))
}

/// A rounded card around a group of controls.
pub fn card(ui: &egui::Ui) -> egui::Frame {
    egui::Frame::new()
        .fill(ui.visuals().window_fill)
        .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(14))
}

/// A small coloured status pill ("● Connected").
pub fn pill(ui: &mut egui::Ui, text: &str, color: Color32) -> egui::Response {
    egui::Frame::new()
        .fill(color.gamma_multiply(if ui.visuals().dark_mode { 0.22 } else { 0.14 }))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(10, 3))
        .show(ui, |ui| ui.label(RichText::new(text).color(color).strong()))
        .inner
}
