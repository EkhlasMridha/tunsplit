//! Accessibility helpers.
//!
//! egui 0.31 exposes text fields to UI Automation but ignores the
//! "set value" request that voice input, screen readers and test tools use
//! (it handles it only for numeric fields). `settable` advertises the action
//! on a text field's node and applies incoming values.

use eframe::egui::{self, accesskit};

/// Call right after adding a text field. Returns true if a value arrived.
pub fn settable(ui: &egui::Ui, resp: &mut egui::Response, value: &mut String) -> bool {
    ui.ctx().accesskit_node_builder(resp.id, |node| node.add_action(accesskit::Action::SetValue));
    let incoming: Vec<String> = ui.input(|i| {
        i.accesskit_action_requests(resp.id, accesskit::Action::SetValue)
            .filter_map(|r| match &r.data {
                Some(accesskit::ActionData::Value(v)) => Some(v.to_string()),
                _ => None,
            })
            .collect()
    });
    match incoming.into_iter().last() {
        Some(v) => {
            *value = v;
            resp.mark_changed();
            ui.ctx().request_repaint();
            true
        }
        None => false,
    }
}
