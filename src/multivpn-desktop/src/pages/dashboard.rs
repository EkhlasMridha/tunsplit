//! Dashboard: profiles at a glance plus default-network and engine status.

use eframe::egui::{self, RichText};
use multivpn_contracts::Request;
use multivpn_core::conflict::Severity;

use crate::app::{err_color, fmt_bytes, fmt_duration, ok_color, warn_color, App, Page};
use crate::store::unix_now;
use crate::theme;

fn stat_card(ui: &mut egui::Ui, title: &str, body: impl FnOnce(&mut egui::Ui)) {
    theme::card(ui).show(ui, |ui| {
        ui.set_width(236.0);
        ui.set_min_height(70.0);
        // Cards sit in a horizontal row; their content must still stack.
        ui.vertical(|ui| {
            ui.label(RichText::new(title.to_uppercase()).small().strong().color(ui.visuals().weak_text_color()));
            ui.add_space(2.0);
            body(ui);
        });
    });
}

/// One line of "label value" metadata under a profile name.
fn meta(ui: &mut egui::Ui, label: &str, value: String) {
    ui.label(RichText::new(label).small().color(ui.visuals().weak_text_color()));
    ui.label(RichText::new(value).small());
    ui.add_space(8.0);
}

impl App {
    pub fn dashboard(&mut self, ui: &mut egui::Ui) {
        let state = self.service_state();
        let reason = state.unavailable_reason();

        ui.label(RichText::new("Dashboard").size(22.0).strong());
        ui.label(RichText::new("Your VPNs, and where unmatched traffic goes.").color(ui.visuals().weak_text_color()));
        ui.add_space(10.0);

        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 12.0;
            stat_card(ui, "Active VPNs", |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(state.active_count().to_string()).size(26.0).strong().color(theme::accent(ui)));
                    ui.label(RichText::new(format!("of {}", self.cfg.profiles.len())).size(15.0).color(ui.visuals().weak_text_color()));
                });
            });
            stat_card(ui, "Default network", |ui| match self.net.as_ref().and_then(|n| n.default_route().map(|r| (n.alias_of(r.if_index), r.next_hop))) {
                Some((alias, gw)) => {
                    ui.label(RichText::new(format!("✔ {alias}")).color(ok_color()).strong());
                    ui.label(RichText::new(format!("gateway {gw} · unmatched traffic")).small());
                }
                None if self.net.is_some() => {
                    ui.label(RichText::new("✖ No default route").color(err_color()).strong());
                    ui.label(RichText::new("Internet access is unavailable").small());
                }
                None => {
                    ui.label(RichText::new("Not checked").weak());
                }
            });
            stat_card(ui, "Routing engine", |ui| {
                let blocking = self.analysis.blocking_conflicts();
                let warnings = self.analysis.conflicts.iter().filter(|c| c.severity == Severity::Warning).count();
                if blocking > 0 {
                    ui.label(RichText::new(format!("⚠ {blocking} conflict(s) block routes")).color(err_color()).strong());
                } else if warnings > 0 {
                    ui.label(RichText::new(format!("{warnings} warning(s)")).color(warn_color()).strong());
                } else {
                    ui.label(RichText::new("✔ Configuration OK").color(ok_color()).strong());
                }
                let applied = if state.is_running() { "applied by the service" } else { "not applied: service not running" };
                ui.label(RichText::new(format!("{} planned route(s) · {applied}", self.analysis.plan.len())).small());
            });
        });

        if let Some(r) = reason {
            ui.add_space(10.0);
            theme::card(ui).stroke(egui::Stroke::new(1.0_f32, warn_color().gamma_multiply(0.6))).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new("⚠ Connections are unavailable").color(warn_color()).strong());
                ui.label(r);
            });
        }

        ui.add_space(16.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("Profiles").size(17.0).strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let any = !self.cfg.profiles.is_empty();
                if ui
                    .add_enabled(reason.is_none() && any, egui::Button::new("Disconnect all"))
                    .on_disabled_hover_text(reason.unwrap_or("No profiles"))
                    .clicked()
                {
                    self.request_service(Request::DisconnectAll {}, "Disconnect all");
                }
                if ui
                    .add_enabled(reason.is_none() && any, egui::Button::new("Connect all"))
                    .on_disabled_hover_text(reason.unwrap_or("No profiles"))
                    .clicked()
                {
                    self.connect_all();
                }
            });
        });
        ui.add_space(4.0);

        if self.cfg.profiles.is_empty() {
            theme::card(ui).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    ui.add_space(12.0);
                    ui.label(RichText::new("No VPN profiles yet").size(18.0).strong());
                    ui.label("Add a profile for each VPN you use, then tell TunSplit which networks and domains belong to it.");
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        ui.add_space((ui.available_width() - 520.0).max(0.0) / 2.0);
                        if ui.add(theme::primary_button(ui, "Add profile")).clicked() {
                            self.new_profile();
                        }
                        if ui.button("Import from OpenConnect-GUI").clicked() {
                            self.start_oc_gui_import();
                        }
                        if ui.button("Import OpenVPN profiles").clicked() {
                            self.start_openvpn_import();
                        }
                    });
                    ui.add_space(12.0);
                });
            });
            return;
        }

        let mut go_edit = None;
        let mut req = None;
        let mut cancel = None;
        for p in &self.cfg.profiles {
            let s = state.session(&p.id);
            let progress = self.progress(&p.id);
            let connected = s.is_some_and(|s| s.connected) && progress.is_none();
            // While a new attempt runs, the previous attempt's result is not shown.
            let failed = s.is_some_and(|s| s.failed()) && progress.is_none();
            let (status, col) = match s {
                _ if progress.is_some() => ("◌ Connecting".to_string(), theme::accent(ui)),
                Some(s) if s.connected => ("● Connected".to_string(), ok_color()),
                Some(s) if s.failed() => ("● Failed".to_string(), err_color()),
                Some(s) if s.state != "Disconnected" => (format!("● {}", s.state), warn_color()),
                _ if !p.enabled => ("⏸ Disabled".to_string(), ui.visuals().weak_text_color()),
                _ => ("○ Disconnected".to_string(), ui.visuals().weak_text_color()),
            };
            let mut frame = theme::card(ui);
            if connected {
                frame = frame.stroke(egui::Stroke::new(1.0_f32, ok_color().gamma_multiply(0.5)));
            }
            frame.show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            if ui.link(RichText::new(&p.name).size(15.5).strong()).on_hover_text("Edit profile").clicked() {
                                go_edit = Some(p.id.clone());
                            }
                            theme::pill(ui, &status, col);
                        });
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            meta(ui, "Server", p.server.clone());
                            if let Some(ip) = s.and_then(|s| s.tunnel_ipv4.clone()) {
                                meta(ui, "Tunnel IP", ip);
                            }
                            if let Some(t) = s.and_then(|s| s.connected_since_unix) {
                                meta(ui, "Up", fmt_duration(unix_now().saturating_sub(t)));
                            }
                            if let Some((i, o)) = s.and_then(|s| s.bytes_in.zip(s.bytes_out)) {
                                meta(ui, "Traffic", format!("↓ {}  ↑ {}", fmt_bytes(i), fmt_bytes(o)));
                            }
                            meta(ui, "Rules", p.rules.len().to_string());
                            let blocking = self.analysis.conflicts_for(&p.id).filter(|c| c.severity == Severity::Error).count();
                            if blocking > 0 {
                                ui.label(RichText::new(format!("⚠ {blocking} conflict(s)")).small().color(err_color()))
                                    .on_hover_text("Conflicting rules. Open the Routing page for details.");
                            }
                        });
                        if let Some(pr) = &progress {
                            ui.add_space(2.0);
                            ui.horizontal(|ui| {
                                ui.add(egui::Spinner::new().size(14.0).color(theme::accent(ui)));
                                ui.label(RichText::new(&pr.text).strong());
                            });
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 4.0;
                                for i in 1..=pr.steps {
                                    let c = if i <= pr.step { theme::accent(ui) } else { ui.visuals().weak_text_color().gamma_multiply(0.5) };
                                    let (r, _) = ui.allocate_exact_size(egui::vec2(26.0, 4.0), egui::Sense::hover());
                                    ui.painter().rect_filled(r, 2.0, c);
                                }
                                let mut note = format!("  Step {} of {}", pr.step, pr.steps);
                                if pr.elapsed_secs >= 3 {
                                    note.push_str(&format!(" · {}", fmt_duration(pr.elapsed_secs)));
                                }
                                ui.label(RichText::new(note).small().color(ui.visuals().weak_text_color()));
                            });
                        } else if failed {
                            if let Some(e) = s.and_then(|s| s.last_error.clone()) {
                                ui.label(RichText::new(format!("Last attempt: {e}")).small().color(err_color()));
                            }
                        }
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let hint = reason.unwrap_or(if p.enabled { "" } else { "This profile is disabled." });
                        let enabled = reason.is_none() && p.enabled;
                        if progress.is_some() {
                            if ui.add_enabled(reason.is_none(), egui::Button::new("Cancel")).on_hover_text("Stop connecting this profile").clicked() {
                                cancel = Some(p.id.clone());
                            }
                            return;
                        }
                        let button = if connected { egui::Button::new("Disconnect") } else { theme::primary_button(ui, "Connect") };
                        if ui.add_enabled(enabled, button).on_disabled_hover_text(hint).clicked() {
                            req = Some(if connected {
                                (Request::Disconnect { profile_id: p.id.clone() }, format!("Disconnect {}", p.name))
                            } else {
                                (Request::Connect { profile_id: p.id.clone() }, String::new())
                            });
                        }
                    });
                });
            });
            ui.add_space(6.0);
        }
        if let Some(id) = cancel {
            self.cancel_connect(&id);
        }
        if let Some(id) = go_edit {
            self.open_editor(&id);
            self.page = Page::Profiles;
        }
        if let Some((r, label)) = req {
            if let Request::Connect { profile_id } = &r {
                let id = profile_id.clone();
                self.connect_profile(&id);
            } else {
                self.request_service(r, &label);
            }
        }
    }
}
