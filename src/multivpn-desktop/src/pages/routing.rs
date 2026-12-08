//! Routing: planned routes, conflicts and DNS namespaces.

use eframe::egui::{self, RichText};
use egui_extras::{Column, TableBuilder};
use multivpn_core::plan::{PlanStatus, RouteSource};

use crate::app::{err_color, ok_color, severity_color, warn_color, App};

impl App {
    pub fn routing_page(&mut self, ui: &mut egui::Ui) {
        ui.heading("Routing");
        ui.label(
            RichText::new(
                "Preview of what TunSplit will route when each profile connects. Windows always uses the most specific matching route.",
            )
            .weak(),
        );
        ui.add_space(8.0);

        // Conflicts first: they are what the user must act on.
        ui.label(RichText::new(format!("Conflicts ({})", self.analysis.conflicts.len())).size(16.0).strong());
        if self.analysis.conflicts.is_empty() {
            ui.label(RichText::new("✔ No conflicts between profiles or with your local network.").color(ok_color()));
        } else {
            for c in &self.analysis.conflicts {
                ui.horizontal_wrapped(|ui| {
                    let tag = match c.severity {
                        multivpn_core::conflict::Severity::Error => "Blocked",
                        multivpn_core::conflict::Severity::Warning => "Warning",
                        multivpn_core::conflict::Severity::Info => "Info",
                    };
                    ui.label(RichText::new(format!("[{tag}]")).color(severity_color(c.severity)).strong());
                    ui.label(&c.message);
                });
            }
        }

        ui.add_space(12.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("Planned routes ({})", self.analysis.plan.len())).size(16.0).strong());
            ui.add_space(20.0);
            let l = ui.label("Search");
            let mut r = ui.add(egui::TextEdit::singleline(&mut self.routing_filter).hint_text("network, profile…").desired_width(180.0)).labelled_by(l.id);
            crate::a11y::settable(ui, &mut r, &mut self.routing_filter);
            ui.checkbox(&mut self.routing_problems_only, "Problems only");
            if ui.button("⟳ Refresh").on_hover_text("Re-read the local network and re-check").clicked() {
                self.refresh_network();
            }
        });
        let f = self.routing_filter.to_lowercase();
        let rows: Vec<_> = self
            .analysis
            .plan
            .iter()
            .filter(|r| !self.routing_problems_only || r.status != PlanStatus::Ready)
            .filter(|r| {
                f.is_empty()
                    || r.prefix.to_string().contains(&f)
                    || r.profile.to_lowercase().contains(&f)
                    || self.profile(&r.profile).is_some_and(|p| p.name.to_lowercase().contains(&f))
            })
            .cloned()
            .collect();
        if self.analysis.plan.is_empty() {
            ui.label(RichText::new("No network or IP rules yet. Hostname rules become routes when the names are looked up.").weak());
        } else if rows.is_empty() {
            ui.label(RichText::new("No routes match the filter.").weak());
        } else {
            TableBuilder::new(ui)
                .id_salt("plan")
                .striped(true)
                .resizable(true)
                .column(Column::auto().at_least(130.0))
                .column(Column::auto().at_least(110.0))
                .column(Column::auto().at_least(150.0))
                .column(Column::auto().at_least(90.0))
                .column(Column::auto().at_least(80.0))
                .column(Column::remainder())
                .header(22.0, |mut h| {
                    for t in ["Destination", "VPN profile", "Interface", "Type", "Status", "Notes"] {
                        h.col(|ui| {
                            ui.strong(t);
                        });
                    }
                })
                .body(|mut body| {
                    for r in &rows {
                        let name = self.profile(&r.profile).map(|p| p.name.clone()).unwrap_or_else(|| r.profile.clone());
                        body.row(22.0, |mut row| {
                            row.col(|ui| {
                                ui.monospace(r.prefix.to_string());
                            });
                            row.col(|ui| {
                                ui.label(name);
                            });
                            row.col(|ui| {
                                ui.monospace(&r.via);
                            });
                            row.col(|ui| {
                                ui.label(match r.source {
                                    RouteSource::UserRule => "Rule",
                                    RouteSource::Exclusion => "Exclusion",
                                });
                            });
                            row.col(|ui| {
                                let (t, c) = match r.status {
                                    PlanStatus::Ready => ("Ready", ok_color()),
                                    PlanStatus::Warning => ("Warning", warn_color()),
                                    PlanStatus::Blocked => ("Blocked", err_color()),
                                };
                                ui.label(RichText::new(t).color(c));
                            });
                            row.col(|ui| {
                                let note = r.note.clone().unwrap_or_default();
                                ui.label(RichText::new(&note).small()).on_hover_text(note);
                            });
                        });
                    }
                });
        }

        ui.add_space(12.0);
        ui.label(RichText::new("Domain routing").size(16.0).strong());
        ui.label(
            RichText::new(
                "Names below are resolved by the VPN's DNS server. Their addresses become temporary routes that expire with the DNS record.",
            )
            .weak(),
        );
        let mut any = false;
        egui::Grid::new("ns").num_columns(2).striped(true).spacing([16.0, 4.0]).show(ui, |ui| {
            if let Some(engine) = &self.analysis.engine {
                for p in self.cfg.profiles.iter().filter(|p| p.enabled) {
                    let ns = engine.namespaces_of(&p.id);
                    if ns.is_empty() {
                        continue;
                    }
                    any = true;
                    ui.label(&p.name);
                    ui.label(ns.iter().map(|n| if n.starts_with('.') { format!("*{n}") } else { n.clone() }).collect::<Vec<_>>().join(", "));
                    ui.end_row();
                }
            }
        });
        if !any {
            ui.label(RichText::new("No hostname or wildcard rules.").weak());
        }
        ui.add_space(8.0);
        ui.label(RichText::new("Active routes and DNS-derived routes appear here once the TunSplit service is running.").weak().small());
    }
}
