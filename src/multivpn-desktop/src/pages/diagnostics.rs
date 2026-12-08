//! Diagnostics: adapters, route table, DNS policy, logs, sanitized export.

use std::fmt::Write as _;

use eframe::egui::{self, RichText};
use egui_extras::{Column, TableBuilder};

use crate::app::{ok_color, App, ToastKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiagTab {
    #[default]
    Adapters,
    Routes,
    Dns,
    Log,
}

impl App {
    pub fn diagnostics_page(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Diagnostics");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Export report…").on_hover_text("Saves a text report with passwords, tokens and user names removed").clicked() {
                    self.export_report();
                }
                if ui.button("⟳ Refresh").clicked() {
                    self.refresh_network();
                }
            });
        });
        ui.horizontal(|ui| {
            for (t, name) in [(DiagTab::Adapters, "Adapters"), (DiagTab::Routes, "Route table"), (DiagTab::Dns, "DNS policies"), (DiagTab::Log, "Application log")] {
                if ui.selectable_label(self.diag_tab == t, name).clicked() {
                    self.diag_tab = t;
                }
            }
        });
        ui.separator();
        let Some(net) = self.net.clone() else {
            ui.label(RichText::new("Network information is not available in this mode.").weak());
            if self.diag_tab == DiagTab::Log {
                self.log_view(ui);
            }
            return;
        };
        for e in &net.errors {
            ui.colored_label(crate::app::err_color(), e);
        }
        match self.diag_tab {
            DiagTab::Adapters => {
                for a in &net.adapters {
                    egui::CollapsingHeader::new(format!("{} {}  —  {}", if a.up { "🟢" } else { "⚪" }, a.alias, a.description))
                        .id_salt(&a.guid)
                        .default_open(a.up && a.is_physical_candidate())
                        .show(ui, |ui| {
                            egui::Grid::new(("ad", &a.guid)).num_columns(2).spacing([12.0, 2.0]).show(ui, |ui| {
                                ui.label("Interface index");
                                ui.monospace(a.index.to_string());
                                ui.end_row();
                                ui.label("Adapter GUID");
                                ui.monospace(&a.guid);
                                ui.end_row();
                                ui.label("Status");
                                ui.label(if a.up { "Up" } else { "Down" });
                                ui.end_row();
                                ui.label("Addresses");
                                ui.monospace(a.addresses.iter().map(|(ip, l)| format!("{ip}/{l}")).collect::<Vec<_>>().join("\n"));
                                ui.end_row();
                                ui.label("Gateways");
                                ui.monospace(a.gateways.iter().map(|g| g.to_string()).collect::<Vec<_>>().join(", "));
                                ui.end_row();
                                ui.label("DNS servers");
                                ui.monospace(a.dns_servers.iter().map(|g| g.to_string()).collect::<Vec<_>>().join(", "));
                                ui.end_row();
                            });
                        });
                }
            }
            DiagTab::Routes => {
                ui.horizontal(|ui| {
                    let l = ui.label("Filter");
                    let mut r = ui.add(egui::TextEdit::singleline(&mut self.diag_filter).hint_text("prefix, next hop or interface").desired_width(220.0)).labelled_by(l.id);
                    crate::a11y::settable(ui, &mut r, &mut self.diag_filter);
                    ui.label(RichText::new(format!("{} routes", net.routes.len())).weak());
                });
                let f = self.diag_filter.to_lowercase();
                let rows: Vec<_> = net
                    .routes
                    .iter()
                    .filter(|r| {
                        f.is_empty()
                            || r.prefix.to_string().contains(&f)
                            || r.next_hop.to_string().contains(&f)
                            || net.alias_of(r.if_index).to_lowercase().contains(&f)
                    })
                    .collect();
                TableBuilder::new(ui)
                    .id_salt("routes")
                    .striped(true)
                    .column(Column::auto().at_least(180.0))
                    .column(Column::auto().at_least(150.0))
                    .column(Column::auto().at_least(200.0))
                    .column(Column::remainder())
                    .header(22.0, |mut h| {
                        for t in ["Destination", "Next hop", "Interface", "Metric"] {
                            h.col(|ui| {
                                ui.strong(t);
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(20.0, rows.len(), |mut row| {
                            let r = rows[row.index()];
                            row.col(|ui| {
                                ui.monospace(r.prefix.to_string());
                            });
                            row.col(|ui| {
                                ui.monospace(r.next_hop.to_string());
                            });
                            row.col(|ui| {
                                ui.label(net.alias_of(r.if_index));
                            });
                            row.col(|ui| {
                                ui.label(r.metric.to_string());
                            });
                        });
                    });
            }
            DiagTab::Dns => {
                ui.label(RichText::new("Name Resolution Policy Table (NRPT)").strong());
                if net.nrpt.is_empty() {
                    ui.label(RichText::new("No NRPT rules. All names use the DNS servers of the active network adapters.").weak());
                } else {
                    egui::Grid::new("nrpt").striped(true).num_columns(3).show(ui, |ui| {
                        ui.strong("Source");
                        ui.strong("Namespaces");
                        ui.strong("DNS servers");
                        ui.end_row();
                        for r in &net.nrpt {
                            ui.label(r.source).on_hover_text(&r.key);
                            ui.label(r.namespaces.join(", "));
                            ui.monospace(&r.servers);
                            ui.end_row();
                        }
                    });
                }
                ui.add_space(8.0);
                ui.label(RichText::new("DNS servers by adapter").strong());
                egui::Grid::new("dnsad").striped(true).num_columns(2).show(ui, |ui| {
                    for a in net.adapters.iter().filter(|a| a.up && !a.dns_servers.is_empty()) {
                        ui.label(&a.alias);
                        ui.monospace(a.dns_servers.iter().map(|d| d.to_string()).collect::<Vec<_>>().join(", "));
                        ui.end_row();
                    }
                });
            }
            DiagTab::Log => self.log_view(ui),
        }
    }

    fn log_view(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new(format!("Log file: {}", self.store.log_path().display())).small().weak());
        egui::ScrollArea::vertical().max_height(420.0).stick_to_bottom(true).show(ui, |ui| {
            for l in &self.log {
                ui.monospace(l);
            }
        });
        ui.label(RichText::new("Per-profile VPN logs appear here once the TunSplit service runs connections.").weak().small());
    }

    /// Plain-text report. Credentials are not in the model at all; user names
    /// are masked and every line still goes through the redactor.
    pub fn build_report(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "TunSplit diagnostic report");
        let _ = writeln!(s, "Version: {}", env!("CARGO_PKG_VERSION"));
        let _ = writeln!(s, "Generated (unix): {}", crate::store::unix_now());
        let _ = writeln!(s, "Service: {:?}", self.service_state());
        let _ = writeln!(s, "\n== Profiles (no credentials, user names masked) ==");
        let mut cfg = self.cfg.export_without_secrets();
        for p in &mut cfg.profiles {
            if p.username.is_some() {
                p.username = Some("<user>".into());
            }
        }
        let _ = writeln!(s, "{}", cfg.to_json());
        let _ = writeln!(s, "\n== Conflicts ==");
        for c in &self.analysis.conflicts {
            let _ = writeln!(s, "[{:?}] {}", c.severity, c.message);
        }
        let _ = writeln!(s, "\n== Planned routes ==");
        for r in &self.analysis.plan {
            let _ = writeln!(s, "{} -> {} ({:?}, {:?})", r.prefix, r.via, r.source, r.status);
        }
        if let Some(n) = &self.net {
            let _ = writeln!(s, "\n== Adapters ==");
            for a in &n.adapters {
                let addrs: Vec<String> = a.addresses.iter().map(|(ip, l)| format!("{ip}/{l}")).collect();
                let _ = writeln!(s, "{} [{}] {} up={} if={} addrs={} dns={:?}", a.alias, a.guid, a.description, a.up, a.index, addrs.join(","), a.dns_servers);
            }
            let _ = writeln!(s, "\n== Routes ==");
            for r in &n.routes {
                let _ = writeln!(s, "{} via {} if={} ({}) metric={}", r.prefix, r.next_hop, r.if_index, n.alias_of(r.if_index), r.metric);
            }
            let _ = writeln!(s, "\n== NRPT ==");
            for r in &n.nrpt {
                let _ = writeln!(s, "{} {:?} -> {}", r.source, r.namespaces, r.servers);
            }
        }
        let _ = writeln!(s, "\n== Application log (last 300 lines) ==");
        for l in self.log.iter().rev().take(300).rev() {
            let _ = writeln!(s, "{l}");
        }
        s.lines().map(|l| self.redactor.redact(l)).collect::<Vec<_>>().join("\r\n")
    }

    fn export_report(&mut self) {
        let report = self.build_report();
        let path = if self.live_system {
            match rfd::FileDialog::new().set_file_name("multivpn-diagnostics.txt").save_file() {
                Some(p) => p,
                None => return,
            }
        } else {
            self.store.dir().join("multivpn-diagnostics.txt")
        };
        let _ = std::fs::create_dir_all(path.parent().unwrap_or(std::path::Path::new(".")));
        match std::fs::write(&path, report) {
            Ok(()) => {
                self.log_line(format!("Diagnostic report saved to {}", path.display()));
                self.toast(format!("Report saved to {}", path.display()), ToastKind::Success);
            }
            Err(e) => self.toast(format!("Could not save the report: {e}"), ToastKind::Error),
        }
        let _ = ok_color();
    }
}
