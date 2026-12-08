//! Destination tester: predicted decision vs observed Windows behaviour.

use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};

use eframe::egui::{self, RichText};
use multivpn_contracts::{parse_target, Target as Input};
use multivpn_core::policy::{Decision, PolicyEngine, Target};

use crate::app::{err_color, ok_color, warn_color, App};
use crate::winnet;

#[derive(Default)]
pub struct TesterState {
    pub input: String,
    pub port: String,
    pub error: Option<String>,
    pub running: Option<Receiver<TestResult>>,
    pub started: Option<Instant>,
    pub result: Option<TestResult>,
}

#[derive(Debug, Clone)]
pub struct IpRow {
    pub ip: IpAddr,
    pub predicted: Decision,
    pub observed: Result<(String, IpAddr, String), String>,
    pub tcp: Option<Result<u128, String>>,
}

#[derive(Debug, Clone)]
pub struct TestResult {
    pub target: String,
    pub host_decision: Option<Decision>,
    pub dns: String,
    pub resolve_error: Option<String>,
    pub rows: Vec<IpRow>,
    pub warnings: Vec<String>,
}

/// Everything the worker thread needs, owned.
struct Job {
    input: Input,
    raw: String,
    port: Option<u16>,
    engine: PolicyEngine,
    names: Vec<(String, String)>,
    connected: Vec<String>,
    live: bool,
}

fn profile_name(names: &[(String, String)], id: &str) -> String {
    names.iter().find(|(i, _)| i == id).map(|(_, n)| n.clone()).unwrap_or_else(|| id.to_string())
}

fn run(job: Job) -> TestResult {
    let mut warnings = Vec::new();
    let (host_decision, ips, resolve_error, dns) = match &job.input {
        Input::Ip(ip) => (None, vec![*ip], None, "Not needed (IP address)".to_string()),
        Input::Host(h) => {
            let d = job.engine.decide_host(h);
            let dns = match &d.target {
                Target::Profile(p) => {
                    let nrpt = winnet::nrpt_rules()
                        .into_iter()
                        .find(|r| {
                            r.namespaces.iter().any(|ns| {
                                multivpn_core::domain::is_same_or_below(h.as_str(), &ns.trim_start_matches('.').to_ascii_lowercase())
                            })
                        });
                    match nrpt {
                        Some(r) => format!("DNS servers of \"{}\" (NRPT rule: {})", profile_name(&job.names, p), r.servers),
                        None => format!(
                            "DNS servers of \"{}\" once it is connected. No NRPT rule is active now, so the lookup below used your normal DNS.",
                            profile_name(&job.names, p)
                        ),
                    }
                }
                _ => "Your normal Windows DNS".to_string(),
            };
            let (ips, err) = if job.live {
                match (h.as_str(), 0u16).to_socket_addrs() {
                    Ok(it) => {
                        let mut v: Vec<IpAddr> = it.map(|s| s.ip()).collect();
                        v.dedup();
                        (v, None)
                    }
                    Err(e) => (vec![], Some(format!("Could not resolve {h}: {e}"))),
                }
            } else {
                (vec![], Some("Name lookup is disabled in test mode.".into()))
            };
            (Some(d), ips, err, dns)
        }
    };

    let mut rows = Vec::new();
    let aliases = if job.live { winnet::adapters().unwrap_or_default() } else { vec![] };
    for ip in ips {
        // A hostname rule wins for its resolved addresses (DNS-derived host route).
        let predicted = match &host_decision {
            Some(d) if matches!(d.target, Target::Profile(_) | Target::Ambiguous(_)) => d.clone(),
            _ => job.engine.decide_ip(ip),
        };
        let observed = if job.live {
            winnet::best_route(ip).map(|b| {
                let alias = aliases.iter().find(|a| a.index == b.if_index).map(|a| a.alias.clone()).unwrap_or(format!("ifIndex {}", b.if_index));
                (alias, b.next_hop, b.prefix.to_string())
            })
        } else {
            Err("not checked in test mode".into())
        };
        let tcp = job.port.filter(|_| job.live).map(|port| {
            let t = Instant::now();
            TcpStream::connect_timeout(&SocketAddr::new(ip, port), Duration::from_secs(3))
                .map(|_| t.elapsed().as_millis())
                .map_err(|e| e.to_string())
        });
        if let Target::Profile(p) = &predicted.target {
            let name = profile_name(&job.names, p);
            if !job.connected.contains(p) {
                if let Ok((alias, _, _)) = &observed {
                    warnings.push(format!(
                        "{ip} should use \"{name}\", but that VPN is not connected. Right now Windows would send it through {alias}."
                    ));
                }
            } else if let Ok((alias, _, _)) = &observed {
                if !alias.starts_with("MultiVPN-") {
                    warnings.push(format!("{ip} should use \"{name}\" but Windows chose {alias}. Check the Routing page."));
                }
            }
        }
        if let Target::Ambiguous(ids) = &predicted.target {
            warnings.push(format!("{ip} is claimed by several profiles ({}); it is not routed through any VPN until the conflict is fixed.", ids.join(", ")));
        }
        rows.push(IpRow { ip, predicted, observed, tcp });
    }
    TestResult { target: job.raw, host_decision, dns, resolve_error, rows, warnings }
}

fn target_text(t: &Target, names: &[(String, String)]) -> (String, egui::Color32) {
    match t {
        Target::Direct => ("Normal network (no VPN)".into(), ok_color()),
        Target::Profile(p) => (format!("VPN: {}", profile_name(names, p)), egui::Color32::from_rgb(0x3B, 0x82, 0xF6)),
        Target::Ambiguous(ids) => (format!("Ambiguous: {}", ids.join(", ")), err_color()),
    }
}

impl App {
    fn start_test(&mut self) {
        let t = &mut self.tester;
        t.error = None;
        let input = match parse_target(&t.input) {
            Ok(i) => i,
            Err(e) => {
                t.error = Some(format!("Enter a hostname (like intranet.example.com) or an IP address. {e}"));
                return;
            }
        };
        let port = if t.port.trim().is_empty() {
            None
        } else {
            match t.port.trim().parse::<u16>() {
                Ok(p) if p > 0 => Some(p),
                _ => {
                    t.error = Some("The port must be a number from 1 to 65535.".into());
                    return;
                }
            }
        };
        let Some(engine) = self.analysis.engine.clone() else {
            t.error = Some("Fix the invalid rules in your profiles first.".into());
            return;
        };
        let state = self.service.lock().unwrap().clone();
        let job = Job {
            input,
            raw: self.tester.input.trim().to_string(),
            port,
            engine,
            names: self.cfg.profiles.iter().map(|p| (p.id.clone(), p.name.clone())).collect(),
            connected: self.cfg.profiles.iter().filter(|p| state.session(&p.id).is_some_and(|s| s.connected)).map(|p| p.id.clone()).collect(),
            live: self.live_system,
        };
        if self.live_system {
            let (tx, rx) = channel();
            std::thread::spawn(move || {
                let _ = tx.send(run(job));
            });
            self.tester.running = Some(rx);
            self.tester.started = Some(Instant::now());
        } else {
            self.tester.result = Some(run(job));
        }
    }

    pub fn tester_poll(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.tester.running {
            match rx.try_recv() {
                Ok(r) => {
                    self.tester.result = Some(r);
                    self.tester.running = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => ctx.request_repaint_after(Duration::from_millis(100)),
                Err(_) => self.tester.running = None,
            }
        }
    }

    pub fn tester_page(&mut self, ui: &mut egui::Ui) {
        ui.heading("Destination tester");
        ui.label(RichText::new("Check which connection a hostname or IP address will use, and what Windows does with it right now.").weak());
        ui.add_space(8.0);
        let mut go = false;
        ui.horizontal(|ui| {
            let l = ui.label("Hostname or IP");
            let mut r = ui.add(egui::TextEdit::singleline(&mut self.tester.input).hint_text("intranet.example.com or 10.20.5.10").desired_width(280.0)).labelled_by(l.id);
            crate::a11y::settable(ui, &mut r, &mut self.tester.input);
            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                go = true;
            }
            let pl = ui.label("TCP port");
            let mut pr = ui.add(egui::TextEdit::singleline(&mut self.tester.port).hint_text("optional, e.g. 443").desired_width(110.0)).labelled_by(pl.id);
            crate::a11y::settable(ui, &mut pr, &mut self.tester.port);
            let busy = self.tester.running.is_some();
            if ui.add_enabled(!busy && !self.tester.input.trim().is_empty(), egui::Button::new(if busy { "Testing…" } else { "Test" })).clicked() {
                go = true;
            }
            if busy {
                ui.spinner();
            }
        });
        if go && self.tester.running.is_none() {
            self.start_test();
        }
        if let Some(e) = &self.tester.error {
            ui.label(RichText::new(e).color(err_color()));
        }
        let Some(res) = self.tester.result.clone() else { return };
        let names: Vec<(String, String)> = self.cfg.profiles.iter().map(|p| (p.id.clone(), p.name.clone())).collect();

        ui.add_space(10.0);
        ui.label(RichText::new(format!("Results for {}", res.target)).size(16.0).strong());
        ui.add_space(4.0);
        egui::Frame::group(ui.style()).inner_margin(10.0).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("PREDICTED (from your rules)").small().strong());
            if let Some(d) = &res.host_decision {
                let (t, c) = target_text(&d.target, &names);
                ui.horizontal(|ui| {
                    ui.label("Connection:");
                    ui.label(RichText::new(t).color(c).strong());
                });
                ui.label(format!("Matched rule: {}", d.matched_rule.clone().unwrap_or_else(|| "none".into())));
                let mut why = d.explanation.clone();
                for (id, name) in &names {
                    why = why.replace(&format!("profile '{id}'"), &format!("\"{name}\""));
                }
                ui.label(RichText::new(why).weak());
            }
            ui.label(format!("DNS resolver: {}", res.dns));
        });
        ui.add_space(6.0);
        if let Some(e) = &res.resolve_error {
            ui.label(RichText::new(e).color(warn_color()));
        }
        if !res.rows.is_empty() {
            egui::Frame::group(ui.style()).inner_margin(10.0).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new("PER ADDRESS: predicted vs OBSERVED (Windows routing table now)").small().strong());
                egui::Grid::new("tester-rows").striped(true).num_columns(6).spacing([14.0, 6.0]).show(ui, |ui| {
                    for h in ["Address", "Predicted", "Rule", "Windows interface", "Next hop", "TCP test"] {
                        ui.strong(h);
                    }
                    ui.end_row();
                    for r in &res.rows {
                        ui.monospace(r.ip.to_string());
                        let (t, c) = target_text(&r.predicted.target, &names);
                        ui.label(RichText::new(t).color(c));
                        ui.label(r.predicted.matched_rule.clone().unwrap_or_else(|| "—".into()));
                        match &r.observed {
                            Ok((alias, hop, prefix)) => {
                                ui.label(alias).on_hover_text(format!("matched route {prefix}"));
                                ui.monospace(hop.to_string());
                            }
                            Err(e) => {
                                ui.label(RichText::new(e).weak());
                                ui.label("—");
                            }
                        }
                        match &r.tcp {
                            None => {
                                ui.label("—");
                            }
                            Some(Ok(ms)) => {
                                ui.label(RichText::new(format!("✔ connected in {ms} ms")).color(ok_color()));
                            }
                            Some(Err(e)) => {
                                ui.label(RichText::new(format!("✖ {e}")).color(err_color()));
                            }
                        }
                        ui.end_row();
                    }
                });
            });
        }
        for w in &res.warnings {
            ui.label(RichText::new(format!("⚠ {w}")).color(warn_color()));
        }
    }
}
