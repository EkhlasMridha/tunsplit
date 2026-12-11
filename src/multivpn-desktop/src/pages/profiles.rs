//! Profile list and editor.

use eframe::egui::{self, RichText};
use multivpn_core::conflict::detect_static;
use multivpn_core::model::{
    AuthMethod, CertValidation, FallbackPolicy, LogLevel, Protocol, Rule, RuleKind, RoutingMode, ServerRoutePolicy,
};
use multivpn_core::validation::{validate_profile, Report, Severity};
use multivpn_core::{AppConfig, Profile};

use super::{AfterDiscard, Dialog};
use crate::app::{ok_color, err_color, severity_color, warn_color, App, ToastKind};
use crate::import::slug;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditorTab {
    General,
    Authentication,
    Certificates,
    Dns,
    Rules,
    Advanced,
}

impl EditorTab {
    const ALL: [EditorTab; 6] =
        [EditorTab::General, EditorTab::Authentication, EditorTab::Certificates, EditorTab::Dns, EditorTab::Rules, EditorTab::Advanced];

    fn title(self) -> &'static str {
        match self {
            EditorTab::General => "General",
            EditorTab::Authentication => "Authentication",
            EditorTab::Certificates => "Certificates",
            EditorTab::Dns => "DNS",
            EditorTab::Rules => "Routing rules",
            EditorTab::Advanced => "Advanced",
        }
    }

    /// Which tab shows a validation field, so the summary can jump there.
    fn for_field(field: &str) -> EditorTab {
        match field {
            "name" | "server" | "id" | "routingMode" | "openvpnConfig" => EditorTab::General,
            f if f.starts_with("backupServers") => EditorTab::General,
            "username" | "authGroup" | "credentialRef" => EditorTab::Authentication,
            "caCertPath" | "clientCertPath" | "serverCertPin" | "clientKeyCredentialRef" => EditorTab::Certificates,
            f if f.starts_with("dnsServers") => EditorTab::Dns,
            f if f.starts_with("rules") => EditorTab::Rules,
            _ => EditorTab::Advanced,
        }
    }
}

pub struct Editor {
    pub draft: Profile,
    /// `None` while creating a new profile.
    pub original: Option<Profile>,
    pub tab: EditorTab,
    /// The new rule's type is detected from what is typed; this only
    /// turns an IP/network rule into an exclusion.
    pub new_rule_exclude: bool,
    pub new_rule_value: String,
    pub new_rule_error: Option<String>,
    pub dns_text: String,
    pub dns_error: Option<String>,
    /// Backup gateways as typed (one per line or comma-separated).
    pub backup_text: String,
    pub show_errors: bool,
    /// Result of the last "Replace .ovpn file" (shown under the button).
    pub notice: Option<String>,
}

impl Editor {
    fn new(draft: Profile, original: Option<Profile>) -> Self {
        let dns_text = draft.dns_servers.iter().map(|d| d.to_string()).collect::<Vec<_>>().join(", ");
        let backup_text = draft.backup_servers.join(", ");
        Self {
            backup_text,
            draft,
            original,
            tab: EditorTab::General,
            new_rule_exclude: false,
            new_rule_value: String::new(),
            new_rule_error: None,
            dns_text,
            dns_error: None,
            show_errors: false,
            notice: None,
        }
    }

    pub fn is_new(&self) -> bool {
        self.original.is_none()
    }

    pub fn is_dirty(&self, _cfg: &AppConfig) -> bool {
        match &self.original {
            Some(o) => *o != self.draft || !self.new_rule_value.trim().is_empty(),
            None => !self.draft.name.trim().is_empty() || !self.draft.server.trim().is_empty() || !self.draft.rules.is_empty(),
        }
    }

    fn report(&self) -> Report {
        let mut r = validate_profile(&self.draft);
        if self.draft.name.trim().is_empty() {
            r.issues.retain(|i| i.field != "id");
        }
        if let Some(e) = &self.dns_error {
            r.issues.push(multivpn_core::validation::Issue {
                severity: Severity::Error,
                profile: self.draft.id.clone(),
                field: "dnsServers".into(),
                message: e.clone(),
            });
        }
        r
    }
}

fn issue_for<'a>(r: &'a Report, field: &str) -> Option<&'a multivpn_core::validation::Issue> {
    r.issues.iter().find(|i| i.field == field)
}

/// Adds a grid row with the field's problem, only if there is one to show.
fn issue_row(ui: &mut egui::Ui, r: &Report, field: &str, show_errors: bool) {
    if issue_for(r, field).is_some_and(|i| i.severity == Severity::Warning || show_errors) {
        ui.label("");
        ui.vertical(|ui| show_issue(ui, r, field, show_errors));
        ui.end_row();
    }
}

fn show_issue(ui: &mut egui::Ui, r: &Report, field: &str, show_errors: bool) {
    if let Some(i) = issue_for(r, field) {
        if i.severity == Severity::Error && !show_errors {
            return;
        }
        let c = if i.severity == Severity::Error { err_color() } else { warn_color() };
        ui.label(RichText::new(&i.message).color(c).small());
    }
}

/// Label + single-line text field, accessible by the label text.
fn text_field(ui: &mut egui::Ui, label: &str, value: &mut String, hint: &str) -> egui::Response {
    let l = ui.label(label);
    let mut r = ui.add(egui::TextEdit::singleline(value).hint_text(hint).desired_width(320.0)).labelled_by(l.id);
    crate::a11y::settable(ui, &mut r, value);
    ui.end_row();
    r
}

fn opt_text_field(ui: &mut egui::Ui, label: &str, value: &mut Option<String>, hint: &str) {
    let mut s = value.clone().unwrap_or_default();
    text_field(ui, label, &mut s, hint);
    *value = (!s.is_empty()).then_some(s);
}

fn kind_label(k: &RuleKind) -> &'static str {
    match k {
        RuleKind::Domain => "Hostname",
        RuleKind::Wildcard => "Wildcard domain",
        RuleKind::Ip => "IP address",
        RuleKind::Cidr => "Network (CIDR)",
        RuleKind::Exclude => "Exclude network",
    }
}

fn kind_hint(k: &RuleKind) -> &'static str {
    match k {
        RuleKind::Domain => "abc.example.com",
        RuleKind::Wildcard => "*.example.com",
        RuleKind::Ip => "10.20.5.10",
        RuleKind::Cidr => "10.20.0.0/16",
        RuleKind::Exclude => "10.20.99.0/24",
    }
}

/// A pasted URL ("https://git.example.com/group/repo") becomes its host
/// name; anything else is only trimmed.
fn clean_value(v: &str) -> String {
    let v = v.trim();
    let Some(rest) = v.strip_prefix("https://").or_else(|| v.strip_prefix("http://")) else { return v.to_string() };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or(host);
    match host.split_once(':') {
        Some((h, port)) if !h.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => h.to_string(),
        _ => host.to_string(),
    }
}

/// The rule type for a value, so users need not pick one.
fn detect_kind(v: &str, exclude: bool) -> RuleKind {
    if v.starts_with("*.") {
        RuleKind::Wildcard
    } else if v.contains('/') {
        if exclude { RuleKind::Exclude } else { RuleKind::Cidr }
    } else if v.parse::<std::net::IpAddr>().is_ok() {
        if exclude { RuleKind::Exclude } else { RuleKind::Ip }
    } else {
        RuleKind::Domain
    }
}

fn split_values(text: &str) -> impl Iterator<Item = &str> {
    text.split([',', ' ', ';', '\n', '\t', '\r']).filter(|s| !s.trim().is_empty())
}

/// Parse the DNS field into the draft; names typed there are reported, so
/// they can be turned into routing rules instead.
fn reparse_dns(ed: &mut Editor) {
    let mut out = Vec::new();
    let mut bad = Vec::new();
    for part in split_values(&ed.dns_text) {
        match part.trim().parse() {
            Ok(ip) => out.push(ip),
            Err(_) => bad.push(part.trim().to_string()),
        }
    }
    ed.draft.dns_servers = out;
    ed.dns_error = match bad.as_slice() {
        [] => None,
        [one] => Some(format!("'{one}' is not an IP address. DNS servers are entered as IP addresses, for example 10.0.0.53.")),
        many => Some(format!("{} are not IP addresses. DNS servers are entered as IP addresses, for example 10.0.0.53.", many.join(", "))),
    };
}

/// Names (not IPs) typed in the DNS field that would work as hostname rules.
fn names_in_dns_field(ed: &Editor) -> Vec<String> {
    split_values(&ed.dns_text)
        .map(|p| p.trim())
        .filter(|p| p.parse::<std::net::IpAddr>().is_err())
        .map(clean_value)
        .filter(|v| {
            let k = detect_kind(v, false);
            matches!(k, RuleKind::Domain | RuleKind::Wildcard) && Rule::new(k, v.as_str()).parse().is_ok()
        })
        .collect()
}

/// Add every value in `text` as a rule. Returns the values that could not
/// be added (to leave in the field) and the reasons.
fn add_rules(ed: &mut Editor, text: &str) -> (Vec<String>, Vec<String>) {
    let mut keep = Vec::new();
    let mut errors = Vec::new();
    for raw in split_values(text) {
        let v = clean_value(raw);
        let kind = detect_kind(&v, ed.new_rule_exclude);
        if ed.new_rule_exclude && matches!(kind, RuleKind::Domain | RuleKind::Wildcard) {
            keep.push(raw.trim().to_string());
            errors.push(format!("{v}: only IP addresses and networks can be excluded"));
            continue;
        }
        let rule = Rule::new(kind, v.as_str());
        match rule.parse() {
            Ok(_) if ed.draft.rules.iter().any(|x| x.kind == rule.kind && x.value.eq_ignore_ascii_case(&rule.value)) => {
                errors.push(format!("{v}: this rule already exists"));
            }
            Ok(_) => ed.draft.rules.push(rule),
            Err(e) => {
                keep.push(raw.trim().to_string());
                errors.push(format!("{v}: {e}"));
            }
        }
    }
    (keep, errors)
}

const KINDS: [RuleKind; 5] = [RuleKind::Domain, RuleKind::Wildcard, RuleKind::Ip, RuleKind::Cidr, RuleKind::Exclude];

fn kind_combo(ui: &mut egui::Ui, id: impl std::hash::Hash, kind: &mut RuleKind) {
    egui::ComboBox::from_id_salt(id).width(150.0).selected_text(kind_label(kind)).show_ui(ui, |ui| {
        for k in KINDS {
            let label = kind_label(&k);
            ui.selectable_value(kind, k, label);
        }
    });
}

enum ListAction {
    Open(String),
    New,
    ImportOc,
    ImportOvpn,
    ImportJson,
    ExportAll,
}

enum EditorAction {
    Save,
    Cancel,
    Delete(String),
    Duplicate(String),
    Export(String),
}

impl App {
    pub fn open_editor(&mut self, id: &str) {
        if let Some(p) = self.profile(id).cloned() {
            self.editor = Some(Editor::new(p.clone(), Some(p)));
            self.page = crate::app::Page::Profiles;
        }
    }

    pub fn new_profile(&mut self) {
        let mut p = Profile::new("new", "", "");
        p.id = String::new();
        self.editor = Some(Editor::new(p, None));
        self.page = crate::app::Page::Profiles;
    }

    pub fn delete_profile(&mut self, id: &str) {
        let mut cfg = self.cfg.clone();
        let name = self.profile(id).map(|p| p.name.clone()).unwrap_or_default();
        cfg.profiles.retain(|p| p.id != id);
        if self.commit_config(cfg, &format!("Deleted profile {id}")) {
            if self.editor.as_ref().is_some_and(|e| e.draft.id == id) {
                self.editor = None;
            }
            self.toast(format!("Deleted \"{name}\""), ToastKind::Info);
        }
    }

    pub fn duplicate_profile(&mut self, id: &str) {
        let Some(p) = self.profile(id).cloned() else { return };
        let taken: Vec<String> = self.cfg.profiles.iter().map(|p| p.id.clone()).collect();
        let new_id = slug(&format!("{}-copy", p.id), &taken);
        let copy = p.duplicate(&new_id);
        let mut cfg = self.cfg.clone();
        cfg.profiles.push(copy.clone());
        if self.commit_config(cfg, &format!("Duplicated profile {id} as {new_id}")) {
            self.editor = Some(Editor::new(copy.clone(), Some(copy)));
            self.toast("Profile duplicated. Credentials are not copied.", ToastKind::Success);
        }
    }

    /// Try to leave the current editor; returns true if it is safe to continue.
    fn guard_dirty(&mut self, then: AfterDiscard) -> bool {
        if self.editor.as_ref().is_some_and(|e| e.is_dirty(&self.cfg)) {
            self.dialog = Some(Dialog::DiscardChanges { then });
            false
        } else {
            true
        }
    }

    pub fn profiles_page(&mut self, ui: &mut egui::Ui) {
        ui.heading("VPN profiles");
        ui.add_space(6.0);
        let mut list_action = None;
        ui.horizontal_top(|ui| {
            ui.vertical(|ui| {
                ui.set_width(230.0);
                ui.horizontal(|ui| {
                    if ui.button("➕ Add profile").clicked() {
                        list_action = Some(ListAction::New);
                    }
                    ui.menu_button("Import / Export", |ui| {
                        if ui.button("Import OpenVPN profiles (.ovpn)…").clicked() {
                            list_action = Some(ListAction::ImportOvpn);
                            ui.close_menu();
                        }
                        if ui.button("Import from OpenConnect-GUI…").clicked() {
                            list_action = Some(ListAction::ImportOc);
                            ui.close_menu();
                        }
                        if ui.button("Import from JSON file…").clicked() {
                            list_action = Some(ListAction::ImportJson);
                            ui.close_menu();
                        }
                        if ui.add_enabled(!self.cfg.profiles.is_empty(), egui::Button::new("Export all (without secrets)…")).clicked() {
                            list_action = Some(ListAction::ExportAll);
                            ui.close_menu();
                        }
                    });
                });
                ui.add_space(6.0);
                if self.cfg.profiles.is_empty() {
                    ui.label(RichText::new("No profiles yet.").weak());
                }
                let selected = self.editor.as_ref().and_then(|e| e.original.as_ref().map(|o| o.id.clone()));
                let state = self.service_state();
                for p in &self.cfg.profiles {
                    let is_sel = selected.as_deref() == Some(p.id.as_str());
                    let connected = state.session(&p.id).is_some_and(|s| s.connected);
                    let dot = if connected { "🟢" } else if !p.enabled { "⏸" } else { "⚪" };
                    let conflicts = self.analysis.conflicts_for(&p.id).filter(|c| c.severity == multivpn_core::conflict::Severity::Error).count();
                    let mut text = format!("{dot} {}", p.name);
                    if conflicts > 0 {
                        text.push_str(&format!("  ⚠{conflicts}"));
                    }
                    let r = ui
                        .with_layout(egui::Layout::top_down_justified(egui::Align::Min), |ui| {
                            ui.spacing_mut().button_padding = egui::vec2(10.0, 7.0);
                            ui.selectable_label(is_sel, text)
                        })
                        .inner
                        .on_hover_text(format!("{}\n{} rule(s)", p.server, p.rules.len()));
                    if r.clicked() && !is_sel {
                        list_action = Some(ListAction::Open(p.id.clone()));
                    }
                }
            });
            ui.separator();
            ui.vertical(|ui| {
                if self.editor.is_some() {
                    self.editor_ui(ui);
                } else if self.cfg.profiles.is_empty() {
                    ui.add_space(30.0);
                    ui.label(RichText::new("Create your first VPN profile").size(18.0));
                    ui.label("A profile holds the VPN server, how to sign in, and which networks and domains should use it.");
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Add profile").clicked() {
                            list_action = Some(ListAction::New);
                        }
                        if ui.button("Import from OpenConnect-GUI").clicked() {
                            list_action = Some(ListAction::ImportOc);
                        }
                        if ui.button("Import OpenVPN profiles").clicked() {
                            list_action = Some(ListAction::ImportOvpn);
                        }
                    });
                } else {
                    ui.add_space(30.0);
                    ui.label(RichText::new("Select a profile to edit it, or add a new one.").weak());
                }
            });
        });

        match list_action {
            Some(ListAction::Open(id)) => {
                if self.guard_dirty(AfterDiscard::Open(id.clone())) {
                    self.open_editor(&id);
                }
            }
            Some(ListAction::New) => {
                if self.guard_dirty(AfterDiscard::New) {
                    self.new_profile();
                }
            }
            Some(ListAction::ImportOc) => self.start_oc_gui_import(),
            Some(ListAction::ImportOvpn) => self.start_openvpn_import(),
            Some(ListAction::ImportJson) => self.import_json(),
            Some(ListAction::ExportAll) => self.export_json(None),
            None => {}
        }
    }

    fn editor_ui(&mut self, ui: &mut egui::Ui) {
        let Some(mut ed) = self.editor.take() else { return };
        let taken: Vec<String> = self.cfg.profiles.iter().map(|p| p.id.clone()).collect();
        if ed.is_new() {
            ed.draft.id = if ed.draft.name.trim().is_empty() { String::new() } else { slug(&ed.draft.name, &taken) };
        }
        let report = ed.report();
        let mut action = None;

        ui.horizontal(|ui| {
            let title = if ed.is_new() {
                "New profile".to_string()
            } else {
                ed.original.as_ref().map(|o| o.name.clone()).unwrap_or_default()
            };
            ui.label(RichText::new(title).size(18.0).strong());
            if ed.is_dirty(&self.cfg) {
                ui.label(RichText::new("● unsaved").color(warn_color()).small());
            }
        });
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            for t in EditorTab::ALL {
                // Errors already shown inline (DNS) count from the start, so the badge matches what the tab shows.
                let n = report
                    .issues
                    .iter()
                    .filter(|i| EditorTab::for_field(&i.field) == t && (i.severity == Severity::Warning || ed.show_errors || i.field == "dnsServers"))
                    .count();
                let has_err = report.issues.iter().any(|i| EditorTab::for_field(&i.field) == t && i.severity == Severity::Error && (ed.show_errors || i.field == "dnsServers"));
                let label = if n > 0 { format!("{} ({n})", t.title()) } else { t.title().to_string() };
                let label = if has_err { RichText::new(label).color(err_color()) } else { RichText::new(label) };
                if ui.selectable_label(ed.tab == t, label).clicked() {
                    ed.tab = t;
                }
            }
        });
        ui.separator();

        match ed.tab {
            EditorTab::General => self.tab_general(ui, &mut ed, &report),
            EditorTab::Authentication => {
                let saved = self.profile(&ed.draft.id).is_some_and(|p| p.credential_ref.is_some());
                if tab_auth(ui, &mut ed, &report, saved) {
                    let id = ed.draft.id.clone();
                    self.forget_password(&id);
                    ed.draft.credential_ref = None;
                }
            }
            EditorTab::Certificates => self.tab_certs(ui, &mut ed, &report),
            EditorTab::Dns => self.tab_dns(ui, &mut ed, &report),
            EditorTab::Rules => self.tab_rules(ui, &mut ed, &report),
            EditorTab::Advanced => tab_advanced(ui, &mut ed, &report),
        }

        ui.add_space(10.0);
        ui.separator();
        let errors: Vec<_> = report.errors().collect();
        if ed.show_errors && !errors.is_empty() {
            ui.label(RichText::new(format!("Fix {} problem(s) before saving:", errors.len())).color(err_color()));
            for i in errors.iter().take(5) {
                let tab = EditorTab::for_field(&i.field);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(format!("• {}", i.message)).color(err_color()));
                    if tab != ed.tab && ui.link(format!("Go to {}", tab.title())).clicked() {
                        ed.tab = tab;
                    }
                });
            }
        }
        let save_shortcut = ui.input_mut(|i| i.consume_shortcut(&egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, egui::Key::S)));
        ui.horizontal(|ui| {
            let save = ui.add(crate::theme::primary_button(ui, "Save")).on_hover_text("Ctrl+S");
            if save.clicked() || save_shortcut {
                action = Some(EditorAction::Save);
            }
            if ui.button("Cancel").clicked() {
                action = Some(EditorAction::Cancel);
            }
            let reason = self.service_state().unavailable_reason();
            ui.add_enabled(reason.is_none() && !ed.is_new(), egui::Button::new("Test connection"))
                .on_disabled_hover_text(if ed.is_new() { "Save the profile first." } else { reason.unwrap_or("") });
            if let Some(o) = &ed.original {
                ui.separator();
                if ui.button("Duplicate").clicked() {
                    action = Some(EditorAction::Duplicate(o.id.clone()));
                }
                if ui.button("Export…").on_hover_text("Saves this profile as JSON without credentials").clicked() {
                    action = Some(EditorAction::Export(o.id.clone()));
                }
                if ui.button(RichText::new("Delete…").color(err_color())).clicked() {
                    action = Some(EditorAction::Delete(o.id.clone()));
                }
            }
        });

        match action {
            Some(EditorAction::Save) => {
                if report.is_valid() {
                    let mut cfg = self.cfg.clone();
                    match &ed.original {
                        Some(o) => {
                            if let Some(slot) = cfg.profiles.iter_mut().find(|p| p.id == o.id) {
                                *slot = ed.draft.clone();
                            }
                        }
                        None => cfg.profiles.push(ed.draft.clone()),
                    }
                    let name = ed.draft.name.clone();
                    if self.commit_config(cfg, &format!("Saved profile {}", ed.draft.id)) {
                        ed.original = Some(ed.draft.clone());
                        ed.show_errors = false;
                        self.toast(format!("Saved \"{name}\""), ToastKind::Success);
                    }
                } else {
                    ed.show_errors = true;
                    if let Some(first) = report.errors().next() {
                        ed.tab = EditorTab::for_field(&first.field);
                    }
                }
                self.editor = Some(ed);
            }
            Some(EditorAction::Cancel) => {
                if ed.is_dirty(&self.cfg) {
                    self.editor = Some(ed);
                    self.dialog = Some(Dialog::DiscardChanges { then: AfterDiscard::Close });
                }
            }
            Some(EditorAction::Delete(id)) => {
                self.editor = Some(ed);
                self.dialog = Some(Dialog::ConfirmDelete { id });
            }
            Some(EditorAction::Duplicate(id)) => {
                if ed.is_dirty(&self.cfg) {
                    self.editor = Some(ed);
                    self.toast("Save or discard your changes before duplicating.", ToastKind::Error);
                } else {
                    self.duplicate_profile(&id);
                }
            }
            Some(EditorAction::Export(id)) => {
                self.editor = Some(ed);
                self.export_json(Some(id));
            }
            None => self.editor = Some(ed),
        }
    }

    fn tab_general(&self, ui: &mut egui::Ui, ed: &mut Editor, r: &Report) {
        let se = ed.show_errors;
        egui::Grid::new("general").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
            text_field(ui, "Name", &mut ed.draft.name, "Office VPN");
            issue_row(ui, r, "name", se);
            if ed.draft.protocol.is_openvpn() {
                ui.label("OpenVPN profile");
                ui.vertical(|ui| {
                    let summary = crate::ovpn_import::summary(&ed.draft).unwrap_or_else(|| "no configuration: import an .ovpn file".into());
                    ui.label(RichText::new(summary).monospace());
                    if ui
                        .add_enabled(self.live_system, egui::Button::new("Replace with another .ovpn file…"))
                        .on_hover_text("Keeps this profile's name, rules and settings")
                        .clicked()
                    {
                        if let Some(path) = rfd::FileDialog::new().add_filter("OpenVPN profile", &["ovpn", "conf"]).pick_file() {
                            match crate::ovpn_import::read_file(&path).and_then(|t| crate::ovpn_import::replace_config(&mut ed.draft, &t)) {
                                Ok(s) => ed.notice = Some(format!("Loaded {s}. Save to keep it.")),
                                Err(e) => ed.notice = Some(format!("Not loaded: {e}")),
                            }
                        }
                    }
                    if let Some(n) = &ed.notice {
                        ui.label(RichText::new(n).weak().small());
                    }
                });
                ui.end_row();
                issue_row(ui, r, "openvpnConfig", se);
            } else {
                text_field(ui, "Server", &mut ed.draft.server, "vpn.example.com or https://vpn.example.com/group");
                issue_row(ui, r, "server", se);
                let l = ui.label("Backup gateways");
                ui.vertical(|ui| {
                    let resp = ui
                        .add(egui::TextEdit::singleline(&mut ed.backup_text).desired_width(320.0).hint_text("optional: vpn2.example.com, vpn3.example.com"))
                        .labelled_by(l.id);
                    if resp.changed() {
                        ed.draft.backup_servers = split_values(&ed.backup_text).map(str::to_string).collect();
                    }
                    ui.label(RichText::new("Tried in order when the server above cannot be reached.").weak().small());
                    for (i, _) in ed.draft.backup_servers.iter().enumerate() {
                        show_issue(ui, r, &format!("backupServers[{i}]"), se);
                    }
                    show_issue(ui, r, "backupServers", se);
                });
                ui.end_row();
            }
            ui.label("Profile ID");
            ui.label(RichText::new(if ed.draft.id.is_empty() { "(from the name)".to_string() } else { ed.draft.id.clone() }).monospace())
                .on_hover_text("Used for the tunnel adapter name. It does not change when you rename the profile.");
            ui.end_row();
            ui.label("Adapter");
            ui.label(RichText::new(if ed.draft.id.is_empty() { "-".into() } else { ed.draft.adapter_name() }).monospace());
            ui.end_row();
            ui.label("Routing mode");
            ui.horizontal(|ui| {
                ui.radio_value(&mut ed.draft.routing_mode, RoutingMode::Split, "Split: only matching traffic")
                    .on_hover_text("Only the routing rules (and server routes you allow) use this VPN.");
                ui.radio_value(&mut ed.draft.routing_mode, RoutingMode::Full, "Full tunnel")
                    .on_hover_text("All traffic uses this VPN. Only one profile can be full tunnel.");
            });
            ui.end_row();
            issue_row(ui, r, "routingMode", se);
            ui.label("Options");
            ui.vertical(|ui| {
                ui.checkbox(&mut ed.draft.enabled, "Enabled (included in Connect all)");
                ui.checkbox(&mut ed.draft.auto_connect, "Connect automatically when TunSplit starts");
            });
            ui.end_row();
        });
        if ed.draft.rules.is_empty() {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("ℹ This profile has no routing rules yet.").weak());
                if ui.link("Add rules").clicked() {
                    ed.tab = EditorTab::Rules;
                }
            });
        }
    }

    fn tab_certs(&self, ui: &mut egui::Ui, ed: &mut Editor, r: &Report) {
        let se = ed.show_errors;
        if ed.draft.protocol.is_openvpn() {
            ui.label("The server's CA certificate, your client certificate and its key are embedded in the OpenVPN profile.");
            ui.label(
                RichText::new("OpenVPN checks the server against that CA on every connect. To change them, replace the .ovpn file on the General tab.").weak(),
            );
            return;
        }
        egui::Grid::new("certs").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
            ui.label("Server certificate");
            egui::ComboBox::from_id_salt("certval")
                .width(260.0)
                .selected_text(match ed.draft.cert_validation {
                    CertValidation::Strict => "Windows trust store (recommended)",
                    CertValidation::CustomCa => "Custom CA certificate file",
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut ed.draft.cert_validation, CertValidation::Strict, "Windows trust store (recommended)");
                    ui.selectable_value(&mut ed.draft.cert_validation, CertValidation::CustomCa, "Custom CA certificate file");
                });
            ui.end_row();
            if ed.draft.cert_validation == CertValidation::CustomCa {
                self.path_row(ui, "CA certificate", &mut ed.draft.ca_cert_path, &["pem", "crt", "cer"]);
                issue_row(ui, r, "caCertPath", se);
            }
            opt_text_field(ui, "Pinned server key", &mut ed.draft.server_cert_pin, "pin-sha256:… (optional)");
            ui.label("");
            ui.vertical(|ui| {
                show_issue(ui, r, "serverCertPin", se);
                ui.label(RichText::new("Optional. Without a pin you confirm the server certificate on first connect. Validation is never turned off.").weak().small());
            });
            ui.end_row();
            self.path_row(ui, "Client certificate", &mut ed.draft.client_cert_path, &["p12", "pfx", "pem"]);
            issue_row(ui, r, "clientCertPath", se);
        });
    }

    fn path_row(&self, ui: &mut egui::Ui, label: &str, value: &mut Option<String>, exts: &[&str]) {
        let l = ui.label(label);
        ui.horizontal(|ui| {
            let mut s = value.clone().unwrap_or_default();
            let mut te = ui.add(egui::TextEdit::singleline(&mut s).desired_width(250.0).hint_text("(none)")).labelled_by(l.id);
            crate::a11y::settable(ui, &mut te, &mut s);
            if ui.add_enabled(self.live_system, egui::Button::new("Browse…")).clicked() {
                if let Some(p) = rfd::FileDialog::new().add_filter("Certificate", exts).pick_file() {
                    s = p.display().to_string();
                }
            }
            if !s.is_empty() && ui.small_button("✖").on_hover_text("Clear").clicked() {
                s.clear();
            }
            *value = (!s.is_empty()).then_some(s);
        });
        ui.end_row();
    }

    fn tab_dns(&self, ui: &mut egui::Ui, ed: &mut Editor, r: &Report) {
        ui.label("Names that match this profile's hostname and wildcard rules are resolved by this VPN's DNS servers. Other names use your normal DNS.");
        ui.label(
            RichText::new("Most people can leave this empty: the VPN server tells TunSplit which DNS servers to use. To send a website through this VPN, add it on the Routing rules tab.")
                .weak(),
        );
        ui.add_space(6.0);
        let mut move_names = false;
        let misplaced = names_in_dns_field(ed);
        egui::Grid::new("dns").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
            let resp = text_field(ui, "DNS servers (optional)", &mut ed.dns_text, "IP addresses, e.g. 10.0.0.53  (empty = use the VPN's)");
            if resp.changed() {
                reparse_dns(ed);
            }
            ui.label("");
            ui.vertical(|ui| {
                show_issue(ui, r, "dnsServers", true);
                for i in 0..ed.draft.dns_servers.len() {
                    show_issue(ui, r, &format!("dnsServers[{i}]"), ed.show_errors);
                }
                if !misplaced.is_empty() {
                    let what = if misplaced.len() == 1 { format!("\"{}\"", misplaced[0]) } else { format!("these {} names", misplaced.len()) };
                    ui.add_space(2.0);
                    ui.label(RichText::new(format!("It looks like you want {what} to go through this VPN. That is a routing rule, not a DNS server.")).small());
                    if ui.button(format!("Route {what} through this VPN instead")).clicked() {
                        move_names = true;
                    }
                }
            });
            ui.end_row();
        });
        if move_names {
            let (_, errors) = add_rules(ed, &misplaced.join(" "));
            // Keep only the IP addresses in the DNS field.
            ed.dns_text = split_values(&ed.dns_text)
                .map(str::trim)
                .filter(|p| p.parse::<std::net::IpAddr>().is_ok())
                .collect::<Vec<_>>()
                .join(", ");
            reparse_dns(ed);
            ed.new_rule_error = (!errors.is_empty()).then(|| errors.join("\n"));
            ed.tab = EditorTab::Rules;
        }
        ui.add_space(8.0);
        ui.label(RichText::new("Domains sent to this VPN's DNS").strong());
        let names: Vec<String> = ed
            .draft
            .rules
            .iter()
            .filter_map(|r| match r.parse() {
                Ok(multivpn_core::model::Matcher::Exact(h)) => Some(h.to_string()),
                Ok(multivpn_core::model::Matcher::Wildcard(w)) => Some(format!("{w}  (all names under {})", w.suffix())),
                _ => None,
            })
            .collect();
        if names.is_empty() {
            ui.label(RichText::new("None. Add hostname or wildcard rules on the Routing rules tab.").weak());
        }
        for n in names {
            ui.label(format!("• {n}"));
        }
        ui.add_space(6.0);
        ui.label(RichText::new("Applications that use their own DNS (for example a browser with DNS-over-HTTPS) bypass this. Use IP or network rules for them.").weak().small());
    }

    fn tab_rules(&self, ui: &mut egui::Ui, ed: &mut Editor, r: &Report) {
        ui.label("Traffic that matches these rules goes through this VPN. Everything else uses your normal connection.");
        ui.add_space(6.0);
        let mut remove = None;
        egui::Grid::new("rules").num_columns(4).striped(true).spacing([8.0, 4.0]).show(ui, |ui| {
            ui.strong("Type");
            ui.strong("Value");
            ui.strong("");
            ui.strong("");
            ui.end_row();
            for (i, rule) in ed.draft.rules.iter_mut().enumerate() {
                kind_combo(ui, ("rulekind", i), &mut rule.kind);
                let mut te = ui.add_sized([260.0, 20.0], egui::TextEdit::singleline(&mut rule.value).hint_text(kind_hint(&rule.kind)));
                crate::a11y::settable(ui, &mut te, &mut rule.value);
                if ui.small_button("🗑").on_hover_text("Remove rule").clicked() {
                    remove = Some(i);
                }
                match issue_for(r, &format!("rules[{i}]")) {
                    Some(iss) => {
                        ui.label(RichText::new(&iss.message).color(if iss.severity == Severity::Error { err_color() } else { warn_color() }).small());
                    }
                    None => {
                        ui.label("");
                    }
                }
                ui.end_row();
            }
        });
        if let Some(i) = remove {
            ed.draft.rules.remove(i);
        }
        if ed.draft.rules.is_empty() {
            ui.label(RichText::new("No rules yet.").weak());
        }

        ui.add_space(10.0);
        ui.label(RichText::new("Add rules").strong());
        ui.label(RichText::new("Type a website name, IP address or network. You can paste several at once, separated by commas or spaces.").weak().small());
        ui.horizontal(|ui| {
            let l = ui.label("Rule value");
            let mut te = ui
                .add(egui::TextEdit::singleline(&mut ed.new_rule_value).desired_width(300.0).hint_text("gitlab.example.com, *.example.com, 10.20.0.0/16"))
                .labelled_by(l.id);
            crate::a11y::settable(ui, &mut te, &mut ed.new_rule_value);
            if te.changed() {
                ed.new_rule_error = None;
            }
            let enter = te.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let has_text = !ed.new_rule_value.trim().is_empty();
            if ui.add_enabled(has_text, egui::Button::new("Add rule")).clicked() || (enter && has_text) {
                let text = std::mem::take(&mut ed.new_rule_value);
                let (keep, errors) = add_rules(ed, &text);
                ed.new_rule_value = keep.join(", ");
                ed.new_rule_error = (!errors.is_empty()).then(|| errors.join("\n"));
                te.request_focus();
            }
        });
        // Live preview of what will be added.
        let preview: Vec<String> = split_values(&ed.new_rule_value)
            .take(4)
            .map(|raw| {
                let v = clean_value(raw);
                let k = detect_kind(&v, ed.new_rule_exclude);
                let ok = Rule::new(k.clone(), v.as_str()).parse().is_ok();
                format!("{v} → {}{}", kind_label(&k), if ok { "" } else { " (not valid yet)" })
            })
            .collect();
        if !preview.is_empty() {
            ui.label(RichText::new(format!("Will add: {}", preview.join(";  "))).small());
        }
        ui.checkbox(&mut ed.new_rule_exclude, "Exclude instead: keep these IP addresses/networks OFF this VPN")
            .on_hover_text("Use for a part of a routed network that must use your normal connection.");
        if let Some(e) = &ed.new_rule_error {
            ui.label(RichText::new(e).color(err_color()).small());
        }
        ui.collapsing("Which kind of rule do I need?", |ui| {
            ui.label("• Website name (gitlab.example.com): that exact name goes through this VPN, and it is looked up with the VPN's DNS.");
            ui.label("• Wildcard (*.example.com): every name under example.com, but not example.com itself. Add both if you need both.");
            ui.label("• IP address (10.20.5.10) or network (10.20.0.0/16): those addresses go through this VPN.");
            ui.label("• Pasted links like https://gitlab.example.com/group/repo are reduced to the name.");
        });

        // Live conflict check against the other saved profiles.
        let mut profiles: Vec<Profile> = self.cfg.profiles.iter().filter(|p| ed.original.as_ref().is_none_or(|o| o.id != p.id)).cloned().collect();
        let mut probe = ed.draft.clone();
        if probe.id.is_empty() {
            probe.id = "this-profile".into();
        }
        let probe_id = probe.id.clone();
        profiles.push(probe);
        let local = self.net.as_ref().map(|n| n.local_networks()).unwrap_or_default();
        let conflicts: Vec<_> = detect_static(&profiles, &local).into_iter().filter(|c| c.profiles.contains(&probe_id)).collect();
        if !conflicts.is_empty() {
            ui.add_space(8.0);
            ui.label(RichText::new("Conflicts").strong());
            for c in conflicts {
                ui.label(RichText::new(format!("• {}", c.message)).color(severity_color(c.severity)));
            }
        }
    }

    pub fn import_json(&mut self) {
        if !self.live_system {
            return;
        }
        let Some(path) = rfd::FileDialog::new().add_filter("JSON", &["json"]).pick_file() else { return };
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) => return self.toast(format!("Could not read the file: {e}"), ToastKind::Error),
        };
        let incoming: Vec<Profile> = match AppConfig::from_json(&text) {
            Ok(c) => c.profiles,
            Err(_) => match serde_json::from_str::<Profile>(multivpn_core::model::strip_bom(&text)) {
                Ok(p) => vec![p],
                Err(e) => return self.toast(format!("This is not a TunSplit profile file: {e}"), ToastKind::Error),
            },
        };
        let mut cfg = self.cfg.clone();
        let mut added = 0;
        let mut skipped = Vec::new();
        for mut p in incoming {
            p = p.without_secrets();
            let taken: Vec<String> = cfg.profiles.iter().map(|p| p.id.clone()).collect();
            if taken.contains(&p.id) {
                p.id = slug(&p.id, &taken);
            }
            let rep = validate_profile(&p);
            if rep.is_valid() {
                cfg.profiles.push(p);
                added += 1;
            } else {
                skipped.push(format!("{}: {}", p.name, rep.errors().next().map(|i| i.message.as_str()).unwrap_or("")));
            }
        }
        if added > 0 && !self.commit_config(cfg, &format!("Imported {added} profile(s) from {}", path.display())) {
            return;
        }
        let mut msg = format!("Imported {added} profile(s).");
        if !skipped.is_empty() {
            msg.push_str(&format!(" Skipped {}: {}", skipped.len(), skipped.join("; ")));
        }
        self.toast(msg, if skipped.is_empty() { ToastKind::Success } else { ToastKind::Error });
    }

    pub fn export_json(&mut self, id: Option<String>) {
        let cfg = match &id {
            Some(id) => AppConfig { profiles: self.profile(id).cloned().into_iter().collect(), ..Default::default() },
            None => self.cfg.clone(),
        }
        .export_without_secrets();
        let name = match &id {
            Some(id) => format!("multivpn-{id}.json"),
            None => "multivpn-profiles.json".to_string(),
        };
        let path = if self.live_system {
            match rfd::FileDialog::new().set_file_name(&name).add_filter("JSON", &["json"]).save_file() {
                Some(p) => p,
                None => return,
            }
        } else {
            self.store.dir().join(&name)
        };
        let _ = std::fs::create_dir_all(path.parent().unwrap_or(std::path::Path::new(".")));
        match std::fs::write(&path, cfg.to_json()) {
            Ok(()) => {
                self.log_line(format!("Exported profiles to {}", path.display()));
                self.toast(format!("Exported to {} (no credentials included)", path.display()), ToastKind::Success);
            }
            Err(e) => self.toast(format!("Export failed: {e}"), ToastKind::Error),
        }
    }
}

/// Returns true when "Forget saved password" was pressed.
fn tab_auth(ui: &mut egui::Ui, ed: &mut Editor, r: &Report, saved: bool) -> bool {
    let se = ed.show_errors;
    let mut forget = false;
    if ed.draft.protocol.is_openvpn() {
        // The sign-in method comes from the .ovpn file.
        egui::Grid::new("auth-ovpn").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
            ui.label("Sign-in");
            if ed.draft.auth_method == AuthMethod::Certificate {
                ui.label("With the certificate and key inside the OpenVPN profile. No password is needed.");
                ui.end_row();
            } else {
                ui.label("Certificate from the OpenVPN profile, plus a user name and password.");
                ui.end_row();
                opt_text_field(ui, "Username", &mut ed.draft.username, "your VPN user name");
                issue_row(ui, r, "username", se);
                ui.label("Password");
                ui.label(RichText::new("Asked for when you connect, and optionally remembered in Windows Credential Manager.").weak());
                ui.end_row();
                if saved {
                    ui.label("");
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("A password is saved for this profile.").color(ok_color()));
                        if ui.button("Forget saved password").clicked() {
                            forget = true;
                        }
                    });
                    ui.end_row();
                }
            }
        });
        return forget;
    }
    egui::Grid::new("auth").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
        ui.label("Sign-in method");
        egui::ComboBox::from_id_salt("authmethod")
            .width(260.0)
            .selected_text(auth_label(ed.draft.auth_method))
            .show_ui(ui, |ui| {
                for m in [AuthMethod::Password, AuthMethod::PasswordOtp, AuthMethod::Certificate, AuthMethod::ExternalBrowser] {
                    ui.selectable_value(&mut ed.draft.auth_method, m, auth_label(m));
                }
            });
        ui.end_row();
        opt_text_field(ui, "Username", &mut ed.draft.username, "your VPN user name");
        issue_row(ui, r, "username", se);
        if ed.draft.protocol == Protocol::Fortinet {
            opt_text_field(ui, "Realm (optional)", &mut ed.draft.auth_group, "e.g. sslvpn-users (https://gateway/<realm>)");
        } else {
            opt_text_field(ui, "Group (optional)", &mut ed.draft.auth_group, "authentication group / realm");
        }
        issue_row(ui, r, "authGroup", se);
        ui.label("Password");
        ui.label(
            RichText::new("Asked for when you connect, and optionally remembered in Windows Credential Manager. It is never written to the profile file.")
                .weak(),
        );
        ui.end_row();
        if saved {
            ui.label("");
            ui.horizontal(|ui| {
                ui.label(RichText::new("A password is saved for this profile.").color(ok_color()));
                if ui.button("Forget saved password").clicked() {
                    forget = true;
                }
            });
            ui.end_row();
        }
    });
    match ed.draft.auth_method {
        AuthMethod::ExternalBrowser => {
            ui.label(RichText::new("Browser (SAML) sign-in is not supported yet. Connecting this profile will fail.").color(warn_color()));
        }
        AuthMethod::PasswordOtp => {
            ui.label(RichText::new(
                "After your password, TunSplit shows the server's next question: a FortiToken code, a code sent by email or SMS, or another challenge. \
                 Codes are never saved.",
            ).weak());
            if ed.draft.protocol == Protocol::Fortinet {
                ui.label(RichText::new("FortiToken push: leave the code empty and approve the notification on your phone.").weak());
            }
        }
        _ => {}
    }
    forget
}

fn auth_label(m: AuthMethod) -> &'static str {
    match m {
        AuthMethod::Password => "Username and password",
        AuthMethod::PasswordOtp => "Password + one-time code (FortiToken, email, SMS)",
        AuthMethod::Certificate => "Client certificate",
        AuthMethod::ExternalBrowser => "Browser sign-in (SAML)",
    }
}

fn tab_advanced(ui: &mut egui::Ui, ed: &mut Editor, r: &Report) {
    let se = ed.show_errors;
    let d = &mut ed.draft;
    let openvpn = d.protocol.is_openvpn();
    egui::Grid::new("adv").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
        ui.label("Protocol");
        if openvpn {
            // OpenVPN profiles are made by importing an .ovpn file.
            ui.label(proto_label(d.protocol)).on_hover_text("Port, transport and encryption come from the .ovpn file.");
        } else {
            egui::ComboBox::from_id_salt("proto").width(260.0).selected_text(proto_label(d.protocol)).show_ui(ui, |ui| {
                for p in [Protocol::Anyconnect, Protocol::Gp, Protocol::Nc, Protocol::Pulse, Protocol::F5, Protocol::Fortinet, Protocol::Array] {
                    ui.selectable_value(&mut d.protocol, p, proto_label(p));
                }
            });
        }
        ui.end_row();
        issue_row(ui, r, "protocol", se);

        if !openvpn {
            ui.label("Port");
            ui.horizontal(|ui| {
                let mut custom = d.port.is_some();
                ui.checkbox(&mut custom, "Custom");
                if custom {
                    let mut v = d.port.unwrap_or(443);
                    ui.add(egui::DragValue::new(&mut v).range(1..=65535));
                    d.port = Some(v);
                } else {
                    d.port = None;
                    ui.label(RichText::new("443").weak());
                }
            });
            ui.end_row();
        }

        ui.label("MTU");
        ui.horizontal(|ui| {
            let mut custom = d.mtu.is_some();
            ui.checkbox(&mut custom, "Custom");
            if custom {
                let mut v = d.mtu.unwrap_or(1400);
                ui.add(egui::DragValue::new(&mut v).range(576..=9000));
                d.mtu = Some(v);
            } else {
                d.mtu = None;
                ui.label(RichText::new("automatic").weak());
            }
        });
        ui.end_row();
        issue_row(ui, r, "mtu", se);

        if !openvpn {
            ui.label("Transport");
            ui.checkbox(&mut d.dtls_enabled, "Use DTLS (UDP) when the server allows it");
            ui.end_row();
        }

        ui.label("Connection timeout");
        ui.add(egui::DragValue::new(&mut d.connect_timeout_secs).range(5..=600).suffix(" s"));
        ui.end_row();

        ui.label("Reconnect");
        ui.vertical(|ui| {
            ui.checkbox(&mut d.reconnect.enabled, "Reconnect automatically after a drop");
            ui.add_enabled_ui(d.reconnect.enabled, |ui| {
                ui.horizontal(|ui| {
                    ui.label("first retry after");
                    ui.add(egui::DragValue::new(&mut d.reconnect.initial_delay_secs).range(1..=3600).suffix(" s"));
                    ui.label("up to");
                    ui.add(egui::DragValue::new(&mut d.reconnect.max_delay_secs).range(1..=3600).suffix(" s"));
                });
                ui.horizontal(|ui| {
                    ui.label("give up after");
                    ui.add(egui::DragValue::new(&mut d.reconnect.max_attempts).range(0..=1000));
                    ui.label(RichText::new("attempts (0 = never)").weak());
                });
            });
        });
        ui.end_row();
        issue_row(ui, r, "reconnect", se);

        ui.label("When this VPN is down");
        ui.vertical(|ui| {
            ui.radio_value(&mut d.fallback, FallbackPolicy::Block, "Block its traffic (recommended)");
            ui.radio_value(&mut d.fallback, FallbackPolicy::AllowDirect, "Send its traffic over the normal network");
            if d.fallback == FallbackPolicy::AllowDirect {
                ui.label(RichText::new("Private traffic may leave through your normal internet connection while the VPN is down.").color(warn_color()).small());
            }
        });
        ui.end_row();

        ui.label("Routes from the server");
        ui.vertical(|ui| {
            ui.radio_value(&mut d.server_routes, ServerRoutePolicy::Accept, "Use the networks the server announces");
            ui.radio_value(&mut d.server_routes, ServerRoutePolicy::UserRulesOnly, "Only use my rules");
        });
        ui.end_row();

        ui.label("Priority");
        ui.horizontal(|ui| {
            let mut set = d.priority.is_some();
            ui.checkbox(&mut set, "Set");
            if set {
                let mut v = d.priority.unwrap_or(100);
                ui.add(egui::DragValue::new(&mut v).range(0..=1000));
                d.priority = Some(v);
            } else {
                d.priority = None;
            }
        })
        .response
        .on_hover_text("Only used when two profiles claim the same network or domain. The higher number wins; both profiles need a priority.");
        ui.end_row();

        if !openvpn {
            opt_text_field(ui, "User agent", &mut d.user_agent, "(default)");
            issue_row(ui, r, "userAgent", se);
        }

        ui.label("Log detail");
        egui::ComboBox::from_id_salt("loglevel").selected_text(format!("{:?}", d.log_level)).show_ui(ui, |ui| {
            for l in [LogLevel::Error, LogLevel::Warn, LogLevel::Info, LogLevel::Debug] {
                ui.selectable_value(&mut d.log_level, l, format!("{l:?}"));
            }
        });
        ui.end_row();
    });
}

fn proto_label(p: Protocol) -> &'static str {
    match p {
        Protocol::Anyconnect => "Cisco AnyConnect / ocserv",
        Protocol::Gp => "Palo Alto GlobalProtect (unverified)",
        Protocol::Nc => "Juniper Network Connect (unverified)",
        Protocol::Pulse => "Pulse Secure (unverified)",
        Protocol::F5 => "F5 BIG-IP (unverified)",
        Protocol::Fortinet => "Fortinet FortiGate SSL VPN (unverified)",
        Protocol::Array => "Array Networks (unverified)",
        Protocol::Openvpn => "OpenVPN (imported .ovpn profile)",
    }
}
