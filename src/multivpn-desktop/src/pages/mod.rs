//! Pages and modal dialogs.

pub mod dashboard;
pub mod diagnostics;
pub mod profiles;
pub mod routing;
pub mod settings;
pub mod tester;

use eframe::egui::{self, RichText};

use crate::app::{err_color, App, Page, ToastKind};
use crate::import::ImportCandidate;

pub enum AfterDiscard {
    Go(Page),
    Open(String),
    New,
    Close,
}

pub enum Dialog {
    ConfirmDelete { id: String },
    DiscardChanges { then: AfterDiscard },
    ImportOcGui { items: Vec<(ImportCandidate, bool)>, error: Option<String>, with_passwords: bool },
    /// OpenVPN profiles: OpenVPN Connect's, plus files the user picks.
    ImportOpenvpn { items: Vec<(crate::ovpn_import::OvpnCandidate, bool)>, problems: Vec<String> },
    SignIn(crate::connect::SignIn),
    /// The server's certificate is not trusted by Windows; ask before pinning it.
    TrustServer { id: String, pin: String },
}

/// A centred, non-collapsible window used for every dialog.
pub fn modal(ctx: &egui::Context, title: &str, add: impl FnOnce(&mut egui::Ui)) {
    // Dim the background so the dialog is clearly modal.
    egui::Area::new(egui::Id::new("modal-shade"))
        .order(egui::Order::Middle)
        .fixed_pos(egui::Pos2::ZERO)
        .show(ctx, |ui| {
            let r = ctx.screen_rect();
            ui.allocate_rect(r, egui::Sense::click());
            ui.painter().rect_filled(r, 0.0, egui::Color32::from_black_alpha(110));
        });
    egui::Window::new(title)
        .collapsible(false)
        .resizable(false)
        .order(egui::Order::Foreground)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.set_max_width(460.0);
            add(ui);
        });
}

/// The OpenConnect-GUI import dialog. Saved passwords are preselected when
/// there are any: without them the imported profiles cannot sign in.
pub fn import_dialog(items: Vec<(ImportCandidate, bool)>) -> Dialog {
    let with_passwords = items.iter().any(|(c, _)| c.password_blob.is_some());
    Dialog::ImportOcGui { items, error: None, with_passwords }
}

impl App {
    pub fn dialogs(&mut self, ctx: &egui::Context) {
        let Some(dialog) = self.dialog.take() else { return };
        let mut keep = true;
        let mut action: Option<Box<dyn FnOnce(&mut App)>> = None;
        let escape = ctx.input(|i| i.key_pressed(egui::Key::Escape));

        match dialog {
            Dialog::SignIn(mut s) => {
                let mut submit = false;
                let mut cancel = false;
                modal(ctx, &format!("Sign in to {}", s.profile_name), |ui| {
                    if let Some(b) = s.prompt.banner.as_deref().filter(|b| !b.trim().is_empty()) {
                        ui.label(RichText::new(b).weak());
                        ui.add_space(4.0);
                    }
                    let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                    egui::Grid::new("signin").num_columns(2).spacing([10.0, 8.0]).show(ui, |ui| {
                        let first_empty = s.values.iter().position(|v| v.is_empty());
                        for (i, f) in s.prompt.fields.iter().enumerate() {
                            ui.label(&f.label);
                            let v = &mut s.values[i];
                            if f.choices.is_empty() {
                                let te = egui::TextEdit::singleline(v).password(f.secret).desired_width(240.0);
                                let mut r = ui.add(te);
                                crate::a11y::settable(ui, &mut r, v);
                                if first_empty == Some(i) && ui.memory(|m| m.focused().is_none()) {
                                    r.request_focus();
                                }
                            } else {
                                egui::ComboBox::from_id_salt(("choice", i)).selected_text(v.clone()).show_ui(ui, |ui| {
                                    for c in &f.choices {
                                        ui.selectable_value(v, c.clone(), c);
                                    }
                                });
                            }
                            ui.end_row();
                            if let Some(h) = &f.hint {
                                ui.label("");
                                ui.label(RichText::new(h).weak().small());
                                ui.end_row();
                            }
                        }
                    });
                    if s.prompt.fields.iter().any(|f| f.name == "password") {
                        ui.checkbox(&mut s.remember, "Remember the password (Windows Credential Manager)");
                    }
                    if let Some(e) = &s.error {
                        ui.colored_label(err_color(), e);
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui.add(crate::theme::primary_button(ui, "Connect")).clicked() || enter {
                            submit = true;
                        }
                        if ui.button("Cancel").clicked() || escape {
                            cancel = true;
                        }
                    });
                });
                if submit {
                    let missing = s.prompt.fields.iter().zip(&s.values).find(|(f, v)| !f.optional && v.trim().is_empty()).map(|(f, _)| f.label.clone());
                    if let Some(l) = missing {
                        s.error = Some(format!("{l} is required."));
                        self.dialog = Some(Dialog::SignIn(s));
                    } else {
                        action = Some(Box::new(move |app: &mut App| app.finish_sign_in(s)));
                    }
                } else if cancel {
                    let (id, form) = (s.prompt.profile_id.clone(), s.prompt.form_id);
                    action = Some(Box::new(move |app: &mut App| {
                        app.pending.remove(&id);
                        let _ = crate::service::call(multivpn_contracts::Request::CancelAuth { profile_id: id, form_id: form });
                        app.connect_queue.clear();
                    }));
                } else {
                    self.dialog = Some(Dialog::SignIn(s));
                }
                let _ = keep;
            }
            Dialog::TrustServer { id, pin } => {
                let (name, server) = self.profile(&id).map(|p| (p.name.clone(), p.server.clone())).unwrap_or_else(|| (id.clone(), String::new()));
                let mut choice = None;
                modal(ctx, "Trust this VPN server?", |ui| {
                    ui.label(format!("The certificate of \"{name}\" ({server}) is not signed by an authority Windows trusts."));
                    ui.label("This is common for company VPN servers. Other VPN apps ask the same question the first time you connect.");
                    ui.add_space(6.0);
                    ui.label(RichText::new("Server key fingerprint").strong());
                    let mut shown = pin.clone();
                    ui.add(egui::TextEdit::singleline(&mut shown).font(egui::TextStyle::Monospace).desired_width(440.0).interactive(true));
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("Trust it only if this is your organisation's server. TunSplit remembers this key and refuses to connect if it ever changes.")
                            .weak()
                            .small(),
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.add(crate::theme::primary_button(ui, "Trust and connect")).clicked() {
                            choice = Some(true);
                        }
                        if ui.button("Cancel").clicked() || escape {
                            choice = Some(false);
                        }
                    });
                });
                match choice {
                    Some(true) => action = Some(Box::new(move |app: &mut App| app.trust_server(&id, &pin))),
                    Some(false) => {}
                    None => self.dialog = Some(Dialog::TrustServer { id, pin }),
                }
            }
            Dialog::ConfirmDelete { id } => {
                let name = self.profile(&id).map(|p| p.name.clone()).unwrap_or_else(|| id.clone());
                modal(ctx, "Delete profile", |ui| {
                    ui.label(format!("Delete the profile \"{name}\" and its routing rules?"));
                    ui.label(RichText::new("This cannot be undone. Export the profile first if you may need it again.").weak());
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button(RichText::new("Delete profile").color(err_color())).clicked() {
                            let id = id.clone();
                            action = Some(Box::new(move |app: &mut App| app.delete_profile(&id)));
                            keep = false;
                        }
                        if ui.button("Cancel").clicked() || escape {
                            keep = false;
                        }
                    });
                });
                if keep {
                    self.dialog = Some(Dialog::ConfirmDelete { id });
                }
            }
            Dialog::DiscardChanges { then } => {
                let mut choice = None;
                modal(ctx, "Unsaved changes", |ui| {
                    ui.label("This profile has changes that are not saved.");
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Discard changes").clicked() {
                            choice = Some(true);
                        }
                        if ui.button("Keep editing").clicked() || escape {
                            choice = Some(false);
                        }
                    });
                });
                match choice {
                    Some(true) => {
                        self.editor = None;
                        match then {
                            AfterDiscard::Go(p) => self.navigate(p),
                            AfterDiscard::Open(id) => self.open_editor(&id),
                            AfterDiscard::New => self.new_profile(),
                            AfterDiscard::Close => {}
                        }
                    }
                    Some(false) => {}
                    None => self.dialog = Some(Dialog::DiscardChanges { then }),
                }
            }
            Dialog::ImportOcGui { mut items, error, mut with_passwords } => {
                let mut done = None;
                let existing: Vec<Option<String>> = items.iter().map(|(c, _)| self.matching_profile(&c.profile).map(|p| p.name.clone())).collect();
                modal(ctx, "Import from OpenConnect-GUI", |ui| {
                    if let Some(e) = &error {
                        ui.colored_label(err_color(), e);
                    } else if items.is_empty() {
                        ui.label("No OpenConnect-GUI profiles with a server address were found.");
                    } else {
                        ui.label("Choose the profiles to import. OTP tokens and certificates are not copied.");
                        ui.add_space(6.0);
                        for ((c, checked), ex) in items.iter_mut().zip(&existing) {
                            let mut text = format!("{}  ({})", c.source_name, c.profile.server);
                            if c.password_blob.is_some() {
                                text.push_str("  · password saved");
                            }
                            ui.checkbox(checked, text);
                            if let Some(name) = ex {
                                let what = if with_passwords { "only its saved password will be updated" } else { "importing it again adds a copy" };
                                ui.label(RichText::new(format!("      Already added as \"{name}\": {what}.")).weak().small());
                            }
                        }
                        ui.add_space(6.0);
                        ui.checkbox(&mut with_passwords, "Also import saved passwords")
                            .on_hover_text("Decrypted on this PC with your Windows account and stored in Windows Credential Manager. Never shown or written to a file.");
                        if with_passwords {
                            ui.label(
                                RichText::new("Each saved password is decrypted on this PC and moved straight into Windows Credential Manager. It is never shown or logged.")
                                    .weak()
                                    .small(),
                            );
                        }
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        let n = items.iter().filter(|(_, c)| *c).count();
                        let label = if with_passwords { format!("Import {n} profile(s) and passwords") } else { format!("Import {n} profile(s)") };
                        if ui.add_enabled(n > 0, crate::theme::primary_button(ui, &label)).clicked() {
                            done = Some(true);
                        }
                        if ui.button("Cancel").clicked() || escape {
                            done = Some(false);
                        }
                    });
                });
                match done {
                    Some(true) => {
                        let chosen: Vec<ImportCandidate> = items.into_iter().filter(|(_, c)| *c).map(|(c, _)| c).collect();
                        self.finish_oc_gui_import(chosen, with_passwords);
                    }
                    Some(false) => {}
                    None => self.dialog = Some(Dialog::ImportOcGui { items, error, with_passwords }),
                }
            }
            Dialog::ImportOpenvpn { mut items, mut problems } => {
                let mut done = None;
                let mut pick = false;
                let existing: Vec<Option<String>> = items.iter().map(|(c, _)| self.matching_openvpn(&c.profile).map(|p| p.name.clone())).collect();
                modal(ctx, "Import OpenVPN profiles", |ui| {
                    if items.is_empty() {
                        ui.label("No OpenVPN Connect profiles were found for this Windows user. Choose an .ovpn file instead.");
                    } else {
                        ui.label("Choose the profiles to import. Each one keeps its certificate and key; nothing is shown or logged.");
                        ui.add_space(6.0);
                        for ((c, checked), ex) in items.iter_mut().zip(&existing) {
                            ui.checkbox(checked, format!("{}  ·  {}", c.profile.name, c.summary));
                            ui.label(RichText::new(format!("      from {}", c.source)).weak().small());
                            if let Some(name) = ex {
                                ui.label(RichText::new(format!("      Already added as \"{name}\": importing it again adds a copy.")).weak().small());
                            }
                        }
                    }
                    for p in &problems {
                        ui.colored_label(err_color(), format!("Not importable: {p}"));
                    }
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("TunSplit runs these with its own OpenVPN engine. OpenVPN Connect is not changed; disconnect it before connecting the same profile here.")
                            .weak()
                            .small(),
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        let n = items.iter().filter(|(_, c)| *c).count();
                        if ui.add_enabled(n > 0, crate::theme::primary_button(ui, &format!("Import {n} profile(s)"))).clicked() {
                            done = Some(true);
                        }
                        if ui.add_enabled(self.live_system, egui::Button::new("Choose .ovpn file…")).clicked() {
                            pick = true;
                        }
                        if ui.button("Cancel").clicked() || escape {
                            done = Some(false);
                        }
                    });
                });
                if pick {
                    if let Some(path) = rfd::FileDialog::new().add_filter("OpenVPN profile", &["ovpn", "conf"]).pick_file() {
                        let mut taken: Vec<String> = self.cfg.profiles.iter().map(|p| p.id.clone()).collect();
                        taken.extend(items.iter().map(|(c, _)| c.profile.id.clone()));
                        let file = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                        let stem = path.file_stem().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                        match crate::ovpn_import::read_file(&path).and_then(|t| crate::ovpn_import::candidate(&file, &stem, &t, &taken)) {
                            Ok(c) => items.push((c, true)),
                            Err(e) => problems.push(format!("{file}: {e}")),
                        }
                    }
                }
                match done {
                    Some(true) => {
                        let chosen = items.into_iter().filter(|(_, c)| *c).map(|(c, _)| c.profile).collect();
                        self.finish_openvpn_import(chosen);
                    }
                    Some(false) => {}
                    None => self.dialog = Some(Dialog::ImportOpenvpn { items, problems }),
                }
            }
        }
        if let Some(a) = action {
            a(self);
        }
    }

    pub fn start_openvpn_import(&mut self) {
        if !self.live_system {
            self.dialog = Some(Dialog::ImportOpenvpn { items: vec![], problems: vec!["not available in test mode".into()] });
            return;
        }
        let taken: Vec<String> = self.cfg.profiles.iter().map(|p| p.id.clone()).collect();
        let (found, problems) = crate::ovpn_import::read_openvpn_connect(&taken);
        let items = found
            .into_iter()
            .map(|c| {
                let new = self.matching_openvpn(&c.profile).is_none();
                (c, new)
            })
            .collect();
        self.dialog = Some(Dialog::ImportOpenvpn { items, problems });
    }

    /// An existing OpenVPN profile for the same server and port.
    fn matching_openvpn(&self, p: &multivpn_core::Profile) -> Option<&multivpn_core::Profile> {
        self.cfg.profiles.iter().find(|x| x.protocol.is_openvpn() && x.server.eq_ignore_ascii_case(&p.server) && x.port == p.port)
    }

    pub fn finish_openvpn_import(&mut self, chosen: Vec<multivpn_core::Profile>) {
        let mut cfg = self.cfg.clone();
        let mut names = Vec::new();
        for mut p in chosen {
            let taken: Vec<String> = cfg.profiles.iter().map(|x| x.id.clone()).collect();
            if taken.contains(&p.id) {
                p.id = crate::import::slug(&p.id, &taken);
            }
            names.push(p.name.clone());
            cfg.profiles.push(p);
        }
        let n = names.len();
        if !self.commit_config(cfg, &format!("Imported {n} OpenVPN profile(s): {}", names.join(", "))) {
            return;
        }
        self.toast(
            format!("Imported {n} OpenVPN profile(s). Rename them if you like, and add routing rules before connecting."),
            ToastKind::Success,
        );
        self.page = Page::Profiles;
    }

    pub fn start_oc_gui_import(&mut self) {
        if !self.live_system {
            self.dialog = Some(Dialog::ImportOcGui { items: vec![], error: Some("Not available in test mode.".into()), with_passwords: false });
            return;
        }
        match crate::import::read_oc_gui() {
            Err(e) => self.dialog = Some(Dialog::ImportOcGui { items: vec![], error: Some(e), with_passwords: false }),
            Ok(raws) => {
                let mut taken: Vec<String> = self.cfg.profiles.iter().map(|p| p.id.clone()).collect();
                let mut items = Vec::new();
                for r in &raws {
                    if let Some(c) = crate::import::convert(r, &taken) {
                        taken.push(c.profile.id.clone());
                        let already = self.matching_profile(&c.profile).is_some();
                        items.push((c, !already));
                    }
                }
                self.dialog = Some(import_dialog(items));
            }
        }
    }

    /// An existing profile for the same server and user name.
    fn matching_profile(&self, p: &multivpn_core::Profile) -> Option<&multivpn_core::Profile> {
        let user = |x: &multivpn_core::Profile| x.username.clone().unwrap_or_default().to_lowercase();
        self.cfg.profiles.iter().find(|x| x.server.eq_ignore_ascii_case(&p.server) && user(x) == user(p))
    }

    fn finish_oc_gui_import(&mut self, chosen: Vec<ImportCandidate>, with_passwords: bool) {
        let mut cfg = self.cfg.clone();
        let (mut added, mut pw_saved) = (0, 0);
        let mut problems = Vec::new();
        for c in chosen {
            // With passwords, a profile that is already here only gets its password.
            let existing = if with_passwords { self.matching_profile(&c.profile).map(|p| p.id.clone()) } else { None };
            let id = match existing {
                Some(id) => id,
                None => {
                    let mut p = c.profile.clone();
                    let taken: Vec<String> = cfg.profiles.iter().map(|x| x.id.clone()).collect();
                    if taken.contains(&p.id) {
                        p.id = crate::import::slug(&p.id, &taken);
                    }
                    let id = p.id.clone();
                    cfg.profiles.push(p);
                    added += 1;
                    id
                }
            };
            if !with_passwords {
                continue;
            }
            let Some(blob) = &c.password_blob else { continue };
            match crate::import::decrypt_oc_gui_secret(blob, &c.secret_entropy) {
                Ok(Some(pw)) => {
                    let target = crate::creds::target_for(&id);
                    let user = cfg.profiles.iter().find(|p| p.id == id).and_then(|p| p.username.clone()).unwrap_or_default();
                    match crate::creds::save(&target, &user, &pw) {
                        Ok(()) => {
                            if let Some(p) = cfg.profiles.iter_mut().find(|p| p.id == id) {
                                p.credential_ref = Some(target);
                            }
                            pw_saved += 1;
                        }
                        Err(e) => problems.push(format!("{}: {e}", c.source_name)),
                    }
                }
                Ok(None) => {}
                Err(e) => problems.push(format!("{}: {e}", c.source_name)),
            }
        }
        let mut log = format!("Imported from OpenConnect-GUI: {added} profile(s), {pw_saved} saved password(s)");
        if !with_passwords {
            log.push_str(" (password import not ticked)");
        }
        if !problems.is_empty() {
            log.push_str(&format!("; not imported: {}", problems.join("; ")));
        }
        if !self.commit_config(cfg, &log) {
            return;
        }
        let mut msg = format!("Imported {added} profile(s)");
        if with_passwords {
            msg.push_str(&format!(" and {pw_saved} saved password(s)"));
        }
        msg.push('.');
        if added > 0 {
            msg.push_str(" Add routing rules to each new profile before connecting.");
        }
        if !problems.is_empty() {
            msg.push_str(&format!(" Not imported: {}", problems.join("; ")));
        }
        self.toast(msg, if problems.is_empty() { ToastKind::Success } else { ToastKind::Error });
        self.page = Page::Profiles;
    }
}
