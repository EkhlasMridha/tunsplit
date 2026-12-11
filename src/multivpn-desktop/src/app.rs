//! Application state and top-level layout.

use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, RichText};
use multivpn_core::conflict::{detect_static, Conflict, Severity};
use multivpn_core::plan::{build_plan, PlannedRoute};
use multivpn_core::policy::PolicyEngine;
use multivpn_core::{AppConfig, Profile};
use multivpn_security::Redactor;

use crate::pages::profiles::Editor;
use crate::pages::tester::TesterState;
use crate::service::ServiceState;
use crate::store::{unix_now, Store, ThemeChoice, UiSettings};
use crate::winnet::Snapshot;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Dashboard,
    Profiles,
    Routing,
    Tester,
    Diagnostics,
    Settings,
}

impl Page {
    pub const ALL: [Page; 6] = [Page::Dashboard, Page::Profiles, Page::Routing, Page::Tester, Page::Diagnostics, Page::Settings];

    pub fn title(self) -> &'static str {
        match self {
            Page::Dashboard => "Dashboard",
            Page::Profiles => "VPN profiles",
            Page::Routing => "Routing",
            Page::Tester => "Destination tester",
            Page::Diagnostics => "Diagnostics",
            Page::Settings => "Settings",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastKind {
    Info,
    Success,
    Error,
}

pub struct Toast {
    pub text: String,
    pub kind: ToastKind,
    pub shown_at: Instant,
}

/// Messages from the tray icon thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayCmd {
    Open,
    Exit,
    /// Result of a service request made from the tray, for the log and a toast.
    Notice(String),
    /// Connect needs the window (it may ask for a password).
    Connect(String),
    ConnectAll,
}

/// Derived from the configuration; recomputed whenever it changes.
#[derive(Default)]
pub struct Analysis {
    pub engine: Option<PolicyEngine>,
    pub conflicts: Vec<Conflict>,
    pub plan: Vec<PlannedRoute>,
}

impl Analysis {
    pub fn blocking_conflicts(&self) -> usize {
        self.conflicts.iter().filter(|c| c.severity == Severity::Error).count()
    }

    pub fn conflicts_for(&self, id: &str) -> impl Iterator<Item = &Conflict> {
        let id = id.to_string();
        self.conflicts.iter().filter(move |c| c.profiles.contains(&id))
    }
}

pub struct App {
    pub store: Store,
    pub cfg: AppConfig,
    pub settings: UiSettings,
    pub page: Page,
    pub analysis: Analysis,
    pub editor: Option<Editor>,
    pub dialog: Option<crate::pages::Dialog>,
    pub toasts: Vec<Toast>,
    pub service: Arc<Mutex<ServiceState>>,
    pub net: Option<Snapshot>,
    pub tester: TesterState,
    pub routing_filter: String,
    pub routing_problems_only: bool,
    pub diag_tab: crate::pages::diagnostics::DiagTab,
    pub diag_filter: String,
    pub log: Vec<String>,
    pub redactor: Redactor,
    /// False in tests: no registry, network or file dialogs.
    pub live_system: bool,
    pub tray: Option<crate::tray::TrayHandle>,
    pub tray_rx: Option<Receiver<TrayCmd>>,
    pub quit: bool,
    pub first_frame: bool,
    /// Profiles whose last sign-in used the saved password.
    pub auto_signed_in: std::collections::HashSet<String>,
    /// "Connect all" waits here while a sign-in dialog is open.
    pub connect_queue: std::collections::VecDeque<String>,
    /// "profile|pin" pairs already offered in the trust-certificate dialog,
    /// so one failed connect asks once. Cleared when the user connects again.
    pub cert_offered: std::collections::HashSet<String>,
    /// The service has our current profiles.
    pub synced: bool,
    /// Connects in progress, by profile id (see `connect::PendingConnect`).
    pub pending: std::collections::HashMap<String, crate::connect::PendingConnect>,
    /// Sign-in questions from the service already shown (by form id).
    pub asked_forms: std::collections::HashSet<u64>,
    /// A server question arrived: show the window if it is in the tray.
    pub bring_to_front: bool,
    applied_theme: Option<ThemeChoice>,
    logo: Option<egui::TextureHandle>,
}

impl App {
    pub fn new(store: Store, live_system: bool) -> Self {
        let (cfg, load_error) = store.load_config();
        let settings = store.load_settings();
        let mut app = Self {
            store,
            cfg,
            settings,
            page: Page::Dashboard,
            analysis: Analysis::default(),
            editor: None,
            dialog: None,
            toasts: Vec::new(),
            service: Arc::new(Mutex::new(if live_system { ServiceState::Unknown } else { ServiceState::NotRunning })),
            net: None,
            tester: TesterState::default(),
            routing_filter: String::new(),
            routing_problems_only: false,
            diag_tab: Default::default(),
            diag_filter: String::new(),
            log: Vec::new(),
            redactor: Redactor::new(),
            live_system,
            tray: None,
            tray_rx: None,
            quit: false,
            first_frame: true,
            auto_signed_in: Default::default(),
            connect_queue: Default::default(),
            pending: Default::default(),
            asked_forms: Default::default(),
            bring_to_front: false,
            cert_offered: Default::default(),
            synced: false,
            applied_theme: None,
            logo: None,
        };
        app.log_line(format!("TunSplit {} started", env!("CARGO_PKG_VERSION")));
        if let Some(e) = load_error {
            app.log_line(e.clone());
            app.toast(e, ToastKind::Error);
        }
        if live_system {
            app.refresh_network();
        }
        app.reanalyze();
        app
    }

    // ------------------------------------------------------------ state ---

    pub fn log_line(&mut self, line: impl AsRef<str>) {
        let clean = self.redactor.redact(line.as_ref());
        let stamped = format!("{} {}", unix_now(), clean);
        if self.live_system {
            use std::io::Write;
            let path = self.store.log_path();
            // Bounded log: rotate at 1 MiB, keep one previous file.
            if std::fs::metadata(&path).map(|m| m.len() > 1 << 20).unwrap_or(false) {
                let _ = std::fs::rename(&path, path.with_extension("log.1"));
            }
            let _ = std::fs::create_dir_all(self.store.dir());
            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
                let _ = writeln!(f, "{stamped}");
            }
        }
        self.log.push(stamped);
        if self.log.len() > 2000 {
            self.log.drain(..500);
        }
    }

    pub fn toast(&mut self, text: impl Into<String>, kind: ToastKind) {
        self.toasts.push(Toast { text: text.into(), kind, shown_at: Instant::now() });
    }

    pub fn refresh_network(&mut self) {
        if self.live_system {
            let snap = Snapshot::capture();
            for e in &snap.errors {
                self.log.push(format!("{} network read error: {e}", unix_now()));
            }
            self.net = Some(snap);
            self.reanalyze();
        }
    }

    pub fn reanalyze(&mut self) {
        let local = self.net.as_ref().map(Snapshot::local_networks).unwrap_or_default();
        let conflicts = detect_static(&self.cfg.profiles, &local);
        let plan = build_plan(&self.cfg, &conflicts);
        let engine = PolicyEngine::new(&self.cfg).ok();
        self.analysis = Analysis { engine, conflicts, plan };
    }

    /// Persist and re-derive. Returns false (and shows why) on failure.
    pub fn commit_config(&mut self, cfg: AppConfig, what: &str) -> bool {
        match self.store.save_config(&cfg) {
            Ok(()) => {
                self.cfg = cfg;
                self.reanalyze();
                self.log_line(what);
                self.rebuild_tray_menu();
                self.synced = false;
                true
            }
            Err(e) => {
                let msg = format!("Could not save the configuration: {e}");
                self.log_line(&msg);
                self.toast(msg, ToastKind::Error);
                false
            }
        }
    }

    pub fn save_settings(&mut self) {
        if let Err(e) = self.store.save_settings(&self.settings) {
            self.toast(format!("Could not save settings: {e}"), ToastKind::Error);
        }
    }

    pub fn service_state(&self) -> ServiceState {
        self.service.lock().unwrap().clone()
    }

    pub fn profile(&self, id: &str) -> Option<&Profile> {
        self.cfg.profile(id)
    }

    fn rebuild_tray_menu(&mut self) {
        if let Some(t) = &mut self.tray {
            t.update(&self.cfg, &self.service.lock().unwrap());
        }
    }

    /// Ask the service to do something; with no service, explain instead.
    pub fn request_service(&mut self, req: multivpn_contracts::Request, label: &str) {
        if !self.live_system {
            let msg = format!("{label}: the TunSplit service is not running.");
            self.toast(msg, ToastKind::Error);
            return;
        }
        match crate::service::call(req) {
            Ok(multivpn_contracts::Response::Error { message, .. }) => {
                self.log_line(format!("{label} failed: {message}"));
                self.toast(format!("{label} failed: {message}"), ToastKind::Error);
            }
            Ok(_) => {
                self.log_line(format!("{label}: requested"));
                self.toast(format!("{label}: requested"), ToastKind::Info);
            }
            Err(e) => {
                self.log_line(format!("{label} failed: {e}"));
                self.toast(format!("{label} failed: {e}"), ToastKind::Error);
            }
        }
    }

    // --------------------------------------------------------------- ui ---

    fn apply_theme(&mut self, ctx: &egui::Context) {
        if self.applied_theme != Some(self.settings.theme) {
            ctx.set_theme(match self.settings.theme {
                ThemeChoice::System => egui::ThemePreference::System,
                ThemeChoice::Light => egui::ThemePreference::Light,
                ThemeChoice::Dark => egui::ThemePreference::Dark,
            });
            self.applied_theme = Some(self.settings.theme);
        }
    }

    /// The whole UI. Separate from `eframe::App::update` so tests can drive it.
    pub fn ui(&mut self, ctx: &egui::Context) {
        if self.first_frame {
            crate::fonts::install(ctx);
            crate::theme::install(ctx);
        }
        self.apply_theme(ctx);
        self.handle_tray(ctx);
        if self.live_system {
            self.connect_housekeeping();
        }
        if std::mem::take(&mut self.bring_to_front) && self.tray.is_some() {
            crate::tray::show_window(ctx);
        }
        self.handle_close(ctx);

        // Brand bar: the same dark ink in both themes, like the icon tile.
        let header = egui::Frame::new().fill(crate::theme::INK).inner_margin(egui::Margin::symmetric(16, 10));
        egui::TopBottomPanel::top("header").frame(header).show(ctx, |ui| self.header(ui));
        let nav = egui::Frame::new()
            .fill(ctx.style().visuals.faint_bg_color)
            .inner_margin(egui::Margin { left: 10, right: 10, top: 12, bottom: 8 });
        egui::SidePanel::left("nav").resizable(false).exact_width(188.0).frame(nav).show(ctx, |ui| self.nav(ui));
        let page = egui::Frame::new().fill(ctx.style().visuals.panel_fill).inner_margin(egui::Margin { left: 24, right: 18, top: 18, bottom: 12 });
        egui::CentralPanel::default().frame(page).show(ctx, |ui| {
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| match self.page {
                Page::Dashboard => self.dashboard(ui),
                Page::Profiles => self.profiles_page(ui),
                Page::Routing => self.routing_page(ui),
                Page::Tester => self.tester_page(ui),
                Page::Diagnostics => self.diagnostics_page(ui),
                Page::Settings => self.settings_page(ui),
            });
        });
        self.dialogs(ctx);
        self.show_toasts(ctx);
        self.tester_poll(ctx);
        self.first_frame = false;
    }

    /// The app icon as a texture (loaded once).
    fn logo(&mut self, ctx: &egui::Context) -> egui::TextureHandle {
        self.logo
            .get_or_insert_with(|| {
                let img = image::load_from_memory(include_bytes!("../assets/icon-64.png")).expect("embedded icon").to_rgba8();
                let (w, h) = img.dimensions();
                let ci = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], img.as_raw());
                ctx.load_texture("tunsplit-logo", ci, egui::TextureOptions::LINEAR)
            })
            .clone()
    }

    fn header(&mut self, ui: &mut egui::Ui) {
        use crate::theme::{MIST, TEAL};
        let state = self.service_state();
        let logo = self.logo(ui.ctx());
        ui.horizontal(|ui| {
            ui.add(egui::Image::new(&logo).fit_to_exact_size(egui::vec2(32.0, 32.0)));
            ui.add_space(4.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                ui.label(RichText::new("TunSplit").size(19.0).strong().color(MIST));
                ui.label(RichText::new("Split-tunnel VPN manager").size(11.5).color(TEAL));
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let (text, color) = match &state {
                    ServiceState::Running { .. } => (format!("● Service running · {} VPN(s) active", state.active_count()), ok_color()),
                    ServiceState::Unknown => ("● Checking service…".to_string(), Color32::from_gray(170)),
                    ServiceState::NotRunning => ("● Service not running".to_string(), warn_color()),
                    ServiceState::Error(_) => ("● Service error".to_string(), err_color()),
                };
                crate::theme::pill(ui, &text, color).on_hover_text(state.unavailable_reason().unwrap_or("Connected to the TunSplit service."));
            });
        });
    }

    fn nav(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("MENU").small().strong().color(ui.visuals().weak_text_color()));
        ui.add_space(2.0);
        let accent = crate::theme::accent(ui);
        let mut go = None;
        // Full-width, left-aligned items.
        ui.with_layout(egui::Layout::top_down_justified(egui::Align::Min), |ui| {
            ui.spacing_mut().button_padding = egui::vec2(14.0, 9.0);
            for p in Page::ALL {
                let mut label = p.title().to_string();
                if p == Page::Routing && self.analysis.blocking_conflicts() > 0 {
                    label = format!("{label}  ⚠ {}", self.analysis.blocking_conflicts());
                }
                let selected = self.page == p;
                let text = if selected { RichText::new(label).strong() } else { RichText::new(label) };
                let resp = ui.selectable_label(selected, text);
                if selected {
                    // Accent bar on the left edge of the current page.
                    let r = resp.rect;
                    let bar = egui::Rect::from_min_max(egui::pos2(r.left() - 6.0, r.top() + 8.0), egui::pos2(r.left() - 3.0, r.bottom() - 8.0));
                    ui.painter().rect_filled(bar, 2.0, accent);
                }
                if resp.clicked() && !selected {
                    go = Some(p);
                }
            }
        });
        if let Some(p) = go {
            self.navigate(p);
        }
        ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
            ui.add_space(4.0);
            ui.label(RichText::new(format!("TunSplit {}", env!("CARGO_PKG_VERSION"))).small().weak());
        });
    }

    pub fn navigate(&mut self, p: Page) {
        if self.editor.as_ref().is_some_and(|e| e.is_dirty(&self.cfg)) && p != Page::Profiles {
            self.dialog = Some(crate::pages::Dialog::DiscardChanges { then: crate::pages::AfterDiscard::Go(p) });
            return;
        }
        if p != Page::Profiles {
            self.editor = None;
        }
        if matches!(p, Page::Dashboard | Page::Routing | Page::Diagnostics) {
            self.refresh_network();
        }
        self.page = p;
    }

    fn show_toasts(&mut self, ctx: &egui::Context) {
        self.toasts.retain(|t| t.shown_at.elapsed() < Duration::from_secs(6));
        if self.toasts.is_empty() {
            return;
        }
        egui::Area::new(egui::Id::new("toasts"))
            .anchor(egui::Align2::RIGHT_BOTTOM, [-16.0, -16.0])
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                for t in &self.toasts {
                    let (color, mark) = match t.kind {
                        ToastKind::Info => (crate::theme::accent(ui), "ℹ"),
                        ToastKind::Success => (ok_color(), "✔"),
                        ToastKind::Error => (err_color(), "⚠"),
                    };
                    egui::Frame::popup(ui.style())
                        .stroke(egui::Stroke::new(1.0_f32, color.gamma_multiply(0.55)))
                        .corner_radius(egui::CornerRadius::same(10))
                        .inner_margin(egui::Margin::symmetric(14, 10))
                        .show(ui, |ui| {
                            ui.set_max_width(400.0);
                            ui.horizontal_top(|ui| {
                                ui.label(RichText::new(mark).color(color).strong());
                                ui.label(RichText::new(&t.text).color(if t.kind == ToastKind::Error { color } else { ui.visuals().text_color() }));
                            });
                        });
                    ui.add_space(6.0);
                }
            });
        ctx.request_repaint_after(Duration::from_millis(500));
    }

    fn handle_tray(&mut self, ctx: &egui::Context) {
        let cmds: Vec<TrayCmd> = self.tray_rx.as_ref().map(|rx| rx.try_iter().collect()).unwrap_or_default();
        for c in cmds {
            match c {
                TrayCmd::Open => self.refresh_network(),
                TrayCmd::Notice(msg) => {
                    let kind = if msg.contains("failed") { ToastKind::Error } else { ToastKind::Info };
                    self.log_line(&msg);
                    self.toast(msg, kind);
                }
                TrayCmd::Connect(id) => self.connect_profile(&id),
                TrayCmd::ConnectAll => self.connect_all(),
                TrayCmd::Exit => {
                    self.quit = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }
        // Keep the tray menu in step with profiles and connection state.
        if let Some(t) = &mut self.tray {
            t.update(&self.cfg, &self.service.lock().unwrap());
        }
        if self.first_frame && self.settings.start_minimized && self.tray.is_some() {
            crate::tray::hide_window(ctx);
        }
    }

    fn handle_close(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.viewport().close_requested()) && !self.quit && self.settings.close_to_tray && self.tray.is_some() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            crate::tray::hide_window(ctx);
            self.log_line("Window hidden to the notification area");
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.ui(ctx);
    }
}

pub fn ok_color() -> Color32 {
    Color32::from_rgb(0x10, 0xB9, 0x81)
}
pub fn warn_color() -> Color32 {
    Color32::from_rgb(0xD9, 0x8B, 0x06)
}
pub fn err_color() -> Color32 {
    Color32::from_rgb(0xE1, 0x4B, 0x4B)
}

pub fn severity_color(s: Severity) -> Color32 {
    match s {
        Severity::Error => err_color(),
        Severity::Warning => warn_color(),
        Severity::Info => Color32::from_rgb(0x3B, 0x82, 0xF6),
    }
}

pub fn fmt_bytes(n: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{n} B") } else { format!("{v:.1} {}", U[i]) }
}

pub fn fmt_duration(secs: u64) -> String {
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    if h > 0 { format!("{h}h {m:02}m") } else { format!("{m}m {s:02}s") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formatting() {
        assert_eq!(fmt_bytes(512), "512 B");
        assert_eq!(fmt_bytes(1536), "1.5 KB");
        assert_eq!(fmt_bytes(5 * 1024 * 1024), "5.0 MB");
        assert_eq!(fmt_duration(59), "0m 59s");
        assert_eq!(fmt_duration(3725), "1h 02m");
    }
}
