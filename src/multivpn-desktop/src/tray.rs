//! Notification-area icon: active VPN count, quick connect, open, exit.
//!
//! A hidden egui window gets no frames on Windows, so tray actions that must
//! work while hidden (show the window, talk to the service) run directly in
//! the tray event handler instead of waiting for `update`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

use eframe::egui;
use multivpn_contracts::Request;
use multivpn_core::AppConfig;
use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{Icon, MouseButton, TrayIcon, TrayIconBuilder, TrayIconEvent};

use crate::app::TrayCmd;
use crate::service::ServiceState;

static HWND: AtomicIsize = AtomicIsize::new(0);

pub fn set_hwnd(h: isize) {
    HWND.store(h, Ordering::SeqCst);
}

#[cfg(windows)]
fn show_native(show: bool) -> bool {
    use windows::Win32::Foundation::HWND as W;
    use windows::Win32::UI::WindowsAndMessaging::{SetForegroundWindow, ShowWindow, SW_HIDE, SW_RESTORE, SW_SHOW};
    let h = HWND.load(Ordering::SeqCst);
    if h == 0 {
        return false;
    }
    let w = W(h as *mut core::ffi::c_void);
    unsafe {
        if show {
            let _ = ShowWindow(w, SW_SHOW);
            let _ = ShowWindow(w, SW_RESTORE);
            let _ = SetForegroundWindow(w);
        } else {
            let _ = ShowWindow(w, SW_HIDE);
        }
    }
    true
}

#[cfg(not(windows))]
fn show_native(_: bool) -> bool {
    false
}

pub fn show_window(ctx: &egui::Context) {
    if !show_native(true) {
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    }
    ctx.request_repaint();
}

pub fn hide_window(ctx: &egui::Context) {
    if !show_native(false) {
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
    }
}

#[derive(Clone)]
enum Action {
    Open,
    ConnectAll,
    DisconnectAll,
    Toggle(String, String, bool),
    Exit,
}

pub struct TrayHandle {
    tray: TrayIcon,
    actions: Arc<Mutex<HashMap<MenuId, Action>>>,
    signature: String,
}

pub fn icon_rgba() -> (Vec<u8>, u32, u32) {
    let img = image::load_from_memory(include_bytes!("../assets/icon-32.png")).expect("embedded icon").to_rgba8();
    let (w, h) = img.dimensions();
    (img.into_raw(), w, h)
}

impl TrayHandle {
    pub fn new(ctx: &egui::Context, tx: Sender<TrayCmd>) -> Result<Self, String> {
        let (rgba, w, h) = icon_rgba();
        let icon = Icon::from_rgba(rgba, w, h).map_err(|e| e.to_string())?;
        let tray = TrayIconBuilder::new()
            .with_tooltip("TunSplit")
            .with_icon(icon)
            .with_menu(Box::new(Menu::new()))
            .build()
            .map_err(|e| e.to_string())?;
        let actions: Arc<Mutex<HashMap<MenuId, Action>>> = Arc::default();

        let (a, c, t) = (actions.clone(), ctx.clone(), tx.clone());
        MenuEvent::set_event_handler(Some(move |e: MenuEvent| {
            let Some(action) = a.lock().unwrap().get(&e.id).cloned() else { return };
            let notify = |msg: String| {
                let _ = t.send(TrayCmd::Notice(msg));
                c.request_repaint();
            };
            match action {
                Action::Open => {
                    show_window(&c);
                    let _ = t.send(TrayCmd::Open);
                }
                Action::Exit => {
                    // Show first so the event loop runs a frame and can close cleanly.
                    show_window(&c);
                    let _ = t.send(TrayCmd::Exit);
                    c.request_repaint();
                }
                Action::ConnectAll => {
                    show_window(&c);
                    let _ = t.send(TrayCmd::ConnectAll);
                    c.request_repaint();
                }
                Action::DisconnectAll => notify(result("Disconnect all", Request::DisconnectAll {})),
                Action::Toggle(id, name, connected) => {
                    if connected {
                        notify(result(&format!("Disconnect {name}"), Request::Disconnect { profile_id: id }));
                    } else {
                        // May need a sign-in dialog, so the window handles it.
                        show_window(&c);
                        let _ = t.send(TrayCmd::Connect(id));
                        c.request_repaint();
                    }
                }
            }
        }));
        let c2 = ctx.clone();
        TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| {
            if let TrayIconEvent::DoubleClick { button: MouseButton::Left, .. } = e {
                show_window(&c2);
            }
        }));
        Ok(Self { tray, actions, signature: String::new() })
    }

    /// Rebuild the menu and tooltip when profiles or connection states change.
    pub fn update(&mut self, cfg: &AppConfig, state: &ServiceState) {
        let running = state.is_running();
        let sig = format!(
            "{running}|{}|{}",
            state.active_count(),
            cfg.profiles.iter().map(|p| format!("{}:{}:{}", p.id, p.name, state.session(&p.id).is_some_and(|s| s.connected))).collect::<Vec<_>>().join(",")
        );
        if sig == self.signature {
            return;
        }
        self.signature = sig;
        let mut map = HashMap::new();
        let menu = Menu::new();
        let mut add = |item: &MenuItem, action: Action| {
            map.insert(item.id().clone(), action);
        };

        let status = MenuItem::new(
            if running { format!("{} VPN(s) active", state.active_count()) } else { "Service not running".to_string() },
            false,
            None,
        );
        let open = MenuItem::new("Open TunSplit", true, None);
        add(&open, Action::Open);
        let quick = Submenu::new("Quick connect", running && !cfg.profiles.is_empty());
        for p in cfg.profiles.iter().filter(|p| p.enabled) {
            let connected = state.session(&p.id).is_some_and(|s| s.connected);
            let item = MenuItem::new(format!("{} {}", if connected { "Disconnect" } else { "Connect" }, p.name), running, None);
            add(&item, Action::Toggle(p.id.clone(), p.name.clone(), connected));
            let _ = quick.append(&item);
        }
        let all_on = MenuItem::new("Connect all", running, None);
        add(&all_on, Action::ConnectAll);
        let all_off = MenuItem::new("Disconnect all", running, None);
        add(&all_off, Action::DisconnectAll);
        let exit = MenuItem::new("Exit", true, None);
        add(&exit, Action::Exit);
        let _ = menu.append_items(&[
            &status,
            &PredefinedMenuItem::separator(),
            &open,
            &quick,
            &all_on,
            &all_off,
            &PredefinedMenuItem::separator(),
            &exit,
        ]);
        *self.actions.lock().unwrap() = map;
        self.tray.set_menu(Some(Box::new(menu)));
        let tip = if running {
            format!("TunSplit: {} VPN(s) active", state.active_count())
        } else {
            "TunSplit: service not running".to_string()
        };
        let _ = self.tray.set_tooltip(Some(tip));
    }
}

fn result(label: &str, req: Request) -> String {
    match crate::service::call(req) {
        Ok(multivpn_contracts::Response::Error { message, .. }) => format!("{label} failed: {message}"),
        Ok(_) => format!("{label}: requested"),
        Err(e) => format!("{label} failed: {e}"),
    }
}
