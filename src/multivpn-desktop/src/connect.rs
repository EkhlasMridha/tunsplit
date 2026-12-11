//! Connecting through the service: profile sync, sign-in prompts and saved
//! passwords. The app never starts OpenConnect itself.

use std::time::{Duration, Instant};

use multivpn_contracts::{AuthField, AuthPrompt, Request, Response};
use multivpn_security::Secret;

use crate::app::{App, ToastKind};
use crate::pages::Dialog;

/// The pin in the service's "certificate is not trusted" error, if any.
pub fn untrusted_pin(error: &str) -> Option<String> {
    if !error.contains("not trusted") {
        return None;
    }
    let i = error.find("pin-sha256:")?;
    let pin: String = error[i..].chars().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | ':' | '-')).collect();
    (pin.len() > "pin-sha256:".len()).then_some(pin)
}

/// A Connect the user pressed that has not finished yet. The dashboard shows
/// a progress indicator for it instead of the previous attempt's result.
#[derive(Debug, Clone)]
pub struct PendingConnect {
    pub since: Instant,
    /// The service's attempt counter when Connect was pressed.
    pub attempt_before: u64,
    /// The service has shown this attempt (a new counter, or progress).
    pub started: bool,
}

/// Forget a pending Connect that the service never picked up.
const PENDING_GIVE_UP: Duration = Duration::from_secs(30);

/// What the progress indicator shows for one profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Progress {
    pub text: String,
    pub step: u8,
    pub steps: u8,
    pub elapsed_secs: u64,
}

/// State of the sign-in dialog.
pub struct SignIn {
    pub prompt: AuthPrompt,
    pub profile_name: String,
    /// One value per prompt field, same order.
    pub values: Vec<String>,
    pub remember: bool,
    pub error: Option<String>,
}

impl App {
    /// Push one profile to the service (it keeps its own copy for routing).
    fn push_profile(&mut self, id: &str) -> Result<(), String> {
        let Some(p) = self.profile(id).cloned() else { return Err("no such profile".into()) };
        match crate::service::call(Request::SaveProfile { profile: Box::new(p) }) {
            Ok(Response::Ok) => Ok(()),
            Ok(Response::Error { message, .. }) => Err(message),
            Ok(other) => Err(format!("unexpected reply {other:?}")),
            Err(e) => Err(e.to_string()),
        }
    }

    /// After the configuration changed (or the service came up): make the
    /// service's profile list match ours.
    pub fn sync_service(&mut self) {
        if !self.live_system || !self.service_state().is_running() {
            return;
        }
        let theirs: Vec<String> = match crate::service::call(Request::ListProfiles {}) {
            Ok(Response::Profiles { profiles }) => profiles.into_iter().map(|p| p.id).collect(),
            _ => return,
        };
        let ours: Vec<String> = self.cfg.profiles.iter().map(|p| p.id.clone()).collect();
        for id in theirs.iter().filter(|t| !ours.contains(t)) {
            let _ = crate::service::call(Request::DeleteProfile { profile_id: id.clone() });
        }
        for id in &ours {
            if let Err(e) = self.push_profile(id) {
                // Incomplete profiles are fine until the user connects them.
                self.log_line(format!("Service sync skipped {id}: {e}"));
            }
        }
        self.synced = true;
    }

    pub fn connect_profile(&mut self, id: &str) {
        let name = self.profile(id).map(|p| p.name.clone()).unwrap_or_else(|| id.to_string());
        if let Some(reason) = self.service_state().unavailable_reason() {
            self.toast(format!("Connect {name}: {reason}"), ToastKind::Error);
            return;
        }
        // Show progress from the moment Connect is pressed.
        let attempt_before = self.service_state().session(id).map(|s| s.attempt).unwrap_or(0);
        self.pending.insert(id.to_string(), PendingConnect { since: Instant::now(), attempt_before, started: false });
        if let Err(e) = self.push_profile(id) {
            self.pending.remove(id);
            self.toast(format!("Connect {name}: {e}"), ToastKind::Error);
            return;
        }
        let prefix = format!("{id}|");
        self.cert_offered.retain(|k| !k.starts_with(&prefix));
        let reply = crate::service::call(Request::Connect { profile_id: id.to_string() });
        crate::service::poke();
        match reply {
            Ok(Response::Ok) => {}
            Ok(Response::AuthPrompt(prompt)) => self.answer_prompt(prompt, name),
            Ok(Response::Error { message, .. }) => self.connect_failed(id, &name, &message),
            Ok(other) => self.connect_failed(id, &name, &format!("unexpected reply {other:?}")),
            Err(e) => self.connect_failed(id, &name, &e.to_string()),
        }
    }

    fn connect_failed(&mut self, id: &str, name: &str, message: &str) {
        self.pending.remove(id);
        self.toast(format!("Connect {name} failed: {message}"), ToastKind::Error);
    }

    /// Stop a connection that is still starting (or waiting to reconnect).
    pub fn cancel_connect(&mut self, id: &str) {
        self.pending.remove(id);
        let name = self.profile(id).map(|p| p.name.clone()).unwrap_or_else(|| id.to_string());
        self.request_service(Request::Disconnect { profile_id: id.to_string() }, &format!("Cancel {name}"));
        crate::service::poke();
    }

    /// The progress indicator for a profile, if a connection is starting.
    pub fn progress(&self, id: &str) -> Option<Progress> {
        let pending = self.pending.get(id);
        let state = self.service_state();
        let session = state.session(id).filter(|s| s.in_progress() || pending.is_some_and(|p| p.started));
        let elapsed_secs = pending.map(|p| p.since.elapsed().as_secs()).unwrap_or(0);
        let signing_in = matches!(&self.dialog, Some(Dialog::SignIn(s)) if s.prompt.profile_id == id);
        let steps = 3;
        let (text, step) = match session.map(|s| s.state.as_str()) {
            _ if signing_in => ("Waiting for you to sign in…".to_string(), 1),
            Some("Authenticating") => ("Signing in…".to_string(), 1),
            Some("Connecting") => ("Connecting to the server…".to_string(), 2),
            Some("ConfiguringNetwork") => ("Applying routes and DNS…".to_string(), 3),
            Some("Reconnecting") => ("Connection lost. Reconnecting…".to_string(), 1),
            Some("Disconnecting") => ("Disconnecting…".to_string(), 1),
            _ if pending.is_some_and(|p| !p.started) => ("Starting…".to_string(), 1),
            _ => return None,
        };
        Some(Progress { text, step, steps, elapsed_secs })
    }

    /// Resolve pending Connects from the service's state, so the result of
    /// the new attempt (not the previous one) is what the user sees.
    /// Show a sign-in question the server asked mid-connection (a one-time
    /// code, FortiToken, or the password again), once per question.
    pub(crate) fn show_server_questions(&mut self) {
        if self.dialog.is_some() {
            return;
        }
        let state = self.service_state();
        let crate::service::ServiceState::Running { sessions, .. } = &state else { return };
        let Some(prompt) = sessions.iter().filter_map(|s| s.auth_prompt.clone()).find(|p| !self.asked_forms.contains(&p.form_id)) else { return };
        self.asked_forms.insert(prompt.form_id);
        let profile_name = self.profile(&prompt.profile_id).map(|p| p.name.clone()).unwrap_or_else(|| prompt.profile_id.clone());
        let values = vec![String::new(); prompt.fields.len()];
        self.dialog = Some(Dialog::SignIn(SignIn { prompt, profile_name, values, remember: false, error: None }));
        // The question may come while the window is hidden in the tray.
        self.bring_to_front = true;
    }

    pub(crate) fn track_pending(&mut self) {
        let state = self.service_state();
        let mut finished = Vec::new();
        for (id, p) in self.pending.iter_mut() {
            let signing_in = matches!(&self.dialog, Some(Dialog::SignIn(s)) if s.prompt.profile_id == *id);
            if let Some(s) = state.session(id) {
                if s.attempt > p.attempt_before || s.in_progress() {
                    p.started = true;
                }
                if p.started && !s.in_progress() {
                    finished.push((id.clone(), s.connected, s.last_error.clone()));
                    continue;
                }
            }
            if !p.started && !signing_in && p.since.elapsed() > PENDING_GIVE_UP {
                finished.push((id.clone(), false, None));
            }
        }
        for (id, connected, error) in finished {
            self.pending.remove(&id);
            let name = self.profile(&id).map(|p| p.name.clone()).unwrap_or_else(|| id.clone());
            if connected {
                self.toast(format!("Connected {name}"), ToastKind::Success);
            } else if let Some(e) = error {
                self.toast(format!("Connect {name} failed: {e}"), ToastKind::Error);
            }
        }
        let busy = !self.pending.is_empty()
            || matches!(&state, crate::service::ServiceState::Running { sessions, .. } if sessions.iter().any(|s| s.in_progress()));
        crate::service::set_fast_polling(busy);
    }

    /// Use the saved password if there is one; otherwise ask.
    fn answer_prompt(&mut self, prompt: AuthPrompt, profile_name: String) {
        let saved = self.profile(&prompt.profile_id).and_then(|p| p.credential_ref.clone()).and_then(|r| crate::creds::load(&r));
        if let Some((user, pw)) = saved {
            let fields: Option<Vec<AuthField>> = prompt
                .fields
                .iter()
                .map(|f| match f.name.as_str() {
                    "password" => Some(AuthField { name: f.name.clone(), value: pw.clone() }),
                    "username" if !user.is_empty() => Some(AuthField { name: f.name.clone(), value: Secret::new(user.clone()) }),
                    _ => None,
                })
                .collect();
            if let Some(fields) = fields {
                let id = prompt.profile_id.clone();
                match crate::service::call(Request::SubmitAuth { profile_id: id.clone(), form_id: prompt.form_id, fields }) {
                    Ok(Response::Ok) => {
                        self.auto_signed_in.insert(id);
                        crate::service::poke();
                        return;
                    }
                    // The saved value is unusable: ask instead.
                    other => self.log_line(format!("Saved password for {id} not used: {}", match other {
                        Ok(Response::Error { message, .. }) => message,
                        Ok(r) => format!("{r:?}"),
                        Err(e) => e.to_string(),
                    })),
                }
            }
        }
        let values = prompt
            .fields
            .iter()
            .map(|f| if f.name == "username" { self.profile(&prompt.profile_id).and_then(|p| p.username.clone()).unwrap_or_default() } else { String::new() })
            .collect();
        self.dialog = Some(Dialog::SignIn(SignIn { prompt, profile_name, values, remember: true, error: None }));
    }

    fn submit(&mut self, id: &str, form_id: u64, fields: Vec<AuthField>, name: &str) -> bool {
        match crate::service::call(Request::SubmitAuth { profile_id: id.to_string(), form_id, fields }) {
            Ok(Response::Ok) => {
                crate::service::poke();
                true
            }
            Ok(Response::Error { message, .. }) => {
                self.connect_failed(id, name, &message);
                false
            }
            Ok(other) => {
                self.connect_failed(id, name, &format!("unexpected reply {other:?}"));
                false
            }
            Err(e) => {
                self.connect_failed(id, name, &e.to_string());
                false
            }
        }
    }

    /// The user pressed Connect in the sign-in dialog.
    pub fn finish_sign_in(&mut self, s: SignIn) {
        let id = s.prompt.profile_id.clone();
        let mut fields = Vec::new();
        let mut user = String::new();
        let mut password = None;
        for (f, v) in s.prompt.fields.iter().zip(&s.values) {
            if f.name == "username" {
                user = v.trim().to_string();
            }
            if f.name == "password" {
                password = Some(Secret::new(v.clone()));
            }
            // Codes are often pasted with spaces around them.
            let keep_as_typed = f.secret && f.name != "code";
            fields.push(AuthField { name: f.name.clone(), value: Secret::new(if keep_as_typed { v.clone() } else { v.trim().to_string() }) });
        }
        if !self.submit(&id, s.prompt.form_id, fields, &s.profile_name) {
            return;
        }
        if s.remember {
            if let Some(pw) = password {
                let user = if user.is_empty() { self.profile(&id).and_then(|p| p.username.clone()).unwrap_or_default() } else { user };
                let target = crate::creds::target_for(&id);
                match crate::creds::save(&target, &user, &pw) {
                    Ok(()) => {
                        self.auto_signed_in.insert(id.clone());
                        if self.profile(&id).is_some_and(|p| p.credential_ref.as_deref() != Some(target.as_str())) {
                            let mut cfg = self.cfg.clone();
                            if let Some(p) = cfg.profiles.iter_mut().find(|p| p.id == id) {
                                p.credential_ref = Some(target);
                            }
                            self.commit_config(cfg, &format!("Saved the password for {id} in Credential Manager"));
                        }
                    }
                    Err(e) => self.toast(format!("The password was not saved: {e}"), ToastKind::Error),
                }
            }
        }
    }

    pub fn connect_all(&mut self) {
        let ids: Vec<String> = self
            .cfg
            .profiles
            .iter()
            .filter(|p| p.enabled && !self.service_state().session(&p.id).is_some_and(|s| s.connected))
            .map(|p| p.id.clone())
            .collect();
        for id in ids {
            if self.dialog.is_some() {
                // One sign-in at a time; the rest wait for the user.
                self.connect_queue.push_back(id);
            } else {
                self.connect_profile(&id);
            }
        }
    }

    /// Called every frame: continue queued connects and forget saved
    /// passwords that the server rejected.
    pub fn connect_housekeeping(&mut self) {
        self.track_pending();
        self.show_server_questions();
        if self.dialog.is_none() {
            if let Some(id) = self.connect_queue.pop_front() {
                self.connect_profile(&id);
            }
        }
        let rejected: Vec<String> = self
            .auto_signed_in
            .iter()
            .filter(|id| {
                self.service_state()
                    .session(id)
                    .is_some_and(|s| s.state == "Failed" && s.last_error.as_deref().is_some_and(|e| e.contains("sign-in failed")))
            })
            .cloned()
            .collect();
        for id in rejected {
            self.auto_signed_in.remove(&id);
            if let Some(r) = self.profile(&id).and_then(|p| p.credential_ref.clone()) {
                crate::creds::delete(&r);
                let mut cfg = self.cfg.clone();
                if let Some(p) = cfg.profiles.iter_mut().find(|p| p.id == id) {
                    p.credential_ref = None;
                }
                self.commit_config(cfg, &format!("Removed the rejected saved password for {id}"));
                self.toast("The saved password was rejected by the server and has been removed. Connect again to enter it.", ToastKind::Error);
            }
        }
        // A server whose certificate Windows does not trust: offer to trust
        // it, as OpenConnect-GUI does.
        if self.dialog.is_none() {
            let state = self.service_state();
            let offer = self.cfg.profiles.iter().find_map(|p| {
                let s = state.session(&p.id)?;
                if s.state != "Failed" {
                    return None;
                }
                let pin = untrusted_pin(s.last_error.as_deref()?)?;
                (p.server_cert_pin.as_deref() != Some(pin.as_str()) && !self.cert_offered.contains(&format!("{}|{pin}", p.id)))
                    .then(|| (p.id.clone(), pin))
            });
            if let Some((id, pin)) = offer {
                self.cert_offered.insert(format!("{id}|{pin}"));
                self.dialog = Some(Dialog::TrustServer { id, pin });
            }
        }
        // First time the service is seen running: give it our profiles.
        if !self.synced && self.service_state().is_running() {
            self.sync_service();
        }
        if !self.service_state().is_running() {
            self.synced = false;
        }
    }

    /// The user accepted the server's certificate: pin it and connect again.
    pub fn trust_server(&mut self, id: &str, pin: &str) {
        let mut cfg = self.cfg.clone();
        let Some(p) = cfg.profiles.iter_mut().find(|p| p.id == id) else { return };
        p.server_cert_pin = Some(pin.to_string());
        if self.commit_config(cfg, &format!("Trusted the server certificate of {id} ({pin})")) {
            // Keep an open editor in step, so saving it later does not drop the pin.
            if let Some(ed) = self.editor.as_mut().filter(|e| e.draft.id == id) {
                ed.draft.server_cert_pin = Some(pin.to_string());
                if let Some(o) = ed.original.as_mut() {
                    o.server_cert_pin = Some(pin.to_string());
                }
            }
            self.connect_profile(id);
        }
    }

    pub fn forget_password(&mut self, id: &str) {
        crate::creds::delete(&crate::creds::target_for(id));
        let mut cfg = self.cfg.clone();
        if let Some(p) = cfg.profiles.iter_mut().find(|p| p.id == id) {
            p.credential_ref = None;
        }
        self.commit_config(cfg, &format!("Forgot the saved password for {id}"));
        self.toast("Saved password removed", ToastKind::Info);
    }
}

#[cfg(test)]
mod tests {
    use super::untrusted_pin;

    #[test]
    fn pin_is_read_from_the_services_untrusted_error() {
        let e = "the server's certificate is not trusted. If this is the right server, set the profile's certificate pin to pin-sha256:/YBKiqGG9Qpmo6hBZX61+42IEIP5ZPfb23AZbQUajhM= (Certificates tab)";
        assert_eq!(untrusted_pin(e).as_deref(), Some("pin-sha256:/YBKiqGG9Qpmo6hBZX61+42IEIP5ZPfb23AZbQUajhM="));
        assert_eq!(untrusted_pin("sign-in failed: check the username and password"), None);
        assert_eq!(untrusted_pin("the server certificate did not match the pinned certificate"), None);
    }
}
