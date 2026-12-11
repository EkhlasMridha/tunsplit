//! Session manager: the only place that changes system networking.
//!
//! Lifecycle of one profile:
//!   Connect -> (AuthPrompt -> SubmitAuth) -> Authenticating (OpenConnect
//!   started) -> Connecting (CSTP up) -> ConfiguringNetwork (hook "connect":
//!   address, routes, NRPT, WFP) -> Connected (only with evidence).
//! Teardown undoes exactly what was recorded, in reverse.

use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::process::{Child, ChildStdin};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use multivpn_contracts::{AuthField, AuthPrompt, AuthPromptField, EngineStatus, ErrorCode, Request, Response, SessionStatus};
use multivpn_core::conflict::{detect_static, Severity};
use multivpn_core::dns_cache::{Answer, CacheLimits, DnsRouteTable};
use multivpn_core::domain::HostName;
use multivpn_core::model::{AppConfig, AuthMethod, FallbackPolicy, Profile, RoutingMode, ServerRoutePolicy};
use multivpn_core::plan::{build_plan, PlanStatus, RouteSource};
use multivpn_core::policy::{PolicyEngine, Target};
use multivpn_core::state::{ConnectedEvidence, ConnectionState, SessionState};
use multivpn_core::validation::validate_config;
use multivpn_core::IpNet;
use multivpn_security::Secret;

use crate::dns::{self, AnswerInfo, Question, Verdict};
use crate::hook::{self, HookReply, TunnelConfig};
use crate::log::now_unix;
use crate::net::{self, Luid};
use crate::store::{self, Applied, PhysicalRoute};
use crate::wfp::Wfp;
use crate::{challenge, logf, nrpt, ovpn, session};

struct Tunnel {
    luid: Luid,
    cfg: TunnelConfig,
    /// On-link routes on the tunnel interface.
    routes: Vec<IpNet>,
    /// Routes we pinned to the physical network (exclusions, VPN server).
    physical: Vec<PhysicalRoute>,
    dns_servers: Vec<IpAddr>,
}

struct Session {
    state: SessionState,
    /// The user asked for this profile to be up.
    want_up: bool,
    token: String,
    pid: Option<u32>,
    user: Option<String>,
    password: Option<Secret>,
    tunnel: Option<Tunnel>,
    connected_since: Option<u64>,
    last_error: Option<String>,
    /// Set when OpenConnect reported an authentication failure: no retry.
    auth_failed: bool,
    /// The user (or service stop) asked for this session to end.
    stopping: bool,
    /// Incremented on every connection attempt (see SessionStatus::attempt).
    attempt: u64,
    /// "Password + one-time code" profiles: OpenConnect's stdin, for
    /// answering sign-in questions it asks after the password.
    stdin: Option<ChildStdin>,
    /// The question waiting for the user, if any.
    auth_prompt: Option<AuthPrompt>,
    /// Messages printed with the coming question (e.g. "Code sent to …").
    prompt_message: Vec<String>,
    /// When a question was last asked or answered (extends the timeout).
    prompt_activity: Option<Instant>,
    /// Which gateway is in use: 0 = `server`, n = `backup_servers[n-1]`.
    server_index: usize,
    /// The next start continues with `server_index` (retry or failover)
    /// instead of beginning at the main gateway.
    keep_gateway: bool,
}

impl Session {
    fn new() -> Self {
        Self {
            state: SessionState::default(),
            want_up: false,
            token: String::new(),
            pid: None,
            user: None,
            password: None,
            tunnel: None,
            connected_since: None,
            last_error: None,
            auth_failed: false,
            stopping: false,
            attempt: 0,
            stdin: None,
            auth_prompt: None,
            prompt_message: Vec::new(),
            prompt_activity: None,
            server_index: 0,
            keep_gateway: false,
        }
    }

    fn set(&mut self, to: ConnectionState) {
        if self.state.state() == to {
            return;
        }
        if self.state.go(to).is_err() {
            // Recover from an unexpected order of events without lying:
            // walk through Failed (always reachable from active states).
            let _ = self.state.fail("unexpected state change");
            let _ = self.state.go(ConnectionState::Disconnected);
            if to != ConnectionState::Disconnected {
                let _ = self.state.go(ConnectionState::Authenticating);
                if to != ConnectionState::Authenticating {
                    let _ = self.state.go(to);
                }
            }
        }
    }
}

struct Inner {
    cfg: AppConfig,
    engine: Option<PolicyEngine>,
    sessions: HashMap<String, Session>,
    pending_forms: HashMap<String, u64>,
    next_form: u64,
    dns_routes: DnsRouteTable,
    applied: Applied,
}

pub struct Manager {
    inner: Mutex<Inner>,
    wfp: Option<Wfp>,
    script: std::path::PathBuf,
}

/// 128-bit session token from the system RNG. It lets the hook prove it
/// belongs to the OpenConnect process this service started.
fn random_token() -> String {
    use windows::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
    let mut b = [0u8; 16];
    let st = unsafe { BCryptGenRandom(None, &mut b, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    assert!(st.is_ok(), "system RNG unavailable");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn err(code: ErrorCode, msg: impl Into<String>) -> Response {
    Response::Error { code, message: msg.into() }
}

/// Lines from OpenConnect that mean "do not retry with the same credentials".
fn is_auth_failure(line: &str) -> bool {
    let l = line.to_ascii_lowercase();
    l.contains("login failed")
        || l.contains("authentication failed")
        || l.contains("invalid username or password")
        // FortiGate (OpenConnect asks again, or stops without a terminal).
        || l.contains("invalid credentials")
}

/// The pin OpenConnect suggests ("--servercert pin-sha256:…") when it does
/// not trust a server certificate.
fn offered_pin(line: &str) -> Option<String> {
    let i = line.find("--servercert pin-sha256:")?;
    let pin: String = line[i + "--servercert ".len()..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | ':' | '-'))
        .collect();
    (pin.len() > "pin-sha256:".len()).then_some(pin)
}

fn is_cert_failure(line: &str) -> bool {
    let l = line.to_ascii_lowercase();
    l.contains("server certificate verify failed") && !l.contains("signer not found")
        || l.contains("certificate from vpn server") && l.contains("failed verification")
}

impl Manager {
    pub fn new(script: std::path::PathBuf) -> Arc<Self> {
        let cfg = store::load_config();
        let wfp = match Wfp::open() {
            Ok(w) => Some(w),
            Err(e) => {
                logf!("service", "leak protection unavailable: {e}");
                None
            }
        };
        let m = Arc::new(Self {
            inner: Mutex::new(Inner {
                engine: PolicyEngine::new(&cfg).ok(),
                cfg,
                sessions: HashMap::new(),
                pending_forms: HashMap::new(),
                next_form: 1,
                dns_routes: DnsRouteTable::new(CacheLimits::default()),
                applied: Applied::default(),
            }),
            wfp,
            script,
        });
        m.cleanup_stale();
        m
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Undo leftovers of a previous run (crash or power loss).
    fn cleanup_stale(&self) {
        let n = nrpt::remove_all_ours();
        if n > 0 {
            logf!("service", "removed {n} stale NRPT rule(s)");
        }
        let old = store::load_applied();
        for r in &old.physical_routes {
            if let Ok(p) = r.prefix.parse::<IpNet>() {
                let _ = net::delete_route(r.if_luid, p, r.next_hop.parse().ok());
            }
        }
        if !old.physical_routes.is_empty() {
            logf!("service", "removed {} stale route(s) from a previous run", old.physical_routes.len());
        }
        store::save_applied(&Applied::default());
        let n = ovpn::cleanup_all_runs();
        if n > 0 {
            logf!("service", "removed {n} leftover OpenVPN run file(s)");
        }
        let ids: Vec<String> = self.lock().cfg.profiles.iter().map(|p| p.adapter_name()).collect();
        for name in ids {
            let n = net::remove_phantom_adapters(&name);
            if n > 0 {
                logf!("service", "removed {n} phantom adapter(s) named {name}");
            }
        }
    }

    // ------------------------------------------------------------ IPC ---

    pub fn handle(self: &Arc<Self>, req: Request) -> Response {
        match req {
            Request::Ping {} => Response::Pong { service_version: env!("CARGO_PKG_VERSION").into() },
            Request::GetStatus {} => self.status(),
            Request::ListProfiles {} => Response::Profiles { profiles: self.lock().cfg.profiles.clone() },
            Request::SaveProfile { profile } => self.save_profile(*profile),
            Request::DeleteProfile { profile_id } => {
                self.disconnect(&profile_id);
                let mut g = self.lock();
                if let Some(p) = g.cfg.profile(&profile_id).filter(|p| p.protocol.is_openvpn()) {
                    let (id, adapter) = (p.id.clone(), p.adapter_name());
                    ovpn::forget(&id);
                    std::thread::spawn(move || {
                        // After the tunnel has stopped.
                        std::thread::sleep(Duration::from_secs(10));
                        ovpn::remove_adapter(&adapter);
                    });
                }
                g.cfg.profiles.retain(|p| p.id != profile_id);
                let cfg = g.cfg.clone();
                g.engine = PolicyEngine::new(&cfg).ok();
                drop(g);
                match store::save_config(&cfg) {
                    Ok(()) => Response::Ok,
                    Err(e) => err(ErrorCode::Internal, format!("could not save: {e}")),
                }
            }
            Request::Connect { profile_id } => self.connect(&profile_id),
            Request::SubmitAuth { profile_id, form_id, fields } => self.submit_auth(&profile_id, form_id, fields),
            Request::CancelAuth { profile_id, form_id } => {
                let mut g = self.lock();
                if g.pending_forms.get(&profile_id) == Some(&form_id) {
                    g.pending_forms.remove(&profile_id);
                }
                let asked = g.sessions.get(&profile_id).is_some_and(|s| s.auth_prompt.as_ref().is_some_and(|p| p.form_id == form_id));
                drop(g);
                if asked {
                    // The user will not answer the server's question: stop.
                    logf!(&profile_id, "sign-in cancelled");
                    self.disconnect(&profile_id);
                }
                Response::Ok
            }
            Request::Disconnect { profile_id } => {
                self.disconnect(&profile_id);
                Response::Ok
            }
            Request::Reconnect { profile_id } => {
                let creds = {
                    let g = self.lock();
                    g.sessions.get(&profile_id).map(|s| (s.user.clone(), s.password.clone()))
                };
                self.disconnect(&profile_id);
                self.wait_stopped(&profile_id, Duration::from_secs(10));
                match creds {
                    Some((user, pw)) if pw.is_some() || !self.needs_password(&profile_id) => self.start(&profile_id, user, pw),
                    _ => self.connect(&profile_id),
                }
            }
            Request::DisconnectAll {} => {
                let ids: Vec<String> = self.lock().sessions.keys().cloned().collect();
                for id in ids {
                    self.disconnect(&id);
                }
                Response::Ok
            }
            Request::ConnectAll {} => err(ErrorCode::BadRequest, "connect profiles one by one, so each can ask for its sign-in"),
            Request::GetLogs { profile_id, max_lines } => {
                Response::Logs { lines: crate::log::tail(profile_id.as_deref(), max_lines as usize) }
            }
            Request::PreviewPolicy {} | Request::TestDestination { .. } | Request::GetRoutes {} | Request::ExportDiagnostics {} => {
                err(ErrorCode::BadRequest, "this operation is performed by the app, not the service")
            }
        }
    }

    fn save_profile(&self, mut p: Profile) -> Response {
        // The OpenVPN configuration holds the private key: it is kept in the
        // protected folder, not in service-config.json.
        if let Some(text) = p.openvpn_config.take() {
            if !p.protocol.is_openvpn() {
                return err(ErrorCode::BadRequest, "only OpenVPN profiles carry an OpenVPN configuration");
            }
            if let Err(e) = ovpn::store_config(&p.id, &text) {
                return err(ErrorCode::BadRequest, format!("OpenVPN configuration: {e}"));
            }
        }
        let mut g = self.lock();
        let mut cfg = g.cfg.clone();
        match cfg.profiles.iter_mut().find(|x| x.id == p.id) {
            Some(slot) => *slot = p,
            None => cfg.profiles.push(p),
        }
        let report = validate_config(&cfg);
        if let Some(e) = report.errors().next() {
            return err(ErrorCode::BadRequest, format!("{}: {}", e.field, e.message));
        }
        if let Err(e) = store::save_config(&cfg) {
            return err(ErrorCode::Internal, format!("could not save: {e}"));
        }
        g.engine = PolicyEngine::new(&cfg).ok();
        g.cfg = cfg;
        Response::Ok
    }

    fn needs_password(&self, id: &str) -> bool {
        self.lock().cfg.profile(id).is_some_and(|p| p.auth_method != AuthMethod::Certificate)
    }

    fn connect(self: &Arc<Self>, id: &str) -> Response {
        let mut g = self.lock();
        let Some(p) = g.cfg.profile(id).cloned() else { return err(ErrorCode::NotFound, "no such profile; save it first") };
        if !p.enabled {
            return err(ErrorCode::Conflict, "this profile is disabled");
        }
        if p.protocol.is_openvpn() && !ovpn::has_config(id) {
            return err(ErrorCode::NotFound, "this profile's OpenVPN configuration is missing; import the .ovpn file again");
        }
        if g.sessions.get(id).is_some_and(|s| s.want_up && s.state.state().is_active()) {
            return Response::Ok;
        }
        match p.auth_method {
            AuthMethod::PasswordOtp if p.protocol.is_openvpn() => {
                return err(ErrorCode::BadRequest, "one-time codes are not supported for OpenVPN profiles yet")
            }
            AuthMethod::ExternalBrowser => return err(ErrorCode::BadRequest, "browser (SAML) sign-in is not supported yet"),
            _ => {}
        }
        if p.auth_method == AuthMethod::Certificate {
            drop(g);
            return self.start(id, p.username.clone(), None);
        }
        let form_id = g.next_form;
        g.next_form += 1;
        g.pending_forms.insert(id.to_string(), form_id);
        let mut fields = Vec::new();
        if p.username.as_deref().unwrap_or("").is_empty() {
            fields.push(AuthPromptField { name: "username".into(), label: "Username".into(), secret: false, choices: vec![], optional: false, hint: None });
        }
        fields.push(AuthPromptField { name: "password".into(), label: "Password".into(), secret: true, choices: vec![], optional: false, hint: None });
        Response::AuthPrompt(AuthPrompt { profile_id: id.into(), form_id, banner: None, fields })
    }

    fn submit_auth(self: &Arc<Self>, id: &str, form_id: u64, fields: Vec<AuthField>) -> Response {
        if let Some(r) = self.answer_question(id, form_id, &fields) {
            return r;
        }
        let user = {
            let mut g = self.lock();
            if g.pending_forms.get(id) != Some(&form_id) {
                return err(ErrorCode::Conflict, "this sign-in form is no longer active; connect again");
            }
            g.pending_forms.remove(id);
            g.cfg.profile(id).and_then(|p| p.username.clone())
        };
        let mut user = user;
        let mut password = None;
        for f in fields {
            match f.name.as_str() {
                "username" => user = Some(f.value.expose().to_string()),
                "password" => password = Some(f.value),
                _ => return err(ErrorCode::BadRequest, format!("unexpected field {}", f.name)),
            }
        }
        let Some(pw) = password.filter(|p| !p.is_empty()) else { return err(ErrorCode::BadRequest, "a password is required") };
        if user.as_deref().unwrap_or("").is_empty() {
            return err(ErrorCode::BadRequest, "a username is required");
        }
        crate::log::register_secret(pw.expose());
        self.start(id, user, Some(pw))
    }

    /// Answer a question OpenConnect asked during the connection. None if
    /// `form_id` is not such a question (then it is the initial sign-in).
    fn answer_question(&self, id: &str, form_id: u64, fields: &[AuthField]) -> Option<Response> {
        let mut g = self.lock();
        let s = g.sessions.get_mut(id)?;
        if s.auth_prompt.as_ref().is_none_or(|p| p.form_id != form_id) {
            return None;
        }
        let Some(value) = fields.first().map(|f| f.value.clone()) else {
            return Some(err(ErrorCode::BadRequest, "no answer given"));
        };
        let Some(stdin) = s.stdin.as_mut() else {
            return Some(err(ErrorCode::Conflict, "this connection can no longer take an answer; connect again"));
        };
        if !value.is_empty() {
            crate::log::register_secret(value.expose());
        }
        let written = stdin.write_all(value.expose().as_bytes()).and_then(|_| stdin.write_all(b"\n")).and_then(|_| stdin.flush());
        s.auth_prompt = None;
        s.prompt_activity = Some(Instant::now());
        drop(g);
        Some(match written {
            Ok(()) => {
                logf!(id, "{}", if value.is_empty() { "answered the sign-in question (empty: push request)" } else { "answered the sign-in question" });
                Response::Ok
            }
            Err(e) => err(ErrorCode::Internal, format!("could not pass the answer to OpenConnect: {e}")),
        })
    }

    /// OpenConnect asked a sign-in question and waits for stdin.
    fn on_question(&self, id: &str, token: &str, text: &str) {
        let mut g = self.lock();
        let protocol = g.cfg.profile(id).map(|p| p.protocol).unwrap_or_default();
        if !g.sessions.get(id).is_some_and(|s| s.token == token && s.stdin.is_some()) {
            return;
        }
        let form_id = g.next_form;
        g.next_form += 1;
        let s = g.sessions.get_mut(id).expect("checked above");
        let field = challenge::field_for(text, protocol);
        let banner = (!s.prompt_message.is_empty()).then(|| s.prompt_message.join("\n"));
        s.prompt_message.clear();
        logf!(id, "the server asks for: {}", field.label);
        s.auth_prompt = Some(AuthPrompt { profile_id: id.into(), form_id, banner, fields: vec![field] });
        s.prompt_activity = Some(Instant::now());
    }

    // ------------------------------------------------------- lifecycle ---

    fn start(self: &Arc<Self>, id: &str, user: Option<String>, password: Option<Secret>) -> Response {
        // OpenVPN: the adapter persists between connections. Creating it (and
        // installing the driver the first time) takes a few seconds, so it
        // happens before taking the lock.
        let openvpn_adapter = self.lock().cfg.profile(id).filter(|p| p.protocol.is_openvpn()).map(|p| p.adapter_name());
        if let Some(name) = &openvpn_adapter {
            if self.lock().sessions.get(id).is_none_or(|s| s.pid.is_none()) {
                net::remove_phantom_adapters(name);
                match ovpn::ensure_adapter(name) {
                    Ok(Some(msg)) => logf!(id, "{msg}"),
                    Ok(None) => {}
                    Err(e) => {
                        logf!(id, "{e}");
                        return err(ErrorCode::Internal, e);
                    }
                }
            }
        }
        let mut g = self.lock();
        let Some(p) = g.cfg.profile(id).cloned() else { return err(ErrorCode::NotFound, "no such profile") };
        let full_conflict = p.routing_mode == RoutingMode::Full
            && g.sessions.iter().any(|(k, s)| k != id && s.want_up && g.cfg.profile(k).is_some_and(|x| x.routing_mode == RoutingMode::Full));
        if full_conflict {
            return err(ErrorCode::Conflict, "another full-tunnel VPN is active; only one profile may route all traffic");
        }
        if !p.protocol.is_openvpn() {
            let removed = net::remove_phantom_adapters(&p.adapter_name());
            if removed > 0 {
                logf!(id, "removed {removed} phantom adapter(s) left by an earlier run");
            }
            if net::adapter_present(&p.adapter_name()) && !g.sessions.get(id).is_some_and(|s| s.pid.is_some()) {
                return err(ErrorCode::Conflict, format!("an adapter named {} is already in use by another program", p.adapter_name()));
            }
        }
        let engine = p.protocol.engine_name();
        let token = random_token();
        let s = g.sessions.entry(id.to_string()).or_insert_with(Session::new);
        if s.pid.is_some() {
            return Response::Ok;
        }
        // A new connect starts at the main gateway; a retry or failover
        // uses the gateway on_exit picked.
        let failover = s.keep_gateway && s.state.state() == ConnectionState::Authenticating;
        if !s.keep_gateway || s.server_index >= p.gateways().count() {
            s.server_index = 0;
        }
        s.keep_gateway = false;
        let mut p = p;
        if s.server_index > 0 {
            p.server = p.backup_servers[s.server_index - 1].clone();
        }
        // "Password + one-time code": keep stdin open for later questions.
        let relay = !p.protocol.is_openvpn() && p.auth_method == AuthMethod::PasswordOtp;
        s.stdin = None;
        s.auth_prompt = None;
        s.prompt_message.clear();
        s.prompt_activity = None;
        if !failover && !matches!(s.state.state(), ConnectionState::Disconnected | ConnectionState::Failed | ConnectionState::Reconnecting) {
            s.set(ConnectionState::Disconnected);
        }
        s.token = token.clone();
        s.want_up = true;
        s.stopping = false;
        s.auth_failed = false;
        s.last_error = None;
        s.user = user.clone();
        s.password = password.clone();
        s.attempt += 1;
        s.set(ConnectionState::Authenticating);
        let child = if p.protocol.is_openvpn() {
            logf!(id, "connecting to {} with OpenVPN as {}", ovpn::describe_server(&p), user.as_deref().unwrap_or("(certificate)"));
            ovpn::spawn(&p, user.as_deref(), password.as_ref(), &token)
        } else {
            logf!(id, "connecting to {} as {}", session::server_url(&p), user.as_deref().unwrap_or("(certificate)"));
            session::spawn(&p, user.as_deref(), password.as_ref(), &token, &self.script, relay)
        };
        let mut child: Child = match child {
            Ok(c) => c,
            Err(e) => {
                let s = g.sessions.get_mut(id).unwrap();
                s.want_up = false;
                let _ = s.state.fail(e.to_string());
                s.last_error = Some(e.to_string());
                logf!(id, "could not start {engine}: {e}");
                if p.protocol.is_openvpn() {
                    ovpn::cleanup_run(id);
                }
                return err(ErrorCode::Internal, format!("could not start {engine}: {e}"));
            }
        };
        let pid = child.id();
        let s = g.sessions.get_mut(id).unwrap();
        s.pid = Some(pid);
        if relay {
            s.stdin = child.stdin.take();
        }
        drop(g);
        self.apply_block(id, None);

        for stream in [child.stdout.take().map(|s| Box::new(s) as Box<dyn std::io::Read + Send>), child.stderr.take().map(|s| Box::new(s) as Box<dyn std::io::Read + Send>)]
            .into_iter()
            .flatten()
        {
            let (me, id, token) = (self.clone(), id.to_string(), token.clone());
            std::thread::spawn(move || {
                challenge::pump(stream, |line| me.on_output(&id, &token, line), |question| me.on_question(&id, &token, question));
            });
        }
        let (me, idc, tok) = (self.clone(), id.to_string(), token.clone());
        std::thread::spawn(move || {
            let status = child.wait();
            me.on_exit(&idc, &tok, status.ok().and_then(|s| s.code()));
        });
        // Connection timeout.
        let timeout = p.connect_timeout_secs.clamp(5, 600) as u64;
        let (me, idc, tok) = (self.clone(), id.to_string(), token);
        std::thread::spawn(move || {
            let limit = Duration::from_secs(timeout + 5);
            // An open sign-in question waits up to 5 minutes for the user
            // (codes by email or SMS take a while); an answer restarts the
            // normal timeout.
            const QUESTION_WAIT: Duration = Duration::from_secs(300);
            let mut deadline = Instant::now() + limit;
            let pid = loop {
                std::thread::sleep(deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(200)));
                let mut g = me.lock();
                let Some(s) = g.sessions.get_mut(&idc).filter(|s| s.token == tok && s.pid.is_some() && s.state.state() != ConnectionState::Connected) else {
                    break None;
                };
                if let Some(t) = s.prompt_activity {
                    let until = t + if s.auth_prompt.is_some() { QUESTION_WAIT } else { limit };
                    if until > Instant::now() {
                        deadline = until;
                        continue;
                    }
                }
                s.last_error = Some(if s.auth_prompt.is_some() {
                    "the sign-in question was not answered in time".to_string()
                } else {
                    format!("no connection after {timeout} s")
                });
                break s.pid;
            };
            if let Some(pid) = pid {
                logf!(&idc, "timed out after {timeout} s; stopping {engine}");
                me.stop_process(&idc, pid);
            }
        });
        Response::Ok
    }

    fn on_output(self: &Arc<Self>, id: &str, token: &str, line: &str) {
        let t = line.trim();
        if t.is_empty() || t.starts_with("Microsoft (R) Windows Script Host") || t.starts_with("Copyright (C) Microsoft") {
            return;
        }
        logf!(id, "{line}");
        let mut g = self.lock();
        let pinned = g.cfg.profile(id).is_some_and(|p| p.server_cert_pin.as_deref().is_some_and(|x| !x.is_empty()));
        let openvpn = g.cfg.profile(id).is_some_and(|p| p.protocol.is_openvpn());
        let Some(s) = g.sessions.get_mut(id) else { return };
        if s.token != token {
            return;
        }
        if openvpn {
            if line.contains("Peer Connection Initiated") {
                if s.state.state() == ConnectionState::Authenticating {
                    s.set(ConnectionState::Connecting);
                }
            } else if let Some(reason) = ovpn::fatal_reason(line) {
                // OpenVPN would keep retrying; the same settings will fail again.
                s.auth_failed = true;
                s.last_error = Some(reason);
                let pid = s.pid;
                drop(g);
                if let Some(pid) = pid {
                    let (me, idc) = (self.clone(), id.to_string());
                    std::thread::spawn(move || me.stop_process(&idc, pid));
                }
            } else if let Some(reason) = ovpn::soft_reason(line) {
                if !s.auth_failed {
                    s.last_error = Some(reason);
                }
            }
            return;
        }
        if s.stdin.is_some() && s.state.state() == ConnectionState::Authenticating && challenge::is_form_message(line) {
            // Text for the next sign-in question, e.g. where the code was sent.
            s.prompt_message.push(t.to_string());
            if s.prompt_message.len() > 4 {
                s.prompt_message.remove(0);
            }
        }
        if line.contains("CSTP connected") || line.contains("Got CONNECT response") || line.contains("Connected as ") {
            if s.state.state() == ConnectionState::Authenticating {
                s.set(ConnectionState::Connecting);
            }
            s.auth_prompt = None;
        } else if is_auth_failure(line) {
            s.auth_failed = true;
            s.last_error = Some("sign-in failed: check the username and password".into());
        } else if is_cert_failure(line) {
            s.auth_failed = true;
            s.last_error = Some(if pinned {
                "the server certificate did not match the pinned certificate".into()
            } else {
                "the server's certificate is not trusted by Windows".into()
            });
        } else if let Some(pin) = offered_pin(line) {
            // OpenConnect names the certificate it saw; tell the user how to trust it.
            s.auth_failed = true;
            s.last_error = Some(format!(
                "the server's certificate is not trusted. If this is the right server, set the profile's certificate pin to {pin} (Certificates tab)"
            ));
        } else if (line.contains("Failed to connect") || line.contains("Failed to open HTTPS connection")) && !s.auth_failed {
            s.last_error = Some(line.trim().trim_start_matches(|c: char| c == '[' || c.is_ascii_digit() || c == ':' || c == ']' || c == ' ').to_string());
        }
    }

    fn on_exit(self: &Arc<Self>, id: &str, token: &str, code: Option<i32>) {
        let protocol = self.lock().cfg.profile(id).map(|p| p.protocol).unwrap_or_default();
        logf!(id, "{} exited (code {})", protocol.engine_name(), code.map(|c| c.to_string()).unwrap_or("?".into()));
        if protocol.is_openvpn() {
            ovpn::cleanup_run(id);
        }
        let (retry, reconnect, failover) = {
            let mut g = self.lock();
            let reconnect = g.cfg.profile(id).map(|p| p.reconnect.clone()).unwrap_or_default();
            let needs_pw = g.cfg.profile(id).map(|p| p.auth_method != AuthMethod::Certificate);
            let gateways: Vec<String> = g.cfg.profile(id).map(|p| p.gateways().map(String::from).collect()).unwrap_or_default();
            let Some(s) = g.sessions.get_mut(id) else { return };
            if s.token != token {
                return;
            }
            s.pid = None;
            s.stdin = None;
            s.auth_prompt = None;
            let user_stop = s.stopping || !s.want_up;
            let has_creds = s.password.is_some() || needs_pw == Some(false);
            // Never got a tunnel from this gateway: try the next one now.
            let failover = !user_stop
                && !s.auth_failed
                && has_creds
                && s.state.state() == ConnectionState::Authenticating
                && s.server_index + 1 < gateways.len();
            let failover = failover.then(|| {
                let from = gateways[s.server_index].clone();
                s.server_index += 1;
                s.keep_gateway = true;
                (from, gateways[s.server_index].clone(), s.user.clone(), s.password.clone())
            });
            let retry = !user_stop && !s.auth_failed && has_creds && reconnect.enabled;
            if retry {
                // Reconnect to the gateway that was working.
                s.keep_gateway = true;
            }
            (retry, reconnect, failover)
        };
        if let Some((from, to, user, pw)) = failover {
            logf!(id, "could not connect through {from}; trying the backup gateway {to}");
            if let Response::Error { message, .. } = self.start(id, user, pw) {
                logf!(id, "backup gateway failed: {message}");
                self.give_up(id, message);
            }
            return;
        }
        self.teardown(id, retry);
        let mut g = self.lock();
        let Some(s) = g.sessions.get_mut(id) else { return };
        if s.token != token {
            return;
        }
        if retry {
            let jitter = 0.5 + (now_unix() % 50) as f64 / 100.0;
            match s.state.begin_reconnect(&reconnect, jitter) {
                Ok(Some(delay)) => {
                    let attempt = s.state.attempts();
                    logf!(id, "reconnecting in {} s (attempt {attempt})", delay.as_secs());
                    let (user, pw) = (s.user.clone(), s.password.clone());
                    drop(g);
                    let (me, idc, tok) = (self.clone(), id.to_string(), token.to_string());
                    std::thread::spawn(move || {
                        std::thread::sleep(delay);
                        let still = me.lock().sessions.get(&idc).is_some_and(|s| s.token == tok && s.want_up && s.pid.is_none());
                        if still {
                            if let Response::Error { message, .. } = me.start(&idc, user, pw) {
                                logf!(&idc, "reconnect failed: {message}");
                                me.give_up(&idc, message);
                            }
                        }
                    });
                    return;
                }
                _ => {
                    s.last_error.get_or_insert_with(|| "gave up reconnecting".into());
                }
            }
        }
        let was_user_stop = s.stopping || !s.want_up;
        s.want_up = false;
        s.stopping = false;
        s.connected_since = None;
        s.password = None;
        if was_user_stop {
            s.set(ConnectionState::Disconnecting);
            s.set(ConnectionState::Disconnected);
            s.last_error = None;
        } else {
            let e = s.last_error.clone().unwrap_or_else(|| format!("{} stopped (exit code {})", protocol.engine_name(), code.unwrap_or(-1)));
            if s.state.state() != ConnectionState::Failed {
                let _ = s.state.fail(e.clone());
            }
            s.last_error = Some(e);
        }
        drop(g);
        self.clear_block(id);
    }

    /// End a wanted session that cannot be restarted.
    fn give_up(&self, id: &str, reason: String) {
        {
            let mut g = self.lock();
            let Some(s) = g.sessions.get_mut(id) else { return };
            s.want_up = false;
            s.password = None;
            s.connected_since = None;
            if s.state.state() != ConnectionState::Failed {
                let _ = s.state.fail(reason.clone());
            }
            s.last_error = Some(reason);
        }
        self.clear_block(id);
    }

    fn stop_process(&self, id: &str, pid: u32) {
        let engine = self.lock().cfg.profile(id).map(|p| p.protocol.engine_name()).unwrap_or("the VPN engine");
        if !session::request_stop(pid) {
            logf!(id, "Ctrl+C could not be delivered; ending {engine}");
        }
        // Give the engine time to log out and remove its adapter.
        for _ in 0..80 {
            std::thread::sleep(Duration::from_millis(100));
            if self.lock().sessions.get(id).is_none_or(|s| s.pid != Some(pid)) {
                return;
            }
        }
        logf!(id, "{engine} did not exit in 8 s; terminating it");
        kill_pid(pid);
    }

    pub fn disconnect(self: &Arc<Self>, id: &str) {
        let pid = {
            let mut g = self.lock();
            g.pending_forms.remove(id);
            let Some(s) = g.sessions.get_mut(id) else { return };
            s.want_up = false;
            s.stopping = true;
            s.keep_gateway = false;
            if s.pid.is_some() {
                s.set(ConnectionState::Disconnecting);
            }
            s.pid
        };
        match pid {
            Some(pid) => {
                let me = self.clone();
                let idc = id.to_string();
                std::thread::spawn(move || me.stop_process(&idc, pid));
            }
            None => {
                self.teardown(id, false);
                self.clear_block(id);
                let mut g = self.lock();
                if let Some(s) = g.sessions.get_mut(id) {
                    if s.state.state().is_active() {
                        // Waiting for a reconnect: end it cleanly.
                        s.set(ConnectionState::Disconnecting);
                    }
                    s.set(ConnectionState::Disconnected);
                    s.password = None;
                    s.stopping = false;
                }
            }
        }
    }

    pub fn wait_stopped(&self, id: &str, max: Duration) {
        let start = std::time::Instant::now();
        while start.elapsed() < max {
            if self.lock().sessions.get(id).is_none_or(|s| s.pid.is_none()) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Stop everything and undo all changes (service stop).
    pub fn shutdown(self: &Arc<Self>) {
        let ids: Vec<String> = self.lock().sessions.keys().cloned().collect();
        for id in &ids {
            self.disconnect(id);
        }
        for id in &ids {
            self.wait_stopped(id, Duration::from_secs(10));
        }
        for id in &ids {
            self.teardown(id, false);
            self.clear_block(id);
        }
        nrpt::remove_all_ours();
        logf!("service", "stopped; all MultiVPN routes, DNS rules and filters removed");
    }

    // ------------------------------------------------------------ hook ---

    pub fn on_hook(self: &Arc<Self>, client_pid: u32, env: BTreeMap<String, String>) -> HookReply {
        let reason = env.get("reason").cloned().unwrap_or_default();
        let id = env.get("MULTIVPN_PROFILE").cloned().unwrap_or_default();
        let token = env.get("MULTIVPN_TOKEN").cloned().unwrap_or_default();
        let known = {
            let g = self.lock();
            g.sessions.get(&id).is_some_and(|s| !token.is_empty() && s.token == token && s.pid.is_some())
        };
        if !known {
            logf!("service", "rejected hook call from pid {client_pid}: unknown session");
            return HookReply { ok: false, message: "unknown session".into() };
        }
        match reason.as_str() {
            "pre-init" => HookReply { ok: true, message: String::new() },
            "connect" | "reconnect" => match hook::parse_config(&env) {
                Ok(cfg) => match self.configure(&id, cfg) {
                    Ok(()) => HookReply { ok: true, message: String::new() },
                    Err(e) => {
                        logf!(&id, "network configuration failed: {e}");
                        let mut g = self.lock();
                        if let Some(s) = g.sessions.get_mut(&id) {
                            s.last_error = Some(format!("network configuration failed: {e}"));
                        }
                        HookReply { ok: false, message: e }
                    }
                },
                Err(e) => HookReply { ok: false, message: e },
            },
            "attempt-reconnect" => {
                let mut g = self.lock();
                if let Some(s) = g.sessions.get_mut(&id) {
                    if s.state.state() == ConnectionState::Connected {
                        s.set(ConnectionState::Reconnecting);
                        logf!(&id, "tunnel dropped; OpenConnect is reconnecting");
                    }
                }
                HookReply { ok: true, message: String::new() }
            }
            "disconnect" => {
                self.teardown(&id, true);
                HookReply { ok: true, message: String::new() }
            }
            other => HookReply { ok: true, message: format!("ignored reason {other}") },
        }
    }

    /// Apply the tunnel configuration. Runs while OpenConnect waits.
    fn configure(self: &Arc<Self>, id: &str, cfg: TunnelConfig) -> Result<(), String> {
        let (profile, others, local) = {
            let mut g = self.lock();
            let p = g.cfg.profile(id).cloned().ok_or("profile vanished")?;
            let s = g.sessions.get_mut(id).ok_or("no session")?;
            if s.state.state() != ConnectionState::Reconnecting {
                s.set(ConnectionState::Connecting);
            }
            s.set(ConnectionState::ConfiguringNetwork);
            let others: Vec<Profile> = g.cfg.profiles.iter().filter(|x| x.id != id && x.enabled).cloned().collect();
            (p, others, local_networks())
        };
        // Physical path, captured before any tunnel route exists.
        let physical = net::best_route(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))).ok();

        let luid = match cfg.tun_index.map(net::luid_from_index) {
            Some(Ok(l)) => l,
            _ => net::luid_from_alias(&profile.adapter_name())?,
        };
        net::add_address(luid, cfg.address, cfg.prefix_len)?;
        net::configure_interface(luid, cfg.mtu)?;

        // ---- which networks go through this tunnel
        let (plan_routes, plan_excl) = {
            let g = self.lock();
            let conflicts = detect_static(&g.cfg.profiles, &local);
            let plan = build_plan(&g.cfg, &conflicts);
            let mine: Vec<_> = plan.into_iter().filter(|r| r.profile == id && r.status != PlanStatus::Blocked).collect();
            (
                mine.iter().filter(|r| r.source == RouteSource::UserRule).map(|r| r.prefix).filter(IpNet::is_ipv4).collect::<Vec<_>>(),
                mine.iter().filter(|r| r.source == RouteSource::Exclusion).map(|r| r.prefix).filter(IpNet::is_ipv4).collect::<Vec<_>>(),
            )
        };
        let mut routes: Vec<IpNet> = plan_routes;
        let other_prefixes: Vec<IpNet> = others
            .iter()
            .flat_map(|o| o.rules.iter().filter_map(|r| match r.parse() {
                Ok(multivpn_core::model::Matcher::Prefix(n)) => Some(n),
                _ => None,
            }))
            .collect();
        if profile.server_routes == ServerRoutePolicy::Accept {
            for n in &cfg.split_include {
                if let Some(l) = local.iter().find(|l| l.prefix.overlaps(n)) {
                    logf!(id, "not installing server route {n}: it overlaps your local network {} ({})", l.prefix, l.interface_alias);
                    continue;
                }
                if let Some(o) = other_prefixes.iter().find(|o| o.overlaps(n)) {
                    logf!(id, "not installing server route {n}: it overlaps another profile's rule {o}");
                    continue;
                }
                if !routes.contains(n) {
                    routes.push(*n);
                }
            }
        }
        if profile.routing_mode == RoutingMode::Full && cfg.split_include.is_empty() {
            routes.push("0.0.0.0/1".parse().unwrap());
            routes.push("128.0.0.0/1".parse().unwrap());
        }
        let dns_servers: Vec<IpAddr> = if profile.dns_servers.is_empty() { cfg.dns.clone() } else { profile.dns_servers.clone() };
        for d in dns_servers.iter().filter(|d| d.is_ipv4()) {
            if !routes.iter().any(|r| r.contains(*d)) {
                routes.push(IpNet::host(*d));
            }
        }

        // ---- routes pinned to the physical network
        let mut physical_routes = Vec::new();
        if let Some(ph) = physical.filter(|p| p.luid != luid) {
            let mut pin: Vec<IpNet> = plan_excl.into_iter().chain(cfg.split_exclude.iter().copied()).collect();
            if let Some(gw) = cfg.gateway.filter(|g| g.is_ipv4() && !g.is_loopback()) {
                if routes.iter().any(|r| r.contains(gw)) {
                    pin.push(IpNet::host(gw));
                }
            }
            for n in pin {
                if !routes.iter().any(|r| r.overlaps(&n)) {
                    continue; // nothing to override
                }
                net::add_route(ph.luid, n, ph.next_hop)?;
                physical_routes.push(PhysicalRoute {
                    prefix: n.to_string(),
                    next_hop: ph.next_hop.map(|h| h.to_string()).unwrap_or_default(),
                    if_luid: ph.luid,
                });
            }
        }

        let mut installed = Vec::new();
        for r in &routes {
            net::add_route(luid, *r, None)?;
            installed.push(*r);
        }
        // DNS-derived host routes kept across a reconnect.
        let kept: Vec<IpAddr> = {
            let g = self.lock();
            g.dns_routes.iter().filter(|(ip, e)| e.profile == id && ip.is_ipv4() && !routes.iter().any(|r| r.contains(**ip))).map(|(ip, _)| *ip).collect()
        };
        for ip in &kept {
            if let Err(e) = net::add_route(luid, IpNet::host(*ip), None) {
                logf!(id, "could not restore DNS route {ip}: {e}");
            }
        }
        if !kept.is_empty() {
            logf!(id, "restored {} DNS-derived route(s)", kept.len());
        }
        let routes_verified = installed.iter().all(|r| net::route_exists(luid, *r, None))
            && physical_routes.iter().all(|p| net::route_exists(p.if_luid, p.prefix.parse().unwrap(), p.next_hop.parse().ok()));
        let address_assigned = net::has_address(luid, cfg.address);

        // ---- DNS policy
        let namespaces = {
            let g = self.lock();
            g.engine.as_ref().map(|e| e.namespaces_of(id)).unwrap_or_default()
        };
        let dns_applied = if namespaces.is_empty() {
            true
        } else {
            nrpt::set(id, &namespaces, &dns::LISTEN.to_string()).map_err(|e| format!("NRPT: {e}"))?;
            nrpt::exists(id)
        };

        // ---- record and report
        let gateway_allow: Vec<IpNet> = cfg.gateway.filter(IpAddr::is_ipv4).map(IpNet::host).into_iter().collect();
        {
            let mut g = self.lock();
            for p in &physical_routes {
                if !g.applied.physical_routes.contains(p) {
                    g.applied.physical_routes.push(p.clone());
                }
            }
            let key = nrpt::key_for(id);
            if !namespaces.is_empty() && !g.applied.nrpt_keys.contains(&key) {
                g.applied.nrpt_keys.push(key);
            }
            store::save_applied(&g.applied);
            let s = g.sessions.get_mut(id).ok_or("no session")?;
            if let Some(b) = &cfg.banner {
                logf!(id, "server banner: {b}");
            }
            s.tunnel = Some(Tunnel { luid, cfg: cfg.clone(), routes: installed.clone(), physical: physical_routes, dns_servers });
            let ev = ConnectedEvidence { tunnel_established: true, address_assigned, routes_verified, dns_applied };
            if let Err(e) = s.state.mark_connected(ev) {
                return Err(e.to_string());
            }
            s.connected_since.get_or_insert(now_unix());
            s.last_error = None;
        }
        self.apply_block(id, Some((luid, gateway_allow)));
        logf!(
            id,
            "connected: {} /{} on {} ({} route(s): {}; DNS {} for {})",
            cfg.address,
            cfg.prefix_len,
            profile.adapter_name(),
            installed.len(),
            installed.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "),
            dns::LISTEN,
            if namespaces.is_empty() { "no names".to_string() } else { namespaces.join(" ") }
        );
        Ok(())
    }

    /// Remove what `configure` installed. `keep_block`: the session is still
    /// wanted (reconnecting), so keep NRPT (the resolver refuses) and WFP.
    fn teardown(&self, id: &str, keep_block: bool) {
        let (tunnel, dns_changes) = {
            let mut g = self.lock();
            let t = g.sessions.get_mut(id).and_then(|s| s.tunnel.take());
            // While reconnecting, keep the DNS-derived entries: Windows may
            // still answer those names from its own cache, so the addresses
            // must stay blocked now and be routed again after reconnecting.
            let ch = if keep_block {
                let mut c = multivpn_core::dns_cache::Changes::default();
                c.removed = g.dns_routes.iter().filter(|(_, e)| e.profile == id).map(|(ip, e)| (e.profile.clone(), *ip)).collect();
                c
            } else {
                g.dns_routes.remove_profile(id)
            };
            if let Some(t) = &t {
                g.applied.physical_routes.retain(|p| !t.physical.contains(p));
                store::save_applied(&g.applied);
            }
            (t, ch)
        };
        if let Some(t) = &tunnel {
            for r in &t.routes {
                let _ = net::delete_route(t.luid, *r, None);
            }
            for (_, ip) in &dns_changes.removed {
                let _ = net::delete_route(t.luid, IpNet::host(*ip), None);
            }
            for p in &t.physical {
                if let Ok(n) = p.prefix.parse() {
                    let _ = net::delete_route(p.if_luid, n, p.next_hop.parse().ok());
                }
            }
            logf!(id, "removed {} route(s)", t.routes.len() + t.physical.len() + dns_changes.removed.len());
        }
        let block = keep_block && self.lock().cfg.profile(id).is_some_and(|p| p.fallback == FallbackPolicy::Block);
        if !keep_block {
            // Cached answers for this profile's names must not outlive its routes.
            nrpt::flush_cache();
        }
        if !block {
            nrpt::remove(id);
            let mut g = self.lock();
            let key = nrpt::key_for(id);
            g.applied.nrpt_keys.retain(|k| *k != key);
            store::save_applied(&g.applied);
        } else {
            self.apply_block(id, None);
        }
    }

    /// Install WFP filters for a "block" profile. `tunnel` = (luid, always-allowed).
    fn apply_block(&self, id: &str, tunnel: Option<(Luid, Vec<IpNet>)>) {
        let Some(w) = &self.wfp else { return };
        let (policy, prefixes) = {
            let g = self.lock();
            let Some(p) = g.cfg.profile(id) else { return };
            let mut v: Vec<IpNet> = g.engine.as_ref().map(|e| e.prefixes_of(id)).unwrap_or_default();
            v.extend(g.dns_routes.iter().filter(|(_, e)| e.profile == id).map(|(ip, _)| IpNet::host(*ip)));
            (p.fallback, v)
        };
        if policy != FallbackPolicy::Block || prefixes.is_empty() {
            w.clear(id);
            return;
        }
        let (luid, allow) = match tunnel {
            Some((l, a)) => (Some(l), a),
            None => (None, vec![]),
        };
        match w.protect(id, &prefixes, luid, &allow) {
            Ok(n) => logf!(id, "leak protection: {n} filter(s), {}", if luid.is_some() { "tunnel allowed" } else { "blocking until the tunnel is up" }),
            Err(e) => logf!(id, "leak protection failed: {e}"),
        }
    }

    fn clear_block(&self, id: &str) {
        if let Some(w) = &self.wfp {
            w.clear(id);
        }
        nrpt::remove(id);
    }

    // ------------------------------------------------------------ DNS ---

    /// Expire DNS-derived routes (called periodically).
    pub fn tick(&self) {
        let mut g = self.lock();
        let ch = g.dns_routes.expire(now_unix());
        for (prof, ip) in &ch.removed {
            if let Some(t) = g.sessions.get(prof).and_then(|s| s.tunnel.as_ref()) {
                if !t.routes.iter().any(|r| r.contains(*ip)) {
                    let _ = net::delete_route(t.luid, IpNet::host(*ip), None);
                }
            }
        }
        if !ch.removed.is_empty() {
            drop(g);
            logf!("service", "expired {} DNS route(s)", ch.removed.len());
        }
    }

    // ---------------------------------------------------------- status ---

    fn status(&self) -> Response {
        let g = self.lock();
        let mut sessions: Vec<SessionStatus> = g
            .sessions
            .iter()
            .map(|(id, s)| {
                let t = s.tunnel.as_ref();
                let stats = t.and_then(|t| net::if_stats(t.luid));
                let dns_routes = g.dns_routes.iter().filter(|(_, e)| &e.profile == id).count();
                SessionStatus {
                    profile_id: id.clone(),
                    state: s.state.state(),
                    adapter_name: t.map(|_| g.cfg.profile(id).map(|p| p.adapter_name()).unwrap_or_default()),
                    adapter_guid: None,
                    tunnel_ipv4: t.map(|t| format!("{}/{}", t.cfg.address, t.cfg.prefix_len)),
                    tunnel_ipv6: None,
                    connected_since_unix: s.connected_since,
                    bytes_in: stats.map(|x| x.0),
                    bytes_out: stats.map(|x| x.1),
                    route_count: t.map(|t| t.routes.len() + t.physical.len()).unwrap_or(0) as u32 + dns_routes as u32,
                    leak_protection_active: self.wfp.as_ref().is_some_and(|w| w.verify(id)),
                    last_error: s.last_error.clone().or_else(|| s.state.last_error().map(String::from)),
                    attempt: s.attempt,
                    auth_prompt: s.auth_prompt.clone(),
                }
            })
            .collect();
        sessions.sort_by(|a, b| a.profile_id.cmp(&b.profile_id));
        let def = net::best_route(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))).ok();
        let conflicts = detect_static(&g.cfg.profiles, &[])
            .into_iter()
            .filter(|c| c.severity == Severity::Error)
            .map(|c| c.message)
            .collect();
        Response::Status {
            sessions,
            routing_engine: EngineStatus {
                default_route_interface: def.and_then(|d| net::index_from_luid(d.luid)).map(|i| format!("ifIndex {i}")),
                default_route_ok: def.is_some_and(|d| d.prefix_len == 0),
                conflicts,
            },
        }
    }
}

impl dns::Handler for Manager {
    fn decide(&self, q: &Question) -> Verdict {
        let system = || Verdict::Forward { profile: None, servers: net::default_dns_servers() };
        let Ok(host) = HostName::parse(&q.name) else { return system() };
        let g = self.lock();
        let Some(engine) = &g.engine else { return system() };
        match engine.decide_host(&host).target {
            Target::Profile(p) => {
                let s = g.sessions.get(&p);
                let fallback = g.cfg.profile(&p).map(|x| x.fallback).unwrap_or_default();
                match s.and_then(|s| s.tunnel.as_ref().filter(|_| s.state.state() == ConnectionState::Connected)) {
                    Some(t) => {
                        if matches!(q.qtype, dns::TYPE_AAAA | dns::TYPE_HTTPS | dns::TYPE_SVCB) {
                            Verdict::Empty
                        } else {
                            Verdict::Forward { profile: Some(p), servers: t.dns_servers.clone() }
                        }
                    }
                    None if s.is_some_and(|s| s.want_up) && fallback == FallbackPolicy::Block => Verdict::Fail(dns::RCODE_SERVFAIL),
                    None => system(),
                }
            }
            Target::Ambiguous(_) => Verdict::Fail(dns::RCODE_REFUSED),
            Target::Direct => system(),
        }
    }

    fn on_answer(&self, profile: &str, q: &Question, a: &AnswerInfo) {
        if a.rcode != 0 || a.records.is_empty() {
            return;
        }
        let mut g = self.lock();
        let ch = g.dns_routes.record(Answer { profile, queried: &q.name, cname_chain: &a.cname_chain, records: &a.records }, now_unix());
        let Some(t) = g.sessions.get(profile).and_then(|s| s.tunnel.as_ref()) else { return };
        let luid = t.luid;
        let mut added = Vec::new();
        for (p, ip) in &ch.added {
            if p == profile && ip.is_ipv4() && !t.routes.iter().any(|r| r.contains(*ip)) {
                match net::add_route(luid, IpNet::host(*ip), None) {
                    Ok(()) => added.push(*ip),
                    Err(e) => logf!(profile, "DNS route for {ip} failed: {e}"),
                }
            }
        }
        for (p, ip) in &ch.removed {
            if let Some(t) = g.sessions.get(p).and_then(|s| s.tunnel.as_ref()) {
                let _ = net::delete_route(t.luid, IpNet::host(*ip), None);
            }
        }
        for c in &ch.conflicts {
            logf!(profile, "DNS conflict: {}", c.message);
        }
        let gw: Vec<IpNet> = t.cfg.gateway.filter(IpAddr::is_ipv4).map(IpNet::host).into_iter().collect();
        drop(g);
        if !added.is_empty() {
            logf!(profile, "{} -> {} (routed through the tunnel)", q.name, added.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "));
            self.apply_block(profile, Some((luid, gw)));
        }
    }
}

fn local_networks() -> Vec<multivpn_core::conflict::LocalNetwork> {
    // The physical LAN: the on-link prefix of the default-route interface.
    let Ok(def) = net::best_route(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))) else { return vec![] };
    let Some(gw) = def.next_hop else { return vec![] };
    let Ok(on_link) = net::best_route(gw) else { return vec![] };
    if on_link.prefix_len == 0 || on_link.prefix_len == 32 {
        return vec![];
    }
    let IpAddr::V4(g4) = gw else { return vec![] };
    let mask = u32::MAX << (32 - u32::from(on_link.prefix_len));
    let net4 = Ipv4Addr::from(u32::from(g4) & mask);
    IpNet::new(IpAddr::V4(net4), on_link.prefix_len)
        .map(|prefix| vec![multivpn_core::conflict::LocalNetwork { prefix, interface_alias: format!("ifIndex {}", net::index_from_luid(def.luid).unwrap_or(0)) }])
        .unwrap_or_default()
}

fn kill_pid(pid: u32) {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
    unsafe {
        if let Ok(h) = OpenProcess(PROCESS_TERMINATE, false, pid) {
            let _ = TerminateProcess(h, 1);
            let _ = CloseHandle(h);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_pin_openconnect_offers() {
        let l = "[2026-12-03 19:20:49]     --servercert pin-sha256:lLEYoz+jRUf4zUSUo5dYbHVwLLQ7zw5lvgHLdPHssj8=";
        assert_eq!(offered_pin(l).as_deref(), Some("pin-sha256:lLEYoz+jRUf4zUSUo5dYbHVwLLQ7zw5lvgHLdPHssj8="));
        assert_eq!(offered_pin("Server certificate verify failed: signer not found"), None);
    }

    #[test]
    fn classifies_failures() {
        assert!(is_cert_failure("Certificate from VPN server \"x\" failed verification."));
        assert!(!is_cert_failure("Server certificate verify failed: signer not found"));
    }
}
