//! Client side of the service pipe.
//!
//! The GUI never performs privileged work itself. If the service is not
//! installed or not running, every connection action is disabled and the UI
//! says why, instead of pretending.

use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use multivpn_contracts::{encode_frame, frame_len, Envelope, Request, Response, SessionStatus, PIPE_NAME, PROTOCOL_VERSION};

#[derive(Debug, Clone, PartialEq)]
pub enum ServiceState {
    Unknown,
    /// The pipe does not exist: service not installed or stopped.
    NotRunning,
    /// Pipe exists but the request failed.
    Error(String),
    Running { version: String, sessions: Vec<SessionView> },
}

/// A cut-down `SessionStatus` that is `PartialEq` for change detection.
#[derive(Debug, Clone, PartialEq)]
pub struct SessionView {
    pub profile_id: String,
    pub state: String,
    pub connected: bool,
    pub tunnel_ipv4: Option<String>,
    pub connected_since_unix: Option<u64>,
    pub bytes_in: Option<u64>,
    pub bytes_out: Option<u64>,
    pub route_count: u32,
    pub leak_protection_active: bool,
    pub last_error: Option<String>,
    /// Connection attempt counter from the service (0 = older service).
    pub attempt: u64,
    /// A sign-in question the server asked during the connection.
    pub auth_prompt: Option<multivpn_contracts::AuthPrompt>,
}

impl SessionView {
    /// Between pressing Connect and the result: signing in, connecting,
    /// applying routes, or waiting to reconnect.
    pub fn in_progress(&self) -> bool {
        matches!(self.state.as_str(), "Authenticating" | "Connecting" | "ConfiguringNetwork" | "Reconnecting" | "Disconnecting")
    }

    pub fn failed(&self) -> bool {
        self.state == "Failed"
    }
}

impl From<&SessionStatus> for SessionView {
    fn from(s: &SessionStatus) -> Self {
        Self {
            profile_id: s.profile_id.clone(),
            state: format!("{:?}", s.state),
            connected: s.state == multivpn_core::state::ConnectionState::Connected,
            tunnel_ipv4: s.tunnel_ipv4.clone(),
            connected_since_unix: s.connected_since_unix,
            bytes_in: s.bytes_in,
            bytes_out: s.bytes_out,
            route_count: s.route_count,
            leak_protection_active: s.leak_protection_active,
            last_error: s.last_error.clone(),
            attempt: s.attempt,
            auth_prompt: s.auth_prompt.clone(),
        }
    }
}

impl ServiceState {
    pub fn is_running(&self) -> bool {
        matches!(self, ServiceState::Running { .. })
    }

    pub fn session(&self, id: &str) -> Option<&SessionView> {
        match self {
            ServiceState::Running { sessions, .. } => sessions.iter().find(|s| s.profile_id == id),
            _ => None,
        }
    }

    pub fn active_count(&self) -> usize {
        match self {
            ServiceState::Running { sessions, .. } => sessions.iter().filter(|s| s.connected).count(),
            _ => 0,
        }
    }

    /// Why connection controls are disabled, if they are.
    pub fn unavailable_reason(&self) -> Option<&'static str> {
        match self {
            ServiceState::Running { .. } => None,
            ServiceState::Unknown => Some("Checking the TunSplit service…"),
            ServiceState::NotRunning => Some(
                "The TunSplit background service is not running, so VPNs cannot be connected. \
                 ",
            ),
            ServiceState::Error(_) => Some("The TunSplit service did not answer correctly. See Diagnostics."),
        }
    }
}

static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// One request/response over the pipe.
pub fn call(body: Request) -> Result<Response, CallError> {
    let mut pipe = std::fs::OpenOptions::new().read(true).write(true).open(PIPE_NAME).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound { CallError::NotRunning } else { CallError::Io(e.to_string()) }
    })?;
    let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let frame = encode_frame(&Envelope { version: PROTOCOL_VERSION, id, body }).map_err(|e| CallError::Io(e.to_string()))?;
    pipe.write_all(&frame).map_err(|e| CallError::Io(e.to_string()))?;
    let mut hdr = [0u8; 4];
    pipe.read_exact(&mut hdr).map_err(|e| CallError::Io(e.to_string()))?;
    let n = frame_len(hdr).map_err(|e| CallError::Io(e.to_string()))?;
    let mut buf = vec![0u8; n];
    pipe.read_exact(&mut buf).map_err(|e| CallError::Io(e.to_string()))?;
    let env: Envelope<Response> = serde_json::from_slice(&buf).map_err(|e| CallError::Io(format!("bad response: {e}")))?;
    if env.id != id {
        return Err(CallError::Io("response id mismatch".into()));
    }
    Ok(env.body)
}

#[derive(Debug, Clone, PartialEq)]
pub enum CallError {
    NotRunning,
    Io(String),
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CallError::NotRunning => f.write_str("the TunSplit service is not running"),
            CallError::Io(e) => f.write_str(e),
        }
    }
}

pub fn poll_once() -> ServiceState {
    match call(Request::Ping {}) {
        Err(CallError::NotRunning) => ServiceState::NotRunning,
        Err(CallError::Io(e)) => ServiceState::Error(e),
        Ok(Response::Pong { service_version }) => match call(Request::GetStatus {}) {
            Ok(Response::Status { sessions, .. }) => ServiceState::Running {
                version: service_version,
                sessions: sessions.iter().map(SessionView::from).collect(),
            },
            Ok(other) => ServiceState::Error(format!("unexpected reply {other:?}")),
            Err(e) => ServiceState::Error(e.to_string()),
        },
        Ok(other) => ServiceState::Error(format!("unexpected reply {other:?}")),
    }
}

/// While true the poller checks twice a second (a connection is starting).
static FAST: AtomicBool = AtomicBool::new(false);
/// Set to make the poller check now, e.g. right after pressing Connect.
static POKE: AtomicBool = AtomicBool::new(false);

/// Poll quickly while something is in progress, slowly otherwise.
pub fn set_fast_polling(on: bool) {
    FAST.store(on, Ordering::Relaxed);
}

/// Refresh the service state as soon as possible.
pub fn poke() {
    POKE.store(true, Ordering::Relaxed);
}

/// Background poller: checks every few seconds (cheap: one pipe open), twice
/// a second while a connection is in progress, and wakes the UI only when
/// something changed.
pub fn spawn_poller(shared: Arc<Mutex<ServiceState>>, ctx: eframe::egui::Context) {
    std::thread::Builder::new()
        .name("service-poller".into())
        .spawn(move || loop {
            let next = poll_once();
            let changed = {
                let mut cur = shared.lock().unwrap();
                let changed = *cur != next;
                *cur = next;
                changed
            };
            if changed {
                ctx.request_repaint();
            }
            let started = std::time::Instant::now();
            loop {
                std::thread::sleep(Duration::from_millis(100));
                let wait = if FAST.load(Ordering::Relaxed) { Duration::from_millis(500) } else { Duration::from_secs(5) };
                if POKE.swap(false, Ordering::Relaxed) || started.elapsed() >= wait {
                    break;
                }
            }
        })
        .expect("spawn poller");
}
