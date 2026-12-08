//! Pipe endpoints: the app pipe (contracts protocol) and the hook pipe.

use std::sync::Arc;

use multivpn_contracts::{encode_frame, parse_request, Envelope, ErrorCode, Response, PIPE_NAME, PROTOCOL_VERSION};

use crate::hook::{HookReply, HookRequest, HOOK_PIPE};
use crate::manager::Manager;
use crate::pipe::{self, Conn};

fn reply(conn: &mut Conn, id: u64, body: Response) {
    if let Ok(frame) = encode_frame(&Envelope { version: PROTOCOL_VERSION, id, body }) {
        let _ = std::io::Write::write_all(&mut conn.file, &frame);
    }
}

fn app_client(m: Arc<Manager>, mut conn: Conn) {
    // One request per connection (the app opens the pipe per call).
    let Ok(frame) = pipe::read_frame(&mut conn.file) else { return };
    match parse_request(&frame) {
        Ok(env) => {
            let resp = m.handle(env.body);
            reply(&mut conn, env.id, resp);
        }
        Err(e) => {
            crate::logf!("service", "rejected request from pid {}: {e}", conn.client_pid);
            reply(&mut conn, 0, Response::Error { code: e.code(), message: e.to_string() });
        }
    }
}

fn hook_client(m: Arc<Manager>, mut conn: Conn) {
    let Ok(frame) = pipe::read_frame(&mut conn.file) else { return };
    let r = match serde_json::from_slice::<HookRequest>(&frame) {
        Ok(req) => m.on_hook(conn.client_pid, req.env),
        Err(_) => HookReply { ok: false, message: "malformed hook request".into() },
    };
    if let Ok(body) = serde_json::to_vec(&r) {
        let _ = pipe::write_frame(&mut conn.file, &body);
    }
}

pub fn start(m: Arc<Manager>) -> std::io::Result<()> {
    let (tx, rx) = std::sync::mpsc::channel::<std::io::Error>();
    for (name, sddl, is_hook) in [(PIPE_NAME, pipe::APP_SDDL, false), (HOOK_PIPE, pipe::HOOK_SDDL, true)] {
        let m = m.clone();
        let tx = tx.clone();
        std::thread::Builder::new().name(format!("pipe-{}", if is_hook { "hook" } else { "app" })).spawn(move || {
            let r = pipe::serve(name, sddl, move |c| {
                if is_hook { hook_client(m.clone(), c) } else { app_client(m.clone(), c) }
            });
            if let Err(e) = r {
                let _ = tx.send(e);
            }
        })?;
    }
    // Creating the first instance fails fast if the name is taken.
    match rx.recv_timeout(std::time::Duration::from_millis(500)) {
        Ok(e) => Err(e),
        Err(_) => Ok(()),
    }
}

#[allow(dead_code)]
fn _unused(_: ErrorCode) {}
