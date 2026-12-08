//! Service log: one redacted, size-rotated file plus an in-memory ring for
//! the app's log view. Every line passes through the Redactor first.

use std::collections::VecDeque;
use std::io::Write;
use std::sync::{Mutex, OnceLock};

use multivpn_security::Redactor;

const RING: usize = 4000;
const MAX_FILE: u64 = 4 * 1024 * 1024;

struct Logger {
    redactor: Redactor,
    ring: VecDeque<String>,
    path: Option<std::path::PathBuf>,
    echo: bool,
}

static LOGGER: OnceLock<Mutex<Logger>> = OnceLock::new();

fn logger() -> &'static Mutex<Logger> {
    LOGGER.get_or_init(|| Mutex::new(Logger { redactor: Redactor::default(), ring: VecDeque::new(), path: None, echo: false }))
}

pub fn init(path: Option<std::path::PathBuf>, echo: bool) {
    let mut l = logger().lock().unwrap();
    l.path = path;
    l.echo = echo;
}

/// Values that must never appear in logs (passwords for active sessions).
pub fn register_secret(s: &str) {
    logger().lock().unwrap().redactor.register(s);
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn stamp() -> String {
    // UTC hh:mm:ss is enough to order events; the file name carries no date.
    let t = now_unix();
    format!("{:02}:{:02}:{:02}", (t / 3600) % 24, (t / 60) % 60, t % 60)
}

/// `scope` is a profile id or "service".
pub fn line(scope: &str, msg: impl AsRef<str>) {
    let mut l = logger().lock().unwrap();
    let text = l.redactor.redact(msg.as_ref());
    let text = format!("{} [{scope}] {}", stamp(), text.trim_end());
    if l.echo {
        eprintln!("{text}");
    }
    if let Some(p) = l.path.clone() {
        if std::fs::metadata(&p).map(|m| m.len() > MAX_FILE).unwrap_or(false) {
            let _ = std::fs::rename(&p, p.with_extension("log.1"));
        }
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&p) {
            let _ = writeln!(f, "{text}");
        }
    }
    if l.ring.len() == RING {
        l.ring.pop_front();
    }
    l.ring.push_back(text);
}

pub fn tail(scope: Option<&str>, max: usize) -> Vec<String> {
    let l = logger().lock().unwrap();
    let tag = scope.map(|s| format!("[{s}]"));
    let mut v: Vec<String> = l.ring.iter().rev().filter(|x| tag.as_ref().is_none_or(|t| x.contains(t.as_str()))).take(max).cloned().collect();
    v.reverse();
    v
}

#[macro_export]
macro_rules! logf {
    ($scope:expr, $($arg:tt)*) => { $crate::log::line($scope, format!($($arg)*)) };
}
