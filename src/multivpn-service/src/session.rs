//! Starting and stopping OpenConnect processes.
//!
//! * Arguments are passed as an argv list (no shell). Every value was
//!   validated when the profile was saved (server allow-list, id charset).
//! * The password goes to stdin (`--passwd-on-stdin`), never to argv.
//! * Each OpenConnect gets its own hidden console, so a helper process can
//!   attach to it and deliver Ctrl+C. OpenConnect treats Ctrl+C as "log out
//!   and close the adapter cleanly"; killing it instead leaves a phantom
//!   Wintun device behind (observed on this machine).

use std::io::Write;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use multivpn_core::model::{AuthMethod, CertValidation, LogLevel, Profile, Protocol};
use multivpn_security::Secret;

/// A new console without a window: OpenConnect gets a console of its own
/// (needed for Ctrl+C delivery) and nothing appears on screen. Windows
/// ignores this flag when combined with CREATE_NEW_CONSOLE.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// <service dir>\openconnect\openconnect.exe, or MULTIVPN_OPENCONNECT for development.
pub fn engine_path() -> PathBuf {
    if let Some(p) = std::env::var_os("MULTIVPN_OPENCONNECT") {
        return PathBuf::from(p);
    }
    std::env::current_exe().unwrap_or_default().with_file_name("openconnect").join("openconnect.exe")
}

pub fn server_url(p: &Profile) -> String {
    let s = p.server.trim();
    if s.starts_with("https://") {
        return s.to_string();
    }
    match p.port {
        Some(port) if port != 443 => format!("https://{s}:{port}"),
        _ => format!("https://{s}"),
    }
}

pub fn build_args(p: &Profile, user: Option<&str>, with_password: bool, script: &Path) -> Vec<String> {
    let mut a = vec![
        format!("--protocol={}", p.protocol.openconnect_name()),
        format!("--interface={}", p.adapter_name()),
        format!("--script={}", script.display()),
        "--non-inter".into(),
        "--timestamp".into(),
    ];
    if with_password {
        a.push("--passwd-on-stdin".into());
    }
    if let Some(u) = user.filter(|u| !u.is_empty()) {
        a.push(format!("--user={u}"));
    }
    if let Some(g) = p.auth_group.as_deref().filter(|g| !g.is_empty()) {
        if p.protocol == Protocol::Fortinet {
            // A FortiGate realm is the login URL path (https://gateway/<realm>).
            a.push(format!("--usergroup={g}"));
        } else {
            a.push(format!("--authgroup={g}"));
        }
    }
    if let Some(pin) = p.server_cert_pin.as_deref().filter(|s| !s.is_empty()) {
        a.push(format!("--servercert={pin}"));
    }
    if p.cert_validation == CertValidation::CustomCa {
        if let Some(ca) = p.ca_cert_path.as_deref() {
            a.push(format!("--cafile={ca}"));
        }
    }
    if p.auth_method == AuthMethod::Certificate {
        if let Some(c) = p.client_cert_path.as_deref() {
            a.push(format!("--certificate={c}"));
        }
    }
    if !p.dtls_enabled {
        a.push("--no-dtls".into());
    }
    if let Some(ua) = p.user_agent.as_deref().filter(|s| !s.is_empty()) {
        a.push(format!("--useragent={ua}"));
    }
    if let Some(m) = p.mtu {
        a.push(format!("--mtu={m}"));
    }
    // OpenConnect's own tunnel-level reconnect (same process, same adapter).
    a.push(format!("--reconnect-timeout={}", if p.reconnect.enabled { 120 } else { 10 }));
    if p.log_level == LogLevel::Debug {
        a.push("--verbose".into());
    }
    a.push(server_url(p));
    a
}

/// Children inherit the "ignore Ctrl+C" attribute. A parent started in a
/// new process group (background jobs, some launchers) has it set, which
/// would make OpenConnect deaf to Ctrl+C. Clear it once at startup.
pub fn enable_ctrl_c_inheritance() {
    unsafe {
        let _ = windows::Win32::System::Console::SetConsoleCtrlHandler(None, false);
    }
}

/// `keep_stdin`: leave stdin open (in `Child::stdin`) after the password,
/// so later sign-in questions (one-time codes) can be answered.
pub fn spawn(p: &Profile, user: Option<&str>, password: Option<&Secret>, token: &str, script: &Path, keep_stdin: bool) -> std::io::Result<Child> {
    let engine = engine_path();
    if !engine.exists() {
        return Err(std::io::Error::new(std::io::ErrorKind::NotFound, format!("OpenConnect engine not found at {}", engine.display())));
    }
    let mut cmd = Command::new(&engine);
    cmd.args(build_args(p, user, password.is_some(), script))
        .env("MULTIVPN_PROFILE", &p.id)
        .env("MULTIVPN_TOKEN", token)
        .current_dir(engine.parent().unwrap_or(Path::new(".")))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);
    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        if let Some(pw) = password {
            stdin.write_all(pw.expose().as_bytes())?;
            stdin.write_all(b"\n")?;
        }
        if keep_stdin {
            stdin.flush()?;
            child.stdin = Some(stdin);
        }
        // Otherwise dropping stdin closes it: with --non-inter any further
        // prompt fails fast.
    }
    Ok(child)
}

/// Ask OpenConnect to log out and exit, via the helper. Returns true if
/// the helper reported success.
pub fn request_stop(pid: u32) -> bool {
    let Ok(exe) = std::env::current_exe() else { return false };
    Command::new(exe)
        .args(["ctrl-c", &pid.to_string()])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// `TunSplitService.exe ctrl-c <pid>`: attach to the target's console and
/// raise Ctrl+C there. Runs in its own short-lived process because a
/// process can be attached to only one console.
pub fn send_ctrl_c_helper(pid: u32) -> i32 {
    use windows::Win32::System::Console::{AttachConsole, FreeConsole, GenerateConsoleCtrlEvent, SetConsoleCtrlHandler, CTRL_C_EVENT};
    unsafe {
        let _ = FreeConsole();
        if AttachConsole(pid).is_err() {
            return 3;
        }
        // Ignore the event ourselves.
        let _ = SetConsoleCtrlHandler(None, true);
        let ok = GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0).is_ok();
        std::thread::sleep(std::time::Duration::from_millis(200));
        let _ = FreeConsole();
        if ok { 0 } else { 4 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use multivpn_core::model::RuleKind;

    #[test]
    fn args_never_contain_the_password_and_use_validated_values() {
        let mut p = Profile::new("office", "Office VPN", "vpn.example.com").with_rule(RuleKind::Cidr, "10.210.0.0/24");
        p.server_cert_pin = Some("pin-sha256:abc=".into());
        p.dtls_enabled = false;
        p.port = Some(4431);
        let a = build_args(&p, Some("alice"), true, Path::new(r"C:\Program Files\MultiVPN Manager\multivpn-hook.js"));
        assert!(a.contains(&"--interface=MultiVPN-office".to_string()));
        assert!(a.contains(&"--passwd-on-stdin".to_string()));
        assert!(a.contains(&"--servercert=pin-sha256:abc=".to_string()));
        assert!(a.contains(&"--no-dtls".to_string()));
        assert!(a.contains(&"--user=alice".to_string()));
        assert_eq!(a.last().unwrap(), "https://vpn.example.com:4431");
        assert!(a.iter().any(|x| x == r"--script=C:\Program Files\MultiVPN Manager\multivpn-hook.js"));
        assert!(!a.iter().any(|x| x.contains("hunter2")));
    }

    #[test]
    fn fortinet_realm_is_the_login_path() {
        let mut p = Profile::new("forti", "Forti", "vpn.example.com");
        p.auth_group = Some("sslvpn-users".into());
        let script = Path::new("hook.js");
        assert!(build_args(&p, None, true, script).contains(&"--authgroup=sslvpn-users".to_string()), "AnyConnect: group");
        p.protocol = Protocol::Fortinet;
        let a = build_args(&p, None, true, script);
        assert!(a.contains(&"--usergroup=sslvpn-users".to_string()));
        assert!(a.contains(&"--protocol=fortinet".to_string()));
        assert!(!a.iter().any(|x| x.starts_with("--authgroup")));
    }

    #[test]
    fn urls() {
        let mut p = Profile::new("a", "A", "127.0.0.1");
        assert_eq!(server_url(&p), "https://127.0.0.1");
        p.port = Some(443);
        assert_eq!(server_url(&p), "https://127.0.0.1");
        p.server = "https://vpn.example.com/group".into();
        assert_eq!(server_url(&p), "https://vpn.example.com/group");
    }
}
