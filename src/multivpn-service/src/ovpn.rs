//! Running OpenVPN profiles with the bundled OpenVPN 2.6 engine.
//!
//! * The configuration was cleaned by `multivpn_core::openvpn::sanitize`
//!   when it was imported and is checked again here before every start.
//! * Files with key material (the stored configuration, the generated run
//!   configuration, the password file) live in `%ProgramData%\MultiVPN
//!   Manager\openvpn`, which only SYSTEM and Administrators can open.
//! * OpenVPN adds no routes and no addresses itself (`route-noexec`,
//!   `ifconfig-noexec`): its `--route-up` call starts `TunSplitService.exe
//!   ovpn-hook`, which hands the tunnel settings to the service, exactly as
//!   the OpenConnect hook does. The service then applies the profile's rules.
//! * Each profile has its own persistent ovpn-dco adapter, named like the
//!   OpenConnect ones ("MultiVPN-<id>"), created with OpenVPN's `tapctl`.

use std::io::Write;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use multivpn_core::model::{LogLevel, Profile};
use multivpn_core::openvpn::{quote, sanitize};
use multivpn_security::Secret;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// SYSTEM and Administrators only, inherited by files created inside.
const SECURE_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// <service dir>\openvpn, or MULTIVPN_OPENVPN_DIR for development.
pub fn engine_dir() -> PathBuf {
    if let Some(p) = std::env::var_os("MULTIVPN_OPENVPN_DIR") {
        return PathBuf::from(p);
    }
    std::env::current_exe().unwrap_or_default().with_file_name("openvpn")
}

pub fn engine_path() -> PathBuf {
    engine_dir().join("openvpn.exe")
}

/// The folder for configurations and password files, with a protected DACL.
pub fn secure_dir() -> Result<PathBuf, String> {
    let dir = crate::store::data_dir().join("openvpn");
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    restrict(&dir)?;
    Ok(dir)
}

fn restrict(path: &Path) -> Result<(), String> {
    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::Security::{SetFileSecurityW, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION};
    let sd = crate::pipe::security_descriptor(SECURE_SDDL).map_err(|e| e.to_string())?;
    let ok = unsafe {
        SetFileSecurityW(PCWSTR(HSTRING::from(path.as_os_str()).as_ptr()), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd.0)
    };
    if ok.as_bool() { Ok(()) } else { Err(format!("cannot protect {}: {}", path.display(), std::io::Error::last_os_error())) }
}

fn stored_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.ovpn"))
}

fn run_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.run.ovpn"))
}

fn auth_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.auth"))
}

/// Keep the imported configuration for `id` (called when the app saves the profile).
pub fn store_config(id: &str, text: &str) -> Result<(), String> {
    let clean = sanitize(text)?;
    let dir = secure_dir()?;
    let path = stored_path(&dir, id);
    if std::fs::read_to_string(&path).ok().as_deref() == Some(clean.config.as_str()) {
        return Ok(());
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, &clean.config).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())
}

pub fn has_config(id: &str) -> bool {
    secure_dir().map(|d| stored_path(&d, id).exists()).unwrap_or(false)
}

/// Remove everything stored for a deleted profile.
pub fn forget(id: &str) {
    if let Ok(d) = secure_dir() {
        for p in [stored_path(&d, id), run_path(&d, id), auth_path(&d, id)] {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Remove the files of one run (password file, generated configuration).
pub fn cleanup_run(id: &str) {
    if let Ok(d) = secure_dir() {
        for p in [run_path(&d, id), auth_path(&d, id)] {
            if p.exists() {
                // Overwrite the password before deleting it.
                if let Ok(m) = std::fs::metadata(&p) {
                    let _ = std::fs::write(&p, vec![0u8; m.len() as usize]);
                }
                let _ = std::fs::remove_file(p);
            }
        }
    }
}

/// Leftovers of a crash: run files of every profile.
pub fn cleanup_all_runs() -> usize {
    let Ok(d) = secure_dir() else { return 0 };
    let mut n = 0;
    for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if name.ends_with(".run.ovpn") || name.ends_with(".auth") {
            let _ = std::fs::remove_file(e.path());
            n += 1;
        }
    }
    n
}

/// For log lines: "vpn.example.com:1194 (udp)".
pub fn describe_server(p: &Profile) -> String {
    let stored = secure_dir().ok().and_then(|d| std::fs::read_to_string(stored_path(&d, &p.id)).ok());
    match stored.as_deref().and_then(|t| sanitize(t).ok()) {
        Some(s) => format!("{}:{} ({})", s.info.host, s.info.port, s.info.proto),
        None => match p.port {
            Some(port) => format!("{}:{port}", p.server),
            None => p.server.clone(),
        },
    }
}

/// Forward slashes: OpenVPN reads backslashes in a config file as escapes,
/// and Windows accepts either.
fn slashes(p: &Path) -> String {
    p.display().to_string().replace('\\', "/")
}

/// The configuration OpenVPN runs: the stored one plus TunSplit's settings.
pub fn build_run_config(p: &Profile, stored: &str, token: &str, hook_exe: &Path, auth_file: Option<&Path>) -> Result<String, String> {
    let clean = sanitize(stored)?;
    let mut c = String::new();
    c.push_str(&format!("# Generated by TunSplit for profile {}. Do not edit.\n", p.id));
    // First match wins for pull-filter, so these come before the profile's own.
    for opt in ["block-outside-dns", "register-dns", "redirect-gateway", "redirect-private", "dhcp-option DISABLE-NBT"] {
        c.push_str(&format!("pull-filter ignore {}\n", quote(opt)));
    }
    for line in clean.config.lines() {
        if line.trim() == "auth-user-pass" {
            continue; // replaced below
        }
        c.push_str(line);
        c.push('\n');
    }
    c.push_str("# --- TunSplit settings (they override the profile's)\n");
    c.push_str("dev tun\n");
    c.push_str(&format!("dev-node {}\n", quote(&p.adapter_name())));
    c.push_str("windows-driver ovpn-dco\n");
    c.push_str("route-noexec\n");
    // On Windows OpenVPN turns this into "ip-win32 manual" (options.c of
    // v2.6.23): it then sets neither the address nor DNS servers on the
    // adapter, but still passes them to the route-up hook.
    c.push_str("ifconfig-noexec\n");
    c.push_str("script-security 2\n");
    c.push_str(&format!("setenv MULTIVPN_PROFILE {}\n", p.id));
    c.push_str(&format!("setenv MULTIVPN_TOKEN {token}\n"));
    let hook = format!("{} ovpn-hook", quote(&slashes(hook_exe)));
    c.push_str(&format!("route-up {}\n", quote(&hook)));
    if clean.info.needs_password {
        let f = auth_file.ok_or("this profile needs a user name and password")?;
        c.push_str(&format!("auth-user-pass {}\n", quote(&slashes(f))));
    }
    c.push_str("auth-retry none\n");
    c.push_str(if p.log_level == LogLevel::Debug { "verb 4\n" } else { "verb 3\n" });
    Ok(c)
}

pub fn spawn(p: &Profile, user: Option<&str>, password: Option<&Secret>, token: &str) -> std::io::Result<Child> {
    let io = |e: String| std::io::Error::other(e);
    let engine = engine_path();
    if !engine.exists() {
        return Err(std::io::Error::new(std::io::ErrorKind::NotFound, format!("OpenVPN engine not found at {}", engine.display())));
    }
    let dir = secure_dir().map_err(io)?;
    let stored = std::fs::read_to_string(stored_path(&dir, &p.id))
        .map_err(|_| io("this profile's OpenVPN configuration is missing; import the .ovpn file again".into()))?;
    let auth = match password {
        Some(pw) => {
            let f = auth_path(&dir, &p.id);
            let mut file = std::fs::File::create(&f)?;
            file.write_all(format!("{}\n{}\n", user.unwrap_or(""), pw.expose()).as_bytes())?;
            Some(f)
        }
        None => None,
    };
    let hook_exe = std::env::current_exe()?;
    let run = build_run_config(p, &stored, token, &hook_exe, auth.as_deref()).map_err(io)?;
    let run_file = run_path(&dir, &p.id);
    std::fs::write(&run_file, run)?;
    Command::new(&engine)
        .arg("--config")
        .arg(&run_file)
        .current_dir(engine.parent().unwrap_or(Path::new(".")))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
}

// ------------------------------------------------------------ adapter ---

fn windows_build() -> u32 {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    winreg::RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
        .and_then(|k| k.get_value::<String, _>("CurrentBuildNumber"))
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

fn run_quiet(exe: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new(exe)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run {}: {e}", exe.display()))?;
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)).trim().to_string();
    if out.status.success() { Ok(text) } else { Err(text) }
}

/// Make sure the profile's ovpn-dco adapter exists, installing OpenVPN's
/// data-channel-offload driver first if Windows does not have it yet.
pub fn ensure_adapter(name: &str) -> Result<Option<String>, String> {
    if crate::net::adapter_present(name) {
        return Ok(None);
    }
    let tapctl = engine_dir().join("tapctl.exe");
    let create = || run_quiet(&tapctl, &["create", "--hwid", "ovpn-dco", "--name", name]);
    match create() {
        Ok(_) => Ok(Some(format!("created the OpenVPN adapter {name}"))),
        Err(first) => {
            let flavour = if windows_build() >= 22000 { "win11" } else { "win10" };
            let inf = engine_dir().join("driver").join(flavour).join("ovpn-dco.inf");
            if !inf.exists() {
                return Err(format!("could not create the OpenVPN adapter ({first}) and the driver package is missing"));
            }
            let pnputil = PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into())).join("System32").join("pnputil.exe");
            let inf_s = inf.display().to_string();
            run_quiet(&pnputil, &["/add-driver", &inf_s, "/install"]).map_err(|e| format!("could not install the OpenVPN driver: {e}"))?;
            create().map_err(|e| format!("could not create the OpenVPN adapter: {e}"))?;
            Ok(Some(format!("installed the OpenVPN DCO driver and created the adapter {name}")))
        }
    }
}

/// Remove a deleted profile's adapter.
pub fn remove_adapter(name: &str) {
    if crate::net::adapter_present(name) {
        let _ = run_quiet(&engine_dir().join("tapctl.exe"), &["delete", name]);
    }
}

/// Lines from OpenVPN that end a start attempt for good, with the reason
/// shown to the user. `None` for ordinary lines.
pub fn fatal_reason(line: &str) -> Option<String> {
    let l = line.to_ascii_lowercase();
    if l.contains("auth_failed") || l.contains("auth-failure") {
        return Some("sign-in failed: check the username and password".into());
    }
    if l.contains("verify error") || l.contains("certificate verify failed") {
        return Some("the server's certificate does not match the CA in this OpenVPN profile".into());
    }
    if l.contains("options error") {
        let i = l.find("options error").unwrap_or(0);
        return Some(format!("OpenVPN rejected the profile: {}", line[i..].trim()));
    }
    if l.contains("cannot load") && (l.contains("certificate") || l.contains("private key")) {
        return Some("the certificate or key in this OpenVPN profile could not be loaded".into());
    }
    if l.contains("dco") && l.contains("not") && l.contains("support") || l.contains("there are no tap-windows") || l.contains("no usable") && l.contains("adapter") {
        return Some(format!("OpenVPN could not use the TunSplit adapter: {}", line.trim()));
    }
    None
}

/// Lines worth a "last error" without stopping the retries.
pub fn soft_reason(line: &str) -> Option<String> {
    let l = line.to_ascii_lowercase();
    if l.contains("tls key negotiation failed") || l.contains("tls handshake failed") {
        return Some("the server did not answer: check the address and port, and that UDP/TCP traffic to it is allowed".into());
    }
    if l.contains("resolve") && (l.contains("failed") || l.contains("cannot")) {
        return Some("the server name could not be resolved".into());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROFILE: &str = "client\ndev tun\nproto udp\nremote vpn.example.com 22940\nsetenv opt block-outside-dns\nverb 3\n<ca>\nAAA\n</ca>\n";

    #[test]
    fn run_config_adds_tunsplit_settings_last_and_filters_first() {
        let mut p = Profile::new("office", "Office", "vpn.example.com");
        p.protocol = multivpn_core::model::Protocol::Openvpn;
        let c = build_run_config(&p, PROFILE, "tok123", Path::new(r"C:\Program Files\TunSplit\TunSplitService.exe"), None).unwrap();
        let first_filter = c.find("pull-filter ignore \"block-outside-dns\"").unwrap();
        assert!(first_filter < c.find("client\n").unwrap(), "{c}");
        assert!(c.contains("dev-node \"MultiVPN-office\"\n"));
        assert!(c.contains("route-noexec\n") && c.contains("ifconfig-noexec\n"));
        assert!(c.contains(r#"route-up "\"C:/Program Files/TunSplit/TunSplitService.exe\" ovpn-hook""#), "{c}");
        assert!(c.contains("setenv MULTIVPN_TOKEN tok123\n"));
        assert!(!c.contains("setenv opt block-outside-dns"));
        assert!(c.trim_end().ends_with("verb 3"), "TunSplit's settings come last so they win");
        // The hook command survives OpenVPN's two rounds of parsing.
        let line = c.lines().find(|l| l.starts_with("route-up")).unwrap();
        let once = multivpn_core::openvpn::words(line).unwrap();
        let twice = multivpn_core::openvpn::words(&once[1]).unwrap();
        assert_eq!(twice, vec!["C:/Program Files/TunSplit/TunSplitService.exe", "ovpn-hook"]);
    }

    #[test]
    fn password_profiles_get_the_password_file() {
        let p = Profile::new("a", "A", "vpn.example.com");
        let text = format!("{PROFILE}auth-user-pass\n");
        assert!(build_run_config(&p, &text, "t", Path::new("x.exe"), None).is_err());
        let c = build_run_config(&p, &text, "t", Path::new("x.exe"), Some(Path::new(r"C:\ProgramData\MultiVPN Manager\openvpn\a.auth"))).unwrap();
        assert!(c.contains("auth-user-pass \"C:/ProgramData/MultiVPN Manager/openvpn/a.auth\"\n"), "{c}");
        assert_eq!(c.matches("auth-user-pass").count(), 1);
    }

    #[test]
    fn refuses_a_tampered_stored_configuration() {
        let p = Profile::new("a", "A", "vpn.example.com");
        assert!(build_run_config(&p, "client\nremote vpn.example.com\nup calc.exe\n", "t", Path::new("x.exe"), None).is_err());
    }

    #[test]
    fn classifies_openvpn_output() {
        assert!(fatal_reason("2026-12-04 AUTH: Received control message: AUTH_FAILED").unwrap().contains("sign-in failed"));
        assert!(fatal_reason("VERIFY ERROR: depth=0, error=certificate signature failure").is_some());
        assert!(fatal_reason("Options error: Unrecognized option or missing or extra parameter(s)").unwrap().contains("Options error"));
        assert!(soft_reason("TLS Error: TLS key negotiation failed to occur within 60 seconds").is_some());
        assert!(fatal_reason("Initialization Sequence Completed").is_none());
        assert!(soft_reason("Initialization Sequence Completed").is_none());
    }
}
