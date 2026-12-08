//! Import OpenVPN profiles: the ones OpenVPN Connect keeps in
//! `%APPDATA%\OpenVPN Connect\profiles`, or any `.ovpn` file the user picks.
//!
//! The file is checked and cleaned by `multivpn_core::openvpn::sanitize`
//! (no scripts, plugins or file references) and stored in the profile; the
//! service keeps its own copy in a folder only administrators can read.

use std::path::{Path, PathBuf};

use multivpn_core::model::{AuthMethod, Profile, Protocol};
use multivpn_core::openvpn::sanitize;

use crate::import::slug;

#[derive(Debug, Clone, PartialEq)]
pub struct OvpnCandidate {
    /// Where it came from, for the dialog ("OpenVPN Connect" or a file name).
    pub source: String,
    pub profile: Profile,
    /// "vpn.example.com:1194 (udp), certificate sign-in".
    pub summary: String,
}

/// Build a TunSplit profile from the text of an `.ovpn` file.
pub fn candidate(source: &str, name: &str, text: &str, taken: &[String]) -> Result<OvpnCandidate, String> {
    let s = sanitize(text)?;
    let name: String = name.trim().chars().filter(|c| !c.is_control()).take(64).collect();
    let name = if name.is_empty() { s.info.host.clone() } else { name };
    let mut p = Profile::new(&slug(&name, taken), &name, &s.info.host);
    p.protocol = Protocol::Openvpn;
    p.port = Some(s.info.port);
    p.auth_method = if s.info.needs_password { AuthMethod::Password } else { AuthMethod::Certificate };
    p.openvpn_config = Some(s.config);
    let sign_in = if s.info.needs_password { "user name and password" } else { "certificate sign-in" };
    let summary = format!("{}:{} ({}), {sign_in}", s.info.host, s.info.port, s.info.proto);
    Ok(OvpnCandidate { source: source.to_string(), profile: p, summary })
}

/// Apply a replacement `.ovpn` file to an existing profile (keeps the id,
/// name and rules).
pub fn replace_config(p: &mut Profile, text: &str) -> Result<String, String> {
    let c = candidate("", &p.name, text, &[])?;
    p.server = c.profile.server;
    p.port = c.profile.port;
    p.auth_method = c.profile.auth_method;
    p.openvpn_config = c.profile.openvpn_config;
    Ok(c.summary)
}

/// "host:port (proto), sign-in" for a stored profile.
pub fn summary(p: &Profile) -> Option<String> {
    let s = sanitize(p.openvpn_config.as_deref()?).ok()?;
    let sign_in = if s.info.needs_password { "user name and password" } else { "certificate sign-in" };
    Some(format!("{}:{} ({}), {sign_in}", s.info.host, s.info.port, s.info.proto))
}

pub fn connect_profiles_dir() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(|a| PathBuf::from(a).join("OpenVPN Connect").join("profiles"))
}

/// Read a file that should be an OpenVPN profile (size-checked first).
pub fn read_file(path: &Path) -> Result<String, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    if meta.len() > multivpn_core::openvpn::MAX_CONFIG as u64 {
        return Err(format!("{} is too large to be an OpenVPN profile", path.display()));
    }
    std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
}

/// Profiles OpenVPN Connect has imported for this Windows user. Its display
/// names live in an internal database, so profiles are named after their
/// server; rename them after importing.
pub fn read_openvpn_connect(taken: &[String]) -> (Vec<OvpnCandidate>, Vec<String>) {
    let mut out = Vec::new();
    let mut problems = Vec::new();
    let Some(dir) = connect_profiles_dir().filter(|d| d.is_dir()) else { return (out, problems) };
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("ovpn")))
        .collect();
    files.sort();
    let mut taken = taken.to_vec();
    for f in files {
        let file_name = f.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        let result = read_file(&f).and_then(|text| {
            let host_port = sanitize(&text).map(|s| format!("{} {}", s.info.host, s.info.port))?;
            candidate("OpenVPN Connect", &host_port, &text, &taken)
        });
        match result {
            Ok(c) => {
                taken.push(c.profile.id.clone());
                out.push(c);
            }
            Err(e) => problems.push(format!("{file_name}: {e}")),
        }
    }
    (out, problems)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "client\ndev tun\nproto udp\nremote vpn.example.com 22940\nsetenv opt block-outside-dns\n<ca>\nAAA\n</ca>\n<cert>\nBBB\n</cert>\n<key>\nCCC\n</key>\n";

    #[test]
    fn builds_a_valid_openvpn_profile() {
        let c = candidate("OpenVPN Connect", "vpn.example.com 22940", TEXT, &[]).unwrap();
        let p = &c.profile;
        assert_eq!(p.id, "vpn-example-com-22940");
        assert_eq!(p.protocol, Protocol::Openvpn);
        assert_eq!((p.server.as_str(), p.port), ("vpn.example.com", Some(22940)));
        assert_eq!(p.auth_method, AuthMethod::Certificate);
        assert!(!p.openvpn_config.as_deref().unwrap().contains("block-outside-dns"));
        assert_eq!(c.summary, "vpn.example.com:22940 (udp), certificate sign-in");
        let report = multivpn_core::validation::validate_profile(p);
        assert!(report.is_valid(), "{:?}", report.issues);
        assert!(p.without_secrets().openvpn_config.is_none(), "exports never contain the key");
    }

    #[test]
    fn replacing_keeps_identity_and_rules() {
        let mut p = candidate("x", "Work", TEXT, &[]).unwrap().profile;
        p.rules.push(multivpn_core::Rule::new(multivpn_core::RuleKind::Cidr, "10.0.0.0/8"));
        let s = replace_config(&mut p, "client\nremote other.example.com 1194 tcp\nauth-user-pass\n").unwrap();
        assert_eq!(p.id, "work");
        assert_eq!(p.server, "other.example.com");
        assert_eq!(p.auth_method, AuthMethod::Password);
        assert_eq!(p.rules.len(), 1);
        assert!(s.contains("(tcp)"));
        assert!(replace_config(&mut p, "client\nremote a.example.com\nup evil.bat\n").is_err());
        assert_eq!(p.server, "other.example.com", "a refused file changes nothing");
    }
}
