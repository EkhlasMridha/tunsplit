//! Import profiles from OpenConnect-GUI (1.5.x stores them in the registry).
//!
//! Read by default: server, user name, group, protocol and the UDP setting.
//! The saved password is decrypted only when the user ticks "Also import
//! saved passwords" in the import dialog; it then goes straight into
//! Windows Credential Manager and is never shown or logged. `token-str`,
//! `client-key`, `ca-cert` and `client-cert` are never opened.

use multivpn_core::model::{Profile, Protocol};
use multivpn_security::Secret;
use multivpn_core::validation::is_valid_id;

pub const OC_GUI_KEY: &str = r"Software\OpenConnect-GUI Team\OpenConnect-GUI";

#[derive(Debug, Clone, PartialEq)]
pub struct ImportCandidate {
    pub source_name: String,
    pub profile: Profile,
    pub notes: Vec<String>,
    /// OpenConnect-GUI's encrypted saved password, if it has one.
    pub password_blob: Option<String>,
    /// The value OpenConnect-GUI used as DPAPI entropy: its `server` value
    /// exactly as stored (`m_servername`), or the profile label when empty.
    pub secret_entropy: String,
}

/// Plain values read from one `server:<name>` key.
#[derive(Debug, Clone, Default)]
pub struct RawOcGuiProfile {
    pub name: String,
    pub server: Option<String>,
    pub username: Option<String>,
    pub group: Option<String>,
    pub protocol_id: Option<u32>,
    pub disable_udp: Option<String>,
    /// The encrypted `password` value as stored (only decrypted on request).
    pub password_blob: Option<String>,
}

/// Decrypt a secret OpenConnect-GUI 1.5.x saved on Windows. Its
/// `CryptData::encode` stores `@ByteArray(xxxx<base64 of a DPAPI blob>)`:
/// the UTF-8 text plus its NUL, protected for the current Windows user with
/// the server value (`m_servername`, UTF-8 plus NUL) as extra entropy. Without the "xxxx"
/// marker the value is plain UTF-8 (its fallback when DPAPI is missing).
/// Returns `Ok(None)` when nothing was saved.
pub fn decrypt_oc_gui_secret(stored: &str, entropy_text: &str) -> Result<Option<Secret>, String> {
    use base64::Engine;
    let s = stored.trim();
    if s.is_empty() || s == "@ByteArray()" {
        return Ok(None);
    }
    let inner = s.strip_prefix("@ByteArray(").and_then(|r| r.strip_suffix(')')).unwrap_or(s);
    let Some(b64) = inner.strip_prefix("xxxx") else {
        return Ok((!inner.is_empty()).then(|| Secret::new(inner.to_string())));
    };
    let blob = base64::engine::general_purpose::STANDARD.decode(b64.trim()).map_err(|_| "the saved password could not be read".to_string())?;
    let mut entropy = entropy_text.as_bytes().to_vec();
    entropy.push(0);
    let mut plain = dpapi_unprotect(&blob, &entropy)?;
    while plain.last() == Some(&0) {
        plain.pop();
    }
    let text = String::from_utf8(std::mem::take(&mut plain)).map_err(|_| "the saved password is not valid text".to_string())?;
    Ok((!text.is_empty()).then(|| Secret::new(text)))
}

#[cfg(windows)]
fn dpapi_unprotect(blob: &[u8], entropy: &[u8]) -> Result<Vec<u8>, String> {
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB};
    let input = CRYPT_INTEGER_BLOB { cbData: blob.len() as u32, pbData: blob.as_ptr() as *mut u8 };
    let ent = CRYPT_INTEGER_BLOB { cbData: entropy.len() as u32, pbData: entropy.as_ptr() as *mut u8 };
    let mut out = CRYPT_INTEGER_BLOB::default();
    unsafe { CryptUnprotectData(&input, None, Some(&ent), None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out) }
        .map_err(|_| "Windows could not decrypt the saved password (it may belong to another Windows user)".to_string())?;
    let mut v = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize) }.to_vec();
    unsafe {
        std::ptr::write_bytes(out.pbData, 0, out.cbData as usize);
        let _ = LocalFree(HLOCAL(out.pbData as *mut _));
    }
    let r = v.clone();
    v.iter_mut().for_each(|b| *b = 0);
    Ok(r)
}

#[cfg(not(windows))]
fn dpapi_unprotect(_blob: &[u8], _entropy: &[u8]) -> Result<Vec<u8>, String> {
    Err("only available on Windows".into())
}

/// Lower-case id from a display name, unique against `taken`.
pub fn slug(name: &str, taken: &[String]) -> String {
    let mut s: String = name
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    while s.contains("--") {
        s = s.replace("--", "-");
    }
    let mut s = s.trim_matches('-').chars().take(28).collect::<String>().trim_matches('-').to_string();
    if s.is_empty() {
        s = "profile".into();
    }
    let base = s.clone();
    let mut n = 2;
    while taken.iter().any(|t| *t == s) {
        s = format!("{base}-{n}");
        n += 1;
    }
    debug_assert!(is_valid_id(&s), "{s}");
    s
}

pub fn convert(raw: &RawOcGuiProfile, taken: &[String]) -> Option<ImportCandidate> {
    let server = raw.server.as_ref().filter(|s| !s.trim().is_empty())?;
    let id = slug(&raw.name, taken);
    let mut p = Profile::new(&id, raw.name.trim(), server.trim());
    let mut notes = vec!["OTP token and certificates are not imported.".to_string()];
    p.username = raw.username.clone().filter(|u| !u.is_empty());
    p.auth_group = raw.group.clone().filter(|g| !g.is_empty());
    match raw.protocol_id {
        None | Some(0) => p.protocol = Protocol::Anyconnect,
        Some(1) => p.protocol = Protocol::Nc,
        Some(other) => notes.push(format!("Unknown OpenConnect-GUI protocol id {other}; set to AnyConnect. Check it.")),
    }
    if raw.disable_udp.as_deref() == Some("true") {
        p.dtls_enabled = false;
    }
    notes.push("The pinned server certificate was not imported; it is shown for confirmation on first connect.".into());
    notes.push("Add routing rules for this profile before connecting.".into());
    // StoredServer::load: m_servername = settings "server", or the label if that is empty.
    let secret_entropy = raw.server.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| raw.name.clone());
    Some(ImportCandidate { source_name: raw.name.clone(), profile: p, notes, password_blob: raw.password_blob.clone(), secret_entropy })
}

/// Reads OpenConnect-GUI profiles of the current user.
pub fn read_oc_gui() -> Result<Vec<RawOcGuiProfile>, String> {
    #[cfg(windows)]
    {
        use winreg::enums::HKEY_CURRENT_USER;
        use winreg::RegKey;
        let root = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey(OC_GUI_KEY)
            .map_err(|_| "OpenConnect-GUI settings were not found for this user.".to_string())?;
        let mut out = Vec::new();
        for key in root.enum_keys().flatten() {
            let Some(name) = key.strip_prefix("server:") else { continue };
            let Ok(k) = root.open_subkey(&key) else { continue };
            let s = |v: &str| k.get_value::<String, _>(v).ok();
            out.push(RawOcGuiProfile {
                name: name.to_string(),
                server: s("server"),
                username: s("username"),
                group: s("groupname"),
                protocol_id: k.get_value::<u32, _>("protocol-id").ok(),
                disable_udp: s("disable-udp"),
                password_blob: s("password").filter(|v| !v.trim().is_empty()),
            });
        }
        Ok(out)
    }
    #[cfg(not(windows))]
    Err("OpenConnect-GUI import is only available on Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs() {
        assert_eq!(slug("gitlab vpn", &[]), "gitlab-vpn");
        assert_eq!(slug("Dev Server  Acme!", &[]), "dev-server-acme");
        assert_eq!(slug("jane.doe", &[]), "jane-doe");
        assert_eq!(slug("***", &[]), "profile");
        assert_eq!(slug("A", &["a".into(), "a-2".into()]), "a-3");
        assert!(is_valid_id(&slug(&"x".repeat(80), &[])));
    }

    #[test]
    fn conversion_skips_empty_and_maps_fields() {
        let empty = RawOcGuiProfile { name: "dev".into(), ..Default::default() };
        assert!(convert(&empty, &[]).is_none(), "profiles without a server are skipped");

        let raw = RawOcGuiProfile {
            name: "office dev".into(),
            server: Some("203.0.113.31".into()),
            username: Some("someone".into()),
            group: Some(String::new()),
            protocol_id: Some(0),
            disable_udp: Some("true".into()),
            password_blob: None,
        };
        let c = convert(&raw, &[]).unwrap();
        assert_eq!(c.profile.id, "office-dev");
        assert_eq!(c.profile.server, "203.0.113.31");
        assert_eq!(c.profile.username.as_deref(), Some("someone"));
        assert!(c.profile.auth_group.is_none());
        assert!(!c.profile.dtls_enabled);
        assert!(c.profile.credential_ref.is_none(), "no secrets imported");
        assert!(multivpn_core::validation::validate_profile(&c.profile).is_valid());
    }

    /// Encrypt like OpenConnect-GUI 1.5.3 `CryptData::encode`: UTF-8 text
    /// plus NUL, entropy = server value plus NUL, no description, flags 0.
    fn oc_gui_encrypt(text: &str, entropy_text: &str) -> String {
        use base64::Engine;
        use windows::Win32::Foundation::{LocalFree, HLOCAL};
        use windows::Win32::Security::Cryptography::{CryptProtectData, CRYPT_INTEGER_BLOB};
        let data = [text.as_bytes(), b"\0"].concat();
        let ent = [entropy_text.as_bytes(), b"\0"].concat();
        let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
        let entropy = CRYPT_INTEGER_BLOB { cbData: ent.len() as u32, pbData: ent.as_ptr() as *mut u8 };
        let mut out = CRYPT_INTEGER_BLOB::default();
        unsafe { CryptProtectData(&input, None, Some(&entropy), None, None, 0, &mut out) }.unwrap();
        let blob = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize) }.to_vec();
        unsafe {
            let _ = LocalFree(HLOCAL(out.pbData as *mut _));
        }
        format!("@ByteArray(xxxx{})", base64::engine::general_purpose::STANDARD.encode(blob))
    }

    #[test]
    fn decrypts_oc_gui_saved_passwords() {
        let stored = oc_gui_encrypt("p@ss wörd", "203.0.113.31");
        assert_eq!(decrypt_oc_gui_secret(&stored, "203.0.113.31").unwrap().unwrap().expose(), "p@ss wörd", "trailing NUL dropped");
        assert!(decrypt_oc_gui_secret(&stored, "office dev").is_err(), "the server value is part of the key");
        assert!(decrypt_oc_gui_secret(&oc_gui_encrypt("", "x"), "x").unwrap().is_none(), "empty saved value");
        assert!(decrypt_oc_gui_secret("", "x").unwrap().is_none());
        assert_eq!(decrypt_oc_gui_secret("@ByteArray(plain)", "x").unwrap().unwrap().expose(), "plain", "unencrypted fallback");
        assert!(decrypt_oc_gui_secret("@ByteArray(xxxx!!notbase64)", "x").is_err());
    }

    #[test]
    fn entropy_is_the_stored_server_value_like_oc_gui() {
        let raw = RawOcGuiProfile { name: "office dev".into(), server: Some("203.0.113.31".into()), ..Default::default() };
        assert_eq!(convert(&raw, &[]).unwrap().secret_entropy, "203.0.113.31");
        let stored = oc_gui_encrypt("hunter2", "203.0.113.31");
        let c = convert(&RawOcGuiProfile { password_blob: Some(stored), ..raw }, &[]).unwrap();
        let pw = decrypt_oc_gui_secret(c.password_blob.as_deref().unwrap(), &c.secret_entropy).unwrap().unwrap();
        assert_eq!(pw.expose(), "hunter2");
    }
}
