//! Saved VPN passwords in Windows Credential Manager (per user, DPAPI
//! protected by Windows). Only stored when the user ticks "Remember".
//! Target names are `MultiVPN/<profile id>`; the profile keeps only that
//! reference (`credentialRef`), never the secret.

use multivpn_security::Secret;

pub fn target_for(profile_id: &str) -> String {
    format!("MultiVPN/{profile_id}")
}

/// Credential blobs are normally UTF-16LE; accept UTF-8 too (older saves,
/// other tools).
fn decode_blob(b: &[u8]) -> String {
    if b.len() % 2 == 0 && b.iter().skip(1).step_by(2).any(|&x| x == 0) {
        let units: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        if let Ok(s) = String::from_utf16(&units) {
            return s.trim_end_matches('\0').to_string();
        }
    }
    if let Ok(s) = std::str::from_utf8(b) {
        return s.trim_end_matches('\0').to_string();
    }
    if b.len() % 2 == 0 {
        let units: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        if let Ok(s) = String::from_utf16(&units) {
            return s;
        }
    }
    String::from_utf8_lossy(b).into_owned()
}

#[cfg(windows)]
mod imp {
    use super::*;
    use windows::core::{HSTRING, PCWSTR, PWSTR};
    use windows::Win32::Security::Credentials::{
        CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_FLAGS, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
    };

    pub fn save(target: &str, user: &str, password: &Secret) -> Result<(), String> {
        let t = HSTRING::from(target);
        let u = HSTRING::from(user);
        // UTF-16LE, as cmdkey and the Credential Manager control panel use.
        let mut blob: Vec<u8> = password.expose().encode_utf16().flat_map(u16::to_le_bytes).collect();
        let cred = CREDENTIALW {
            Flags: CRED_FLAGS(0),
            Type: CRED_TYPE_GENERIC,
            TargetName: PWSTR(t.as_ptr() as *mut u16),
            Comment: PWSTR::null(),
            CredentialBlobSize: blob.len() as u32,
            CredentialBlob: blob.as_mut_ptr(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            UserName: PWSTR(u.as_ptr() as *mut u16),
            ..Default::default()
        };
        let r = unsafe { CredWriteW(&cred, 0) };
        blob.iter_mut().for_each(|b| *b = 0);
        r.map_err(|e| format!("Credential Manager: {e}"))
    }

    /// (user name, password) if saved.
    pub fn load(target: &str) -> Option<(String, Secret)> {
        let t = HSTRING::from(target);
        let mut p: *mut CREDENTIALW = std::ptr::null_mut();
        unsafe { CredReadW(PCWSTR(t.as_ptr()), CRED_TYPE_GENERIC, 0, &mut p) }.ok()?;
        let out = unsafe {
            let c = &*p;
            let blob = std::slice::from_raw_parts(c.CredentialBlob, c.CredentialBlobSize as usize);
            let pw = Secret::new(decode_blob(blob));
            let user = if c.UserName.is_null() { String::new() } else { c.UserName.to_string().unwrap_or_default() };
            (user, pw)
        };
        unsafe { CredFree(p as *const _) };
        Some(out)
    }

    pub fn delete(target: &str) {
        let t = HSTRING::from(target);
        unsafe {
            let _ = CredDeleteW(PCWSTR(t.as_ptr()), CRED_TYPE_GENERIC, 0);
        }
    }
}

#[cfg(windows)]
pub use imp::{delete, load, save};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_in_credential_manager() {
        let t = format!("MultiVPN/test-{}", std::process::id());
        save(&t, "alice", &Secret::new("p@ss wörd")).unwrap();
        let (u, p) = load(&t).unwrap();
        assert_eq!(u, "alice");
        assert_eq!(p.expose(), "p@ss wörd");
        delete(&t);
        assert!(load(&t).is_none());
    }

    #[test]
    fn decodes_utf16_and_utf8_blobs() {
        let u16: Vec<u8> = "pässword".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(decode_blob(&u16), "pässword");
        assert_eq!(decode_blob("pässword".as_bytes()), "pässword");
        assert_eq!(decode_blob(b"ab"), "ab");
    }
}
