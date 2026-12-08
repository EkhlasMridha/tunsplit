//! Name Resolution Policy Table rules, one per profile, written to the
//! local NRPT store. Windows applies them immediately (verified on this
//! machine with Get-DnsClientNrptPolicy -Effective). Every rule points at
//! the service's own resolver, which forwards to the VPN's DNS servers and
//! installs routes for the answers before releasing them.

use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS};
use winreg::RegKey;

const ROOT: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
pub const PREFIX: &str = "MultiVPN-";

pub fn key_for(profile: &str) -> String {
    format!("{PREFIX}{profile}")
}

/// Create or replace the profile's rule.
pub fn set(profile: &str, namespaces: &[String], server: &str) -> std::io::Result<()> {
    let root = RegKey::predef(HKEY_LOCAL_MACHINE).create_subkey(ROOT)?.0;
    let (k, _) = root.create_subkey(key_for(profile))?;
    k.set_value("Name", &namespaces.to_vec())?;
    k.set_value("GenericDNSServers", &server.to_string())?;
    k.set_value("ConfigOptions", &8u32)?; // generic DNS servers
    k.set_value("Version", &2u32)?;
    k.set_value("IPSECCARestriction", &String::new())?;
    flush_cache();
    Ok(())
}

pub fn remove(profile: &str) {
    remove_key(&key_for(profile));
}

fn remove_key(key: &str) {
    if let Ok(root) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(ROOT, KEY_ALL_ACCESS) {
        if root.delete_subkey_all(key).is_ok() {
            flush_cache();
        }
    }
}

pub fn exists(profile: &str) -> bool {
    RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(format!(r"{ROOT}\{}", key_for(profile))).is_ok()
}

/// Remove every rule this service ever created (startup and shutdown).
pub fn remove_all_ours() -> usize {
    let Ok(root) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(ROOT, KEY_ALL_ACCESS) else { return 0 };
    let ours: Vec<String> = root.enum_keys().flatten().filter(|k| k.starts_with(PREFIX)).collect();
    for k in &ours {
        let _ = root.delete_subkey_all(k);
    }
    if !ours.is_empty() {
        flush_cache();
    }
    ours.len()
}

/// DnsFlushResolverCache is exported by dnsapi.dll but not declared in the
/// SDK headers, so it is resolved at runtime.
pub fn flush_cache() {
    use windows::core::s;
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};
    unsafe {
        if let Ok(m) = LoadLibraryA(s!("dnsapi.dll")) {
            if let Some(f) = GetProcAddress(m, s!("DnsFlushResolverCache")) {
                let f: extern "system" fn() -> i32 = std::mem::transmute(f);
                f();
            }
        }
    }
}
