//! OpenConnect `--script` hook.
//!
//! OpenConnect on Windows always runs its script through `cscript.exe`
//! (verified in script.c of v9.21), so the hook is a three-line JScript file
//! that starts `TunSplitService.exe hook`. That process sends OpenConnect's
//! environment to the service over a pipe that only SYSTEM and
//! Administrators can open, waits for the service to configure the network,
//! and exits with the result. The script lives next to the service exe
//! (Program Files, admin-only), never in a user-writable folder.

use std::collections::BTreeMap;
use std::io::{Read, Write};

use serde::{Deserialize, Serialize};

pub const HOOK_PIPE: &str = r"\\.\pipe\MultiVpnManager.hook.v1";
pub const SCRIPT_NAME: &str = "multivpn-hook.js";

pub const SCRIPT: &str = r#"// MultiVPN Manager: OpenConnect --script hook. Generated; do not edit.
// Relays OpenConnect's environment to the MultiVPN service, which configures
// the network itself. No routes or DNS settings are changed by this script.
var sh = new ActiveXObject("WScript.Shell");
var fso = new ActiveXObject("Scripting.FileSystemObject");
var exe = fso.BuildPath(fso.GetParentFolderName(WScript.ScriptFullName), "TunSplitService.exe");
WScript.Quit(sh.Run('"' + exe + '" hook', 0, true));
"#;

/// Variables relayed to the service. Everything else is dropped.
fn wanted(k: &str) -> bool {
    matches!(
        k,
        "reason"
            | "TUNDEV"
            | "TUNIDX"
            | "VPNGATEWAY"
            | "VPNPID"
            | "INTERNAL_IP4_ADDRESS"
            | "INTERNAL_IP4_NETMASK"
            | "INTERNAL_IP4_NETMASKLEN"
            | "INTERNAL_IP4_MTU"
            | "INTERNAL_IP4_DNS"
            | "CISCO_DEF_DOMAIN"
            | "CISCO_BANNER"
            | "CISCO_SPLIT_INC"
            | "CISCO_SPLIT_EXC"
            | "MULTIVPN_PROFILE"
            | "MULTIVPN_TOKEN"
    ) || (k.starts_with("CISCO_SPLIT_INC_") || k.starts_with("CISCO_SPLIT_EXC_")) && !k.contains("IP6")
}

#[derive(Debug, Serialize, Deserialize)]
pub struct HookRequest {
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct HookReply {
    pub ok: bool,
    pub message: String,
}

/// Entry point for `TunSplitService.exe hook`.
pub fn run_client() -> i32 {
    let env: BTreeMap<String, String> = std::env::vars().filter(|(k, _)| wanted(k)).collect();
    send(env)
}

/// Entry point for `TunSplitService.exe ovpn-hook` (OpenVPN's `--route-up`).
pub fn run_openvpn_client() -> i32 {
    let raw: BTreeMap<String, String> = std::env::vars().collect();
    send(from_openvpn(&raw))
}

fn ipv4_mask_len(mask: &str) -> Option<u8> {
    let m: std::net::Ipv4Addr = mask.parse().ok()?;
    let bits = u32::from(m);
    // Only contiguous masks.
    (bits.leading_ones() + bits.trailing_zeros() == 32 || bits == 0).then(|| bits.count_ones() as u8)
}

/// Translate OpenVPN's script environment into the OpenConnect-style names
/// the service understands. Only the needed values are kept.
pub fn from_openvpn(env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let get = |k: &str| env.iter().find(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, v)| v.trim().to_string());
    let mut out = BTreeMap::new();
    let reason = match get("script_type").as_deref() {
        Some("route-up") => "connect",
        Some("up") => "pre-init",
        Some("down") => "disconnect",
        _ => "unknown",
    };
    out.insert("reason".into(), reason.into());
    for (from, to) in [
        ("MULTIVPN_PROFILE", "MULTIVPN_PROFILE"),
        ("MULTIVPN_TOKEN", "MULTIVPN_TOKEN"),
        ("dev", "TUNDEV"),
        ("dev_idx", "TUNIDX"),
        ("ifconfig_local", "INTERNAL_IP4_ADDRESS"),
        ("tun_mtu", "INTERNAL_IP4_MTU"),
        ("trusted_ip", "VPNGATEWAY"),
    ] {
        if let Some(v) = get(from).filter(|v| !v.is_empty()) {
            out.insert(to.into(), v);
        }
    }
    let len = get("ifconfig_netmask").and_then(|m| ipv4_mask_len(&m)).unwrap_or(32);
    out.insert("INTERNAL_IP4_NETMASKLEN".into(), len.to_string());

    // DNS: pushed "dhcp-option DNS x" (foreign_option_N) and 2.6's "--dns".
    let mut dns: Vec<String> = Vec::new();
    let mut domain = None;
    for i in 1..=256 {
        let Some(o) = get(&format!("foreign_option_{i}")) else { break };
        let w: Vec<&str> = o.split_whitespace().collect();
        match w.as_slice() {
            ["dhcp-option", k, v, ..] if k.eq_ignore_ascii_case("DNS") => dns.push(v.to_string()),
            ["dhcp-option", k, v, ..] if k.eq_ignore_ascii_case("DOMAIN") || k.eq_ignore_ascii_case("ADAPTER_DOMAIN_SUFFIX") => {
                domain.get_or_insert_with(|| v.to_string());
            }
            _ => {}
        }
    }
    for n in 0..8 {
        for m in 1..=8 {
            if let Some(a) = get(&format!("dns_server_{n}_address_{m}")) {
                dns.push(a.split_whitespace().next().unwrap_or("").to_string());
            }
        }
    }
    if domain.is_none() {
        domain = get("dns_search_domain_1");
    }
    dns.retain(|d| d.parse::<std::net::Ipv4Addr>().is_ok());
    dns.dedup();
    if !dns.is_empty() {
        out.insert("INTERNAL_IP4_DNS".into(), dns.join(" "));
    }
    if let Some(d) = domain {
        out.insert("CISCO_DEF_DOMAIN".into(), d);
    }

    // Routes the server pushed (or the profile lists): split includes.
    let mut n = 0;
    for i in 1..=512 {
        let (Some(net), Some(mask)) = (get(&format!("route_network_{i}")), get(&format!("route_netmask_{i}"))) else { break };
        let Some(len) = ipv4_mask_len(&mask) else { continue };
        if len == 0 {
            continue; // a default route: TunSplit's full-tunnel setting decides
        }
        out.insert(format!("CISCO_SPLIT_INC_{n}_ADDR"), net);
        out.insert(format!("CISCO_SPLIT_INC_{n}_MASKLEN"), len.to_string());
        n += 1;
    }
    out.insert("CISCO_SPLIT_INC".into(), n.to_string());
    out
}

fn send(env: BTreeMap<String, String>) -> i32 {
    let body = match serde_json::to_vec(&HookRequest { env }) {
        Ok(b) => b,
        Err(_) => return 3,
    };
    let mut pipe = None;
    for _ in 0..50 {
        match std::fs::OpenOptions::new().read(true).write(true).open(HOOK_PIPE) {
            Ok(p) => {
                pipe = Some(p);
                break;
            }
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(100)),
        }
    }
    let Some(mut pipe) = pipe else {
        eprintln!("MultiVPN hook: the service pipe is not available");
        return 4;
    };
    let mut frame = (body.len() as u32).to_le_bytes().to_vec();
    frame.extend_from_slice(&body);
    if pipe.write_all(&frame).is_err() {
        return 5;
    }
    let mut hdr = [0u8; 4];
    if pipe.read_exact(&mut hdr).is_err() {
        return 6;
    }
    let n = u32::from_le_bytes(hdr) as usize;
    if n > 64 * 1024 {
        return 7;
    }
    let mut buf = vec![0u8; n];
    if pipe.read_exact(&mut buf).is_err() {
        return 8;
    }
    match serde_json::from_slice::<HookReply>(&buf) {
        Ok(r) if r.ok => 0,
        Ok(r) => {
            eprintln!("MultiVPN hook: {}", r.message);
            1
        }
        Err(_) => 9,
    }
}

/// Write the hook script next to the service exe if it is missing or differs.
pub fn ensure_script() -> std::io::Result<std::path::PathBuf> {
    let exe = std::env::current_exe()?;
    let path = exe.with_file_name(SCRIPT_NAME);
    if std::fs::read_to_string(&path).ok().as_deref() != Some(SCRIPT) {
        std::fs::write(&path, SCRIPT)?;
    }
    Ok(path)
}

/// Parsed configuration from a `connect` / `reconnect` event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelConfig {
    pub tun_index: Option<u32>,
    pub tun_name: Option<String>,
    pub address: std::net::Ipv4Addr,
    pub prefix_len: u8,
    pub mtu: Option<u32>,
    pub dns: Vec<std::net::IpAddr>,
    pub gateway: Option<std::net::IpAddr>,
    pub split_include: Vec<multivpn_core::IpNet>,
    pub split_exclude: Vec<multivpn_core::IpNet>,
    pub banner: Option<String>,
}

fn split_list(env: &BTreeMap<String, String>, kind: &str) -> Vec<multivpn_core::IpNet> {
    let n: usize = env.get(&format!("CISCO_SPLIT_{kind}")).and_then(|v| v.parse().ok()).unwrap_or(0);
    (0..n.min(512))
        .filter_map(|i| {
            let addr: std::net::Ipv4Addr = env.get(&format!("CISCO_SPLIT_{kind}_{i}_ADDR"))?.parse().ok()?;
            let len: u8 = env.get(&format!("CISCO_SPLIT_{kind}_{i}_MASKLEN"))?.parse().ok()?;
            // Servers sometimes send host bits; normalise instead of rejecting.
            let masked = if len == 0 { 0 } else { u32::from(addr) & (u32::MAX << (32 - u32::from(len.min(32)))) };
            multivpn_core::IpNet::new(std::net::IpAddr::V4(masked.into()), len.min(32)).ok()
        })
        .collect()
}

pub fn parse_config(env: &BTreeMap<String, String>) -> Result<TunnelConfig, String> {
    let address: std::net::Ipv4Addr =
        env.get("INTERNAL_IP4_ADDRESS").ok_or("no INTERNAL_IP4_ADDRESS")?.parse().map_err(|_| "bad INTERNAL_IP4_ADDRESS")?;
    let prefix_len = match env.get("INTERNAL_IP4_NETMASKLEN").and_then(|v| v.parse::<u8>().ok()) {
        Some(n) if n <= 32 => n,
        _ => env
            .get("INTERNAL_IP4_NETMASK")
            .and_then(|m| m.parse::<std::net::Ipv4Addr>().ok())
            .map(|m| u32::from(m).count_ones() as u8)
            .unwrap_or(32),
    };
    Ok(TunnelConfig {
        tun_index: env.get("TUNIDX").and_then(|v| v.parse().ok()),
        tun_name: env.get("TUNDEV").cloned(),
        address,
        prefix_len,
        mtu: env.get("INTERNAL_IP4_MTU").and_then(|v| v.parse().ok()).filter(|m| (576..=9000).contains(m)),
        dns: env
            .get("INTERNAL_IP4_DNS")
            .map(|v| v.split_whitespace().filter_map(|s| s.parse().ok()).take(4).collect())
            .unwrap_or_default(),
        gateway: env.get("VPNGATEWAY").and_then(|v| v.parse().ok()),
        split_include: split_list(env, "INC"),
        split_exclude: split_list(env, "EXC"),
        banner: env.get("CISCO_BANNER").cloned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn parses_real_ocserv_environment() {
        // Values captured from the Docker ocserv test bed (2026-12-03).
        let e = env(&[
            ("reason", "connect"),
            ("TUNDEV", "MultiVPN-poc"),
            ("TUNIDX", "61"),
            ("INTERNAL_IP4_ADDRESS", "10.211.0.50"),
            ("INTERNAL_IP4_NETMASK", "255.255.255.0"),
            ("INTERNAL_IP4_NETMASKLEN", "24"),
            ("INTERNAL_IP4_MTU", "1472"),
            ("INTERNAL_IP4_DNS", "10.210.0.53"),
            ("CISCO_SPLIT_INC", "1"),
            ("CISCO_SPLIT_INC_0_ADDR", "10.210.0.0"),
            ("CISCO_SPLIT_INC_0_MASKLEN", "24"),
            ("VPNGATEWAY", "127.0.0.1"),
        ]);
        let c = parse_config(&e).unwrap();
        assert_eq!(c.address.to_string(), "10.211.0.50");
        assert_eq!(c.prefix_len, 24);
        assert_eq!(c.mtu, Some(1472));
        assert_eq!(c.tun_index, Some(61));
        assert_eq!(c.dns, vec!["10.210.0.53".parse::<std::net::IpAddr>().unwrap()]);
        assert_eq!(c.split_include, vec!["10.210.0.0/24".parse().unwrap()]);
        assert!(c.split_exclude.is_empty());
    }

    #[test]
    fn tolerates_host_bits_and_bad_values() {
        let e = env(&[
            ("INTERNAL_IP4_ADDRESS", "10.0.0.5"),
            ("INTERNAL_IP4_NETMASK", "255.255.0.0"),
            ("INTERNAL_IP4_MTU", "99999"),
            ("CISCO_SPLIT_INC", "2"),
            ("CISCO_SPLIT_INC_0_ADDR", "10.1.2.3"),
            ("CISCO_SPLIT_INC_0_MASKLEN", "16"),
            ("CISCO_SPLIT_INC_1_ADDR", "junk"),
            ("CISCO_SPLIT_INC_1_MASKLEN", "8"),
        ]);
        let c = parse_config(&e).unwrap();
        assert_eq!(c.prefix_len, 16);
        assert_eq!(c.mtu, None);
        assert_eq!(c.split_include, vec!["10.1.0.0/16".parse().unwrap()]);
        assert!(parse_config(&env(&[("INTERNAL_IP4_ADDRESS", "x")])).is_err());
    }

    #[test]
    fn translates_openvpn_route_up_environment() {
        let e = env(&[
            ("script_type", "route-up"),
            ("dev", "MultiVPN-office"),
            ("ifconfig_local", "10.8.0.6"),
            ("ifconfig_netmask", "255.255.255.0"),
            ("tun_mtu", "1500"),
            ("trusted_ip", "203.0.113.9"),
            ("foreign_option_1", "dhcp-option DNS 10.8.0.1"),
            ("foreign_option_2", "dhcp-option DOMAIN corp.example"),
            ("foreign_option_3", "dhcp-option DNS fd00::1"),
            ("route_network_1", "10.20.0.0"),
            ("route_netmask_1", "255.255.0.0"),
            ("route_network_2", "0.0.0.0"),
            ("route_netmask_2", "0.0.0.0"),
            ("route_network_3", "192.168.50.0"),
            ("route_netmask_3", "255.255.255.0"),
            ("MULTIVPN_PROFILE", "office"),
            ("MULTIVPN_TOKEN", "abc"),
            ("PATH", "C:\\Windows"),
        ]);
        let t = from_openvpn(&e);
        assert_eq!(t["reason"], "connect");
        assert!(!t.contains_key("PATH"));
        let c = parse_config(&t).unwrap();
        assert_eq!(c.address.to_string(), "10.8.0.6");
        assert_eq!(c.prefix_len, 24);
        assert_eq!(c.mtu, Some(1500));
        assert_eq!(c.dns, vec!["10.8.0.1".parse::<std::net::IpAddr>().unwrap()]);
        assert_eq!(c.gateway, Some("203.0.113.9".parse().unwrap()));
        assert_eq!(c.split_include, vec!["10.20.0.0/16".parse().unwrap(), "192.168.50.0/24".parse().unwrap()], "default route skipped");
        assert_eq!(t["CISCO_DEF_DOMAIN"], "corp.example");
        assert_eq!(t["MULTIVPN_TOKEN"], "abc");
    }

    #[test]
    fn openvpn_net30_and_dns_option() {
        let t = from_openvpn(&env(&[
            ("script_type", "route-up"),
            ("ifconfig_local", "10.8.0.10"),
            ("ifconfig_remote", "10.8.0.9"),
            ("dns_server_0_address_1", "10.8.0.1"),
        ]));
        let c = parse_config(&t).unwrap();
        assert_eq!(c.prefix_len, 32);
        assert_eq!(c.dns.len(), 1);
        assert!(c.split_include.is_empty());
        assert_eq!(from_openvpn(&env(&[("script_type", "down")]))["reason"], "disconnect");
    }

    #[test]
    fn relays_only_known_variables() {
        assert!(wanted("CISCO_SPLIT_INC_3_ADDR"));
        assert!(!wanted("CISCO_SPLIT_INC_IP6_0_ADDR"));
        assert!(!wanted("PATH"));
        assert!(!wanted("USERPROFILE"));
    }
}
