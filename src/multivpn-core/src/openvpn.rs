//! OpenVPN client configurations (`.ovpn` files).
//!
//! The service runs OpenVPN as SYSTEM, so an imported file is never passed
//! through as-is. [`sanitize`] keeps only options from an allow-list of
//! client settings and refuses anything that would run a program, load a
//! plugin, include another file or read a file from disk. Certificates and
//! keys must be embedded (`<ca>…</ca>` blocks), which is how OpenVPN Connect
//! and most servers export profiles. Routing and DNS options are removed:
//! TunSplit applies them itself, per profile.

use crate::validation::is_valid_server;

/// Largest configuration accepted (real profiles are a few KB).
pub const MAX_CONFIG: usize = 64 * 1024;

/// What TunSplit needs to know about a configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OvpnInfo {
    /// First `remote` host.
    pub host: String,
    pub port: u16,
    /// "udp" or "tcp".
    pub proto: String,
    /// `auth-user-pass`: the server also asks for a user name and password.
    pub needs_password: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sanitized {
    /// The configuration OpenVPN will read, minus anything removed.
    pub config: String,
    pub info: OvpnInfo,
    /// Options removed because TunSplit handles them itself (for display).
    pub removed: Vec<String>,
}

/// Embedded blocks that may appear in a client file.
const INLINE_OK: &[&str] = &["ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "extra-certs", "pkcs12", "crl-verify", "secret", "peer-fingerprint"];

/// Options whose argument names a file. Accepted only when the content is embedded.
const FILE_ARG: &[&str] = &["ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "extra-certs", "pkcs12", "crl-verify", "secret", "dh"];

/// Options removed silently: TunSplit sets routes, DNS and the adapter
/// itself, and logging goes to TunSplit's own log.
const REMOVED: &[&str] = &[
    "block-outside-dns",
    "register-dns",
    "ip-win32",
    "dev-node",
    "windows-driver",
    "route-method",
    "route-delay",
    "redirect-gateway",
    "redirect-private",
    "dhcp-renew",
    "dhcp-release",
    "dhcp-pre-release",
    "tap-sleep",
    "show-net-up",
    "auth-retry",
    "log",
    "log-append",
    "status",
    "status-version",
    "writepid",
    "daemon",
    "service",
    "machine-readable-output",
    "management",
    "management-hold",
    "management-query-passwords",
    "management-query-proxy",
    "management-query-remote",
    "management-forget-disconnect",
    "management-signal",
    "management-up-down",
    "management-client",
    "management-client-auth",
    "management-external-key",
    "management-external-cert",
    "user",
    "group",
    "nice",
    "mlock",
    "suppress-timestamps",
    "syslog",
    "echo",
    "setenv-safe",
];

/// Options that run programs, load code or touch files as SYSTEM.
const REFUSED: &[&str] = &[
    "up",
    "down",
    "route-up",
    "route-pre-down",
    "ipchange",
    "tls-verify",
    "tls-export-cert",
    "client-connect",
    "client-disconnect",
    "learn-address",
    "auth-user-pass-verify",
    "plugin",
    "script-security",
    "config",
    "cd",
    "chroot",
    "tmp-dir",
    "iproute",
    "askpass",
    "replay-persist",
    "engine",
    "providers",
    "cryptoapicert",
    "http-proxy-user-pass",
];

/// Ordinary client options that are passed through.
const ALLOWED: &[&str] = &[
    "client",
    "tls-client",
    "pull",
    "dev",
    "dev-type",
    "proto",
    "remote",
    "remote-random",
    "remote-random-hostname",
    "port",
    "rport",
    "lport",
    "nobind",
    "bind",
    "float",
    "resolv-retry",
    "persist-key",
    "persist-tun",
    "persist-remote-ip",
    "persist-local-ip",
    "remote-cert-tls",
    "remote-cert-ku",
    "remote-cert-eku",
    "ns-cert-type",
    "verify-x509-name",
    "x509-username-field",
    "auth",
    "auth-nocache",
    "auth-user-pass",
    "cipher",
    "data-ciphers",
    "data-ciphers-fallback",
    "ncp-ciphers",
    "ncp-disable",
    "tls-version-min",
    "tls-version-max",
    "tls-cipher",
    "tls-ciphersuites",
    "tls-groups",
    "tls-cert-profile",
    "tls-timeout",
    "tls-exit",
    "key-direction",
    "key-method",
    "verb",
    "mute",
    "mute-replay-warnings",
    "explicit-exit-notify",
    "reneg-sec",
    "reneg-bytes",
    "reneg-pkts",
    "hand-window",
    "tran-window",
    "ping",
    "ping-restart",
    "ping-exit",
    "ping-timer-rem",
    "keepalive",
    "inactive",
    "connect-retry",
    "connect-retry-max",
    "connect-timeout",
    "server-poll-timeout",
    "tun-mtu",
    "tun-mtu-extra",
    "link-mtu",
    "mssfix",
    "fragment",
    "mtu-disc",
    "sndbuf",
    "rcvbuf",
    "txqueuelen",
    "fast-io",
    "comp-lzo",
    "compress",
    "allow-compression",
    "route",
    "route-ipv6",
    "route-metric",
    "route-gateway",
    "route-nopull",
    "dhcp-option",
    "dns",
    "pull-filter",
    "ignore-unknown-option",
    "push-peer-info",
    "http-proxy",
    "http-proxy-option",
    "http-proxy-retry",
    "http-proxy-timeout",
    "socks-proxy",
    "socks-proxy-retry",
    "tun-ipv6",
    "topology",
    "replay-window",
    "single-session",
    "block-ipv6",
    "disable-dco",
    "allow-pull-fqdn",
    "auth-token-user",
    "dh",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "ca",
    "cert",
    "key",
    "extra-certs",
    "pkcs12",
    "crl-verify",
    "secret",
    "peer-fingerprint",
    "setenv",
    "opt-verify",
    "max-routes",
    "route-ipv6-gateway",
    "ifconfig-ipv6",
    "remote-cert-ku",
    "verify-hash",
    "auth-token",
    "compat-mode",
];

/// Split an OpenVPN config line into words, honouring double and single
/// quotes and backslash escapes the way OpenVPN's `parse_line` does.
pub fn words(line: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (None, c) if c.is_whitespace() => {
                if in_word {
                    out.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            (None, '#' | ';') if !in_word => break,
            (None, '"' | '\'') => {
                quote = Some(c);
                in_word = true;
            }
            (Some(q), c) if c == q => quote = None,
            (q, '\\') if q != Some('\'') => {
                in_word = true;
                match chars.next() {
                    Some(n) => cur.push(n),
                    None => return Err("line ends with a backslash".into()),
                }
            }
            (_, c) => {
                in_word = true;
                cur.push(c);
            }
        }
    }
    if quote.is_some() {
        return Err("unbalanced quotes".into());
    }
    if in_word {
        out.push(cur);
    }
    Ok(out)
}

/// Quote one value for an OpenVPN config file.
pub fn quote(v: &str) -> String {
    let mut s = String::with_capacity(v.len() + 2);
    s.push('"');
    for c in v.chars() {
        if c == '"' || c == '\\' {
            s.push('\\');
        }
        s.push(c);
    }
    s.push('"');
    s
}

enum Verdict {
    Keep,
    Remove,
    Refuse(String),
}

fn judge(w: &[String], inline: &[String]) -> Verdict {
    let name = w[0].trim_start_matches("--").to_ascii_lowercase();
    let n = name.as_str();
    if REFUSED.contains(&n) {
        return Verdict::Refuse(format!("the option '{n}' runs a program or reads files, which TunSplit does not allow"));
    }
    if REMOVED.contains(&n) {
        return Verdict::Remove;
    }
    if !ALLOWED.contains(&n) {
        return Verdict::Refuse(format!("the option '{n}' is not supported"));
    }
    if FILE_ARG.contains(&n) {
        let embedded = w.get(1).is_none_or(|a| a == "[inline]") && inline.iter().any(|b| b == n);
        if !embedded {
            return Verdict::Refuse(format!(
                "'{n}' points to a file. Export the profile with certificates and keys embedded (OpenVPN Connect and most servers do this)"
            ));
        }
    }
    match n {
        "dev" | "dev-type" if !w.get(1).is_some_and(|d| d.to_ascii_lowercase().starts_with("tun")) => {
            Verdict::Refuse("only 'dev tun' profiles are supported (not TAP bridging)".into())
        }
        // TunSplit asks for the password and supplies its own auth-user-pass line.
        "auth-user-pass" => Verdict::Remove,
        "http-proxy" if w.len() > 3 && !matches!(w[3].as_str(), "auto" | "auto-nct" | "none") => {
            Verdict::Refuse("'http-proxy' with a password file is not supported".into())
        }
        "socks-proxy" if w.len() > 3 => Verdict::Refuse("'socks-proxy' with a password file is not supported".into()),
        "setenv" => {
            // `setenv opt <option…>`: an option OpenVPN may ignore. Judge the wrapped option.
            if w.get(1).is_some_and(|x| x.eq_ignore_ascii_case("opt")) && w.len() > 2 {
                match judge(&w[2..], inline) {
                    Verdict::Keep => Verdict::Keep,
                    _ => Verdict::Remove,
                }
            } else if w.get(1).is_some_and(|x| x.starts_with("MULTIVPN_")) {
                Verdict::Refuse("reserved variable".into())
            } else {
                Verdict::Keep
            }
        }
        _ => Verdict::Keep,
    }
}

/// Check and clean an OpenVPN client configuration.
pub fn sanitize(text: &str) -> Result<Sanitized, String> {
    if text.len() > MAX_CONFIG {
        return Err(format!("the file is larger than {} KB; this is not an OpenVPN profile", MAX_CONFIG / 1024));
    }
    let text = crate::model::strip_bom(text);
    if text.contains('\0') {
        return Err("the file contains binary data; this is not an OpenVPN profile".into());
    }
    let lines: Vec<&str> = text.lines().collect();

    // First pass: embedded blocks (an option may come before or after its block).
    let mut inline = Vec::new();
    let mut open: Option<String> = None;
    for (i, raw) in lines.iter().enumerate() {
        let l = raw.trim();
        match &open {
            Some(name) if l.eq_ignore_ascii_case(&format!("</{name}>")) => open = None,
            Some(_) => {}
            None => {
                if let Some(name) = l.strip_prefix('<').and_then(|r| r.strip_suffix('>')).filter(|n| !n.starts_with('/')) {
                    let name = name.to_ascii_lowercase();
                    if name == "connection" {
                        return Err(format!("line {}: <connection> blocks are not supported yet", i + 1));
                    }
                    if name != "auth-user-pass" && !INLINE_OK.contains(&name.as_str()) {
                        return Err(format!("line {}: the embedded block <{name}> is not supported", i + 1));
                    }
                    inline.push(name.clone());
                    open = Some(name);
                }
            }
        }
    }
    if let Some(name) = open {
        return Err(format!("the embedded block <{name}> is never closed"));
    }

    let mut out = String::new();
    let mut removed = Vec::new();
    let mut remote: Option<(String, Option<u16>, Option<String>)> = None;
    let (mut port, mut proto) = (None::<u16>, None::<String>);
    let mut needs_password = false;
    let mut block: Option<String> = None;
    for (i, raw) in lines.iter().enumerate() {
        let l = raw.trim();
        if let Some(name) = block.clone() {
            if name != "auth-user-pass" {
                out.push_str(l);
                out.push('\n');
            }
            if l.eq_ignore_ascii_case(&format!("</{name}>")) {
                block = None;
            }
            continue;
        }
        if let Some(name) = l.strip_prefix('<').and_then(|r| r.strip_suffix('>')) {
            let name = name.to_ascii_lowercase();
            if name == "auth-user-pass" {
                needs_password = true;
                removed.push("auth-user-pass (embedded password; TunSplit asks for it)".into());
            } else {
                out.push_str(l);
                out.push('\n');
            }
            block = Some(name);
            continue;
        }
        if l.is_empty() || l.starts_with('#') || l.starts_with(';') {
            continue;
        }
        if l.chars().any(|c| c.is_control() && c != '\t') {
            return Err(format!("line {}: contains control characters", i + 1));
        }
        let w = words(l).map_err(|e| format!("line {}: {e}", i + 1))?;
        if w.is_empty() {
            continue;
        }
        let name = w[0].trim_start_matches("--").to_ascii_lowercase();
        match judge(&w, &inline) {
            Verdict::Refuse(why) => return Err(format!("line {}: {why}", i + 1)),
            Verdict::Remove => {
                if name == "auth-user-pass" {
                    needs_password = true;
                    if w.len() == 1 {
                        continue; // re-added at the end
                    }
                }
                if !removed.contains(&name) {
                    removed.push(name);
                }
                continue;
            }
            Verdict::Keep => {}
        }
        match name.as_str() {
            "remote" if remote.is_none() => {
                let host = w.get(1).ok_or_else(|| format!("line {}: 'remote' needs a server address", i + 1))?.clone();
                let p = match w.get(2) {
                    Some(v) => Some(v.parse::<u16>().ok().filter(|p| *p != 0).ok_or_else(|| format!("line {}: bad port '{v}'", i + 1))?),
                    None => None,
                };
                remote = Some((host, p, w.get(3).cloned()));
            }
            "port" | "rport" => port = w.get(1).and_then(|v| v.parse().ok()),
            "proto" => proto = w.get(1).cloned(),
            "auth-user-pass" => needs_password = true,
            _ => {}
        }
        out.push_str(l);
        out.push('\n');
    }
    if needs_password {
        // A bare marker; the service replaces it with its own password file.
        out.push_str("auth-user-pass\n");
    }
    let (host, rport, rproto) = remote.ok_or("the profile has no 'remote' server line")?;
    if !is_valid_server(&host) || host.contains('/') || host.starts_with("https://") {
        return Err(format!("the server address '{host}' is not a valid host name or IP address"));
    }
    let proto = rproto.or(proto).unwrap_or_else(|| "udp".into()).to_ascii_lowercase();
    let proto = if proto.starts_with("tcp") { "tcp" } else { "udp" }.to_string();
    Ok(Sanitized { config: out, info: OvpnInfo { host, port: rport.or(port).unwrap_or(1194), proto, needs_password }, removed })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Shape of an OpenVPN Connect / Access Server profile (keys shortened).
    const CONNECT: &str = "client\r\nproto udp\r\nexplicit-exit-notify\r\nremote vpn.example.com 22940\r\ndev tun\r\nresolv-retry infinite\r\nnobind\r\npersist-key\r\npersist-tun\r\nremote-cert-tls server\r\nverify-x509-name server_abc name\r\nauth SHA256\r\nauth-nocache\r\ncipher AES-128-GCM\r\nignore-unknown-option data-ciphers\r\ndata-ciphers AES-128-GCM\r\nncp-ciphers AES-128-GCM\r\ntls-client\r\ntls-version-min 1.2\r\ntls-cipher TLS-ECDHE-ECDSA-WITH-AES-128-GCM-SHA256\r\ntls-ciphersuites TLS_AES_128_GCM_SHA256\r\nignore-unknown-option block-outside-dns\r\nsetenv opt block-outside-dns # Prevent Windows 10 DNS leak\r\nverb 3\r\n<tls-crypt-v2>\r\n-----BEGIN OpenVPN tls-crypt-v2 client key-----\r\nAAAA\r\n-----END OpenVPN tls-crypt-v2 client key-----\r\n</tls-crypt-v2>\r\n<key>\r\n-----BEGIN PRIVATE KEY-----\r\nBBBB\r\n-----END PRIVATE KEY-----\r\n</key>\r\n<cert>\r\n-----BEGIN CERTIFICATE-----\r\nCCCC\r\n-----END CERTIFICATE-----\r\n</cert>\r\n<ca>\r\n-----BEGIN CERTIFICATE-----\r\nDDDD\r\n-----END CERTIFICATE-----\r\n</ca>\r\n";

    #[test]
    fn accepts_an_openvpn_connect_profile() {
        let s = sanitize(CONNECT).unwrap();
        assert_eq!(s.info, OvpnInfo { host: "vpn.example.com".into(), port: 22940, proto: "udp".into(), needs_password: false });
        assert!(s.config.contains("<tls-crypt-v2>\n-----BEGIN OpenVPN tls-crypt-v2 client key-----\nAAAA\n"), "{}", s.config);
        assert!(s.config.contains("</ca>\n"));
        assert!(s.config.contains("verify-x509-name server_abc name\n"));
        assert!(!s.config.contains("setenv opt block-outside-dns"), "DNS blocking would break split DNS");
        assert!(s.removed.contains(&"setenv".to_string()) || s.removed.iter().any(|r| r.contains("setenv")), "{:?}", s.removed);
    }

    #[test]
    fn cleaning_twice_changes_nothing() {
        // Validation relies on this: a stored configuration is already clean.
        for text in [CONNECT, "client\nremote vpn.example.com\nauth-user-pass x\n<auth-user-pass>\nme\npw\n</auth-user-pass>\n# c\n\nverb 3\n"] {
            let once = sanitize(text).unwrap();
            let twice = sanitize(&once.config).unwrap();
            assert_eq!(once.config, twice.config);
            assert_eq!(once.info, twice.info);
        }
    }

    #[test]
    fn refuses_options_that_run_programs_or_read_files() {
        for bad in [
            "up C:\\x.bat",
            "route-up \"calc.exe\"",
            "plugin openvpn-plugin-x.dll",
            "script-security 2",
            "config other.ovpn",
            "ca C:\\Users\\me\\ca.crt",
            "tls-verify cmd",
            "dev tap",
            "management 127.0.0.1 7505",
            "cryptoapicert \"SUBJ:me\"",
            "totally-unknown-option 1",
        ] {
            let text = format!("client\nremote vpn.example.com 1194\n{bad}\n");
            let r = sanitize(&text);
            // management is removed, not refused.
            if bad.starts_with("management") {
                assert!(r.is_ok(), "{bad}");
                assert!(!r.unwrap().config.contains("management"));
            } else {
                assert!(r.is_err(), "{bad} should be refused");
            }
        }
    }

    #[test]
    fn routing_and_dns_options_are_removed() {
        let s = sanitize("client\nremote 203.0.113.5\nredirect-gateway def1\nblock-outside-dns\ndev-node X\nlog C:\\x.log\nroute 10.0.0.0 255.0.0.0\n").unwrap();
        assert!(!s.config.contains("redirect-gateway"));
        assert!(!s.config.contains("block-outside-dns"));
        assert!(!s.config.contains("dev-node"));
        assert!(!s.config.contains("log "));
        assert!(s.config.contains("route 10.0.0.0 255.0.0.0"), "server routes are kept (TunSplit decides)");
        assert_eq!(s.info.port, 1194);
        assert_eq!(s.info.host, "203.0.113.5");
    }

    #[test]
    fn password_profiles_are_detected_and_files_dropped() {
        let s = sanitize("client\nremote vpn.example.com 443 tcp\nauth-user-pass C:\\secret.txt\n").unwrap();
        assert!(s.info.needs_password);
        assert_eq!(s.info.proto, "tcp");
        assert!(!s.config.contains("secret.txt"));
        let s = sanitize("client\nremote vpn.example.com\nauth-user-pass\n<auth-user-pass>\nme\nhunter2\n</auth-user-pass>\n").unwrap();
        assert!(s.info.needs_password);
        assert!(!s.config.contains("hunter2"), "embedded passwords are never kept");
    }

    #[test]
    fn rejects_malformed_files() {
        assert!(sanitize("client\nproto udp\n").is_err(), "no remote");
        assert!(sanitize("client\nremote vpn.example.com\n<ca>\nxx\n").is_err(), "unclosed block");
        assert!(sanitize("client\nremote vpn.example.com\n<connection>\nremote a\n</connection>\n").is_err());
        assert!(sanitize("client\nremote \"vpn.example.com;calc\"\n").is_err());
        assert!(sanitize(&"x".repeat(MAX_CONFIG + 1)).is_err());
        assert!(sanitize("client\nremote vpn.example.com\nca\n").is_err(), "ca without an embedded block");
    }

    #[test]
    fn words_follow_openvpn_quoting() {
        assert_eq!(words(r#"route-up "\"C:/Program Files/x.exe\" hook""#).unwrap(), vec!["route-up", r#""C:/Program Files/x.exe" hook"#]);
        assert_eq!(words("remote a 1 # comment").unwrap(), vec!["remote", "a", "1"]);
        assert_eq!(words("a 'b c' d").unwrap(), vec!["a", "b c", "d"]);
        assert!(words("a \"b").is_err());
        assert_eq!(words(&format!("x {}", quote(r#"C:/a "b"\c"#))).unwrap()[1], r#"C:/a "b"\c"#);
    }
}
