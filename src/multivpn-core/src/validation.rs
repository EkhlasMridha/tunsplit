//! Profile and configuration validation.
//!
//! Everything that later reaches a process argument, the registry or a route
//! is checked here first, using allow-lists rather than deny-lists.

use std::collections::HashSet;

use crate::model::{AppConfig, AuthMethod, CertValidation, Profile, RoutingMode};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    pub severity: Severity,
    /// Profile id, or "" for config-wide issues.
    pub profile: String,
    /// Field name as it appears in JSON, e.g. "server" or "rules[2]".
    pub field: String,
    pub message: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Report {
    pub issues: Vec<Issue>,
}

impl Report {
    pub fn is_valid(&self) -> bool {
        !self.issues.iter().any(|i| i.severity == Severity::Error)
    }

    pub fn errors(&self) -> impl Iterator<Item = &Issue> {
        self.issues.iter().filter(|i| i.severity == Severity::Error)
    }

    pub fn warnings(&self) -> impl Iterator<Item = &Issue> {
        self.issues.iter().filter(|i| i.severity == Severity::Warning)
    }

    fn push(&mut self, severity: Severity, profile: &str, field: impl Into<String>, message: impl Into<String>) {
        self.issues.push(Issue { severity, profile: profile.into(), field: field.into(), message: message.into() });
    }
}

pub fn is_valid_id(id: &str) -> bool {
    (1..=32).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !id.starts_with('-')
        && !id.ends_with('-')
}

/// Printable, no control characters, bounded length. Used for display names,
/// user names and user agents, which may be passed to OpenConnect.
fn is_safe_text(s: &str, max: usize) -> bool {
    !s.is_empty() && s.chars().count() <= max && !s.chars().any(|c| c.is_control())
}

/// Hostname, IPv4, bracketed IPv6, optionally with https:// and a path.
/// Characters are restricted so the value is safe as a single argv element.
pub fn is_valid_server(server: &str) -> bool {
    let rest = server.strip_prefix("https://").unwrap_or(server);
    if rest.is_empty() || rest.len() > 512 {
        return false;
    }
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let host = if let Some(stripped) = hostport.strip_prefix('[') {
        // [v6] or [v6]:port
        let Some(end) = stripped.find(']') else { return false };
        if stripped[..end].parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        let after = &stripped[end + 1..];
        if !after.is_empty() && !valid_port_suffix(after) {
            return false;
        }
        None
    } else {
        let (h, port) = match hostport.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (hostport, None),
        };
        if let Some(p) = port {
            if !valid_port_suffix(&format!(":{p}")) {
                return false;
            }
        }
        Some(h)
    };
    if let Some(h) = host {
        let host_ok = h.parse::<std::net::Ipv4Addr>().is_ok() || crate::domain::HostName::parse(h).is_ok();
        if !host_ok {
            return false;
        }
    }
    path.bytes().all(|b| b.is_ascii_alphanumeric() || b"/-._~%=&?+".contains(&b))
}

fn valid_port_suffix(s: &str) -> bool {
    s.strip_prefix(':')
        .and_then(|p| p.parse::<u16>().ok())
        .is_some_and(|p| p != 0)
}

const MAX_BACKUP_SERVERS: usize = 8;

/// A FortiGate realm: one URL path segment.
pub fn is_valid_realm(r: &str) -> bool {
    (1..=64).contains(&r.len()) && r.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-~".contains(&b))
}

/// Credential Manager target names we create look like "MultiVPN/<id>[/<purpose>]".
pub fn is_valid_credential_ref(r: &str) -> bool {
    r.strip_prefix("MultiVPN/").is_some_and(|rest| {
        let mut parts = rest.split('/');
        let id_ok = parts.next().is_some_and(is_valid_id);
        let purpose_ok = parts.all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
        id_ok && purpose_ok
    })
}

pub fn validate_profile(p: &Profile) -> Report {
    let mut r = Report::default();
    let id = p.id.as_str();
    use Severity::*;

    if !is_valid_id(id) {
        r.push(Error, id, "id", "id must be 1-32 characters of a-z, 0-9 and '-', not starting or ending with '-'");
    }
    if !is_safe_text(&p.name, 64) {
        r.push(Error, id, "name", "name must be 1-64 printable characters");
    }
    if !is_valid_server(&p.server) {
        r.push(Error, id, "server", "server must be a hostname, IP address or https:// URL without spaces or shell characters");
    }
    if p.server.starts_with("http://") {
        r.push(Error, id, "server", "plain http:// servers are not allowed");
    }
    if p.backup_servers.len() > MAX_BACKUP_SERVERS {
        r.push(Error, id, "backupServers", format!("at most {MAX_BACKUP_SERVERS} backup gateways"));
    }
    for (i, b) in p.backup_servers.iter().enumerate() {
        if !is_valid_server(b) || b.starts_with("http://") {
            r.push(Error, id, format!("backupServers[{i}]"), format!("backup gateway '{b}' must be a hostname, IP address or https:// URL"));
        } else if p.gateways().filter(|g| g.eq_ignore_ascii_case(b)).count() > 1 {
            r.push(Warning, id, format!("backupServers[{i}]"), format!("gateway '{b}' is listed twice"));
        }
    }
    if p.protocol.is_openvpn() && !p.backup_servers.is_empty() {
        r.push(Error, id, "backupServers", "OpenVPN profiles take their servers from the .ovpn file");
    }
    if p.port == Some(0) {
        r.push(Error, id, "port", "port must be 1-65535");
    }
    if !p.protocol.is_verified() {
        r.push(Warning, id, "protocol", format!(
            "protocol '{}' has not been verified with TunSplit yet; AnyConnect is the supported protocol",
            p.protocol.openconnect_name()));
    }
    if let Some(u) = &p.username {
        if !is_safe_text(u, 256) {
            r.push(Error, id, "username", "username must be printable and at most 256 characters");
        }
    }
    if let Some(g) = &p.auth_group {
        if p.protocol == crate::model::Protocol::Fortinet {
            // Sent as the login URL path.
            if !is_valid_realm(g) {
                r.push(Error, id, "authGroup", "realm must be 1-64 letters, digits, '.', '_', '-' or '~'");
            } else if p.server.trim_start_matches("https://").contains('/') {
                r.push(Warning, id, "authGroup", "the server address already has a path; the realm replaces it");
            }
        } else if !is_safe_text(g, 128) {
            r.push(Error, id, "authGroup", "auth group must be printable and at most 128 characters");
        }
    }
    if let Some(ua) = &p.user_agent {
        if !is_safe_text(ua, 256) {
            r.push(Error, id, "userAgent", "user agent must be printable and at most 256 characters");
        }
    }
    for (field, cred) in [("credentialRef", &p.credential_ref), ("clientKeyCredentialRef", &p.client_key_credential_ref)] {
        if let Some(c) = cred {
            if !is_valid_credential_ref(c) {
                r.push(Error, id, field, "credential reference must look like 'MultiVPN/<profile-id>[/<purpose>]'");
            }
        }
    }
    if p.protocol.is_openvpn() {
        // Certificates and keys travel inside the OpenVPN configuration.
        if let Some(text) = &p.openvpn_config {
            match crate::openvpn::sanitize(text) {
                Ok(s) if s.config != *text => {
                    r.push(Error, id, "openvpnConfig", "the OpenVPN configuration was not cleaned by TunSplit; import the file again")
                }
                Ok(_) => {}
                Err(e) => r.push(Error, id, "openvpnConfig", format!("OpenVPN configuration: {e}")),
            }
        }
    } else if p.openvpn_config.is_some() {
        r.push(Error, id, "openvpnConfig", "only OpenVPN profiles carry an OpenVPN configuration");
    }
    match p.auth_method {
        _ if p.protocol.is_openvpn() => {}
        AuthMethod::Certificate if p.client_cert_path.is_none() => {
            r.push(Error, id, "clientCertPath", "certificate authentication needs a client certificate");
        }
        AuthMethod::Password | AuthMethod::PasswordOtp if p.username.is_none() => {
            r.push(Warning, id, "username", "no username set; you will be asked for it on every connect");
        }
        _ => {}
    }
    if p.cert_validation == CertValidation::CustomCa && p.ca_cert_path.is_none() {
        r.push(Error, id, "caCertPath", "custom CA validation needs a CA certificate file");
    }
    if let Some(pin) = &p.server_cert_pin {
        let ok = pin.strip_prefix("pin-sha256:").is_some_and(|b64| {
            b64.len() == 44 && b64.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
        }) || pin.strip_prefix("sha256:").is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()));
        if !ok {
            r.push(Error, id, "serverCertPin", "server pin must be 'pin-sha256:<base64>' or 'sha256:<64 hex chars>'");
        }
    }
    for (field, path) in [("caCertPath", &p.ca_cert_path), ("clientCertPath", &p.client_cert_path)] {
        if let Some(path) = path {
            if path.is_empty() || path.chars().any(|c| c.is_control() || c == '"') {
                r.push(Error, id, field, "certificate path contains invalid characters");
            }
        }
    }
    if let Some(mtu) = p.mtu {
        if !(576..=9000).contains(&mtu) {
            r.push(Error, id, "mtu", "MTU must be between 576 and 9000");
        } else if mtu < 1280 {
            r.push(Warning, id, "mtu", "MTU below 1280 disables IPv6 on the tunnel");
        }
    }
    if !(5..=600).contains(&p.connect_timeout_secs) {
        r.push(Error, id, "connectTimeoutSecs", "connection timeout must be 5-600 seconds");
    }
    let rc = &p.reconnect;
    if rc.initial_delay_secs == 0 || rc.initial_delay_secs > rc.max_delay_secs || rc.max_delay_secs > 3600 {
        r.push(Error, id, "reconnect", "reconnect delays must satisfy 1 <= initial <= max <= 3600 seconds");
    }
    for (i, dns) in p.dns_servers.iter().enumerate() {
        if dns.is_unspecified() || dns.is_multicast() || dns.is_loopback() {
            r.push(Error, id, format!("dnsServers[{i}]"), format!("{dns} cannot be used as a DNS server"));
        }
    }
    if p.rules.is_empty() && p.routing_mode == RoutingMode::Split {
        r.push(Warning, id, "rules", "split profile has no rules; only server-pushed routes will use this VPN");
    }
    let mut seen = HashSet::new();
    for (i, rule) in p.rules.iter().enumerate() {
        match rule.parse() {
            Ok(m) => {
                if !seen.insert(m) {
                    r.push(Warning, id, format!("rules[{i}]"), format!("duplicate rule '{}'", rule.value));
                }
            }
            Err(e) => r.push(Error, id, format!("rules[{i}]"), e.to_string()),
        }
    }
    r
}

pub fn validate_config(cfg: &AppConfig) -> Report {
    let mut r = Report::default();
    if cfg.default_connection != "direct" {
        r.push(Severity::Error, "", "defaultConnection", "only 'direct' is supported as the default connection");
    }
    let mut ids = HashSet::new();
    for p in &cfg.profiles {
        if !ids.insert(p.id.as_str()) {
            r.push(Severity::Error, &p.id, "id", format!("duplicate profile id '{}'", p.id));
        }
        r.issues.extend(validate_profile(p).issues);
    }
    let full: Vec<_> = cfg.profiles.iter().filter(|p| p.enabled && p.routing_mode == RoutingMode::Full).collect();
    if full.len() > 1 {
        for p in full {
            r.push(Severity::Error, &p.id, "routingMode", "only one enabled profile may use full-tunnel mode");
        }
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Protocol, RuleKind};

    fn ok_profile() -> Profile {
        let mut p = Profile::new("office", "Office", "vpn.example.com").with_rule(RuleKind::Cidr, "10.210.0.0/24");
        p.username = Some("alice".into());
        p
    }

    fn fields(r: &Report) -> Vec<&str> {
        r.errors().map(|i| i.field.as_str()).collect()
    }

    #[test]
    fn good_profile_passes() {
        let r = validate_profile(&ok_profile());
        assert!(r.is_valid(), "{:?}", r.issues);
        assert_eq!(r.warnings().count(), 0);
    }

    #[test]
    fn fortinet_realm_and_backup_gateways() {
        let mut p = ok_profile();
        p.protocol = Protocol::Fortinet;
        p.auth_group = Some("sslvpn-users".into());
        assert!(validate_profile(&p).is_valid());
        for bad in ["a b", "x/y", "a?b", "", "../x"] {
            p.auth_group = Some(bad.into());
            assert_eq!(fields(&validate_profile(&p)), ["authGroup"], "{bad}");
        }
        p.auth_group = Some("users".into());
        p.server = "https://vpn.example.com/old".into();
        assert!(validate_profile(&p).warnings().any(|i| i.field == "authGroup"));

        let mut p = ok_profile();
        p.backup_servers = vec!["vpn2.example.com".into(), "https://198.51.100.7:10443".into()];
        assert!(validate_profile(&p).is_valid());
        p.backup_servers.push("bad host; calc".into());
        assert_eq!(fields(&validate_profile(&p)), ["backupServers[2]"]);
        p.backup_servers = vec!["VPN.example.com".into()];
        assert!(validate_profile(&p).warnings().any(|i| i.field == "backupServers[0]"), "duplicate of the main server");
        p.backup_servers = (0..9).map(|i| format!("vpn{i}.example.com")).collect();
        assert!(fields(&validate_profile(&p)).contains(&"backupServers"));
    }

    #[test]
    fn ids() {
        assert!(is_valid_id("office-vpn"));
        assert!(!is_valid_id("Office"));
        assert!(!is_valid_id("-a"));
        assert!(!is_valid_id(""));
        assert!(!is_valid_id(&"a".repeat(33)));
        assert!(!is_valid_id("a/b"));
    }

    #[test]
    fn servers() {
        for good in ["vpn.example.com", "198.51.100.72", "vpn.example.com:8443", "https://vpn.example.com/group-a", "[2001:db8::1]:443", "https://vpn.example.com/?a=b"] {
            assert!(is_valid_server(good), "{good}");
        }
        for bad in ["", "vpn example.com", "vpn.example.com;calc", "vpn.example.com&&calc", "`x`", "vpn.example.com:0", "vpn.example.com:99999", "[zz]:443", "https://vpn/\"x", "vpn.example.com|x", "$(x)"] {
            assert!(!is_valid_server(bad), "{bad}");
        }
    }

    #[test]
    fn credential_refs() {
        assert!(is_valid_credential_ref("MultiVPN/office"));
        assert!(is_valid_credential_ref("MultiVPN/office/key"));
        assert!(!is_valid_credential_ref("office"));
        assert!(!is_valid_credential_ref("MultiVPN/Office"));
        assert!(!is_valid_credential_ref("MultiVPN/office//x"));
        assert!(!is_valid_credential_ref("hunter2"));
    }

    #[test]
    fn catches_field_errors() {
        let mut p = ok_profile();
        p.id = "Bad Id".into();
        p.server = "vpn;calc".into();
        p.mtu = Some(100);
        p.connect_timeout_secs = 0;
        p.reconnect.initial_delay_secs = 500;
        p.reconnect.max_delay_secs = 10;
        p.dns_servers = vec!["0.0.0.0".parse().unwrap()];
        p.server_cert_pin = Some("pin-sha256:short".into());
        p.rules.push(crate::model::Rule::new(RuleKind::Cidr, "10.1.1.1/8"));
        p.user_agent = Some("ua\r\nX-Injected: 1".into());
        let r = validate_profile(&p);
        let f = fields(&r);
        for expected in ["id", "server", "mtu", "connectTimeoutSecs", "reconnect", "dnsServers[0]", "serverCertPin", "rules[1]", "userAgent"] {
            assert!(f.contains(&expected), "missing {expected} in {f:?}");
        }
    }

    #[test]
    fn warnings_do_not_fail() {
        let mut p = ok_profile();
        p.protocol = Protocol::Gp;
        p.username = None;
        p.rules.push(p.rules[0].clone());
        let r = validate_profile(&p);
        assert!(r.is_valid());
        let w: Vec<_> = r.warnings().map(|i| i.field.as_str()).collect();
        assert_eq!(w, ["protocol", "username", "rules[1]"]);
    }

    #[test]
    fn cert_and_ca_requirements() {
        let mut p = ok_profile();
        p.auth_method = AuthMethod::Certificate;
        p.cert_validation = CertValidation::CustomCa;
        assert_eq!(fields(&validate_profile(&p)), ["clientCertPath", "caCertPath"]);
        p.server_cert_pin = Some(format!("sha256:{}", "a".repeat(64)));
        p.client_cert_path = Some(r"C:\certs\me.p12".into());
        p.ca_cert_path = Some(r"C:\certs\ca.pem".into());
        assert!(validate_profile(&p).is_valid());
    }

    #[test]
    fn config_level_checks() {
        let a = ok_profile();
        let mut b = ok_profile();
        b.routing_mode = RoutingMode::Full;
        let mut c = ok_profile();
        c.id = "other".into();
        c.routing_mode = RoutingMode::Full;
        let cfg = AppConfig { profiles: vec![a, b, c], ..Default::default() };
        let r = validate_config(&cfg);
        let f = fields(&r);
        assert!(f.contains(&"id"));
        assert_eq!(f.iter().filter(|x| **x == "routingMode").count(), 2);
    }
}
