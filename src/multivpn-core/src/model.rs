//! Configuration model. Serialises to the JSON shape in requirements §9.
//!
//! Secrets never live in this model: `credential_ref` names an entry in
//! Windows Credential Manager, owned by the security crate.

use serde::{Deserialize, Serialize};

use crate::cidr::{CidrError, IpNet};
use crate::domain::{DomainError, HostName, WildcardDomain};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppConfig {
    #[serde(default = "default_connection")]
    pub default_connection: String,
    #[serde(default)]
    pub profiles: Vec<Profile>,
}

fn default_connection() -> String {
    "direct".into()
}

impl Default for AppConfig {
    fn default() -> Self {
        Self { default_connection: default_connection(), profiles: Vec::new() }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    #[default]
    Anyconnect,
    Nc,
    Pulse,
    Gp,
    F5,
    Fortinet,
    Array,
    /// OpenVPN (OpenVPN Connect, Access Server, community servers). Run by
    /// the bundled OpenVPN 2.6 engine instead of OpenConnect.
    Openvpn,
}

impl Protocol {
    /// The value for OpenConnect's `--protocol=` (and the config name).
    pub fn openconnect_name(self) -> &'static str {
        match self {
            Protocol::Anyconnect => "anyconnect",
            Protocol::Nc => "nc",
            Protocol::Pulse => "pulse",
            Protocol::Gp => "gp",
            Protocol::F5 => "f5",
            Protocol::Fortinet => "fortinet",
            Protocol::Array => "array",
            Protocol::Openvpn => "openvpn",
        }
    }

    /// Only AnyConnect is the initial priority (requirements §7); others
    /// are accepted in config but flagged until verified.
    pub fn is_verified(self) -> bool {
        matches!(self, Protocol::Anyconnect | Protocol::Openvpn)
    }

    pub fn is_openvpn(self) -> bool {
        self == Protocol::Openvpn
    }

    /// The program that runs this protocol, for messages.
    pub fn engine_name(self) -> &'static str {
        if self.is_openvpn() { "OpenVPN" } else { "OpenConnect" }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RoutingMode {
    /// Only the profile's rules (and accepted server split routes) go via the tunnel.
    #[default]
    Split,
    /// Server-pushed default route is honoured. Rejected if another profile is also full.
    Full,
}

/// What happens to a profile's protected destinations while it is down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum FallbackPolicy {
    /// Block (WFP) until the tunnel is back. Default per requirements §12.
    #[default]
    Block,
    /// Explicit user opt-in only.
    AllowDirect,
}

/// How server-pushed split-include routes are treated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum ServerRoutePolicy {
    /// Install server split routes as well as the user's rules.
    #[default]
    Accept,
    /// Install only routes that are also covered by the user's rules.
    UserRulesOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum CertValidation {
    /// System trust store plus optional pinned server hash.
    #[default]
    Strict,
    /// Trust only the configured CA file (plus pin, if given).
    CustomCa,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum AuthMethod {
    #[default]
    Password,
    PasswordOtp,
    Certificate,
    /// SAML / browser auth through OpenConnect's external browser support.
    ExternalBrowser,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    #[default]
    Info,
    Debug,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReconnectSettings {
    pub enabled: bool,
    pub initial_delay_secs: u32,
    pub max_delay_secs: u32,
    /// 0 = unlimited.
    pub max_attempts: u32,
}

impl Default for ReconnectSettings {
    fn default() -> Self {
        Self { enabled: true, initial_delay_secs: 2, max_delay_secs: 300, max_attempts: 0 }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RuleKind {
    /// Exact hostname.
    Domain,
    /// `*.example.com`.
    Wildcard,
    /// Single IPv4 or IPv6 address.
    Ip,
    /// IPv4 or IPv6 prefix.
    Cidr,
    /// Prefix that must never go through this profile, even if a wider
    /// rule or server route covers it.
    Exclude,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(rename = "type")]
    pub kind: RuleKind,
    pub value: String,
}

/// A rule after parsing; what the policy engine works with.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Matcher {
    Exact(HostName),
    Wildcard(WildcardDomain),
    Prefix(IpNet),
    Exclude(IpNet),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuleError {
    #[error(transparent)]
    Domain(#[from] DomainError),
    #[error(transparent)]
    Cidr(#[from] CidrError),
    #[error("'{0}' is a prefix; use a 'cidr' rule for ranges")]
    IpRuleHasPrefix(String),
}

impl Rule {
    pub fn new(kind: RuleKind, value: impl Into<String>) -> Self {
        Self { kind, value: value.into() }
    }

    pub fn parse(&self) -> Result<Matcher, RuleError> {
        Ok(match self.kind {
            RuleKind::Domain => Matcher::Exact(HostName::parse(&self.value)?),
            RuleKind::Wildcard => Matcher::Wildcard(WildcardDomain::parse(&self.value)?),
            RuleKind::Ip => {
                let net: IpNet = self.value.parse()?;
                if !net.is_host() {
                    return Err(RuleError::IpRuleHasPrefix(self.value.clone()));
                }
                Matcher::Prefix(net)
            }
            RuleKind::Cidr => Matcher::Prefix(self.value.parse()?),
            RuleKind::Exclude => Matcher::Exclude(self.value.parse()?),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Profile {
    /// Stable identifier: lower-case a-z, 0-9 and '-', 1-32 chars.
    pub id: String,
    pub name: String,
    /// Hostname, IP, or https URL (path allowed, e.g. a group URL).
    pub server: String,
    /// More gateways for the same VPN (FortiClient's "redundant gateways"):
    /// tried in order when the connection to the current one fails.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backup_servers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default)]
    pub protocol: Protocol,
    #[serde(default)]
    pub routing_mode: RoutingMode,
    #[serde(default)]
    pub auto_connect: bool,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub rules: Vec<Rule>,

    // Authentication
    #[serde(default)]
    pub auth_method: AuthMethod,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Name of a Credential Manager entry. Never the secret itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<String>,
    /// Authentication group (AnyConnect) or realm (Fortinet: sent as the
    /// login URL path, like https://gateway/<realm>).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_group: Option<String>,

    // Certificates
    #[serde(default)]
    pub cert_validation: CertValidation,
    /// Pinned server cert, OpenConnect `--servercert` format (e.g. "pin-sha256:...").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_cert_pin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert_path: Option<String>,
    /// Credential Manager entry for the client key's passphrase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key_credential_ref: Option<String>,

    // Protocol / transport
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    #[serde(default = "yes")]
    pub dtls_enabled: bool,
    #[serde(default)]
    pub reconnect: ReconnectSettings,
    #[serde(default = "default_timeout")]
    pub connect_timeout_secs: u32,

    // DNS
    /// Overrides the server-pushed DNS servers for this profile's namespaces.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_servers: Vec<std::net::IpAddr>,

    // Policy
    #[serde(default)]
    pub fallback: FallbackPolicy,
    #[serde(default)]
    pub server_routes: ServerRoutePolicy,
    /// Higher wins when the user explicitly resolves an overlap (§11).
    /// `None` means overlaps with this profile are rejected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    #[serde(default)]
    pub log_level: LogLevel,

    /// OpenVPN only: the imported client configuration, already checked by
    /// [`crate::openvpn::sanitize`]. It holds the client certificate and key,
    /// so it is kept out of exports; the service stores its copy in a folder
    /// only SYSTEM and Administrators can read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openvpn_config: Option<String>,
}

fn yes() -> bool {
    true
}

fn default_timeout() -> u32 {
    30
}

impl Profile {
    /// The gateways to try, main one first.
    pub fn gateways(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.server.as_str()).chain(self.backup_servers.iter().map(String::as_str))
    }

    /// Minimal profile with defaults for everything optional.
    pub fn new(id: &str, name: &str, server: &str) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            server: server.into(),
            backup_servers: Vec::new(),
            port: None,
            protocol: Protocol::default(),
            routing_mode: RoutingMode::default(),
            auto_connect: false,
            enabled: true,
            rules: Vec::new(),
            auth_method: AuthMethod::default(),
            username: None,
            credential_ref: None,
            auth_group: None,
            cert_validation: CertValidation::default(),
            server_cert_pin: None,
            ca_cert_path: None,
            client_cert_path: None,
            client_key_credential_ref: None,
            user_agent: None,
            mtu: None,
            dtls_enabled: true,
            reconnect: ReconnectSettings::default(),
            connect_timeout_secs: default_timeout(),
            dns_servers: Vec::new(),
            fallback: FallbackPolicy::default(),
            server_routes: ServerRoutePolicy::default(),
            priority: None,
            log_level: LogLevel::default(),
            openvpn_config: None,
        }
    }

    pub fn with_rule(mut self, kind: RuleKind, value: &str) -> Self {
        self.rules.push(Rule::new(kind, value));
        self
    }

    /// Adapter name used for this profile's tunnel, e.g. "MultiVPN-office-vpn".
    /// Derived from the immutable id so renaming a profile keeps the adapter.
    pub fn adapter_name(&self) -> String {
        format!("MultiVPN-{}", self.id)
    }

    /// Copy suitable for export: credential references removed (§7).
    pub fn without_secrets(&self) -> Self {
        let mut p = self.clone();
        p.credential_ref = None;
        p.client_key_credential_ref = None;
        // The OpenVPN configuration embeds the private key.
        p.openvpn_config = None;
        p
    }

    /// Copy for "duplicate profile": new id, same settings, no credentials.
    pub fn duplicate(&self, new_id: &str) -> Self {
        let mut p = self.without_secrets();
        // A copy on the same PC may keep the OpenVPN configuration.
        p.openvpn_config = self.openvpn_config.clone();
        p.id = new_id.into();
        p.name = format!("{} (copy)", self.name);
        p.auto_connect = false;
        p
    }
}

/// Drop a leading UTF-8 byte-order mark (Notepad and Windows PowerShell 5.1
/// write one).
pub fn strip_bom(s: &str) -> &str {
    s.strip_prefix('\u{feff}').unwrap_or(s)
}

impl AppConfig {
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(strip_bom(s))
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("config serialises")
    }

    pub fn profile(&self, id: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.id == id)
    }

    pub fn export_without_secrets(&self) -> Self {
        Self {
            default_connection: self.default_connection.clone(),
            profiles: self.profiles.iter().map(Profile::without_secrets).collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_with_byte_order_mark_loads() {
        let json = format!("\u{feff}{}", AppConfig::default().to_json());
        assert!(AppConfig::from_json(&json).is_ok());
    }

    const SAMPLE: &str = r#"{
      "defaultConnection": "direct",
      "profiles": [
        { "id": "office-vpn", "name": "Office VPN", "server": "vpn.example.com",
          "protocol": "anyconnect", "routingMode": "split", "autoConnect": false,
          "rules": [
            { "type": "domain", "value": "abc.example.com" },
            { "type": "wildcard", "value": "*.example.com" },
            { "type": "cidr", "value": "192.168.10.0/24" } ] },
        { "id": "client-vpn", "name": "Client VPN", "server": "vpn.example2.com",
          "protocol": "anyconnect", "routingMode": "split", "autoConnect": false,
          "rules": [
            { "type": "wildcard", "value": "*.example2.com" },
            { "type": "cidr", "value": "10.20.0.0/16" } ] } ]
    }"#;

    #[test]
    fn parses_requirements_example() {
        let cfg = AppConfig::from_json(SAMPLE).unwrap();
        assert_eq!(cfg.profiles.len(), 2);
        let p = cfg.profile("office-vpn").unwrap();
        assert_eq!(p.rules.len(), 3);
        assert_eq!(p.fallback, FallbackPolicy::Block, "block is the default");
        assert!(p.reconnect.enabled);
        assert_eq!(p.adapter_name(), "MultiVPN-office-vpn");
        assert!(matches!(p.rules[1].parse().unwrap(), Matcher::Wildcard(_)));
    }

    #[test]
    fn roundtrip_is_stable() {
        let cfg = AppConfig::from_json(SAMPLE).unwrap();
        let again = AppConfig::from_json(&cfg.to_json()).unwrap();
        assert_eq!(cfg, again);
    }

    #[test]
    fn unknown_fields_rejected() {
        let bad = r#"{"profiles":[{"id":"a","name":"A","server":"s","password":"hunter2"}]}"#;
        let err = AppConfig::from_json(bad).unwrap_err().to_string();
        assert!(err.contains("unknown field `password`"), "{err}");
    }

    #[test]
    fn export_strips_credentials() {
        let mut p = Profile::new("a", "A", "vpn.a");
        p.credential_ref = Some("MultiVPN/a".into());
        p.client_key_credential_ref = Some("MultiVPN/a/key".into());
        let cfg = AppConfig { profiles: vec![p], ..Default::default() };
        let out = cfg.export_without_secrets().to_json();
        assert!(!out.contains("credentialRef"), "{out}");
        assert!(!out.contains("MultiVPN/a"));
    }

    #[test]
    fn duplicate_gets_new_identity() {
        let mut p = Profile::new("a", "A", "vpn.a");
        p.credential_ref = Some("x".into());
        p.auto_connect = true;
        let d = p.duplicate("a-2");
        assert_eq!(d.id, "a-2");
        assert_eq!(d.name, "A (copy)");
        assert!(d.credential_ref.is_none());
        assert!(!d.auto_connect);
    }

    #[test]
    fn backup_gateways_are_optional_and_listed_after_the_main_one() {
        let cfg = AppConfig::from_json(SAMPLE).unwrap();
        assert!(!cfg.to_json().contains("backupServers"), "unchanged for existing configs");
        let mut p = Profile::new("a", "A", "vpn1.example.com");
        p.backup_servers = vec!["vpn2.example.com".into()];
        assert_eq!(p.gateways().collect::<Vec<_>>(), ["vpn1.example.com", "vpn2.example.com"]);
        let back = AppConfig::from_json(&AppConfig { profiles: vec![p.clone()], ..Default::default() }.to_json()).unwrap();
        assert_eq!(back.profiles[0], p);
    }

    #[test]
    fn ip_rule_must_be_single_host() {
        assert!(Rule::new(RuleKind::Ip, "10.20.5.10").parse().is_ok());
        assert!(Rule::new(RuleKind::Ip, "fd00::5").parse().is_ok());
        assert!(matches!(Rule::new(RuleKind::Ip, "10.20.0.0/16").parse(), Err(RuleError::IpRuleHasPrefix(_))));
    }
}
