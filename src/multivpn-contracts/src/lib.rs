//! IPC protocol between the unprivileged desktop app and the service.
//!
//! Transport: a named pipe whose DACL admits only SYSTEM, Administrators and
//! the interactive user group; the service additionally checks the client's
//! token (see SECURITY.md). Framing: 4-byte little-endian length, then UTF-8
//! JSON. Every incoming frame is size-checked, parsed with unknown fields
//! rejected, and then semantically validated by [`parse_request`] before the
//! service acts on it. There is no "run command" message: the service only
//! performs the fixed operations below.

use std::net::IpAddr;

use multivpn_core::domain::HostName;
use multivpn_core::model::Profile;
use multivpn_core::state::ConnectionState;
use multivpn_core::validation::{is_valid_id, validate_profile};
use multivpn_security::Secret;
use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u32 = 1;
pub const PIPE_NAME: &str = r"\\.\pipe\MultiVpnManager.v1";
/// Upper bound for one frame in either direction.
pub const MAX_FRAME: usize = 256 * 1024;
const MAX_AUTH_FIELDS: usize = 16;
const MAX_AUTH_VALUE: usize = 4096;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope<T> {
    pub version: u32,
    /// Client-chosen correlation id echoed in the response.
    pub id: u64,
    pub body: T,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", rename_all_fields = "camelCase", deny_unknown_fields)]
pub enum Request {
    // Unit-like variants are written `Name {}` so serde rejects unknown
    // fields for them too (deny_unknown_fields ignores true unit variants
    // inside internally tagged enums).
    Ping {},
    GetStatus {},
    ListProfiles {},
    SaveProfile { profile: Box<Profile> },
    DeleteProfile { profile_id: String },
    Connect { profile_id: String },
    Disconnect { profile_id: String },
    Reconnect { profile_id: String },
    ConnectAll {},
    DisconnectAll {},
    /// Answer an authentication form the service relayed from OpenConnect.
    SubmitAuth { profile_id: String, form_id: u64, fields: Vec<AuthField> },
    CancelAuth { profile_id: String, form_id: u64 },
    PreviewPolicy {},
    TestDestination { target: String },
    GetRoutes {},
    GetLogs { profile_id: Option<String>, max_lines: u32 },
    ExportDiagnostics {},
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthField {
    pub name: String,
    pub value: Secret,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Response {
    Ok,
    Pong { service_version: String },
    Error { code: ErrorCode, message: String },
    Status { sessions: Vec<SessionStatus>, routing_engine: EngineStatus },
    Profiles { profiles: Vec<Profile> },
    AuthPrompt(AuthPrompt),
    Destination(DestinationReport),
    Logs { lines: Vec<String> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ErrorCode {
    BadRequest,
    UnsupportedVersion,
    Unauthorized,
    NotFound,
    Conflict,
    Busy,
    Internal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionStatus {
    pub profile_id: String,
    pub state: ConnectionState,
    pub adapter_name: Option<String>,
    pub adapter_guid: Option<String>,
    pub tunnel_ipv4: Option<String>,
    pub tunnel_ipv6: Option<String>,
    pub connected_since_unix: Option<u64>,
    pub bytes_in: Option<u64>,
    pub bytes_out: Option<u64>,
    pub route_count: u32,
    /// True only when WFP enforcement is installed *and* verified.
    pub leak_protection_active: bool,
    pub last_error: Option<String>,
    /// Counts connection attempts for this profile. The app compares it with
    /// the value it saw when Connect was pressed, so an old attempt's
    /// "Failed" is not mistaken for the result of the new one.
    #[serde(default)]
    pub attempt: u64,
    /// A sign-in question the server asked during the connection (a
    /// one-time code, FortiToken, or the password again after a typo). The
    /// app shows it and answers with SubmitAuth using its form id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_prompt: Option<AuthPrompt>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineStatus {
    pub default_route_interface: Option<String>,
    pub default_route_ok: bool,
    pub conflicts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthPrompt {
    pub profile_id: String,
    pub form_id: u64,
    pub banner: Option<String>,
    pub fields: Vec<AuthPromptField>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthPromptField {
    pub name: String,
    pub label: String,
    pub secret: bool,
    pub choices: Vec<String>,
    /// May be left empty (e.g. a FortiToken code: empty asks for a push).
    #[serde(default)]
    pub optional: bool,
    /// Shown under the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// Predicted vs observed are separate on purpose (requirements §14).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DestinationReport {
    pub target: String,
    pub predicted_profile: Option<String>,
    pub matched_rule: Option<String>,
    pub explanation: String,
    pub dns_resolver: Option<String>,
    pub resolved: Vec<String>,
    pub observed_interface: Option<String>,
    pub observed_next_hop: Option<String>,
    pub connection_test: Option<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    #[error("frame of {0} bytes exceeds the {MAX_FRAME}-byte limit")]
    TooLarge(usize),
    #[error("malformed request: {0}")]
    Malformed(String),
    #[error("unsupported protocol version {0}")]
    Version(u32),
    #[error("invalid {field}: {reason}")]
    Invalid { field: &'static str, reason: String },
}

impl IpcError {
    pub fn code(&self) -> ErrorCode {
        match self {
            IpcError::Version(_) => ErrorCode::UnsupportedVersion,
            _ => ErrorCode::BadRequest,
        }
    }
}

fn invalid(field: &'static str, reason: impl Into<String>) -> IpcError {
    IpcError::Invalid { field, reason: reason.into() }
}

fn check_id(field: &'static str, id: &str) -> Result<(), IpcError> {
    if is_valid_id(id) { Ok(()) } else { Err(invalid(field, "not a valid profile id")) }
}

/// Destination tester input: a hostname or an IP address, nothing else.
pub fn parse_target(t: &str) -> Result<Target, IpcError> {
    let t = t.trim();
    if let Ok(ip) = t.parse::<IpAddr>() {
        return Ok(Target::Ip(ip));
    }
    HostName::parse(t).map(Target::Host).map_err(|e| invalid("target", e.to_string()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Ip(IpAddr),
    Host(HostName),
}

/// Size-check, parse and validate one request frame.
pub fn parse_request(frame: &[u8]) -> Result<Envelope<Request>, IpcError> {
    if frame.len() > MAX_FRAME {
        return Err(IpcError::TooLarge(frame.len()));
    }
    // Errors from serde can quote input; keep only the category and position.
    let env: Envelope<Request> = serde_json::from_slice(frame).map_err(|e| {
        IpcError::Malformed(format!("{:?} error at line {} column {}", e.classify(), e.line(), e.column()))
    })?;
    if env.version != PROTOCOL_VERSION {
        return Err(IpcError::Version(env.version));
    }
    validate(&env.body)?;
    Ok(env)
}

fn validate(r: &Request) -> Result<(), IpcError> {
    match r {
        Request::Ping {}
        | Request::GetStatus {}
        | Request::ListProfiles {}
        | Request::ConnectAll {}
        | Request::DisconnectAll {}
        | Request::PreviewPolicy {}
        | Request::GetRoutes {}
        | Request::ExportDiagnostics {} => Ok(()),
        Request::DeleteProfile { profile_id }
        | Request::Connect { profile_id }
        | Request::Disconnect { profile_id }
        | Request::Reconnect { profile_id }
        | Request::CancelAuth { profile_id, .. } => check_id("profileId", profile_id),
        Request::SaveProfile { profile } => {
            let report = validate_profile(profile);
            if let Some(e) = report.errors().next() {
                return Err(invalid("profile", format!("{}: {}", e.field, e.message)));
            }
            Ok(())
        }
        Request::SubmitAuth { profile_id, fields, .. } => {
            check_id("profileId", profile_id)?;
            if fields.len() > MAX_AUTH_FIELDS {
                return Err(invalid("fields", format!("at most {MAX_AUTH_FIELDS} fields")));
            }
            for f in fields {
                let name_ok = (1..=64).contains(&f.name.len())
                    && f.name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
                if !name_ok {
                    return Err(invalid("fields", "field name must be 1-64 of [A-Za-z0-9_-]"));
                }
                // Values go to OpenConnect's stdin line by line: no newlines or NULs.
                let v = f.value.expose();
                if v.len() > MAX_AUTH_VALUE || v.contains(['\n', '\r', '\0']) {
                    return Err(invalid("fields", format!("value for '{}' is too long or has line breaks", f.name)));
                }
            }
            Ok(())
        }
        Request::TestDestination { target } => parse_target(target).map(|_| ()),
        Request::GetLogs { profile_id, max_lines } => {
            if let Some(id) = profile_id {
                check_id("profileId", id)?;
            }
            if *max_lines == 0 || *max_lines > 10_000 {
                return Err(invalid("maxLines", "must be 1-10000"));
            }
            Ok(())
        }
    }
}

/// Length-prefixed frame encoding.
pub fn encode_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, IpcError> {
    let body = serde_json::to_vec(msg).map_err(|e| IpcError::Malformed(e.to_string()))?;
    if body.len() > MAX_FRAME {
        return Err(IpcError::TooLarge(body.len()));
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Reads the declared length from a 4-byte header, rejecting oversize frames
/// before any body bytes are buffered.
pub fn frame_len(header: [u8; 4]) -> Result<usize, IpcError> {
    let n = u32::from_le_bytes(header) as usize;
    if n > MAX_FRAME { Err(IpcError::TooLarge(n)) } else { Ok(n) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(body: &str) -> Result<Envelope<Request>, IpcError> {
        parse_request(format!(r#"{{"version":1,"id":7,"body":{body}}}"#).as_bytes())
    }

    #[test]
    fn accepts_valid_requests() {
        assert!(matches!(req(r#"{"op":"ping"}"#).unwrap().body, Request::Ping {}));
        assert!(matches!(req(r#"{"op":"connect","profileId":"office-vpn"}"#).unwrap().body, Request::Connect { .. }));
        assert!(req(r#"{"op":"testDestination","target":"abc.example.com"}"#).is_ok());
        assert!(req(r#"{"op":"testDestination","target":"10.20.5.10"}"#).is_ok());
        assert!(req(r#"{"op":"getLogs","profileId":null,"maxLines":200}"#).is_ok());
    }

    #[test]
    fn rejects_unknown_ops_fields_and_versions() {
        assert!(matches!(req(r#"{"op":"runCommand","cmd":"calc"}"#), Err(IpcError::Malformed(_))));
        assert!(matches!(req(r#"{"op":"ping","extra":1}"#), Err(IpcError::Malformed(_))));
        let r = parse_request(br#"{"version":2,"id":1,"body":{"op":"ping"}}"#);
        assert!(matches!(r, Err(IpcError::Version(2))));
        assert!(matches!(parse_request(b"not json"), Err(IpcError::Malformed(_))));
    }

    #[test]
    fn rejects_injection_in_ids_and_targets() {
        for id in ["../x", "a b", "A", "a;calc", ""] {
            let body = format!(r#"{{"op":"disconnect","profileId":{}}}"#, serde_json::to_string(id).unwrap());
            assert!(matches!(req(&body), Err(IpcError::Invalid { field: "profileId", .. })), "{id}");
        }
        for t in ["a b.com", "x.com;calc", "*.example.com", "10.0.0.0/8", "http://x"] {
            let body = format!(r#"{{"op":"testDestination","target":{}}}"#, serde_json::to_string(t).unwrap());
            assert!(req(&body).is_err(), "{t}");
        }
    }

    #[test]
    fn auth_fields_validated_and_never_logged() {
        let ok = req(r#"{"op":"submitAuth","profileId":"a","formId":3,"fields":[{"name":"password","value":"hunter2"}]}"#).unwrap();
        let dbg = format!("{ok:?}");
        assert!(!dbg.contains("hunter2"), "{dbg}");
        if let Request::SubmitAuth { fields, .. } = &ok.body {
            assert_eq!(fields[0].value.expose(), "hunter2");
        } else {
            panic!()
        }
        let nl = req(r#"{"op":"submitAuth","profileId":"a","formId":3,"fields":[{"name":"password","value":"x\nsecond-line"}]}"#);
        assert!(matches!(nl, Err(IpcError::Invalid { field: "fields", .. })));
        let badname = req(r#"{"op":"submitAuth","profileId":"a","formId":3,"fields":[{"name":"pa ss","value":"x"}]}"#);
        assert!(badname.is_err());
    }

    #[test]
    fn malformed_error_does_not_echo_input() {
        let err = req(r#"{"op":"submitAuth","profileId":"a","formId":"hunter2-secret","fields":[]}"#).unwrap_err();
        assert!(!err.to_string().contains("hunter2"), "{err}");
    }

    #[test]
    fn save_profile_runs_full_validation() {
        let mut p = Profile::new("a", "A", "vpn.example.com");
        p.server = "vpn.example.com && calc".into();
        let body = serde_json::json!({"op":"saveProfile","profile":p}).to_string();
        assert!(matches!(req(&body), Err(IpcError::Invalid { field: "profile", .. })));
    }

    #[test]
    fn size_limits() {
        let big = vec![b' '; MAX_FRAME + 1];
        assert!(matches!(parse_request(&big), Err(IpcError::TooLarge(_))));
        assert!(frame_len(((MAX_FRAME + 1) as u32).to_le_bytes()).is_err());
        assert_eq!(frame_len(10u32.to_le_bytes()).unwrap(), 10);
        let f = encode_frame(&Response::Ok).unwrap();
        assert_eq!(frame_len(f[..4].try_into().unwrap()).unwrap(), f.len() - 4);
        assert!(req(r#"{"op":"getLogs","profileId":null,"maxLines":0}"#).is_err());
    }
}
