//! Secret values and log redaction.
//!
//! - [`Secret`] never prints its contents and is zeroed when dropped.
//! - [`Redactor`] scrubs log text: known secret values registered at runtime
//!   (the password just sent to OpenConnect, the session cookie it printed)
//!   plus pattern-based scrubbing of things that look like credentials.
//!
//! Every line from OpenConnect passes through a `Redactor` before it is
//! written to a log or sent to the GUI.

use std::fmt;

use zeroize::Zeroize;

/// A secret string. `Debug`/`Display` show `<redacted>`; memory is zeroed on drop.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    /// The only way to read the value; keep the borrow short.
    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl<'de> serde::Deserialize<'de> for Secret {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(Secret)
    }
}

/// Serialises the real value: only used on the authenticated IPC channel
/// from GUI to service. Never derive Serialize on a type that is logged.
impl serde::Serialize for Secret {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

pub const MASK: &str = "<redacted>";

/// Keys whose values are always masked, matched case-insensitively and
/// followed by `=`, `:` or whitespace.
const SENSITIVE_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pass",
    "secret",
    "token",
    "otp",
    "cookie",
    "set-cookie",
    "webvpn",
    "webvpnlogin",
    "session-token",
    "authorization",
    "proxy-authorization",
    "private_key",
    "key-password",
    "passcode",
    "pin",
];

#[derive(Default)]
pub struct Redactor {
    known: Vec<Secret>,
}

impl Redactor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a concrete value to scrub wherever it appears. Values shorter
    /// than 4 characters are ignored to avoid shredding ordinary text; such
    /// short values are still caught by the key patterns.
    pub fn register(&mut self, value: &str) {
        if value.chars().count() >= 4 && !self.known.iter().any(|k| k.expose() == value) {
            self.known.push(Secret::new(value));
            // Longest first so overlapping secrets are fully covered.
            self.known.sort_by_key(|k| std::cmp::Reverse(k.expose().len()));
        }
    }

    pub fn redact(&self, line: &str) -> String {
        let mut out = line.to_string();
        for k in &self.known {
            if out.contains(k.expose()) {
                out = out.replace(k.expose(), MASK);
            }
        }
        let out = redact_pem(&out);
        let out = redact_keys(&out);
        redact_bearer(&out)
    }
}

/// Mask PEM private key blocks, including a block cut off at end of line.
fn redact_pem(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find("-----BEGIN") {
        let header_end = rest[start..].find("-----\n").or_else(|| rest[start + 10..].find("-----").map(|i| i + 10));
        let is_key = rest[start..].split("-----").nth(1).is_some_and(|h| h.contains("PRIVATE KEY"));
        if !is_key || header_end.is_none() {
            out.push_str(&rest[..start + 10]);
            rest = &rest[start + 10..];
            continue;
        }
        out.push_str(&rest[..start]);
        out.push_str(MASK);
        match rest[start..].find("-----END") {
            Some(e) => {
                let after_end = &rest[start + e + 8..];
                let close = after_end.find("-----").map(|i| i + 5).unwrap_or(after_end.len());
                rest = &after_end[close..];
            }
            None => rest = "",
        }
    }
    out.push_str(rest);
    out
}

/// Mask `key=value`, `key: value`, `key value`, and `--key=value` forms.
fn redact_keys(s: &str) -> String {
    let lower = s.to_ascii_lowercase();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    'outer: while i < s.len() {
        for key in SENSITIVE_KEYS {
            if lower[i..].starts_with(key) && boundary_before(bytes, i) {
                let mut j = i + key.len();
                // Separator: optional spaces, then '=' or ':' (or at least one space).
                let sep_start = j;
                while j < s.len() && bytes[j] == b' ' {
                    j += 1;
                }
                let has_sep = if j < s.len() && (bytes[j] == b'=' || bytes[j] == b':') {
                    j += 1;
                    while j < s.len() && bytes[j] == b' ' {
                        j += 1;
                    }
                    true
                } else {
                    j > sep_start
                };
                // Avoid "password prompt" style prose: require a value that is
                // not a plain lower-case English word when the separator is a space.
                if !has_sep || j >= s.len() {
                    continue;
                }
                let mut end = value_end(bytes, j);
                if end == j {
                    continue;
                }
                // "Authorization: Bearer <token>" — the scheme and the token are one value.
                let v = &s[j..end];
                if (v.eq_ignore_ascii_case("bearer") || v.eq_ignore_ascii_case("basic"))
                    && end + 1 < s.len()
                    && bytes[end] == b' '
                {
                    end = value_end(bytes, end + 1);
                }
                let value = &s[j..end];
                let spaced_only = bytes[sep_start..j].iter().all(|b| *b == b' ');
                if spaced_only && value.bytes().all(|b| b.is_ascii_lowercase()) {
                    continue;
                }
                out.push_str(&s[i..j]);
                out.push_str(MASK);
                i = end;
                continue 'outer;
            }
        }
        let ch = s[i..].chars().next().expect("in bounds");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn boundary_before(b: &[u8], i: usize) -> bool {
    i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_')
}

/// A value runs until whitespace, ';', ',', '&' or a closing quote.
fn value_end(b: &[u8], start: usize) -> usize {
    let quoted = b[start] == b'"' || b[start] == b'\'';
    let mut j = start + usize::from(quoted);
    while j < b.len() {
        let c = b[j];
        if quoted {
            if c == b[start] {
                return j + 1;
            }
        } else if c.is_ascii_whitespace() || c == b';' || c == b',' || c == b'&' {
            break;
        }
        j += 1;
    }
    j
}

/// Standalone "Bearer xyz" / "Basic xyz" (the Authorization header form is
/// handled by `redact_keys`).
fn redact_bearer(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    loop {
        let next = ["Bearer ", "Basic "]
            .iter()
            .filter_map(|sch| rest.find(sch).map(|p| (p, sch.len())))
            .min();
        let Some((pos, len)) = next else {
            out.push_str(rest);
            return out;
        };
        out.push_str(&rest[..pos + len]);
        let tail = &rest[pos + len..];
        let end = if tail.is_empty() { 0 } else { value_end(tail.as_bytes(), 0) };
        let token = &tail[..end];
        out.push_str(if token.is_empty() || token == MASK { token } else { MASK });
        rest = &tail[end..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_never_prints() {
        let s = Secret::new("hunter2");
        assert_eq!(format!("{s:?}"), "<redacted>");
        assert_eq!(format!("{s}"), "<redacted>");
        assert_eq!(s.expose(), "hunter2");
        #[derive(Debug)]
        #[allow(dead_code)]
        struct Holder {
            password: Secret,
        }
        assert!(!format!("{:?}", Holder { password: s.clone() }).contains("hunter2"));
    }

    #[test]
    fn known_values_scrubbed_anywhere() {
        let mut r = Redactor::new();
        r.register("S3cr3t!Pass");
        r.register("abc"); // too short; ignored
        let line = "auth failed for user bob with S3cr3t!Pass at gateway";
        assert_eq!(r.redact(line), "auth failed for user bob with <redacted> at gateway");
        assert!(r.redact("abc").contains("abc"));
    }

    #[test]
    fn key_value_forms() {
        let r = Redactor::new();
        let cases = [
            ("password=hunter2", "password=<redacted>"),
            ("Password: Hunter2", "Password: <redacted>"),
            ("--cookie=AB12CD34", "--cookie=<redacted>"),
            ("Set-Cookie: webvpn=AB12CD34; path=/", "Set-Cookie: <redacted>; path=/"),
            ("webvpn=0123ABCD@4567@89", "webvpn=<redacted>"),
            ("got token \"abc def\" ok", "got token <redacted> ok"),
            ("OTP=123456&next=1", "OTP=<redacted>&next=1"),
            ("session-token: 0xDEADBEEF", "session-token: <redacted>"),
        ];
        for (input, want) in cases {
            assert_eq!(r.redact(input), want, "input: {input}");
        }
    }

    #[test]
    fn ordinary_text_untouched() {
        let r = Redactor::new();
        for s in [
            "Please enter your password",
            "password prompt shown",
            "Connected as 10.210.0.5, using SSL + DTLS",
            "Got CONNECT response: HTTP/1.1 200 OK",
            "compass heading 3",
            "spinner",
            "",
        ] {
            assert_eq!(r.redact(s), s);
        }
    }

    #[test]
    fn pem_private_keys_masked() {
        let r = Redactor::new();
        let s = "key: -----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY----- tail";
        let out = r.redact(s);
        assert!(!out.contains("MIIEow"), "{out}");
        assert!(out.ends_with(" tail"), "{out}");
        let cert = "-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----";
        assert_eq!(r.redact(cert), cert, "certificates are public");
        let cut = "-----BEGIN PRIVATE KEY-----\nMIIEvQ";
        assert!(!r.redact(cut).contains("MIIEvQ"));
    }

    #[test]
    fn bearer_tokens() {
        let r = Redactor::new();
        assert_eq!(r.redact("Authorization: Bearer eyJhbGciOi"), "Authorization: <redacted>");
        assert_eq!(r.redact("header Bearer eyJhbGciOi x"), "header Bearer <redacted> x");
    }

    #[test]
    fn unicode_safe() {
        let r = Redactor::new();
        assert_eq!(r.redact("пароль ✓ password=ü1"), "пароль ✓ password=<redacted>");
    }
}
