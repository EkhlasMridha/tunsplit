//! Hostname normalisation and exact/wildcard matching.
//!
//! Semantics (documented in NETWORKING_DESIGN.md):
//! - `abc.example.com` matches only that name.
//! - `*.example.com` matches any name *below* example.com at any depth
//!   (`a.example.com`, `x.y.example.com`) but **not** `example.com` itself.
//!   Add an exact rule for the apex if it is needed.
//! - Matching is case-insensitive and ignores one trailing dot.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DomainError {
    #[error("hostname is empty")]
    Empty,
    #[error("hostname '{0}' is longer than 253 characters")]
    TooLong(String),
    #[error("label '{label}' in '{name}' is invalid (1-63 chars of a-z, 0-9, '-', '_', not starting or ending with '-')")]
    BadLabel { name: String, label: String },
    #[error("'{0}': a wildcard is only allowed as the whole first label, as in '*.example.com'")]
    BadWildcard(String),
    #[error("'{0}' is too broad: a wildcard needs at least two labels after '*.'")]
    TooBroad(String),
    #[error("'{0}' looks like an IP address; use an IP or CIDR rule instead")]
    LooksLikeIp(String),
}

/// A validated, lower-case hostname without a trailing dot.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HostName(String);

impl HostName {
    pub fn parse(input: &str) -> Result<Self, DomainError> {
        let name = normalise(input)?;
        if name.contains('*') {
            return Err(DomainError::BadWildcard(input.trim().to_string()));
        }
        validate_labels(&name)?;
        Ok(Self(name))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HostName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// `*.suffix` pattern; stores the suffix without the `*.`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WildcardDomain {
    suffix: String,
}

impl WildcardDomain {
    pub fn parse(input: &str) -> Result<Self, DomainError> {
        let name = normalise(input)?;
        let Some(suffix) = name.strip_prefix("*.") else {
            return Err(DomainError::BadWildcard(input.trim().to_string()));
        };
        if suffix.contains('*') {
            return Err(DomainError::BadWildcard(input.trim().to_string()));
        }
        validate_labels(suffix)?;
        // `*.com` would capture an entire TLD; refuse it.
        if suffix.split('.').count() < 2 {
            return Err(DomainError::TooBroad(input.trim().to_string()));
        }
        Ok(Self { suffix: suffix.to_string() })
    }

    pub fn suffix(&self) -> &str {
        &self.suffix
    }

    /// Number of labels in the suffix; used for "most specific wins".
    pub fn specificity(&self) -> usize {
        self.suffix.split('.').count()
    }

    pub fn matches(&self, host: &HostName) -> bool {
        let h = host.as_str();
        h.len() > self.suffix.len() + 1
            && h.ends_with(&self.suffix)
            && h.as_bytes()[h.len() - self.suffix.len() - 1] == b'.'
    }

    /// Whether this namespace and another wildcard share any possible name.
    pub fn overlaps(&self, other: &WildcardDomain) -> bool {
        is_same_or_below(&self.suffix, &other.suffix) || is_same_or_below(&other.suffix, &self.suffix)
    }

    /// The NRPT namespace string for this wildcard (".example.com").
    pub fn nrpt_namespace(&self) -> String {
        format!(".{}", self.suffix)
    }
}

impl fmt::Display for WildcardDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "*.{}", self.suffix)
    }
}

/// True when `name` equals `base` or is a subdomain of it.
pub fn is_same_or_below(name: &str, base: &str) -> bool {
    name == base || (name.len() > base.len() && name.ends_with(base) && name.as_bytes()[name.len() - base.len() - 1] == b'.')
}

fn normalise(input: &str) -> Result<String, DomainError> {
    let trimmed = input.trim();
    let trimmed = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if trimmed.is_empty() {
        return Err(DomainError::Empty);
    }
    if trimmed.len() > 253 {
        return Err(DomainError::TooLong(trimmed.to_string()));
    }
    if trimmed.parse::<std::net::IpAddr>().is_ok() {
        return Err(DomainError::LooksLikeIp(trimmed.to_string()));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn validate_labels(name: &str) -> Result<(), DomainError> {
    for label in name.split('.') {
        let ok = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !ok {
            return Err(DomainError::BadLabel { name: name.to_string(), label: label.to_string() });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> HostName {
        HostName::parse(s).unwrap()
    }
    fn w(s: &str) -> WildcardDomain {
        WildcardDomain::parse(s).unwrap()
    }

    #[test]
    fn hostnames_normalise() {
        assert_eq!(h("ABC.Example.COM.").as_str(), "abc.example.com");
        assert_eq!(h("  db_1.corp.local ").as_str(), "db_1.corp.local");
        assert_eq!(h("intranet").as_str(), "intranet");
    }

    #[test]
    fn hostnames_reject_bad() {
        assert_eq!(HostName::parse(""), Err(DomainError::Empty));
        assert!(matches!(HostName::parse("a..b"), Err(DomainError::BadLabel { .. })));
        assert!(matches!(HostName::parse("-a.b"), Err(DomainError::BadLabel { .. })));
        assert!(matches!(HostName::parse("a b.c"), Err(DomainError::BadLabel { .. })));
        assert!(matches!(HostName::parse("a;rm -rf.c"), Err(DomainError::BadLabel { .. })));
        assert!(matches!(HostName::parse("*.a.b"), Err(DomainError::BadWildcard(_))));
        assert!(matches!(HostName::parse("10.1.2.3"), Err(DomainError::LooksLikeIp(_))));
        assert!(matches!(HostName::parse(&"a".repeat(64)), Err(DomainError::BadLabel { .. })));
        assert!(matches!(HostName::parse(&format!("{}.com", "a.".repeat(130))), Err(DomainError::TooLong(_))));
    }

    #[test]
    fn wildcard_parse() {
        assert_eq!(w("*.Example.com").suffix(), "example.com");
        assert!(matches!(WildcardDomain::parse("example.com"), Err(DomainError::BadWildcard(_))));
        assert!(matches!(WildcardDomain::parse("a.*.example.com"), Err(DomainError::BadWildcard(_))));
        assert!(matches!(WildcardDomain::parse("*.*.example.com"), Err(DomainError::BadWildcard(_))));
        assert!(matches!(WildcardDomain::parse("*example.com"), Err(DomainError::BadWildcard(_))));
        assert!(matches!(WildcardDomain::parse("*.com"), Err(DomainError::TooBroad(_))));
    }

    #[test]
    fn wildcard_matching() {
        let wc = w("*.example.com");
        assert!(wc.matches(&h("abc.example.com")));
        assert!(wc.matches(&h("x.y.example.com")));
        assert!(!wc.matches(&h("example.com")), "apex is not matched by *.");
        assert!(!wc.matches(&h("badexample.com")), "label boundary is respected");
        assert!(!wc.matches(&h("example.com.evil.net")));
        assert!(!w("*.example2.com").matches(&h("abc.example.com")));
    }

    #[test]
    fn wildcard_overlap() {
        assert!(w("*.example.com").overlaps(&w("*.dev.example.com")));
        assert!(w("*.dev.example.com").overlaps(&w("*.example.com")));
        assert!(!w("*.example.com").overlaps(&w("*.example2.com")));
        assert_eq!(w("*.corp.example.com").specificity(), 3);
        assert_eq!(w("*.corp.example.com").nrpt_namespace(), ".corp.example.com");
    }
}
