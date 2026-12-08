//! DNS-derived host routes (requirements §10).
//!
//! When a name owned by a profile resolves, each A/AAAA answer becomes a
//! host route (/32 or /128) through that profile's tunnel, kept for the
//! record's TTL (clamped). This table is the source of truth the route
//! reconciler compares against the Windows route table.
//!
//! Rules:
//! - The route belongs to the profile that owns the *queried* name. CNAME
//!   targets are recorded for diagnostics only, because the whole chain was
//!   resolved by that profile's DNS server.
//! - An IP already owned by a different profile is **not** taken over;
//!   a `SharedDestinationIp` conflict is reported instead (§11: never
//!   silently route through the wrong VPN).
//! - Negative answers (NXDOMAIN/NODATA) add nothing and do not remove
//!   existing entries early; in-flight connections keep working until expiry.
//! - The table is bounded; when full, the entries closest to expiry go first.
//!
//! Time is passed in as seconds so tests are deterministic.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use crate::conflict::{Conflict, ConflictKind, Severity};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheLimits {
    pub min_ttl_secs: u64,
    pub max_ttl_secs: u64,
    pub max_entries: usize,
}

impl Default for CacheLimits {
    fn default() -> Self {
        // 60 s floor avoids route churn on TTL=0 answers; 1 day ceiling; 4096 routes.
        Self { min_ttl_secs: 60, max_ttl_secs: 86_400, max_entries: 4096 }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub profile: String,
    pub hostnames: BTreeSet<String>,
    pub cname_chain: Vec<String>,
    pub expires_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Changes {
    /// (profile, ip) routes to install.
    pub added: Vec<(String, IpAddr)>,
    /// (profile, ip) routes to remove.
    pub removed: Vec<(String, IpAddr)>,
    pub conflicts: Vec<Conflict>,
}

#[derive(Debug, Clone, Default)]
pub struct DnsRouteTable {
    limits: CacheLimits,
    entries: BTreeMap<IpAddr, Entry>,
}

pub struct Answer<'a> {
    pub profile: &'a str,
    /// The name the client asked for (lower-case, no trailing dot).
    pub queried: &'a str,
    pub cname_chain: &'a [String],
    /// (address, ttl seconds) for each A/AAAA record.
    pub records: &'a [(IpAddr, u32)],
}

impl DnsRouteTable {
    pub fn new(limits: CacheLimits) -> Self {
        Self { limits, entries: BTreeMap::new() }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, ip: &IpAddr) -> Option<&Entry> {
        self.entries.get(ip)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&IpAddr, &Entry)> {
        self.entries.iter()
    }

    /// Record an answer. Must be applied (routes installed) before the
    /// answer is released to the client when the local resolver is in use.
    pub fn record(&mut self, a: Answer<'_>, now: u64) -> Changes {
        let mut ch = Changes::default();
        for (ip, ttl) in a.records {
            let ttl = u64::from(*ttl).clamp(self.limits.min_ttl_secs, self.limits.max_ttl_secs);
            let expires_at = now.saturating_add(ttl);
            match self.entries.get_mut(ip) {
                Some(e) if e.profile == a.profile => {
                    e.hostnames.insert(a.queried.to_string());
                    e.cname_chain = a.cname_chain.to_vec();
                    e.expires_at = e.expires_at.max(expires_at);
                }
                Some(e) => {
                    let mut ids = vec![e.profile.clone(), a.profile.to_string()];
                    ids.sort();
                    ch.conflicts.push(Conflict {
                        severity: Severity::Error,
                        kind: ConflictKind::SharedDestinationIp,
                        subject: ip.to_string(),
                        message: format!(
                            "'{}' ('{}') resolved to {ip}, which is already routed for '{}' ('{}'). It stays on '{}'; traffic for '{}' to this address cannot be separated.",
                            a.queried,
                            a.profile,
                            e.hostnames.iter().next().map(String::as_str).unwrap_or("?"),
                            e.profile,
                            e.profile,
                            a.queried
                        ),
                        profiles: ids,
                    });
                }
                None => {
                    self.entries.insert(
                        *ip,
                        Entry {
                            profile: a.profile.to_string(),
                            hostnames: BTreeSet::from([a.queried.to_string()]),
                            cname_chain: a.cname_chain.to_vec(),
                            expires_at,
                        },
                    );
                    ch.added.push((a.profile.to_string(), *ip));
                }
            }
        }
        self.enforce_bound(&mut ch);
        ch
    }

    /// Drop expired entries.
    pub fn expire(&mut self, now: u64) -> Changes {
        let mut ch = Changes::default();
        self.entries.retain(|ip, e| {
            let keep = e.expires_at > now;
            if !keep {
                ch.removed.push((e.profile.clone(), *ip));
            }
            keep
        });
        ch
    }

    /// Drop everything owned by a profile (on disconnect or rule change).
    pub fn remove_profile(&mut self, profile: &str) -> Changes {
        let mut ch = Changes::default();
        self.entries.retain(|ip, e| {
            let keep = e.profile != profile;
            if !keep {
                ch.removed.push((e.profile.clone(), *ip));
            }
            keep
        });
        ch
    }

    /// Earliest expiry, so the service can sleep until then instead of polling.
    pub fn next_expiry(&self) -> Option<u64> {
        self.entries.values().map(|e| e.expires_at).min()
    }

    fn enforce_bound(&mut self, ch: &mut Changes) {
        while self.entries.len() > self.limits.max_entries {
            let victim = self
                .entries
                .iter()
                .min_by_key(|(ip, e)| (e.expires_at, **ip))
                .map(|(ip, _)| *ip)
                .expect("non-empty");
            let e = self.entries.remove(&victim).expect("present");
            // If it was added in this same batch, just cancel the add.
            if let Some(pos) = ch.added.iter().position(|(p, ip)| *ip == victim && *p == e.profile) {
                ch.added.remove(pos);
            } else {
                ch.removed.push((e.profile, victim));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn ans<'a>(profile: &'a str, q: &'a str, recs: &'a [(IpAddr, u32)]) -> Answer<'a> {
        Answer { profile, queried: q, cname_chain: &[], records: recs }
    }

    #[test]
    fn records_multiple_a_and_aaaa() {
        let mut t = DnsRouteTable::new(CacheLimits::default());
        let recs = [(ip("10.210.0.10"), 300), (ip("10.210.0.11"), 300), (ip("fd00:210::10"), 300)];
        let ch = t.record(ans("a", "web.a.vpn.test", &recs), 1000);
        assert_eq!(ch.added.len(), 3);
        assert!(ch.conflicts.is_empty());
        assert_eq!(t.get(&ip("10.210.0.10")).unwrap().expires_at, 1300);
    }

    #[test]
    fn ttl_is_clamped_and_refresh_extends() {
        let lim = CacheLimits { min_ttl_secs: 60, max_ttl_secs: 600, max_entries: 10 };
        let mut t = DnsRouteTable::new(lim);
        t.record(ans("a", "x.a.test", &[(ip("10.0.0.1"), 0)]), 0);
        assert_eq!(t.get(&ip("10.0.0.1")).unwrap().expires_at, 60);
        t.record(ans("a", "x.a.test", &[(ip("10.0.0.2"), 1_000_000)]), 0);
        assert_eq!(t.get(&ip("10.0.0.2")).unwrap().expires_at, 600);
        // Re-resolution at t=50 extends; a shorter answer never shortens.
        let ch = t.record(ans("a", "y.a.test", &[(ip("10.0.0.1"), 120)]), 50);
        assert!(ch.added.is_empty(), "already routed");
        let e = t.get(&ip("10.0.0.1")).unwrap();
        assert_eq!(e.expires_at, 170);
        assert_eq!(e.hostnames.len(), 2);
    }

    #[test]
    fn expiry_removes_and_reports() {
        let mut t = DnsRouteTable::new(CacheLimits::default());
        t.record(ans("a", "x", &[(ip("10.0.0.1"), 100)]), 0);
        t.record(ans("b", "y", &[(ip("10.0.0.2"), 500)]), 0);
        assert_eq!(t.next_expiry(), Some(100));
        assert!(t.expire(99).removed.is_empty());
        assert_eq!(t.expire(100).removed, [("a".to_string(), ip("10.0.0.1"))]);
        assert_eq!(t.len(), 1);
        assert_eq!(t.next_expiry(), Some(500));
    }

    #[test]
    fn another_profile_cannot_take_over_an_ip() {
        let mut t = DnsRouteTable::new(CacheLimits::default());
        t.record(ans("a", "app.a.test", &[(ip("10.0.0.1"), 300)]), 0);
        let ch = t.record(ans("b", "app.b.test", &[(ip("10.0.0.1"), 300), (ip("10.0.0.9"), 300)]), 0);
        assert_eq!(ch.added, [("b".to_string(), ip("10.0.0.9"))]);
        assert_eq!(ch.conflicts.len(), 1);
        assert_eq!(ch.conflicts[0].kind, ConflictKind::SharedDestinationIp);
        assert_eq!(ch.conflicts[0].profiles, ["a", "b"]);
        assert_eq!(t.get(&ip("10.0.0.1")).unwrap().profile, "a", "owner unchanged");
    }

    #[test]
    fn negative_answer_changes_nothing() {
        let mut t = DnsRouteTable::new(CacheLimits::default());
        t.record(ans("a", "x", &[(ip("10.0.0.1"), 300)]), 0);
        let ch = t.record(ans("a", "x", &[]), 10);
        assert_eq!(ch, Changes::default());
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn bounded_size_evicts_soonest_expiry() {
        let lim = CacheLimits { min_ttl_secs: 1, max_ttl_secs: 10_000, max_entries: 2 };
        let mut t = DnsRouteTable::new(lim);
        t.record(ans("a", "x", &[(ip("10.0.0.1"), 100)]), 0);
        t.record(ans("a", "x", &[(ip("10.0.0.2"), 900)]), 0);
        let ch = t.record(ans("a", "x", &[(ip("10.0.0.3"), 500)]), 0);
        assert_eq!(ch.added, [("a".to_string(), ip("10.0.0.3"))]);
        assert_eq!(ch.removed, [("a".to_string(), ip("10.0.0.1"))]);
        assert_eq!(t.len(), 2);
        // A new entry that is itself the soonest to expire is never installed.
        let ch = t.record(ans("a", "x", &[(ip("10.0.0.4"), 1)]), 0);
        assert!(ch.added.is_empty() && ch.removed.is_empty());
    }

    #[test]
    fn remove_profile_only_touches_that_profile() {
        let mut t = DnsRouteTable::new(CacheLimits::default());
        t.record(ans("a", "x", &[(ip("10.0.0.1"), 300)]), 0);
        t.record(ans("b", "y", &[(ip("10.0.0.2"), 300)]), 0);
        let ch = t.remove_profile("a");
        assert_eq!(ch.removed, [("a".to_string(), ip("10.0.0.1"))]);
        assert!(t.get(&ip("10.0.0.2")).is_some());
    }
}
