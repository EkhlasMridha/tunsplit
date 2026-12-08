//! Conflict detection (requirements §11).
//!
//! Static checks run on the configuration before anything is applied.
//! Runtime checks take facts only known once tunnels are up (pushed DNS
//! servers, resolved VPN server addresses, DNS answers).
//!
//! Default stance: anything Windows cannot route deterministically is an
//! `Error` and blocks activation. An explicit, distinct `priority` on every
//! profile involved downgrades an identical-claim conflict to a `Warning`,
//! because the user has then chosen the owner.

use std::collections::BTreeMap;
use std::net::IpAddr;

use crate::cidr::IpNet;
use crate::domain::{is_same_or_below, HostName, WildcardDomain};
use crate::model::{Matcher, Profile};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictKind {
    /// Two profiles route the identical prefix (includes identical single IPs).
    SamePrefix,
    /// One profile's prefix lies inside another's; longest prefix decides.
    NestedPrefix,
    /// A VPN prefix overlaps a network the physical adapter is attached to.
    PhysicalLanOverlap,
    /// Two profiles claim the same hostname or wildcard namespace.
    SameNamespace,
    /// One namespace lies inside another's; the more specific one wins.
    NestedNamespace,
    /// Two connected VPNs pushed the same private DNS server address.
    SharedDnsServer,
    /// A VPN server's own address would be routed into another tunnel.
    ServerInsideTunnel,
    /// Names owned by different profiles resolved to the same IP.
    SharedDestinationIp,
    /// A DNS-derived host route falls inside another profile's prefix.
    DnsRouteCrossesProfile,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    pub severity: Severity,
    pub kind: ConflictKind,
    /// Sorted profile ids involved.
    pub profiles: Vec<String>,
    /// The prefix, name or address the conflict is about.
    pub subject: String,
    pub message: String,
}

/// A network the machine is already attached to, e.g. the Wi-Fi LAN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalNetwork {
    pub prefix: IpNet,
    pub interface_alias: String,
}

fn priority_resolves(profiles: &[&Profile]) -> bool {
    let prios: Vec<_> = profiles.iter().map(|p| p.priority).collect();
    if prios.iter().any(Option::is_none) {
        return false;
    }
    let mut sorted: Vec<_> = prios.into_iter().flatten().collect();
    sorted.sort_unstable();
    sorted.windows(2).all(|w| w[0] != w[1])
}

fn ids(ps: &[&Profile]) -> Vec<String> {
    let mut v: Vec<String> = ps.iter().map(|p| p.id.clone()).collect();
    v.sort();
    v.dedup();
    v
}

/// Static checks over enabled profiles. Invalid rules are skipped here;
/// validation reports them.
pub fn detect_static(profiles: &[Profile], local: &[LocalNetwork]) -> Vec<Conflict> {
    let enabled: Vec<&Profile> = profiles.iter().filter(|p| p.enabled).collect();
    let mut out = Vec::new();

    let mut prefixes: Vec<(&Profile, IpNet)> = Vec::new();
    let mut exact: Vec<(&Profile, HostName)> = Vec::new();
    let mut wild: Vec<(&Profile, WildcardDomain)> = Vec::new();
    for p in &enabled {
        for r in &p.rules {
            match r.parse() {
                Ok(Matcher::Prefix(n)) => prefixes.push((p, n)),
                Ok(Matcher::Exact(h)) => exact.push((p, h)),
                Ok(Matcher::Wildcard(w)) => wild.push((p, w)),
                Ok(Matcher::Exclude(_)) | Err(_) => {}
            }
        }
    }
    prefixes.sort_by_key(|(p, n)| (*n, p.id.clone()));
    prefixes.dedup_by(|a, b| a.0.id == b.0.id && a.1 == b.1);

    // Identical prefixes, grouped so three-way clashes give one conflict.
    let mut by_prefix: BTreeMap<IpNet, Vec<&Profile>> = BTreeMap::new();
    for (p, n) in &prefixes {
        by_prefix.entry(*n).or_default().push(p);
    }
    for (n, ps) in &by_prefix {
        if ps.len() > 1 {
            let resolved = priority_resolves(ps);
            let what = if n.is_host() { format!("destination {}", n.addr()) } else { format!("network {n}") };
            out.push(Conflict {
                severity: if resolved { Severity::Warning } else { Severity::Error },
                kind: ConflictKind::SamePrefix,
                profiles: ids(ps),
                subject: n.to_string(),
                message: if resolved {
                    format!("{what} is claimed by {}; resolved by explicit priority.", ids(ps).join(", "))
                } else {
                    format!(
                        "{what} is claimed by {}. Windows cannot route one address through two tunnels. Remove one rule or give each profile a distinct priority.",
                        ids(ps).join(", ")
                    )
                },
            });
        }
    }

    // Nested prefixes across different profiles.
    for (i, (pa, a)) in prefixes.iter().enumerate() {
        for (pb, b) in prefixes.iter().skip(i + 1) {
            if pa.id != pb.id && a != b && a.overlaps(b) {
                let (outer, inner, po, pi) = if a.covers(b) { (a, b, pa, pb) } else { (b, a, pb, pa) };
                out.push(Conflict {
                    severity: Severity::Warning,
                    kind: ConflictKind::NestedPrefix,
                    profiles: ids(&[pa, pb]),
                    subject: inner.to_string(),
                    message: format!(
                        "{inner} ('{}') lies inside {outer} ('{}'). The more specific {inner} wins, so '{}' will not carry that part of {outer}.",
                        pi.id, po.id, po.id
                    ),
                });
            }
        }
    }

    // Physical LAN overlap.
    for (p, n) in &prefixes {
        for l in local.iter().filter(|l| l.prefix.overlaps(n)) {
            out.push(Conflict {
                severity: Severity::Error,
                kind: ConflictKind::PhysicalLanOverlap,
                profiles: vec![p.id.clone()],
                subject: n.to_string(),
                message: format!(
                    "{n} ('{}') overlaps {} on '{}', a network this computer is connected to directly. Routing it through the VPN would cut off local devices; change the rule or use an exclude rule.",
                    p.id, l.prefix, l.interface_alias
                ),
            });
        }
    }

    // Identical hostnames.
    let mut by_host: BTreeMap<&HostName, Vec<&Profile>> = BTreeMap::new();
    for (p, h) in &exact {
        let v = by_host.entry(h).or_default();
        if !v.iter().any(|q| q.id == p.id) {
            v.push(p);
        }
    }
    // Identical wildcard namespaces.
    let mut by_wild: BTreeMap<&WildcardDomain, Vec<&Profile>> = BTreeMap::new();
    for (p, w) in &wild {
        let v = by_wild.entry(w).or_default();
        if !v.iter().any(|q| q.id == p.id) {
            v.push(p);
        }
    }
    for (subject, ps) in by_host.iter().map(|(h, ps)| (h.to_string(), ps)).chain(by_wild.iter().map(|(w, ps)| (w.to_string(), ps))) {
        if ps.len() > 1 {
            let resolved = priority_resolves(ps);
            out.push(Conflict {
                severity: if resolved { Severity::Warning } else { Severity::Error },
                kind: ConflictKind::SameNamespace,
                profiles: ids(ps),
                message: if resolved {
                    format!("'{subject}' is claimed by {}; resolved by explicit priority.", ids(ps).join(", "))
                } else {
                    format!(
                        "'{subject}' is claimed by {}. DNS for it can only be sent to one VPN. Remove one rule or set distinct priorities.",
                        ids(ps).join(", ")
                    )
                },
                subject,
            });
        }
    }

    // Nested namespaces across profiles (wildcard inside wildcard, exact under wildcard).
    for (i, (pa, a)) in wild.iter().enumerate() {
        for (pb, b) in wild.iter().skip(i + 1) {
            if pa.id != pb.id && a != b && a.overlaps(b) {
                let (outer, inner, po, pi) = if is_same_or_below(b.suffix(), a.suffix()) { (a, b, pa, pb) } else { (b, a, pb, pa) };
                out.push(Conflict {
                    severity: Severity::Warning,
                    kind: ConflictKind::NestedNamespace,
                    profiles: ids(&[pa, pb]),
                    subject: inner.to_string(),
                    message: format!("'{inner}' ('{}') lies inside '{outer}' ('{}'); the more specific namespace wins.", pi.id, po.id),
                });
            }
        }
    }
    for (pe, h) in &exact {
        for (pw, w) in &wild {
            if pe.id != pw.id && w.matches(h) {
                out.push(Conflict {
                    severity: Severity::Info,
                    kind: ConflictKind::NestedNamespace,
                    profiles: ids(&[pe, pw]),
                    subject: h.to_string(),
                    message: format!("'{h}' ('{}') is also covered by '{w}' ('{}'); the exact name wins.", pe.id, pw.id),
                });
            }
        }
    }

    out.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.subject.cmp(&b.subject)));
    out
}

/// Two connected profiles pushing the same private DNS server address cannot
/// both be reached by address alone (the route can only point at one tunnel).
pub fn detect_shared_dns_servers(sessions: &[(&str, &[IpAddr])]) -> Vec<Conflict> {
    let mut by_ip: BTreeMap<IpAddr, Vec<String>> = BTreeMap::new();
    for (id, servers) in sessions {
        for s in *servers {
            let v = by_ip.entry(*s).or_default();
            if !v.iter().any(|x| x == id) {
                v.push(id.to_string());
            }
        }
    }
    by_ip
        .into_iter()
        .filter(|(_, v)| v.len() > 1)
        .map(|(ip, mut v)| {
            v.sort();
            Conflict {
                severity: Severity::Error,
                kind: ConflictKind::SharedDnsServer,
                message: format!(
                    "Profiles {} both use DNS server {ip}. Queries to it can only be routed through one tunnel; set a DNS override on one profile.",
                    v.join(", ")
                ),
                profiles: v,
                subject: ip.to_string(),
            }
        })
        .collect()
}

/// A VPN server address inside another profile's routed prefix would send
/// that tunnel's own transport into the other tunnel. The service pins a host
/// route via the physical gateway to prevent it; this reports the situation.
pub fn detect_server_inside_tunnel(server: (&str, IpAddr), profiles: &[Profile]) -> Vec<Conflict> {
    let (owner, ip) = server;
    let mut out = Vec::new();
    for p in profiles.iter().filter(|p| p.enabled && p.id != owner) {
        for r in &p.rules {
            if let Ok(Matcher::Prefix(n)) = r.parse() {
                if n.contains(ip) {
                    out.push(Conflict {
                        severity: Severity::Warning,
                        kind: ConflictKind::ServerInsideTunnel,
                        profiles: ids(&[p]).into_iter().chain([owner.to_string()]).collect(),
                        subject: ip.to_string(),
                        message: format!(
                            "The VPN server of '{owner}' ({ip}) is inside {n} routed by '{}'. A host route through the physical network is pinned so the tunnel does not loop.",
                            p.id
                        ),
                    });
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::RuleKind::*;

    fn kinds(c: &[Conflict]) -> Vec<(ConflictKind, Severity)> {
        c.iter().map(|c| (c.kind, c.severity)).collect()
    }

    fn lan() -> Vec<LocalNetwork> {
        vec![LocalNetwork { prefix: "192.168.10.0/24".parse().unwrap(), interface_alias: "Wi-Fi 3".into() }]
    }

    #[test]
    fn clean_config_has_no_conflicts() {
        let a = Profile::new("a", "A", "s").with_rule(Cidr, "10.210.0.0/24").with_rule(Wildcard, "*.a.vpn.test");
        let b = Profile::new("b", "B", "s").with_rule(Cidr, "10.220.0.0/24").with_rule(Wildcard, "*.b.vpn.test");
        assert!(detect_static(&[a, b], &lan()).is_empty());
    }

    #[test]
    fn requirements_example_hits_this_machines_lan() {
        // The machine's Wi-Fi is 192.168.10.0/24, same as the spec's VPN A example.
        let a = Profile::new("vpn-a", "A", "s").with_rule(Cidr, "192.168.10.0/24");
        let c = detect_static(&[a], &lan());
        assert_eq!(kinds(&c), [(ConflictKind::PhysicalLanOverlap, Severity::Error)]);
        assert!(c[0].message.contains("Wi-Fi 3"));
    }

    #[test]
    fn same_subnet_and_same_ip_rejected() {
        let a = Profile::new("a", "A", "s").with_rule(Cidr, "10.20.0.0/16").with_rule(Ip, "172.16.1.1");
        let b = Profile::new("b", "B", "s").with_rule(Cidr, "10.20.0.0/16").with_rule(Ip, "172.16.1.1");
        let c = detect_static(&[a, b], &[]);
        assert_eq!(kinds(&c), [(ConflictKind::SamePrefix, Severity::Error), (ConflictKind::SamePrefix, Severity::Error)]);
        assert!(c.iter().any(|c| c.message.starts_with("destination 172.16.1.1")));
        assert_eq!(c[0].profiles, ["a", "b"]);
    }

    #[test]
    fn distinct_priorities_downgrade_to_warning() {
        let mut a = Profile::new("a", "A", "s").with_rule(Cidr, "10.20.0.0/16");
        let mut b = Profile::new("b", "B", "s").with_rule(Cidr, "10.20.0.0/16");
        a.priority = Some(1);
        b.priority = Some(2);
        assert_eq!(kinds(&detect_static(&[a.clone(), b.clone()], &[])), [(ConflictKind::SamePrefix, Severity::Warning)]);
        b.priority = Some(1);
        assert_eq!(kinds(&detect_static(&[a, b], &[])), [(ConflictKind::SamePrefix, Severity::Error)]);
    }

    #[test]
    fn nested_prefixes_warn() {
        let a = Profile::new("a", "A", "s").with_rule(Cidr, "10.0.0.0/8");
        let b = Profile::new("b", "B", "s").with_rule(Cidr, "10.20.0.0/16");
        let c = detect_static(&[a, b], &[]);
        assert_eq!(kinds(&c), [(ConflictKind::NestedPrefix, Severity::Warning)]);
        assert_eq!(c[0].subject, "10.20.0.0/16");
    }

    #[test]
    fn same_profile_overlaps_are_not_conflicts() {
        let a = Profile::new("a", "A", "s").with_rule(Cidr, "10.0.0.0/8").with_rule(Cidr, "10.20.0.0/16").with_rule(Cidr, "10.0.0.0/8");
        assert!(detect_static(&[a], &[]).is_empty());
    }

    #[test]
    fn namespace_conflicts() {
        let a = Profile::new("a", "A", "s").with_rule(Wildcard, "*.corp.test").with_rule(Domain, "git.corp.test");
        let b = Profile::new("b", "B", "s").with_rule(Wildcard, "*.corp.test").with_rule(Wildcard, "*.dev.corp.test");
        let c = detect_static(&[a, b], &[]);
        let k = kinds(&c);
        assert!(k.contains(&(ConflictKind::SameNamespace, Severity::Error)));
        assert!(k.contains(&(ConflictKind::NestedNamespace, Severity::Warning)));
        assert!(k.contains(&(ConflictKind::NestedNamespace, Severity::Info)));
        assert_eq!(c[0].severity, Severity::Error, "errors sort first");
    }

    #[test]
    fn disabled_profiles_ignored() {
        let a = Profile::new("a", "A", "s").with_rule(Cidr, "10.20.0.0/16");
        let mut b = Profile::new("b", "B", "s").with_rule(Cidr, "10.20.0.0/16");
        b.enabled = false;
        assert!(detect_static(&[a, b], &[]).is_empty());
    }

    #[test]
    fn shared_dns_servers() {
        let d1: Vec<IpAddr> = vec!["10.0.0.53".parse().unwrap(), "10.210.0.1".parse().unwrap()];
        let d2: Vec<IpAddr> = vec!["10.0.0.53".parse().unwrap()];
        let c = detect_shared_dns_servers(&[("a", &d1), ("b", &d2)]);
        assert_eq!(kinds(&c), [(ConflictKind::SharedDnsServer, Severity::Error)]);
        assert_eq!(c[0].subject, "10.0.0.53");
    }

    #[test]
    fn server_inside_other_tunnel() {
        let a = Profile::new("a", "A", "s").with_rule(Cidr, "203.0.113.0/24");
        let b = Profile::new("b", "B", "s");
        let c = detect_server_inside_tunnel(("b", "203.0.113.31".parse().unwrap()), &[a, b]);
        assert_eq!(kinds(&c), [(ConflictKind::ServerInsideTunnel, Severity::Warning)]);
        assert!(detect_server_inside_tunnel(("a", "203.0.113.31".parse().unwrap()), &[Profile::new("a", "A", "s").with_rule(Cidr, "203.0.113.0/24")]).is_empty());
    }
}
