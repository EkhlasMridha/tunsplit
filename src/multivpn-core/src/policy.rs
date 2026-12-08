//! Deterministic routing decisions ("which tunnel should this go through?").
//!
//! Precedence, in order (also documented in NETWORKING_DESIGN.md):
//!
//! Hostnames
//!   1. An exact hostname rule beats any wildcard.
//!   2. Among wildcards, the longest suffix wins (`*.dev.example.com` beats `*.example.com`).
//!   3. A tie between different profiles is resolved by explicit `priority`
//!      (higher wins) only when *both* profiles set one and they differ;
//!      otherwise the decision is `Ambiguous` and nothing is routed.
//!
//! IP addresses
//!   1. A profile's `exclude` rules remove that profile from consideration
//!      for addresses they contain.
//!   2. The longest matching prefix wins. This mirrors Windows' own
//!      longest-prefix match, so the prediction agrees with what the OS
//!      will actually do with the routes we install. Metrics are never used
//!      to override specificity.
//!   3. Equal-length ties between profiles: same priority rule as above.
//!
//! Anything unmatched goes `Direct` (the original Windows default route).

use std::net::IpAddr;

use crate::cidr::IpNet;
use crate::domain::{HostName, WildcardDomain};
use crate::model::{AppConfig, Matcher, Profile, RuleError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Direct,
    Profile(String),
    /// Several profiles claim it with equal precedence; refuse to guess.
    Ambiguous(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub target: Target,
    /// Human-readable rule that decided it, e.g. "*.example.com" or "10.20.0.0/16".
    pub matched_rule: Option<String>,
    pub explanation: String,
}

#[derive(Debug, Clone)]
struct CompiledProfile {
    id: String,
    priority: Option<u16>,
    exact: Vec<HostName>,
    wildcards: Vec<WildcardDomain>,
    prefixes: Vec<IpNet>,
    excludes: Vec<IpNet>,
}

#[derive(Debug, Clone, Default)]
pub struct PolicyEngine {
    profiles: Vec<CompiledProfile>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("profile '{profile}', rule {index} ('{value}'): {error}")]
pub struct CompileError {
    pub profile: String,
    pub index: usize,
    pub value: String,
    pub error: RuleError,
}

impl PolicyEngine {
    /// Compiles every *enabled* profile. Any invalid rule fails the whole
    /// build: a half-applied policy is worse than none.
    pub fn new(cfg: &AppConfig) -> Result<Self, Vec<CompileError>> {
        Self::from_profiles(cfg.profiles.iter().filter(|p| p.enabled))
    }

    pub fn from_profiles<'a>(profiles: impl IntoIterator<Item = &'a Profile>) -> Result<Self, Vec<CompileError>> {
        let mut out = Vec::new();
        let mut errors = Vec::new();
        for p in profiles {
            let mut cp = CompiledProfile {
                id: p.id.clone(),
                priority: p.priority,
                exact: vec![],
                wildcards: vec![],
                prefixes: vec![],
                excludes: vec![],
            };
            for (index, rule) in p.rules.iter().enumerate() {
                match rule.parse() {
                    Ok(Matcher::Exact(h)) => cp.exact.push(h),
                    Ok(Matcher::Wildcard(w)) => cp.wildcards.push(w),
                    Ok(Matcher::Prefix(n)) => cp.prefixes.push(n),
                    Ok(Matcher::Exclude(n)) => cp.excludes.push(n),
                    Err(error) => errors.push(CompileError {
                        profile: p.id.clone(),
                        index,
                        value: rule.value.clone(),
                        error,
                    }),
                }
            }
            out.push(cp);
        }
        if errors.is_empty() { Ok(Self { profiles: out }) } else { Err(errors) }
    }

    pub fn profile_ids(&self) -> impl Iterator<Item = &str> {
        self.profiles.iter().map(|p| p.id.as_str())
    }

    /// Static prefixes a profile routes (its cidr/ip rules), minus nothing:
    /// exclusions are applied by `decide_ip` and by the route planner.
    pub fn prefixes_of(&self, id: &str) -> Vec<IpNet> {
        self.profiles.iter().find(|p| p.id == id).map(|p| p.prefixes.clone()).unwrap_or_default()
    }

    pub fn excludes_of(&self, id: &str) -> Vec<IpNet> {
        self.profiles.iter().find(|p| p.id == id).map(|p| p.excludes.clone()).unwrap_or_default()
    }

    /// Namespaces (for NRPT / DNS policy) owned by a profile, in NRPT form:
    /// exact names as "host.example.com", wildcards as ".example.com".
    pub fn namespaces_of(&self, id: &str) -> Vec<String> {
        self.profiles
            .iter()
            .find(|p| p.id == id)
            .map(|p| {
                p.exact
                    .iter()
                    .map(|h| h.to_string())
                    .chain(p.wildcards.iter().map(WildcardDomain::nrpt_namespace))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn decide_host(&self, host: &HostName) -> Decision {
        // Specificity: exact = usize::MAX, wildcard = label count of suffix.
        let mut best: Vec<(&CompiledProfile, usize, String)> = Vec::new();
        for p in &self.profiles {
            let mut mine: Option<(usize, String)> = None;
            if p.exact.iter().any(|h| h == host) {
                mine = Some((usize::MAX, host.to_string()));
            } else {
                for w in p.wildcards.iter().filter(|w| w.matches(host)) {
                    if mine.as_ref().is_none_or(|(s, _)| w.specificity() > *s) {
                        mine = Some((w.specificity(), w.to_string()));
                    }
                }
            }
            if let Some((spec, rule)) = mine {
                match best.first().map(|b| b.1) {
                    Some(cur) if spec < cur => {}
                    Some(cur) if spec == cur => best.push((p, spec, rule)),
                    _ => best = vec![(p, spec, rule)],
                }
            }
        }
        self.resolve(best, &format!("hostname {host}"))
    }

    pub fn decide_ip(&self, ip: IpAddr) -> Decision {
        let mut best: Vec<(&CompiledProfile, usize, String)> = Vec::new();
        for p in &self.profiles {
            if p.excludes.iter().any(|x| x.contains(ip)) {
                continue;
            }
            let Some(n) = p.prefixes.iter().filter(|n| n.contains(ip)).max_by_key(|n| n.prefix_len()) else {
                continue;
            };
            let spec = n.prefix_len() as usize;
            match best.first().map(|b| b.1) {
                Some(cur) if spec < cur => {}
                Some(cur) if spec == cur => best.push((p, spec, n.to_string())),
                _ => best = vec![(p, spec, n.to_string())],
            }
        }
        self.resolve(best, &format!("address {ip}"))
    }

    fn resolve(&self, best: Vec<(&CompiledProfile, usize, String)>, what: &str) -> Decision {
        match best.len() {
            0 => Decision {
                target: Target::Direct,
                matched_rule: None,
                explanation: format!("No rule matches {what}; it uses the normal Windows network."),
            },
            1 => {
                let (p, _, rule) = &best[0];
                Decision {
                    target: Target::Profile(p.id.clone()),
                    matched_rule: Some(rule.clone()),
                    explanation: format!("{what} matches rule '{rule}' of profile '{}'.", p.id),
                }
            }
            _ => {
                // Priority resolves the tie only if every contender has one and the top is unique.
                let all_have = best.iter().all(|(p, _, _)| p.priority.is_some());
                let top = best.iter().map(|(p, _, _)| p.priority).max().flatten();
                let winners: Vec<_> = best.iter().filter(|(p, _, _)| p.priority == top).collect();
                if all_have && winners.len() == 1 {
                    let (p, _, rule) = winners[0];
                    return Decision {
                        target: Target::Profile(p.id.clone()),
                        matched_rule: Some(rule.clone()),
                        explanation: format!(
                            "{what} matches equally specific rules in several profiles; '{}' wins by explicit priority {}.",
                            p.id,
                            p.priority.unwrap_or_default()
                        ),
                    };
                }
                let mut ids: Vec<String> = best.iter().map(|(p, _, _)| p.id.clone()).collect();
                ids.sort();
                Decision {
                    explanation: format!(
                        "{what} matches equally specific rules in profiles {}; it will not be routed until you set distinct priorities or remove one rule.",
                        ids.join(", ")
                    ),
                    matched_rule: best.first().map(|b| b.2.clone()),
                    target: Target::Ambiguous(ids),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::RuleKind::*;

    /// The requirements §3 example, with VPN A moved off 192.168.10.0/24
    /// is not needed here: the policy engine itself does not know the LAN.
    fn engine() -> PolicyEngine {
        let a = Profile::new("vpn-a", "VPN A", "vpn.example.com")
            .with_rule(Domain, "abc.example.com")
            .with_rule(Wildcard, "*.example.com")
            .with_rule(Cidr, "192.168.10.0/24");
        let b = Profile::new("vpn-b", "VPN B", "vpn.example2.com")
            .with_rule(Domain, "xyz.example2.com")
            .with_rule(Wildcard, "*.example2.com")
            .with_rule(Cidr, "10.20.0.0/16");
        PolicyEngine::from_profiles([&a, &b]).unwrap()
    }

    fn host(s: &str) -> HostName {
        HostName::parse(s).unwrap()
    }
    fn target(d: Decision) -> Target {
        d.target
    }
    fn p(id: &str) -> Target {
        Target::Profile(id.into())
    }

    #[test]
    fn requirements_section3_expectations() {
        let e = engine();
        assert_eq!(target(e.decide_host(&host("abc.example.com"))), p("vpn-a"));
        assert_eq!(target(e.decide_host(&host("xyz.example2.com"))), p("vpn-b"));
        assert_eq!(target(e.decide_ip("192.168.10.50".parse().unwrap())), p("vpn-a"));
        assert_eq!(target(e.decide_ip("10.20.5.10".parse().unwrap())), p("vpn-b"));
        assert_eq!(target(e.decide_ip("8.8.8.8".parse().unwrap())), Target::Direct);
        assert_eq!(target(e.decide_host(&host("www.google.com"))), Target::Direct);
        assert_eq!(target(e.decide_host(&host("example.com"))), Target::Direct, "apex not covered by wildcard");
    }

    #[test]
    fn exact_beats_wildcard_and_longest_suffix_wins() {
        let a = Profile::new("a", "A", "s").with_rule(Wildcard, "*.example.com");
        let b = Profile::new("b", "B", "s").with_rule(Domain, "special.example.com").with_rule(Wildcard, "*.dev.example.com");
        let e = PolicyEngine::from_profiles([&a, &b]).unwrap();
        let d = e.decide_host(&host("special.example.com"));
        assert_eq!(d.target, p("b"));
        assert_eq!(d.matched_rule.as_deref(), Some("special.example.com"));
        assert_eq!(target(e.decide_host(&host("x.dev.example.com"))), p("b"));
        assert_eq!(target(e.decide_host(&host("x.prod.example.com"))), p("a"));
    }

    #[test]
    fn longest_prefix_wins_like_windows() {
        let a = Profile::new("a", "A", "s").with_rule(Cidr, "10.0.0.0/8");
        let b = Profile::new("b", "B", "s").with_rule(Cidr, "10.20.0.0/16");
        let c = Profile::new("c", "C", "s").with_rule(Ip, "10.20.5.10");
        let e = PolicyEngine::from_profiles([&a, &b, &c]).unwrap();
        assert_eq!(target(e.decide_ip("10.1.1.1".parse().unwrap())), p("a"));
        assert_eq!(target(e.decide_ip("10.20.1.1".parse().unwrap())), p("b"));
        let d = e.decide_ip("10.20.5.10".parse().unwrap());
        assert_eq!(d.target, p("c"));
        assert_eq!(d.matched_rule.as_deref(), Some("10.20.5.10/32"));
    }

    #[test]
    fn excludes_carve_out_holes() {
        let a = Profile::new("a", "A", "s").with_rule(Cidr, "10.0.0.0/8").with_rule(Exclude, "10.99.0.0/16");
        let e = PolicyEngine::from_profiles([&a]).unwrap();
        assert_eq!(target(e.decide_ip("10.1.1.1".parse().unwrap())), p("a"));
        assert_eq!(target(e.decide_ip("10.99.1.1".parse().unwrap())), Target::Direct);
        // Another profile can still claim the hole.
        let b = Profile::new("b", "B", "s").with_rule(Cidr, "10.99.0.0/16");
        let e = PolicyEngine::from_profiles([&a, &b]).unwrap();
        assert_eq!(target(e.decide_ip("10.99.1.1".parse().unwrap())), p("b"));
    }

    #[test]
    fn ties_are_ambiguous_without_priorities() {
        let a = Profile::new("a", "A", "s").with_rule(Cidr, "10.20.0.0/16").with_rule(Wildcard, "*.corp.test");
        let b = Profile::new("b", "B", "s").with_rule(Cidr, "10.20.0.0/16").with_rule(Wildcard, "*.corp.test");
        let e = PolicyEngine::from_profiles([&a, &b]).unwrap();
        let amb = Target::Ambiguous(vec!["a".into(), "b".into()]);
        assert_eq!(target(e.decide_ip("10.20.0.1".parse().unwrap())), amb);
        assert_eq!(target(e.decide_host(&host("x.corp.test"))), amb);
    }

    #[test]
    fn priority_resolves_ties_only_when_all_set_and_distinct() {
        let mut a = Profile::new("a", "A", "s").with_rule(Cidr, "10.20.0.0/16");
        let mut b = Profile::new("b", "B", "s").with_rule(Cidr, "10.20.0.0/16");
        let ip: IpAddr = "10.20.0.1".parse().unwrap();

        a.priority = Some(10);
        let e = PolicyEngine::from_profiles([&a, &b]).unwrap();
        assert!(matches!(e.decide_ip(ip).target, Target::Ambiguous(_)), "b has no priority");

        b.priority = Some(10);
        let e = PolicyEngine::from_profiles([&a, &b]).unwrap();
        assert!(matches!(e.decide_ip(ip).target, Target::Ambiguous(_)), "equal priorities");

        b.priority = Some(20);
        let e = PolicyEngine::from_profiles([&a, &b]).unwrap();
        assert_eq!(e.decide_ip(ip).target, p("b"));
    }

    #[test]
    fn ipv6_rules() {
        let a = Profile::new("a", "A", "s").with_rule(Cidr, "fd00:210::/32");
        let e = PolicyEngine::from_profiles([&a]).unwrap();
        assert_eq!(target(e.decide_ip("fd00:210::5".parse().unwrap())), p("a"));
        assert_eq!(target(e.decide_ip("fd00:211::5".parse().unwrap())), Target::Direct);
        assert_eq!(target(e.decide_ip("10.0.0.1".parse().unwrap())), Target::Direct);
    }

    #[test]
    fn disabled_profiles_ignored_and_bad_rules_fail_build() {
        let mut a = Profile::new("a", "A", "s").with_rule(Cidr, "10.0.0.0/8");
        a.enabled = false;
        let cfg = AppConfig { profiles: vec![a], ..Default::default() };
        let e = PolicyEngine::new(&cfg).unwrap();
        assert_eq!(target(e.decide_ip("10.0.0.1".parse().unwrap())), Target::Direct);

        let bad = Profile::new("b", "B", "s").with_rule(Cidr, "10.0.0.1/8").with_rule(Wildcard, "*.com");
        let errs = PolicyEngine::from_profiles([&bad]).unwrap_err();
        assert_eq!(errs.len(), 2);
        assert_eq!(errs[0].index, 0);
    }

    #[test]
    fn namespaces_for_nrpt() {
        let e = engine();
        assert_eq!(e.namespaces_of("vpn-a"), ["abc.example.com", ".example.com"]);
        assert!(e.namespaces_of("nope").is_empty());
    }
}
