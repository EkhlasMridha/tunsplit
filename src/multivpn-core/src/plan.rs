//! Static route plan: what the service *would* install for the current
//! configuration, shown to the user before anything is applied (§9).
//! DNS-derived host routes are added at runtime and are not part of this plan.

use crate::cidr::IpNet;
use crate::conflict::{Conflict, ConflictKind, Severity};
use crate::model::{AppConfig, Matcher};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteSource {
    /// A `cidr` or `ip` rule in the profile.
    UserRule,
    /// An `exclude` rule: pinned to the physical network.
    Exclusion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanStatus {
    /// Will be installed when the profile connects.
    Ready,
    /// Will be installed, but see the attached warning.
    Warning,
    /// Blocked by an unresolved conflict; not installed.
    Blocked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedRoute {
    pub prefix: IpNet,
    pub profile: String,
    /// "MultiVPN-<id>" for tunnel routes, "physical" for exclusions.
    pub via: String,
    pub source: RouteSource,
    pub status: PlanStatus,
    pub note: Option<String>,
}

pub fn build_plan(cfg: &AppConfig, conflicts: &[Conflict]) -> Vec<PlannedRoute> {
    let mut out = Vec::new();
    for p in cfg.profiles.iter().filter(|p| p.enabled) {
        for r in &p.rules {
            let (prefix, source) = match r.parse() {
                Ok(Matcher::Prefix(n)) => (n, RouteSource::UserRule),
                Ok(Matcher::Exclude(n)) => (n, RouteSource::Exclusion),
                _ => continue,
            };
            if out.iter().any(|x: &PlannedRoute| x.prefix == prefix && x.profile == p.id && x.source == source) {
                continue;
            }
            let subject = prefix.to_string();
            let relevant = conflicts.iter().filter(|c| {
                c.profiles.contains(&p.id)
                    && c.subject == subject
                    && matches!(c.kind, ConflictKind::SamePrefix | ConflictKind::NestedPrefix | ConflictKind::PhysicalLanOverlap)
            });
            let worst = relevant.max_by_key(|c| c.severity);
            let (status, note) = match worst {
                Some(c) if c.severity == Severity::Error => (PlanStatus::Blocked, Some(c.message.clone())),
                Some(c) => (PlanStatus::Warning, Some(c.message.clone())),
                None => (PlanStatus::Ready, None),
            };
            out.push(PlannedRoute {
                prefix,
                profile: p.id.clone(),
                via: match source {
                    RouteSource::UserRule => p.adapter_name(),
                    RouteSource::Exclusion => "physical".into(),
                },
                source,
                status,
                note,
            });
        }
    }
    out.sort_by(|a, b| a.prefix.cmp(&b.prefix).then_with(|| a.profile.cmp(&b.profile)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conflict::{detect_static, LocalNetwork};
    use crate::model::{Profile, RuleKind::*};

    #[test]
    fn plan_marks_conflicts() {
        let a = Profile::new("a", "A", "s").with_rule(Cidr, "10.20.0.0/16").with_rule(Cidr, "192.168.10.0/24").with_rule(Exclude, "10.20.9.0/24");
        let b = Profile::new("b", "B", "s").with_rule(Cidr, "10.20.0.0/16").with_rule(Cidr, "10.30.0.0/16").with_rule(Domain, "x.test");
        let cfg = AppConfig { profiles: vec![a, b], ..Default::default() };
        let lan = [LocalNetwork { prefix: "192.168.10.0/24".parse().unwrap(), interface_alias: "Wi-Fi".into() }];
        let conflicts = detect_static(&cfg.profiles, &lan);
        let plan = build_plan(&cfg, &conflicts);
        let find = |p: &str, id: &str| plan.iter().find(|r| r.prefix.to_string() == p && r.profile == id).unwrap();
        assert_eq!(find("10.20.0.0/16", "a").status, PlanStatus::Blocked);
        assert_eq!(find("10.20.0.0/16", "b").status, PlanStatus::Blocked);
        assert_eq!(find("192.168.10.0/24", "a").status, PlanStatus::Blocked);
        assert_eq!(find("10.30.0.0/16", "b").status, PlanStatus::Ready);
        assert_eq!(find("10.30.0.0/16", "b").via, "MultiVPN-b");
        let ex = find("10.20.9.0/24", "a");
        assert_eq!((ex.source, ex.via.as_str()), (RouteSource::Exclusion, "physical"));
        assert_eq!(plan.len(), 5, "domain rules are not static routes");
    }
}
