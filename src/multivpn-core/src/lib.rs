//! Platform-independent core of MultiVPN Manager.
//!
//! Nothing in this crate touches the operating system. Everything here is
//! deterministic and unit-testable; the Windows service applies the plans
//! this crate produces.

pub mod cidr;
pub mod conflict;
pub mod dns_cache;
pub mod domain;
pub mod model;
pub mod openvpn;
pub mod plan;
pub mod policy;
pub mod state;
pub mod validation;

pub use cidr::IpNet;
pub use model::{AppConfig, FallbackPolicy, Profile, Rule, RuleKind};
