//! IPv4/IPv6 prefixes with containment, overlap and canonical form.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CidrError {
    #[error("'{0}' is not a valid IP address or CIDR prefix")]
    Invalid(String),
    #[error("prefix length {len} is out of range for {family} (max {max})")]
    PrefixOutOfRange { len: u8, max: u8, family: &'static str },
    #[error("'{0}' has host bits set; did you mean '{1}'?")]
    HostBitsSet(String, String),
}

impl IpNet {
    /// Builds a prefix and rejects host bits, so "10.0.0.1/8" is an error
    /// rather than being silently widened.
    pub fn new(addr: IpAddr, prefix: u8) -> Result<Self, CidrError> {
        let max = max_len(&addr);
        if prefix > max {
            return Err(CidrError::PrefixOutOfRange {
                len: prefix,
                max,
                family: if addr.is_ipv4() { "IPv4" } else { "IPv6" },
            });
        }
        let net = Self { addr: mask(addr, prefix), prefix };
        if net.addr != addr {
            return Err(CidrError::HostBitsSet(format!("{addr}/{prefix}"), net.to_string()));
        }
        Ok(net)
    }

    /// A single-host prefix (/32 or /128).
    pub fn host(addr: IpAddr) -> Self {
        Self { prefix: max_len(&addr), addr }
    }

    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    pub fn prefix_len(&self) -> u8 {
        self.prefix
    }

    pub fn is_ipv4(&self) -> bool {
        self.addr.is_ipv4()
    }

    pub fn is_host(&self) -> bool {
        self.prefix == max_len(&self.addr)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        same_family(&self.addr, &ip) && mask(ip, self.prefix) == self.addr
    }

    /// True when `other` lies completely inside `self`.
    pub fn covers(&self, other: &IpNet) -> bool {
        other.prefix >= self.prefix && self.contains(other.addr)
    }

    /// Two prefixes overlap exactly when one covers the other.
    pub fn overlaps(&self, other: &IpNet) -> bool {
        self.covers(other) || other.covers(self)
    }

    /// The IPv4 netmask in dotted form, for display only.
    pub fn netmask_v4(&self) -> Option<Ipv4Addr> {
        self.is_ipv4().then(|| {
            let bits = if self.prefix == 0 { 0 } else { u32::MAX << (32 - self.prefix) };
            Ipv4Addr::from(bits)
        })
    }
}

fn max_len(addr: &IpAddr) -> u8 {
    if addr.is_ipv4() { 32 } else { 128 }
}

fn same_family(a: &IpAddr, b: &IpAddr) -> bool {
    a.is_ipv4() == b.is_ipv4()
}

fn mask(addr: IpAddr, prefix: u8) -> IpAddr {
    match addr {
        IpAddr::V4(v4) => {
            let bits = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix as u32) };
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & bits))
        }
        IpAddr::V6(v6) => {
            let bits = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix as u32) };
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & bits))
        }
    }
}

impl FromStr for IpNet {
    type Err = CidrError;

    /// Accepts "10.0.0.0/8", "fd00::/8", or a bare address (treated as a host prefix).
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let invalid = || CidrError::Invalid(s.to_string());
        match s.split_once('/') {
            None => Ok(IpNet::host(s.parse::<IpAddr>().map_err(|_| invalid())?)),
            Some((a, p)) => {
                let addr: IpAddr = a.parse().map_err(|_| invalid())?;
                if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || p.len() > 3 {
                    return Err(invalid());
                }
                IpNet::new(addr, p.parse().map_err(|_| invalid())?)
            }
        }
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl Serialize for IpNet {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for IpNet {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    #[test]
    fn parses_v4_v6_and_bare_hosts() {
        assert_eq!(net("10.20.0.0/16").to_string(), "10.20.0.0/16");
        assert_eq!(net("192.168.10.50").to_string(), "192.168.10.50/32");
        assert_eq!(net("fd00:1::/64").to_string(), "fd00:1::/64");
        assert_eq!(net("2001:db8::1").to_string(), "2001:db8::1/128");
        assert_eq!(net("0.0.0.0/0").prefix_len(), 0);
    }

    #[test]
    fn rejects_bad_input() {
        for bad in ["", "10.0.0.0/", "10.0.0.0/33", "fd00::/129", "10.0.0/8", "host/8", "10.0.0.0/-1", "10.0.0.0/+8", "10.0.0.0/0008"] {
            assert!(bad.parse::<IpNet>().is_err(), "{bad} should fail");
        }
    }

    #[test]
    fn rejects_host_bits_with_suggestion() {
        let err = "10.20.5.10/16".parse::<IpNet>().unwrap_err();
        assert_eq!(err, CidrError::HostBitsSet("10.20.5.10/16".into(), "10.20.0.0/16".into()));
    }

    #[test]
    fn containment_and_overlap() {
        let a = net("192.168.10.0/24");
        assert!(a.contains("192.168.10.50".parse().unwrap()));
        assert!(!a.contains("192.168.11.1".parse().unwrap()));
        assert!(!a.contains("::ffff:192.168.10.50".parse().unwrap()), "families never mix");
        assert!(net("10.0.0.0/8").covers(&net("10.20.0.0/16")));
        assert!(!net("10.20.0.0/16").covers(&net("10.0.0.0/8")));
        assert!(net("10.20.0.0/16").overlaps(&net("10.0.0.0/8")));
        assert!(!net("10.20.0.0/16").overlaps(&net("10.21.0.0/16")));
        assert!(net("0.0.0.0/0").covers(&net("1.2.3.4/32")));
    }

    #[test]
    fn netmask() {
        assert_eq!(net("10.0.0.0/22").netmask_v4().unwrap().to_string(), "255.255.252.0");
        assert_eq!(net("0.0.0.0/0").netmask_v4().unwrap().to_string(), "0.0.0.0");
        assert!(net("fd00::/8").netmask_v4().is_none());
    }

    #[test]
    fn serde_roundtrip() {
        let n = net("10.210.0.0/24");
        let j = serde_json::to_string(&n).unwrap();
        assert_eq!(j, "\"10.210.0.0/24\"");
        assert_eq!(serde_json::from_str::<IpNet>(&j).unwrap(), n);
        assert!(serde_json::from_str::<IpNet>("\"10.210.0.1/24\"").is_err());
    }
}
