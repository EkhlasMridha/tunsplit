//! Read-only Windows networking facts for the GUI (no privileges needed).
//!
//! Nothing here changes system state. Writes (routes, NRPT, WFP) belong to
//! the service.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use multivpn_core::conflict::LocalNetwork;
use multivpn_core::IpNet;

#[derive(Debug, Clone, Default)]
pub struct Adapter {
    pub index: u32,
    pub alias: String,
    pub description: String,
    pub guid: String,
    pub up: bool,
    pub if_type: u32,
    pub addresses: Vec<(IpAddr, u8)>,
    pub gateways: Vec<IpAddr>,
    pub dns_servers: Vec<IpAddr>,
}

impl Adapter {
    /// Tunnels, loopback and our own adapters are not "the physical LAN".
    pub fn is_physical_candidate(&self) -> bool {
        const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
        const IF_TYPE_TUNNEL: u32 = 131;
        self.up
            && self.if_type != IF_TYPE_SOFTWARE_LOOPBACK
            && self.if_type != IF_TYPE_TUNNEL
            && !self.alias.starts_with("MultiVPN-")
            && !self.description.contains("TAP-Windows")
            && !self.description.contains("Wintun")
            && !self.description.contains("Hyper-V")
    }
}

#[derive(Debug, Clone)]
pub struct Route {
    pub prefix: IpNet,
    pub next_hop: IpAddr,
    pub if_index: u32,
    pub metric: u32,
}

#[derive(Debug, Clone)]
pub struct NrptRule {
    pub source: &'static str,
    pub key: String,
    pub namespaces: Vec<String>,
    pub servers: String,
}

#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub adapters: Vec<Adapter>,
    pub routes: Vec<Route>,
    pub nrpt: Vec<NrptRule>,
    pub errors: Vec<String>,
}

impl Snapshot {
    pub fn capture() -> Self {
        let mut s = Snapshot::default();
        match adapters() {
            Ok(a) => s.adapters = a,
            Err(e) => s.errors.push(format!("adapters: {e}")),
        }
        match routes() {
            Ok(r) => s.routes = r,
            Err(e) => s.errors.push(format!("routes: {e}")),
        }
        s.nrpt = nrpt_rules();
        s
    }

    pub fn alias_of(&self, index: u32) -> String {
        self.adapters
            .iter()
            .find(|a| a.index == index)
            .map(|a| a.alias.clone())
            .unwrap_or_else(|| format!("ifIndex {index}"))
    }

    /// The IPv4 default route Windows will use (lowest route metric among /0).
    pub fn default_route(&self) -> Option<&Route> {
        self.routes
            .iter()
            .filter(|r| r.prefix.is_ipv4() && r.prefix.prefix_len() == 0)
            .min_by_key(|r| r.metric)
    }

    /// On-link networks of physical adapters, for the LAN-overlap check.
    pub fn local_networks(&self) -> Vec<LocalNetwork> {
        let mut out = Vec::new();
        for a in self.adapters.iter().filter(|a| a.is_physical_candidate()) {
            for (ip, len) in &a.addresses {
                let is_link_local = match ip {
                    IpAddr::V4(v) => v.is_link_local(),
                    IpAddr::V6(v) => (v.segments()[0] & 0xffc0) == 0xfe80,
                };
                if is_link_local || *len == 0 {
                    continue;
                }
                if let Some(prefix) = network_of(*ip, *len) {
                    if !out.iter().any(|l: &LocalNetwork| l.prefix == prefix) {
                        out.push(LocalNetwork { prefix, interface_alias: a.alias.clone() });
                    }
                }
            }
        }
        out
    }
}

pub fn network_of(ip: IpAddr, len: u8) -> Option<IpNet> {
    let masked = match ip {
        IpAddr::V4(v) => {
            let bits = if len == 0 { 0 } else { u32::MAX << (32 - u32::from(len.min(32))) };
            IpAddr::V4(Ipv4Addr::from(u32::from(v) & bits))
        }
        IpAddr::V6(v) => {
            let bits = if len == 0 { 0 } else { u128::MAX << (128 - u32::from(len.min(128))) };
            IpAddr::V6(Ipv6Addr::from(u128::from(v) & bits))
        }
    };
    IpNet::new(masked, len).ok()
}

/// Observed routing decision: which interface and next hop Windows picks.
#[derive(Debug, Clone)]
pub struct BestRoute {
    pub if_index: u32,
    pub next_hop: IpAddr,
    pub prefix: IpNet,
}

#[cfg(windows)]
mod imp {
    use super::*;
    use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR, WIN32_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetAdaptersAddresses, GetBestRoute2, GetIpForwardTable2, GAA_FLAG_INCLUDE_GATEWAYS,
        GAA_FLAG_INCLUDE_PREFIX, IP_ADAPTER_ADDRESSES_LH, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
    };

    unsafe fn from_sockaddr(sa: *const SOCKADDR) -> Option<IpAddr> {
        if sa.is_null() {
            return None;
        }
        match (*sa).sa_family {
            AF_INET => {
                let v4 = &*(sa as *const SOCKADDR_IN);
                Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(v4.sin_addr.S_un.S_addr))))
            }
            AF_INET6 => {
                let v6 = &*(sa as *const SOCKADDR_IN6);
                Some(IpAddr::V6(Ipv6Addr::from(v6.sin6_addr.u.Byte)))
            }
            _ => None,
        }
    }

    unsafe fn from_inet(sa: &SOCKADDR_INET) -> Option<IpAddr> {
        from_sockaddr(sa as *const SOCKADDR_INET as *const SOCKADDR)
    }

    fn to_inet(ip: IpAddr) -> SOCKADDR_INET {
        let mut s = SOCKADDR_INET::default();
        match ip {
            IpAddr::V4(v) => {
                s.Ipv4.sin_family = AF_INET;
                s.Ipv4.sin_addr.S_un.S_addr = u32::from(v).to_be();
            }
            IpAddr::V6(v) => {
                s.Ipv6.sin6_family = AF_INET6;
                s.Ipv6.sin6_addr.u.Byte = v.octets();
            }
        }
        s
    }

    fn wide(p: windows::core::PWSTR) -> String {
        if p.is_null() { String::new() } else { unsafe { p.to_string().unwrap_or_default() } }
    }

    pub fn adapters() -> Result<Vec<Adapter>, String> {
        let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_PREFIX;
        let mut size: u32 = 32 * 1024;
        for _ in 0..3 {
            // u64 backing keeps the buffer 8-byte aligned for the struct.
            let mut buf = vec![0u64; (size as usize).div_ceil(8)];
            let head = buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH;
            let rc = unsafe { GetAdaptersAddresses(AF_UNSPEC.0 as u32, flags, None, Some(head), &mut size) };
            if rc == ERROR_BUFFER_OVERFLOW.0 {
                continue;
            }
            if rc != NO_ERROR.0 {
                return Err(format!("GetAdaptersAddresses failed: {rc}"));
            }
            let mut out = Vec::new();
            let mut cur = head as *const IP_ADAPTER_ADDRESSES_LH;
            while !cur.is_null() {
                let a = unsafe { &*cur };
                let mut ad = Adapter {
                    index: unsafe { a.Anonymous1.Anonymous.IfIndex },
                    alias: wide(a.FriendlyName),
                    description: wide(a.Description),
                    guid: unsafe { a.AdapterName.to_string().unwrap_or_default() },
                    up: a.OperStatus == IfOperStatusUp,
                    if_type: a.IfType,
                    ..Default::default()
                };
                if ad.index == 0 {
                    ad.index = a.Ipv6IfIndex;
                }
                let mut u = a.FirstUnicastAddress;
                while !u.is_null() {
                    let ua = unsafe { &*u };
                    if let Some(ip) = unsafe { from_sockaddr(ua.Address.lpSockaddr) } {
                        ad.addresses.push((ip, ua.OnLinkPrefixLength));
                    }
                    u = ua.Next;
                }
                let mut g = a.FirstGatewayAddress;
                while !g.is_null() {
                    let ga = unsafe { &*g };
                    if let Some(ip) = unsafe { from_sockaddr(ga.Address.lpSockaddr) } {
                        ad.gateways.push(ip);
                    }
                    g = ga.Next;
                }
                let mut d = a.FirstDnsServerAddress;
                while !d.is_null() {
                    let da = unsafe { &*d };
                    if let Some(ip) = unsafe { from_sockaddr(da.Address.lpSockaddr) } {
                        ad.dns_servers.push(ip);
                    }
                    d = da.Next;
                }
                out.push(ad);
                cur = a.Next;
            }
            out.sort_by_key(|a| (!a.up, a.alias.to_lowercase()));
            return Ok(out);
        }
        Err("GetAdaptersAddresses: buffer kept growing".into())
    }

    fn row_to_route(r: &MIB_IPFORWARD_ROW2) -> Option<Route> {
        let dst = unsafe { from_inet(&r.DestinationPrefix.Prefix) }?;
        let prefix = IpNet::new(dst, r.DestinationPrefix.PrefixLength).ok()?;
        let next_hop = unsafe { from_inet(&r.NextHop) }.unwrap_or(if dst.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        });
        Some(Route { prefix, next_hop, if_index: r.InterfaceIndex, metric: r.Metric })
    }

    pub fn routes() -> Result<Vec<Route>, String> {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        let rc: WIN32_ERROR = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) };
        if rc != NO_ERROR {
            return Err(format!("GetIpForwardTable2 failed: {}", rc.0));
        }
        let mut out = Vec::new();
        unsafe {
            let t = &*table;
            let rows = std::slice::from_raw_parts(t.Table.as_ptr(), t.NumEntries as usize);
            out.extend(rows.iter().filter_map(row_to_route));
            FreeMibTable(table as *const _);
        }
        out.sort_by(|a, b| a.prefix.cmp(&b.prefix).then(a.metric.cmp(&b.metric)));
        Ok(out)
    }

    pub fn best_route(dest: IpAddr) -> Result<BestRoute, String> {
        let dst = to_inet(dest);
        let mut row = MIB_IPFORWARD_ROW2::default();
        let mut src = SOCKADDR_INET::default();
        let rc = unsafe { GetBestRoute2(None, 0, None, &dst, 0, &mut row, &mut src) };
        if rc != NO_ERROR {
            return Err(format!("no route (GetBestRoute2 error {})", rc.0));
        }
        let r = row_to_route(&row).ok_or("unreadable route")?;
        Ok(BestRoute { if_index: r.if_index, next_hop: r.next_hop, prefix: r.prefix })
    }
}

#[cfg(windows)]
pub use imp::{adapters, best_route, routes};

#[cfg(not(windows))]
pub fn adapters() -> Result<Vec<Adapter>, String> {
    Err("not supported on this OS".into())
}
#[cfg(not(windows))]
pub fn routes() -> Result<Vec<Route>, String> {
    Err("not supported on this OS".into())
}
#[cfg(not(windows))]
pub fn best_route(_: IpAddr) -> Result<BestRoute, String> {
    Err("not supported on this OS".into())
}

/// NRPT rules from both the GPO and the local (Add-DnsClientNrptRule) stores.
pub fn nrpt_rules() -> Vec<NrptRule> {
    let mut out = Vec::new();
    #[cfg(windows)]
    {
        use winreg::enums::HKEY_LOCAL_MACHINE;
        use winreg::RegKey;
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        for (source, path) in [
            ("Group Policy", r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig"),
            ("Local", r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig"),
        ] {
            let Ok(root) = hklm.open_subkey(path) else { continue };
            for key in root.enum_keys().flatten() {
                let Ok(k) = root.open_subkey(&key) else { continue };
                let namespaces: Vec<String> = k.get_value("Name").unwrap_or_default();
                let servers: String = k.get_value("GenericDNSServers").unwrap_or_default();
                out.push(NrptRule { source, key, namespaces, servers });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_of_masks_host_bits() {
        assert_eq!(network_of("192.168.10.120".parse().unwrap(), 24).unwrap().to_string(), "192.168.10.0/24");
        assert_eq!(network_of("fd00::1".parse().unwrap(), 64).unwrap().to_string(), "fd00::/64");
    }

    #[test]
    fn physical_candidate_filter() {
        let mut a = Adapter { up: true, if_type: 71, alias: "Wi-Fi".into(), description: "Intel".into(), ..Default::default() };
        assert!(a.is_physical_candidate());
        a.description = "TAP-Windows Adapter V9".into();
        assert!(!a.is_physical_candidate());
        a.description = "Intel".into();
        a.alias = "MultiVPN-office".into();
        assert!(!a.is_physical_candidate());
    }

    /// Reads the real machine. Read-only, so it is safe to run anywhere.
    #[cfg(windows)]
    #[test]
    fn live_snapshot_has_loopback_route() {
        let s = Snapshot::capture();
        assert!(s.errors.is_empty(), "{:?}", s.errors);
        assert!(!s.adapters.is_empty());
        assert!(s.routes.iter().any(|r| r.prefix.to_string() == "127.0.0.0/8"));
        let br = best_route("127.0.0.1".parse().unwrap()).unwrap();
        assert!(br.prefix.contains("127.0.0.1".parse().unwrap()));
    }
}
