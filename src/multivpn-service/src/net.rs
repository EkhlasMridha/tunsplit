//! IP Helper operations. Every change is made by interface LUID through the
//! documented API; no route.exe or netsh strings are ever built.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use multivpn_core::IpNet;
use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR, WIN32_ERROR};
use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::{IpDadStatePreferred, AF_INET, AF_INET6, AF_UNSPEC, MIB_IPPROTO_NETMGMT, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET};

pub type Luid = u64;

fn err(what: &str, rc: WIN32_ERROR) -> String {
    format!("{what} failed: {}", std::io::Error::from_raw_os_error(rc.0 as i32))
}

fn luid(v: Luid) -> NET_LUID_LH {
    NET_LUID_LH { Value: v }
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

unsafe fn from_sockaddr(sa: *const SOCKADDR) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    match (*sa).sa_family {
        AF_INET => Some(IpAddr::V4(Ipv4Addr::from(u32::from_be((*(sa as *const SOCKADDR_IN)).sin_addr.S_un.S_addr)))),
        AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from((*(sa as *const SOCKADDR_IN6)).sin6_addr.u.Byte))),
        _ => None,
    }
}

fn unspecified_like(ip: IpAddr) -> IpAddr {
    if ip.is_ipv4() { IpAddr::V4(Ipv4Addr::UNSPECIFIED) } else { IpAddr::V6(Ipv6Addr::UNSPECIFIED) }
}

pub fn luid_from_index(index: u32) -> Result<Luid, String> {
    let mut l = NET_LUID_LH::default();
    let rc = unsafe { ConvertInterfaceIndexToLuid(index, &mut l) };
    if rc != NO_ERROR {
        return Err(err("ConvertInterfaceIndexToLuid", rc));
    }
    Ok(unsafe { l.Value })
}

pub fn luid_from_alias(alias: &str) -> Result<Luid, String> {
    let mut l = NET_LUID_LH::default();
    let rc = unsafe { ConvertInterfaceAliasToLuid(PCWSTR(HSTRING::from(alias).as_ptr()), &mut l) };
    if rc != NO_ERROR {
        return Err(err("ConvertInterfaceAliasToLuid", rc));
    }
    Ok(unsafe { l.Value })
}

pub fn index_from_luid(l: Luid) -> Option<u32> {
    let mut i = 0u32;
    (unsafe { ConvertInterfaceLuidToIndex(&luid(l), &mut i) } == NO_ERROR).then_some(i)
}

/// Assign the tunnel's IPv4 address (idempotent).
pub fn add_address(l: Luid, ip: Ipv4Addr, prefix: u8) -> Result<(), String> {
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.Address = to_inet(IpAddr::V4(ip));
    row.InterfaceLuid = luid(l);
    row.OnLinkPrefixLength = prefix;
    row.DadState = IpDadStatePreferred;
    let rc = unsafe { CreateUnicastIpAddressEntry(&row) };
    if rc != NO_ERROR && rc != ERROR_OBJECT_ALREADY_EXISTS {
        return Err(err("CreateUnicastIpAddressEntry", rc));
    }
    Ok(())
}

pub fn has_address(l: Luid, ip: Ipv4Addr) -> bool {
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.Address = to_inet(IpAddr::V4(ip));
    row.InterfaceLuid = luid(l);
    unsafe { GetUnicastIpAddressEntry(&mut row) == NO_ERROR }
}

/// MTU, a high fixed metric (tunnels never win a tie against the physical
/// network) and no DNS registration of the tunnel address.
pub fn configure_interface(l: Luid, mtu: Option<u32>) -> Result<(), String> {
    let mut row = MIB_IPINTERFACE_ROW { Family: AF_INET, InterfaceLuid: luid(l), ..Default::default() };
    let rc = unsafe { GetIpInterfaceEntry(&mut row) };
    if rc != NO_ERROR {
        return Err(err("GetIpInterfaceEntry", rc));
    }
    if let Some(m) = mtu {
        row.NlMtu = m;
    }
    row.UseAutomaticMetric = false.into();
    row.Metric = 50;
    row.SitePrefixLength = 0; // must be 0 for IPv4 on Set
    let rc = unsafe { SetIpInterfaceEntry(&mut row) };
    if rc != NO_ERROR {
        return Err(err("SetIpInterfaceEntry", rc));
    }
    Ok(())
}

fn route_row(l: Luid, prefix: IpNet, next_hop: Option<IpAddr>) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = luid(l);
    row.DestinationPrefix.Prefix = to_inet(prefix.addr());
    row.DestinationPrefix.PrefixLength = prefix.prefix_len();
    row.NextHop = to_inet(next_hop.unwrap_or_else(|| unspecified_like(prefix.addr())));
    row.Metric = 0; // added to the interface metric
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row
}

/// Add a route (idempotent). `next_hop` None = on-link (tunnel routes).
pub fn add_route(l: Luid, prefix: IpNet, next_hop: Option<IpAddr>) -> Result<(), String> {
    let row = route_row(l, prefix, next_hop);
    let rc = unsafe { CreateIpForwardEntry2(&row) };
    if rc != NO_ERROR && rc != ERROR_OBJECT_ALREADY_EXISTS {
        return Err(err(&format!("CreateIpForwardEntry2({prefix})"), rc));
    }
    Ok(())
}

pub fn delete_route(l: Luid, prefix: IpNet, next_hop: Option<IpAddr>) -> Result<(), String> {
    let row = route_row(l, prefix, next_hop);
    let rc = unsafe { DeleteIpForwardEntry2(&row) };
    if rc != NO_ERROR && rc != ERROR_NOT_FOUND {
        return Err(err(&format!("DeleteIpForwardEntry2({prefix})"), rc));
    }
    Ok(())
}

/// Read the route back from the table (evidence for "routes verified").
pub fn route_exists(l: Luid, prefix: IpNet, next_hop: Option<IpAddr>) -> bool {
    let mut row = route_row(l, prefix, next_hop);
    unsafe { GetIpForwardEntry2(&mut row) == NO_ERROR }
}

#[derive(Debug, Clone, Copy)]
pub struct Best {
    pub luid: Luid,
    pub next_hop: Option<IpAddr>,
    pub prefix_len: u8,
}

pub fn best_route(dest: IpAddr) -> Result<Best, String> {
    let dst = to_inet(dest);
    let mut row = MIB_IPFORWARD_ROW2::default();
    let mut src = SOCKADDR_INET::default();
    let rc = unsafe { GetBestRoute2(None, 0, None, &dst, 0, &mut row, &mut src) };
    if rc != NO_ERROR {
        return Err(err("GetBestRoute2", rc));
    }
    let hop = unsafe { from_sockaddr(&row.NextHop as *const SOCKADDR_INET as *const SOCKADDR) }.filter(|h| !h.is_unspecified());
    Ok(Best { luid: unsafe { row.InterfaceLuid.Value }, next_hop: hop, prefix_len: row.DestinationPrefix.PrefixLength })
}

/// (bytes in, bytes out) for an interface.
pub fn if_stats(l: Luid) -> Option<(u64, u64)> {
    let mut row = MIB_IF_ROW2 { InterfaceLuid: luid(l), ..Default::default() };
    (unsafe { GetIfEntry2(&mut row) } == NO_ERROR).then_some((row.InOctets, row.OutOctets))
}

/// DNS servers configured on the interface that carries the default route:
/// the upstream for names the local resolver does not send to a VPN.
pub fn default_dns_servers() -> Vec<IpAddr> {
    let Ok(def) = best_route(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))) else { return vec![] };
    let mut size: u32 = 32 * 1024;
    for _ in 0..3 {
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let head = buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH;
        let rc = unsafe { GetAdaptersAddresses(AF_UNSPEC.0 as u32, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, None, Some(head), &mut size) };
        if rc == 111 {
            continue; // ERROR_BUFFER_OVERFLOW
        }
        if rc != 0 {
            return vec![];
        }
        let mut cur = head as *const IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            let a = unsafe { &*cur };
            if unsafe { a.Luid.Value } == def.luid {
                let mut out = Vec::new();
                let mut d = a.FirstDnsServerAddress;
                while !d.is_null() {
                    let da = unsafe { &*d };
                    if let Some(ip @ IpAddr::V4(_)) = unsafe { from_sockaddr(da.Address.lpSockaddr) } {
                        out.push(ip);
                    }
                    d = da.Next;
                }
                return out;
            }
            cur = a.Next;
        }
        return vec![];
    }
    vec![]
}

// ------------------------------------------------------------ adapters ---

const NET_CLASS: &str = r"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}";

/// PnP instance ids of adapters registered under `name`.
fn registered_adapters(name: &str) -> Vec<String> {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    let Ok(class) = winreg::RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(NET_CLASS) else { return vec![] };
    class
        .enum_keys()
        .flatten()
        .filter_map(|guid| {
            let c = class.open_subkey(format!(r"{guid}\Connection")).ok()?;
            let n: String = c.get_value("Name").ok()?;
            let pnp: String = c.get_value("PnPInstanceId").ok()?;
            n.eq_ignore_ascii_case(name).then_some(pnp)
        })
        .collect()
}

/// True if a *present* network device is registered under `name`.
/// (ConvertInterfaceAliasToLuid also resolves adapters that are gone.)
pub fn adapter_present(name: &str) -> bool {
    use windows::Win32::Devices::DeviceAndDriverInstallation::{CM_Locate_DevNodeW, CM_LOCATE_DEVNODE_NORMAL, CR_SUCCESS};
    registered_adapters(name).iter().any(|id| {
        let wid = HSTRING::from(id.as_str());
        let mut node = 0u32;
        unsafe { CM_Locate_DevNodeW(&mut node, PCWSTR(wid.as_ptr()), CM_LOCATE_DEVNODE_NORMAL) == CR_SUCCESS }
    })
}

/// A killed OpenConnect can leave a non-present Wintun device registered
/// under our adapter name; OpenConnect then refuses to start
/// ("Could not open Wintun adapter"). Remove only phantom Wintun devices
/// with exactly our name. Returns how many were removed.
pub fn remove_phantom_adapters(name: &str) -> usize {
    use windows::Win32::Devices::DeviceAndDriverInstallation::{
        CM_Locate_DevNodeW, CM_Uninstall_DevNode, CM_LOCATE_DEVNODE_NORMAL, CM_LOCATE_DEVNODE_PHANTOM, CR_SUCCESS,
    };
    let mut removed = 0;
    for id in registered_adapters(name) {
        if !id.to_ascii_uppercase().starts_with(r"SWD\WINTUN\") {
            continue;
        }
        let wid = HSTRING::from(id.as_str());
        let mut node = 0u32;
        // Present devices are not phantoms: leave them alone.
        if unsafe { CM_Locate_DevNodeW(&mut node, PCWSTR(wid.as_ptr()), CM_LOCATE_DEVNODE_NORMAL) } == CR_SUCCESS {
            continue;
        }
        if unsafe { CM_Locate_DevNodeW(&mut node, PCWSTR(wid.as_ptr()), CM_LOCATE_DEVNODE_PHANTOM) } == CR_SUCCESS
            && unsafe { CM_Uninstall_DevNode(node, 0) } == CR_SUCCESS
        {
            removed += 1;
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn best_route_to_public_address_exists_or_reports_error() {
        // Read-only smoke test against the live table.
        match best_route("1.1.1.1".parse().unwrap()) {
            Ok(b) => assert!(b.luid != 0),
            Err(e) => assert!(e.contains("GetBestRoute2"), "{e}"),
        }
    }

    #[test]
    fn route_rows_carry_prefix() {
        let p: IpNet = "10.210.0.0/24".parse().unwrap();
        let r = route_row(1, p, None);
        assert_eq!(r.DestinationPrefix.PrefixLength, 24);
        assert_eq!(unsafe { r.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr }, u32::from(Ipv4Addr::new(10, 210, 0, 0)).to_be());
    }
}
