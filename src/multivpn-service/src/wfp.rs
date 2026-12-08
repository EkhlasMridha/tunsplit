//! Leak protection with the Windows Filtering Platform (user-mode API).
//!
//! For a profile whose fallback policy is "block", while its session is
//! active (connecting, connected or reconnecting) every protected IPv4
//! destination gets two filters at ALE_AUTH_CONNECT_V4 in our own sublayer:
//!   * BLOCK  remote address in prefix                         (weight 1)
//!   * PERMIT remote address in prefix AND local interface = tunnel (weight 10)
//! The permit exists only while the tunnel adapter exists, so traffic to the
//! protected networks can never leave through Wi-Fi or another VPN. The VPN
//! server itself is always permitted (weight 15) so reconnects work.
//!
//! The engine session is dynamic: if the service dies, Windows removes all
//! its filters. That fails open on a service crash, which is documented in
//! KNOWN_LIMITATIONS.md, instead of leaving the user without access to
//! their networks after an uninstall.

use std::collections::HashMap;
use std::sync::Mutex;

use multivpn_core::IpNet;
use windows::core::{GUID, PWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::Security::PSECURITY_DESCRIPTOR;

const SUBLAYER: GUID = GUID::from_u128(0x6d0c1a52_31f4_4b7e_9a57_1c2f8e4b9d01);
const RPC_C_AUTHN_WINNT: u32 = 10;

pub struct Wfp {
    engine: HANDLE,
    /// profile id -> filter ids
    filters: Mutex<HashMap<String, Vec<u64>>>,
}

unsafe impl Send for Wfp {}
unsafe impl Sync for Wfp {}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

impl Wfp {
    pub fn open() -> Result<Self, String> {
        let mut name = wide("MultiVPN Manager");
        let mut desc = wide("MultiVPN leak protection");
        let session = FWPM_SESSION0 {
            displayData: FWPM_DISPLAY_DATA0 { name: PWSTR(name.as_mut_ptr()), description: PWSTR(desc.as_mut_ptr()) },
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };
        let mut engine = HANDLE::default();
        let rc = unsafe { FwpmEngineOpen0(None, RPC_C_AUTHN_WINNT, None, Some(&session), &mut engine) };
        if rc != 0 {
            return Err(format!("FwpmEngineOpen0 failed: 0x{rc:08X}"));
        }
        let sub = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER,
            displayData: FWPM_DISPLAY_DATA0 { name: PWSTR(name.as_mut_ptr()), description: PWSTR(desc.as_mut_ptr()) },
            weight: 0x100,
            ..Default::default()
        };
        let rc = unsafe { FwpmSubLayerAdd0(engine, &sub, PSECURITY_DESCRIPTOR::default()) };
        // FWP_E_ALREADY_EXISTS is fine.
        if rc != 0 && rc != 0x80320009 {
            unsafe { FwpmEngineClose0(engine) };
            return Err(format!("FwpmSubLayerAdd0 failed: 0x{rc:08X}"));
        }
        Ok(Self { engine, filters: Mutex::new(HashMap::new()) })
    }

    fn add(&self, prefix: IpNet, tunnel: Option<u64>, permit: bool, weight: u8) -> Result<u64, String> {
        let std::net::IpAddr::V4(a) = prefix.addr() else { return Err("IPv6 prefixes are not filtered".into()) };
        let mask: u32 = if prefix.prefix_len() == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix.prefix_len())) };
        let mut addr = FWP_V4_ADDR_AND_MASK { addr: u32::from(a), mask };
        let mut luid = tunnel.unwrap_or(0);
        let mut conds = vec![FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_V4_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 { v4AddrMask: &mut addr },
            },
        }];
        if tunnel.is_some() {
            conds.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 { r#type: FWP_UINT64, Anonymous: FWP_CONDITION_VALUE0_0 { uint64: &mut luid } },
            });
        }
        let mut name = wide(if permit { "MultiVPN permit via tunnel" } else { "MultiVPN block outside tunnel" });
        let filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 { name: PWSTR(name.as_mut_ptr()), description: PWSTR::null() },
            layerKey: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            subLayerKey: SUBLAYER,
            weight: FWP_VALUE0 { r#type: FWP_UINT8, Anonymous: FWP_VALUE0_0 { uint8: weight } },
            numFilterConditions: conds.len() as u32,
            filterCondition: conds.as_mut_ptr(),
            action: FWPM_ACTION0 { r#type: if permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK }, ..Default::default() },
            ..Default::default()
        };
        let mut id = 0u64;
        let rc = unsafe { FwpmFilterAdd0(self.engine, &filter, PSECURITY_DESCRIPTOR::default(), Some(&mut id)) };
        if rc != 0 {
            return Err(format!("FwpmFilterAdd0({prefix}) failed: 0x{rc:08X}"));
        }
        Ok(id)
    }

    /// Replace the profile's filters. `tunnel` is the tunnel LUID while the
    /// adapter exists; `always_allow` are the VPN server addresses.
    pub fn protect(&self, profile: &str, prefixes: &[IpNet], tunnel: Option<u64>, always_allow: &[IpNet]) -> Result<usize, String> {
        self.clear(profile);
        let mut ids = Vec::new();
        let mut result = Ok(());
        for p in prefixes.iter().filter(|p| p.is_ipv4()) {
            let r = self.add(*p, None, false, 1).and_then(|id| {
                ids.push(id);
                match tunnel {
                    Some(t) => self.add(*p, Some(t), true, 10).map(|id| ids.push(id)),
                    None => Ok(()),
                }
            });
            if let Err(e) = r {
                result = Err(e);
                break;
            }
        }
        if result.is_ok() && !ids.is_empty() {
            for a in always_allow.iter().filter(|p| p.is_ipv4()) {
                match self.add(*a, None, true, 15) {
                    Ok(id) => ids.push(id),
                    Err(e) => {
                        result = Err(e);
                        break;
                    }
                }
            }
        }
        let n = ids.len();
        self.filters.lock().unwrap().insert(profile.to_string(), ids);
        result.map(|_| n)
    }

    /// True if every recorded filter can be read back from the engine.
    pub fn verify(&self, profile: &str) -> bool {
        let f = self.filters.lock().unwrap();
        let Some(ids) = f.get(profile) else { return false };
        !ids.is_empty()
            && ids.iter().all(|id| {
                let mut out: *mut FWPM_FILTER0 = std::ptr::null_mut();
                let ok = unsafe { FwpmFilterGetById0(self.engine, *id, &mut out) } == 0;
                if !out.is_null() {
                    unsafe { FwpmFreeMemory0(&mut out as *mut _ as *mut *mut core::ffi::c_void) };
                }
                ok
            })
    }

    pub fn clear(&self, profile: &str) {
        if let Some(ids) = self.filters.lock().unwrap().remove(profile) {
            for id in ids {
                unsafe { FwpmFilterDeleteById0(self.engine, id) };
            }
        }
    }
}

impl Drop for Wfp {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.engine) };
    }
}
