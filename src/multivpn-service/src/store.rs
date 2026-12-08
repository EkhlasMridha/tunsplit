//! Service-side storage under %ProgramData%\MultiVPN Manager.
//!
//! * `service-config.json`: the profiles the app saved through the pipe.
//! * `applied.json`: system changes that outlive a crash (routes on physical
//!   interfaces and NRPT rules), so the next start can undo them.
//! * `logs\service.log`.

use std::path::PathBuf;

use multivpn_core::model::AppConfig;
use serde::{Deserialize, Serialize};

pub fn data_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("MultiVPN Manager")
}

pub fn ensure_dirs() {
    let _ = std::fs::create_dir_all(data_dir().join("logs"));
}

fn write_atomic(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)
}

pub fn load_config() -> AppConfig {
    let p = data_dir().join("service-config.json");
    match std::fs::read_to_string(&p) {
        Ok(s) => AppConfig::from_json(&s).unwrap_or_else(|e| {
            crate::logf!("service", "service-config.json is unreadable ({e}); starting with no profiles");
            let _ = std::fs::rename(&p, p.with_extension("json.bad"));
            AppConfig::default()
        }),
        Err(_) => AppConfig::default(),
    }
}

pub fn save_config(cfg: &AppConfig) -> std::io::Result<()> {
    write_atomic(&data_dir().join("service-config.json"), &cfg.to_json())
}

/// A route the service added on a non-tunnel interface (they survive the
/// tunnel adapter disappearing, so they must be tracked for cleanup).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhysicalRoute {
    pub prefix: String,
    pub next_hop: String,
    pub if_luid: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Applied {
    pub physical_routes: Vec<PhysicalRoute>,
    pub nrpt_keys: Vec<String>,
}

pub fn load_applied() -> Applied {
    std::fs::read_to_string(data_dir().join("applied.json")).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

pub fn save_applied(a: &Applied) {
    if let Ok(s) = serde_json::to_string_pretty(a) {
        let _ = write_atomic(&data_dir().join("applied.json"), &s);
    }
}
