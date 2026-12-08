//! Configuration and UI settings on disk.
//!
//! Profiles live in `%APPDATA%\MultiVPN Manager\config.json`. Writes are
//! atomic (temp file + rename) so a crash never leaves a half-written file.
//! The file never contains secrets: the model has no password fields and
//! rejects unknown ones.
//!
//! When the service is installed it becomes the owner of the configuration
//! (stored under ProgramData with an ACL); this user-level store is what the
//! GUI edits until then. See ARCHITECTURE.md.

use std::path::{Path, PathBuf};

use multivpn_core::AppConfig;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ThemeChoice {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UiSettings {
    pub theme: ThemeChoice,
    /// Closing the window hides it to the tray instead of exiting.
    pub close_to_tray: bool,
    /// Ask the service to keep tunnels up when the GUI exits.
    pub keep_vpns_on_exit: bool,
    pub start_minimized: bool,
}

impl Default for UiSettings {
    fn default() -> Self {
        Self { theme: ThemeChoice::System, close_to_tray: true, keep_vpns_on_exit: true, start_minimized: false }
    }
}

#[derive(Debug, Clone)]
pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn default_location() -> Self {
        let base = std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
        Self::new(base.join("MultiVPN Manager"))
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn config_path(&self) -> PathBuf {
        self.dir.join("config.json")
    }

    fn settings_path(&self) -> PathBuf {
        self.dir.join("settings.json")
    }

    pub fn log_path(&self) -> PathBuf {
        self.dir.join("app.log")
    }

    /// Missing file = empty config. A corrupt file is not overwritten: it is
    /// renamed aside and reported, so the user's data is never lost silently.
    pub fn load_config(&self) -> (AppConfig, Option<String>) {
        let path = self.config_path();
        match std::fs::read_to_string(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (AppConfig::default(), None),
            Err(e) => (AppConfig::default(), Some(format!("Could not read {}: {e}", path.display()))),
            Ok(text) => match AppConfig::from_json(&text) {
                Ok(cfg) => (cfg, None),
                Err(e) => {
                    let aside = path.with_extension(format!("corrupt-{}.json", unix_now()));
                    let _ = std::fs::rename(&path, &aside);
                    (
                        AppConfig::default(),
                        Some(format!("The configuration file was invalid ({e}). It was kept as {}.", aside.display())),
                    )
                }
            },
        }
    }

    pub fn save_config(&self, cfg: &AppConfig) -> std::io::Result<()> {
        self.write_atomic(&self.config_path(), cfg.to_json().as_bytes())
    }

    pub fn load_settings(&self) -> UiSettings {
        std::fs::read_to_string(self.settings_path())
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    pub fn save_settings(&self, s: &UiSettings) -> std::io::Result<()> {
        self.write_atomic(&self.settings_path(), serde_json::to_string_pretty(s).unwrap().as_bytes())
    }

    fn write_atomic(&self, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, bytes)?;
        std::fs::rename(&tmp, path)
    }
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
pub fn temp_store(tag: &str) -> Store {
    let dir = std::env::temp_dir().join(format!("multivpn-test-{tag}-{}-{}", std::process::id(), unix_now()));
    let _ = std::fs::remove_dir_all(&dir);
    Store::new(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use multivpn_core::Profile;

    #[test]
    fn roundtrip_and_missing_file() {
        let s = temp_store("rt");
        let (cfg, err) = s.load_config();
        assert!(cfg.profiles.is_empty() && err.is_none());
        let cfg = AppConfig { profiles: vec![Profile::new("a", "A", "vpn.a.test")], ..Default::default() };
        s.save_config(&cfg).unwrap();
        assert_eq!(s.load_config().0, cfg);
        assert!(!s.config_path().with_extension("tmp").exists());
    }

    #[test]
    fn corrupt_file_is_kept_aside() {
        let s = temp_store("corrupt");
        std::fs::create_dir_all(s.dir()).unwrap();
        std::fs::write(s.config_path(), "{ not json").unwrap();
        let (cfg, err) = s.load_config();
        assert!(cfg.profiles.is_empty());
        assert!(err.unwrap().contains("kept as"));
        let kept = std::fs::read_dir(s.dir()).unwrap().flatten().any(|e| e.file_name().to_string_lossy().contains("corrupt-"));
        assert!(kept);
    }

    #[test]
    fn settings_defaults() {
        let s = temp_store("settings");
        let d = s.load_settings();
        assert!(d.close_to_tray && d.keep_vpns_on_exit);
        let mut n = d.clone();
        n.theme = ThemeChoice::Dark;
        s.save_settings(&n).unwrap();
        assert_eq!(s.load_settings(), n);
    }
}
