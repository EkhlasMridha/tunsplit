//! GNU-target link shim.
//!
//! `webbrowser` (pulled in by eframe) links `-lshlwapi`. The self-contained
//! MinGW kit that ships with the Rust GNU toolchain has no libshlwapi.a, but
//! the only function used (AssocQueryStringW) is already exported by the
//! `windows-targets` import library on the same link line. An empty archive
//! named libshlwapi.a satisfies `-lshlwapi`; the symbol resolves from
//! libwindows.0.52.0.a. MSVC builds are unaffected.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu") && std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
        std::fs::write(out.join("libshlwapi.a"), b"!<arch>\n").unwrap();
        println!("cargo:rustc-link-search=native={}", out.display());
    }
}
