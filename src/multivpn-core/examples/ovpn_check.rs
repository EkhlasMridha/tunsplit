//! Check .ovpn files with the importer and print only the outcome (never
//! file contents): `cargo run -p multivpn-core --example ovpn_check -- <files>`.

fn main() {
    for path in std::env::args().skip(1) {
        let name = std::path::Path::new(&path).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        match std::fs::read_to_string(&path) {
            Err(e) => println!("{name}: cannot read ({e})"),
            Ok(text) => match multivpn_core::openvpn::sanitize(&text) {
                Ok(s) => println!(
                    "{name}: OK  port {} {}  password: {}  removed: [{}]  kept {} of {} lines",
                    s.info.port,
                    s.info.proto,
                    s.info.needs_password,
                    s.removed.join(", "),
                    s.config.lines().count(),
                    text.lines().count()
                ),
                Err(e) => println!("{name}: REFUSED  {e}"),
            },
        }
    }
}
