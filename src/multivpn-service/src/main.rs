//! MultiVPN Manager background service.
//!
//! Runs as LocalSystem. Owns every privileged action: starting OpenConnect,
//! assigning tunnel addresses, installing routes, NRPT rules, the local
//! DNS resolver and WFP leak-protection filters. The desktop app talks to it
//! over the named pipe defined in `multivpn-contracts`.
//!
//! Command line:
//!   (none)            started by the Service Control Manager
//!   console           run in the foreground (development and tests; needs admin)
//!   hook              called by multivpn-hook.js from OpenConnect's --script
//!   ovpn-hook         called by OpenVPN's --route-up
//!   ctrl-c <pid>      helper: send Ctrl+C to one OpenConnect process

mod challenge;
mod dns;
mod hook;
mod ipc;
mod log;
mod manager;
mod net;
mod nrpt;
mod ovpn;
mod pipe;
mod service;
mod session;
mod store;
mod wfp;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        None => service::run_as_service(),
        Some("console") => service::run_console(),
        Some("hook") => hook::run_client(),
        Some("ovpn-hook") => hook::run_openvpn_client(),
        Some("ctrl-c") => match args.get(1).and_then(|p| p.parse::<u32>().ok()) {
            Some(pid) => session::send_ctrl_c_helper(pid),
            None => 2,
        },
        Some("--version") => {
            println!("TunSplitService {}", env!("CARGO_PKG_VERSION"));
            0
        }
        Some(other) => {
            eprintln!("unknown command {other:?}; expected: console | hook | ovpn-hook | ctrl-c <pid> | --version");
            2
        }
    };
    std::process::exit(code);
}
