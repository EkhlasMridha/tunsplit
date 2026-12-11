//! Sign-in questions OpenConnect asks after the password: a one-time code
//! (FortiToken, email or SMS code, RADIUS challenge) or the password again
//! after "Invalid credentials". Used only for profiles set to
//! "Password + one-time code"; their OpenConnect keeps stdin open.
//!
//! OpenConnect prints the question's label to stderr without a newline
//! (e.g. "Code: ") and then reads one line from stdin. Its own log lines
//! all start with a "[hh:mm:ss]" timestamp (--timestamp), so an unfinished
//! line without one that ends in ':' is a question. Messages for the form
//! (the server's "chal_msg", e.g. "Enter the code sent to your phone") are
//! printed before it, also without a timestamp.

use std::io::Read;

use multivpn_contracts::AuthPromptField;
use multivpn_core::model::Protocol;

/// An unfinished stderr line that is a question waiting for an answer.
pub fn is_prompt(partial: &str) -> bool {
    let t = partial.trim_end();
    !t.is_empty() && t.len() <= 200 && !t.starts_with('[') && t.ends_with(':')
}

/// A complete line that is a message for the user rather than a log line.
pub fn is_form_message(line: &str) -> bool {
    let t = line.trim();
    !t.is_empty() && !t.starts_with('[') && t != "***" && t.len() <= 500
}

/// The field shown to the user for a question.
pub fn field_for(label: &str, protocol: Protocol) -> AuthPromptField {
    let label = label.trim().trim_end_matches(':').trim();
    let l = label.to_ascii_lowercase();
    let (name, secret, optional, hint) = if l.contains("password") {
        ("password", true, false, None)
    } else if l.contains("user") {
        ("username", false, false, None)
    } else {
        // Code, token, response, answer…
        let push = protocol == Protocol::Fortinet;
        ("code", true, push, push.then(|| "Leave empty to get a FortiToken push notification on your phone instead.".to_string()))
    };
    AuthPromptField {
        name: name.into(),
        label: if label.is_empty() { "Code".into() } else { label.to_string() },
        secret,
        choices: vec![],
        optional,
        hint,
    }
}

/// Read a child's output: call `line` for each complete line and `prompt`
/// for an unfinished line that is a question (then waiting for stdin).
/// Unlike `BufRead::lines`, invalid UTF-8 does not end the reading.
pub fn pump(mut stream: impl Read, mut line: impl FnMut(&str), mut prompt: impl FnMut(&str)) {
    let mut buf = [0u8; 4096];
    let mut pending: Vec<u8> = Vec::new();
    loop {
        let n = match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        pending.extend_from_slice(&buf[..n]);
        while let Some(i) = pending.iter().position(|b| *b == b'\n') {
            let l: Vec<u8> = pending.drain(..=i).collect();
            line(String::from_utf8_lossy(&l).trim_end_matches(['\r', '\n']));
        }
        if !pending.is_empty() {
            let s = String::from_utf8_lossy(&pending).into_owned();
            if is_prompt(&s) {
                prompt(&s);
                pending.clear();
            }
        }
    }
    if !pending.is_empty() {
        line(String::from_utf8_lossy(&pending).trim_end_matches('\r'));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompts_are_told_apart_from_log_lines() {
        assert!(is_prompt("Code: "));
        assert!(is_prompt("Password:"));
        assert!(is_prompt("Response: "));
        assert!(!is_prompt("[10:12:01] POST https://vpn.example.com/remote/logincheck"));
        assert!(!is_prompt("[10:12:01] Got login realm 'x':"), "timestamped lines are logs");
        assert!(!is_prompt("Connected as 10.0.0.2"));
        assert!(!is_prompt(""));
        assert!(is_form_message("Enter the code sent to +49*****123"));
        assert!(!is_form_message("[10:12:01] Got CONNECT response"));
        assert!(!is_form_message("***"));
    }

    #[test]
    fn fields_for_fortinet_and_others() {
        let f = field_for("Code: ", Protocol::Fortinet);
        assert_eq!((f.name.as_str(), f.label.as_str(), f.secret, f.optional), ("code", "Code", true, true));
        assert!(f.hint.unwrap().contains("push"));
        let f = field_for("Response:", Protocol::Anyconnect);
        assert_eq!((f.name.as_str(), f.optional), ("code", false));
        assert!(f.hint.is_none());
        assert_eq!(field_for("Password: ", Protocol::Fortinet).name, "password");
        assert_eq!(field_for("Username:", Protocol::Fortinet).name, "username");
        assert_eq!(field_for(":", Protocol::Fortinet).label, "Code");
    }

    #[test]
    fn pump_splits_lines_and_spots_questions() {
        struct Chunks(Vec<&'static [u8]>);
        impl Read for Chunks {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.0.is_empty() {
                    return Ok(0);
                }
                let c = self.0.remove(0);
                buf[..c.len()].copy_from_slice(c);
                Ok(c.len())
            }
        }
        let input = Chunks(vec![
            b"[10:00:00] POST https://vpn/remote/logincheck\r\n[10:00:01] Got",
            b" HTTP 200\nEnter the code from FortiToken\n",
            b"Code: ",
            b"\n[10:00:09] Connected\n\xff\xfebroken\n",
            b"tail",
        ]);
        let (mut lines, mut prompts) = (Vec::new(), Vec::new());
        pump(input, |l| lines.push(l.to_string()), |p| prompts.push(p.to_string()));
        assert_eq!(prompts, ["Code: "]);
        assert_eq!(lines[0], "[10:00:00] POST https://vpn/remote/logincheck");
        assert_eq!(lines[1], "[10:00:01] Got HTTP 200", "a line split across reads is joined");
        assert_eq!(lines[2], "Enter the code from FortiToken");
        assert!(lines.iter().any(|l| l.ends_with("broken")), "invalid UTF-8 does not stop reading");
        assert_eq!(lines.last().unwrap(), "tail");
    }
}
