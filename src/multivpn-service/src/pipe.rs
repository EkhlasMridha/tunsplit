//! Named-pipe server with an explicit DACL.
//!
//! * App pipe: SYSTEM and Administrators full access; interactive users may
//!   read and write but not create pipe instances (so they cannot squat the
//!   name). The first instance is created with FILE_FLAG_FIRST_PIPE_INSTANCE,
//!   so the service fails loudly if someone else already owns the name.
//! * Hook pipe: SYSTEM and Administrators only.

use std::fs::File;
use std::io::{Read, Write};
use std::os::windows::io::FromRawHandle;

use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Foundation::{LocalFree, HANDLE, HLOCAL, INVALID_HANDLE_VALUE};
use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

use multivpn_contracts::{frame_len, MAX_FRAME};

/// 0x12019B = FILE_GENERIC_READ | FILE_GENERIC_WRITE without FILE_CREATE_PIPE_INSTANCE.
pub const APP_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019B;;;IU)";
pub const HOOK_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";

pub struct Sd(pub PSECURITY_DESCRIPTOR);
unsafe impl Send for Sd {}
impl Drop for Sd {
    fn drop(&mut self) {
        unsafe {
            let _ = LocalFree(HLOCAL(self.0 .0));
        }
    }
}

pub fn security_descriptor(sddl: &str) -> windows::core::Result<Sd> {
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from(sddl), SDDL_REVISION_1, &mut sd, None)? };
    Ok(Sd(sd))
}

pub struct Conn {
    pub file: File,
    pub client_pid: u32,
}

/// Serve `name` forever; each client runs `handler` on its own thread.
pub fn serve<F>(name: &'static str, sddl: &'static str, handler: F) -> std::io::Result<()>
where
    F: Fn(Conn) + Send + Sync + Clone + 'static,
{
    let sd = security_descriptor(sddl).map_err(std::io::Error::other)?;
    let mut first = true;
    loop {
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0 .0,
            bInheritHandle: false.into(),
        };
        let mut open_mode: FILE_FLAGS_AND_ATTRIBUTES = PIPE_ACCESS_DUPLEX;
        if first {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        let h: HANDLE = unsafe {
            CreateNamedPipeW(
                PCWSTR(HSTRING::from(name).as_ptr()),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                Some(&sa),
            )
        };
        if h == INVALID_HANDLE_VALUE || h.is_invalid() {
            let e = std::io::Error::last_os_error();
            if first {
                return Err(std::io::Error::other(format!("cannot create pipe {name}: {e} (is another instance running?)")));
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
            continue;
        }
        first = false;
        let connected = unsafe { ConnectNamedPipe(h, None) };
        if let Err(e) = connected {
            // ERROR_PIPE_CONNECTED (535): the client raced in before the call; that is fine.
            if e.code().0 as u32 & 0xFFFF != 535 {
                unsafe {
                    let _ = windows::Win32::Foundation::CloseHandle(h);
                }
                continue;
            }
        }
        let mut pid = 0u32;
        unsafe {
            let _ = GetNamedPipeClientProcessId(h, &mut pid);
        }
        let file = unsafe { File::from_raw_handle(h.0 as _) };
        let handler = handler.clone();
        std::thread::spawn(move || handler(Conn { file, client_pid: pid }));
    }
}

pub fn read_frame(f: &mut File) -> std::io::Result<Vec<u8>> {
    let mut hdr = [0u8; 4];
    f.read_exact(&mut hdr)?;
    let n = frame_len(hdr).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    debug_assert!(n <= MAX_FRAME);
    let mut buf = vec![0u8; n];
    f.read_exact(&mut buf)?;
    Ok(buf)
}

pub fn write_frame(f: &mut File, body: &[u8]) -> std::io::Result<()> {
    f.write_all(&(body.len() as u32).to_le_bytes())?;
    f.write_all(body)?;
    f.flush()
}
