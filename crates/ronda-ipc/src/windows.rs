//! Named pipe dengan ACL: hanya SYSTEM, Administrators, dan pemilik daemon.

use crate::Handler;
use anyhow::{bail, Result};
use std::fs::{File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{FromRawHandle, RawHandle};
use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

const NAME: &str = r"\\.\pipe\moonronda";
/// Klien tidak mengizinkan server menyamar sebagai dirinya.
const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

pub fn endpoint() -> String {
    NAME.into()
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn instance(attrs: &SECURITY_ATTRIBUTES, first: bool) -> Result<HANDLE> {
    let open = PIPE_ACCESS_DUPLEX
        | if first {
            FILE_FLAG_FIRST_PIPE_INSTANCE
        } else {
            0
        };
    // SAFETY: nama berakhiran nol dan atribut hidup selama pemanggilan.
    let h = unsafe {
        CreateNamedPipeW(
            wide(NAME).as_ptr(),
            open,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            64 * 1024,
            64 * 1024,
            0,
            attrs,
        )
    };
    if h == INVALID_HANDLE_VALUE {
        // SAFETY: tidak ada prasyarat.
        bail!(
            "could not create the named pipe (error {}); is rondad already running?",
            unsafe { GetLastError() }
        );
    }
    Ok(h)
}

pub fn serve(handler: Handler) -> Result<()> {
    let sddl = wide("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)");
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: SDDL berakhiran nol; `sd` dialokasikan sistem dan dipakai seumur proses.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        bail!("invalid SDDL");
    }
    let attrs = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let mut pipe = instance(&attrs, true)?;
    loop {
        // SAFETY: handle pipe valid.
        let connected = unsafe {
            ConnectNamedPipe(pipe, std::ptr::null_mut()) != 0
                || GetLastError() == ERROR_PIPE_CONNECTED
        };
        // SAFETY: kepemilikan handle pindah ke File.
        let mut client = unsafe { File::from_raw_handle(pipe as RawHandle) };
        // Instance berikutnya dibuat sebelum yang ini ditutup, agar nama tidak bisa direbut.
        pipe = instance(&attrs, false)?;
        if connected {
            let handler = handler.clone();
            std::thread::spawn(move || {
                handler(&mut client);
                // Tunggu klien membaca jawaban sebelum pipe ditutup.
                let _ = client.sync_all();
            });
        }
    }
}

pub fn connect() -> std::io::Result<File> {
    let mut tries = 0;
    loop {
        match OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(NAME)
        {
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            r => return r,
        }
    }
}
