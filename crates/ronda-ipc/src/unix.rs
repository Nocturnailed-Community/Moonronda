use crate::Handler;
use anyhow::{bail, Result};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::time::Duration;

fn uid() -> u32 {
    // SAFETY: geteuid tidak punya prasyarat.
    unsafe { libc::geteuid() }
}

/// Lokasi socket untuk uid tertentu.
fn path_for(uid: u32) -> PathBuf {
    if uid == 0 {
        "/var/run/moonronda/ronda.sock".into()
    } else {
        match std::env::var_os("XDG_RUNTIME_DIR") {
            Some(d) => PathBuf::from(d).join("moonronda/ronda.sock"),
            None => std::env::temp_dir().join(format!("moonronda-{uid}/ronda.sock")),
        }
    }
}

pub fn endpoint() -> String {
    path_for(uid()).display().to_string()
}

/// uid proses di ujung lain socket.
fn peer_uid(s: &UnixStream) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        let mut cred = libc::ucred {
            pid: 0,
            uid: u32::MAX,
            gid: u32::MAX,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: buffer dan panjangnya cocok dengan SO_PEERCRED.
        let r = unsafe {
            libc::getsockopt(
                s.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        (r == 0).then_some(cred.uid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let (mut u, mut g) = (0, 0);
        // SAFETY: deskriptor valid selama `s` hidup.
        let r = unsafe { libc::getpeereid(s.as_raw_fd(), &mut u, &mut g) };
        (r == 0).then_some(u)
    }
}

pub fn serve(handler: Handler) -> Result<()> {
    let path = path_for(uid());
    let dir = path.parent().expect("socket punya induk");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    if UnixStream::connect(&path).is_ok() {
        bail!("rondad is already running");
    }
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        if !matches!(peer_uid(&stream), Some(u) if u == 0 || u == uid()) {
            continue;
        }
        let handler = handler.clone();
        std::thread::spawn(move || {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
            handler(&mut stream);
        });
    }
    Ok(())
}

pub fn connect() -> std::io::Result<UnixStream> {
    let own = path_for(uid());
    // Pengguna biasa mencoba daemon miliknya dulu, lalu daemon sistem.
    let s = UnixStream::connect(own).or_else(|_| UnixStream::connect(path_for(0)))?;
    s.set_read_timeout(Some(Duration::from_secs(60)))?;
    Ok(s)
}
