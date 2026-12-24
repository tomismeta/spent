use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

pub const MAX_CANONICAL_SOCKET_PATH_BYTES: usize = 100;

fn c_os(value: &OsStr) -> io::Result<CString> {
    CString::new(value.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL in path"))
}

pub fn euid() -> u32 {
    // SAFETY: geteuid takes no pointers and is always safe to call.
    unsafe { libc::geteuid() }
}

pub fn egid() -> u32 {
    // SAFETY: getegid takes no pointers and is always safe to call.
    unsafe { libc::getegid() }
}

pub fn account_home_for_uid(uid: u32) -> io::Result<PathBuf> {
    let mut cap = 16_384_usize;
    loop {
        let mut buf = vec![0_u8; cap];
        let mut record = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut result = std::ptr::null_mut();
        // SAFETY: record, buf, and result are valid writable stack/heap allocations of the given lengths.
        let rc = unsafe {
            libc::getpwuid_r(
                uid as libc::uid_t,
                record.as_mut_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE {
            if cap >= 1_048_576 {
                return Err(io::Error::from_raw_os_error(libc::ERANGE));
            }
            cap *= 2;
            continue;
        }
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        if result.is_null() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "account not found"));
        }
        // SAFETY: getpwuid_r succeeded with a non-null result, initializing record with strings inside buf.
        let record = unsafe { record.assume_init() };
        if record.pw_dir.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "account has no home directory",
            ));
        }
        // SAFETY: pw_dir is a non-null NUL-terminated string backed by buf, which stays live through this borrow.
        let bytes = unsafe { CStr::from_ptr(record.pw_dir) }.to_bytes();
        let raw = PathBuf::from(OsStr::from_bytes(bytes));
        return std::fs::canonicalize(&raw).or(Ok(raw));
    }
}

pub fn open_dir_nofollow(path: &Path) -> io::Result<File> {
    let cpath = c_os(path.as_os_str())?;
    // SAFETY: cpath is a valid NUL-terminated path string and flags require no extra arguments.
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: open returned a valid, newly owned descriptor transferred once to File.
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub fn openat_dir_nofollow(dir: &File, name: &OsStr) -> io::Result<File> {
    let cname = c_os(name)?;
    // SAFETY: dir is a valid open directory fd and cname is a NUL-terminated relative name.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            cname.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a valid, newly owned descriptor transferred once to File.
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub fn openat_nofollow_rdonly_nonblock(dir: &File, name: &OsStr) -> io::Result<File> {
    let cname = c_os(name)?;
    // SAFETY: dir is a valid open directory fd and cname is a NUL-terminated relative name.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            cname.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a valid, newly owned descriptor transferred once to File.
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub fn openat_nofollow_rdonly(dir: &File, name: &OsStr) -> io::Result<File> {
    let cname = c_os(name)?;
    // SAFETY: dir is a valid open directory fd and cname is a NUL-terminated relative name.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            cname.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a valid, newly owned descriptor transferred once to File.
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub fn openat_rdwr_nofollow(
    dir: &File,
    name: &OsStr,
    create_mode: Option<u32>,
) -> io::Result<File> {
    let cname = c_os(name)?;
    let mut flags = libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let mode = if let Some(m) = create_mode {
        flags |= libc::O_CREAT;
        m as libc::c_uint
    } else {
        0
    };
    // SAFETY: dir is a valid open directory fd, cname is NUL-terminated, and mode is passed as c_uint for O_CREAT.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), cname.as_ptr(), flags, mode) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a valid, newly owned descriptor transferred once to File.
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub fn openat_create_new(dir: &File, name: &OsStr, mode: u32) -> io::Result<File> {
    let cname = c_os(name)?;
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: dir is a valid open directory fd, cname is NUL-terminated, and mode is passed as c_uint for O_CREAT.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), cname.as_ptr(), flags, mode as libc::c_uint) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a valid, newly owned descriptor transferred once to File.
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub fn mkdirat_mode(dir: &File, name: &OsStr, mode: u32) -> io::Result<()> {
    let cname = c_os(name)?;
    // SAFETY: dir is a valid open directory fd and cname is a NUL-terminated relative name.
    if unsafe { libc::mkdirat(dir.as_raw_fd(), cname.as_ptr(), mode as libc::mode_t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn rename_in_dir(dir: &File, from: &OsStr, to: &OsStr) -> io::Result<()> {
    let cfrom = c_os(from)?;
    let cto = c_os(to)?;
    let fd = dir.as_raw_fd();
    // SAFETY: fd is a valid open directory fd and cfrom/cto are NUL-terminated relative names.
    if unsafe { libc::renameat(fd, cfrom.as_ptr(), fd, cto.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn unlink_in_dir(dir: &File, name: &OsStr) -> io::Result<()> {
    let cname = c_os(name)?;
    // SAFETY: dir is a valid open directory fd and cname is a NUL-terminated relative name.
    if unsafe { libc::unlinkat(dir.as_raw_fd(), cname.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn fchmod_fd(file: &File, mode: u32) -> io::Result<()> {
    // SAFETY: file owns a valid open descriptor for the duration of the syscall.
    if unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn fchown_gid(file: &File, gid: u32) -> io::Result<()> {
    // SAFETY: file owns a valid open descriptor and uid_t::MAX leaves owner UID unchanged per POSIX.
    if unsafe { libc::fchown(file.as_raw_fd(), libc::uid_t::MAX, gid as libc::gid_t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn lchown_gid(path: &Path, gid: u32) -> io::Result<()> {
    let cpath = c_os(path.as_os_str())?;
    // SAFETY: cpath is a valid NUL-terminated path and uid_t::MAX leaves owner UID unchanged per POSIX.
    if unsafe { libc::lchown(cpath.as_ptr(), libc::uid_t::MAX, gid as libc::gid_t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn fstat_identity(fd: BorrowedFd<'_>) -> io::Result<(u64, u64)> {
    let mut stat_buf = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fd is a valid borrowed descriptor and stat_buf points to writable libc::stat storage.
    if unsafe { libc::fstat(fd.as_raw_fd(), stat_buf.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstat returned 0, guaranteeing stat_buf is fully initialized.
    let st = unsafe { stat_buf.assume_init() };
    #[allow(clippy::unnecessary_cast)]
    Ok((st.st_dev as u64, st.st_ino))
}

pub fn stat_path_identity(path: &Path) -> io::Result<(u64, u64)> {
    let cpath = c_os(path.as_os_str())?;
    let mut stat_buf = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: cpath is a valid NUL-terminated path and stat_buf points to writable libc::stat storage.
    if unsafe { libc::lstat(cpath.as_ptr(), stat_buf.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: lstat returned 0, guaranteeing stat_buf is fully initialized.
    let st = unsafe { stat_buf.assume_init() };
    #[allow(clippy::unnecessary_cast)]
    Ok((st.st_dev as u64, st.st_ino))
}

pub fn try_lock_exclusive(file: &File) -> io::Result<bool> {
    // SAFETY: file owns a valid open descriptor for the duration of flock.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    if err.kind() == io::ErrorKind::WouldBlock {
        Ok(false)
    } else {
        Err(err)
    }
}

pub fn unlock_file(file: &File) -> io::Result<()> {
    // SAFETY: file owns a valid open descriptor for the duration of flock.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn wait_readable_fd(fd: BorrowedFd<'_>, timeout_ms: i32) {
    let mut pfd = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: pfd is a valid stack-allocated pollfd array of length 1 for the open borrowed fd.
    let _ = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
}

pub fn poll_fd_ready(fd: BorrowedFd<'_>, writable: bool, timeout_ms: i32) -> io::Result<bool> {
    let mut pfd = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: if writable {
            libc::POLLOUT
        } else {
            libc::POLLIN
        },
        revents: 0,
    };
    // SAFETY: pfd is a valid stack-allocated pollfd array of length 1 for the open borrowed fd.
    let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(err);
    }
    Ok(rc > 0)
}

pub fn available_bytes(path: &Path) -> io::Result<u64> {
    let cpath = c_os(path.as_os_str())?;
    let mut info = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: cpath is a valid NUL-terminated path and info points to writable libc::statvfs storage.
    if unsafe { libc::statvfs(cpath.as_ptr(), info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: statvfs returned 0, guaranteeing info is fully initialized.
    let info = unsafe { info.assume_init() };
    let bytes = (info.f_bavail as u128).saturating_mul(info.f_frsize as u128);
    Ok(bytes.min(u64::MAX as u128) as u64)
}

pub fn fill_entropy(buf: &mut [u8]) -> io::Result<()> {
    #[cfg(not(target_env = "musl"))]
    use libc::getentropy;
    #[cfg(target_env = "musl")]
    unsafe extern "C" {
        fn getentropy(buffer: *mut libc::c_void, length: libc::size_t) -> libc::c_int;
    }
    for chunk in buf.chunks_mut(256) {
        // SAFETY: chunk is a valid writable slice of at most 256 bytes, matching getentropy's contract.
        if unsafe { getentropy(chunk.as_mut_ptr().cast(), chunk.len()) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub fn random_uuid_v4() -> io::Result<String> {
    let mut b = [0u8; 16];
    fill_entropy(&mut b)?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    ))
}

pub fn db_has_moved(conn: &rusqlite::Connection) -> io::Result<bool> {
    let mut moved: std::ffi::c_int = 0;
    // SAFETY: conn.handle() is a live sqlite3 pointer borrowed from conn, "main" is static NUL-terminated, and moved is a valid c_int out-pointer for SQLITE_FCNTL_HAS_MOVED.
    let rc = unsafe {
        rusqlite::ffi::sqlite3_file_control(
            conn.handle(),
            c"main".as_ptr(),
            rusqlite::ffi::SQLITE_FCNTL_HAS_MOVED,
            (&mut moved as *mut std::ffi::c_int).cast(),
        )
    };
    if rc == rusqlite::ffi::SQLITE_OK {
        return Ok(moved != 0);
    }
    if rc == rusqlite::ffi::SQLITE_NOTFOUND {
        return Ok(false);
    }
    Err(io::Error::other(format!(
        "sqlite3_file_control(SQLITE_FCNTL_HAS_MOVED) failed (rc={rc})"
    )))
}

pub fn install_redacted_panic_hook() {
    static INSTALLED: std::sync::Once = std::sync::Once::new();
    INSTALLED.call_once(|| {
        std::panic::set_hook(Box::new(|_| {
            use std::io::Write as _;
            let _ = std::io::stderr().write_all(b"spent: internal panic (details redacted)\n");
        }));
    });
}

pub fn harden_process() -> io::Result<()> {
    // SAFETY: umask takes only a scalar mode_t and never fails.
    unsafe {
        libc::umask(0o077);
    }
    let rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: rlim points to an initialized libc::rlimit value for the duration of setrlimit.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &rlim) } != 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: PR_SET_DUMPABLE takes only scalar integer arguments and no pointers.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub struct StopSignals {
    set: libc::sigset_t,
}

impl StopSignals {
    pub fn block_for_run() -> io::Result<Self> {
        // SAFETY: sigset_t on Linux and macOS admits zero-initialized integer storage.
        let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
        // SAFETY: set points to writable sigset_t storage for initialization.
        if unsafe { libc::sigemptyset(&mut set) } != 0 {
            return Err(io::Error::last_os_error());
        }
        for sig in [libc::SIGTERM, libc::SIGINT] {
            // SAFETY: set is initialized and sig is SIGTERM or SIGINT.
            if unsafe { libc::sigaddset(&mut set, sig) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        // SAFETY: set is initialized and pthread_sigmask permits a null oldset.
        let rc = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        for sig in [libc::SIGTERM, libc::SIGINT] {
            // SAFETY: sigaction on Linux and macOS admits zero-initialized storage for inspection.
            let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
            // SAFETY: sig is blocked and old points to writable sigaction storage.
            if unsafe { libc::sigaction(sig, std::ptr::null(), &mut old) } == 0
                && old.sa_sigaction == libc::SIG_IGN
            {
                // SAFETY: sigaction admits zero-initialized storage before setting SIG_DFL.
                let mut dfl: libc::sigaction = unsafe { std::mem::zeroed() };
                dfl.sa_sigaction = libc::SIG_DFL;
                // SAFETY: sig is blocked and SIG_DFL is a valid signal disposition.
                let _ = unsafe { libc::sigaction(sig, &dfl, std::ptr::null_mut()) };
            }
        }
        Ok(Self { set })
    }

    pub fn wait(&self) -> io::Result<i32> {
        loop {
            let mut signo: libc::c_int = 0;
            // SAFETY: both signals are blocked, set is live, and signo is writable.
            let rc = unsafe { libc::sigwait(&self.set, &mut signo) };
            if rc == 0 {
                return Ok(signo);
            }
            if rc == libc::EINTR {
                continue;
            }
            return Err(io::Error::from_raw_os_error(rc));
        }
    }
}

pub fn signal_name(signo: i32) -> &'static str {
    if signo == libc::SIGTERM {
        "SIGTERM"
    } else if signo == libc::SIGINT {
        "SIGINT"
    } else {
        "SIGNAL"
    }
}

pub fn write_fd_nonblocking(fd: std::os::fd::RawFd, bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > 512 {
        return false;
    }
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    let rc = loop {
        // SAFETY: pfd points to a single initialized pollfd and timeout 0 performs a nonblocking readiness check.
        let r = unsafe { libc::poll(&mut pfd, 1, 0) };
        if r < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        break r;
    };
    if rc <= 0
        || (pfd.revents & libc::POLLOUT) == 0
        || (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
    {
        return false;
    }
    // SAFETY: bytes is a valid readable slice of <= 512 bytes (<= POSIX PIPE_BUF) and poll confirmed fd writable.
    let written = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
    written == bytes.len() as isize
}

pub fn write_stderr_event_nonblocking(line: &str) {
    static STDERR_EVENT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = STDERR_EVENT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = write_fd_nonblocking(libc::STDERR_FILENO, line.as_bytes());
}

pub fn peer_credentials(stream: &UnixStream) -> io::Result<(u32, u32)> {
    #[cfg(target_os = "linux")]
    {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: stream owns a valid Unix socket fd, cred is writable ucred storage, and len holds its exact byte size.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((cred.uid, cred.gid))
    }
    #[cfg(target_os = "macos")]
    {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        // SAFETY: stream owns a valid Unix socket fd and uid/gid are valid writable out-pointers.
        let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((uid, gid))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = stream;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "peer credentials unsupported on this platform",
        ))
    }
}

#[derive(Clone, Debug)]
pub struct CanonicalRoot {
    pub path: PathBuf,
    pub agent_socket: PathBuf,
    pub admin_socket: PathBuf,
}

pub fn canonicalize_root_and_check_sockets(root: &Path) -> io::Result<CanonicalRoot> {
    let canonical = std::fs::canonicalize(root)?;
    let agent_socket = canonical.join("agent").join("agent.sock");
    let admin_socket = canonical.join("admin").join("admin.sock");
    for (label, sock) in [("agent.sock", &agent_socket), ("admin.sock", &admin_socket)] {
        let len = sock.as_os_str().as_bytes().len();
        if len > MAX_CANONICAL_SOCKET_PATH_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "canonical {label} path is {len} bytes (max {MAX_CANONICAL_SOCKET_PATH_BYTES}): {}; choose a shorter --root directory",
                    sock.display()
                ),
            ));
        }
    }
    Ok(CanonicalRoot {
        path: canonical,
        agent_socket,
        admin_socket,
    })
}

pub fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().min(i64::MAX as u64) as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_overlong_canonical_socket_path() {
        let base = std::env::temp_dir().join("spent_socklen_test");
        let deep = base.join("a".repeat(95));
        std::fs::create_dir_all(&deep).unwrap();
        let err = canonicalize_root_and_check_sockets(&deep).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn peer_credentials_and_uuid_work() {
        let (a, _b) = UnixStream::pair().unwrap();
        let (uid, gid) = peer_credentials(&a).unwrap();
        assert_eq!(uid, euid());
        assert_eq!(gid, egid());
        let id = random_uuid_v4().unwrap();
        assert_eq!(id.len(), 36);
    }

    #[test]
    fn write_fd_nonblocking_drops_on_full_pipe_without_blocking_and_writes_when_drained() {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: fds is a writable 2-element array for pipe(2).
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let (rfd, wfd) = (fds[0], fds[1]);
        let chunk = [b'x'; 512];
        let mut filled = 0usize;
        while write_fd_nonblocking(wfd, &chunk) && filled < 1024 {
            filled += 1;
        }
        assert!(filled > 0);
        let t0 = std::time::Instant::now();
        assert!(!write_fd_nonblocking(wfd, b"spent event=starting\n"));
        assert!(t0.elapsed() < std::time::Duration::from_millis(50));

        let mut drain = [0u8; 8192];
        // SAFETY: rfd is a live pipe read fd and drain is writable.
        let n = unsafe { libc::read(rfd, drain.as_mut_ptr().cast(), drain.len()) };
        assert!(n >= 512);
        assert!(write_fd_nonblocking(wfd, b"spent event=starting\n"));

        // SAFETY: rfd and wfd are open pipe descriptors owned by this test.
        unsafe {
            libc::close(rfd);
            libc::close(wfd);
        }
    }

    #[test]
    fn unlock_file_releases_flock_even_with_duplicate_ofd_descriptor() {
        let id = random_uuid_v4().unwrap();
        let dir_path = std::env::temp_dir().join(format!("spent-flock-test-{}", &id[..8]));
        std::fs::create_dir_all(&dir_path).unwrap();
        let dir = open_dir_nofollow(&dir_path).unwrap();
        let f1 = openat_rdwr_nofollow(&dir, OsStr::new("a.lock"), Some(0o600)).unwrap();
        assert!(try_lock_exclusive(&f1).unwrap());
        let dup_ofd = f1.try_clone().unwrap();
        let f2 = openat_rdwr_nofollow(&dir, OsStr::new("a.lock"), None).unwrap();
        assert!(!try_lock_exclusive(&f2).unwrap());
        unlock_file(&f1).unwrap();
        drop(f1);
        assert!(try_lock_exclusive(&f2).unwrap());
        unlock_file(&f2).unwrap();
        drop(f2);
        drop(dup_ofd);
        let _ = std::fs::remove_dir_all(&dir_path);
    }
}
