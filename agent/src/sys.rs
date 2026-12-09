//! Rozmowa z jądrem: deskryptory, błędy i czekanie, które nie gubi się na tyknięciach zegara.

use std::ffi::CString;
use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::json::J;
use crate::obj;
use crate::wire::hex;

/// Dlaczego zadanie się nie udało: błąd systemu albo dane, których strażnik nie rozumie.
#[derive(Debug)]
pub enum Fail {
    Os(i32),
    Data(&'static str),
}

pub type Res<T> = Result<T, Fail>;

impl From<io::Error> for Fail {
    fn from(e: io::Error) -> Fail {
        Fail::Os(e.raw_os_error().unwrap_or(libc::EIO))
    }
}

impl Fail {
    pub fn last() -> Fail {
        io::Error::last_os_error().into()
    }

    pub fn report(&self) -> J {
        match self {
            Fail::Os(e) => obj![("err", errno_name(*e))],
            Fail::Data(what) => obj![("err", "exc"), ("what", *what)],
        }
    }
}

fn errno_name(e: i32) -> &'static str {
    macro_rules! names {
        ($($name:ident)*) => {
            match e {
                $(libc::$name => stringify!($name),)*
                _ => "EIO",
            }
        };
    }
    names!(EPERM ENOENT ESRCH EINTR EIO ENXIO E2BIG EBADF ECHILD EAGAIN ENOMEM EACCES EFAULT EBUSY EEXIST
           EXDEV ENODEV ENOTDIR EISDIR EINVAL ENFILE EMFILE ENOTTY ETXTBSY EFBIG ENOSPC ESPIPE EROFS EPIPE
           ENAMETOOLONG ENOSYS ENOTEMPTY ELOOP ENODATA EOVERFLOW EOPNOTSUPP ENOBUFS ETIMEDOUT ESTALE ENOTCONN
           EPROTONOSUPPORT EAFNOSUPPORT ECONNREFUSED)
}

/// Otwarty deskryptor, zamykany razem z wartością.
pub struct Fd(pub RawFd);

impl Drop for Fd {
    fn drop(&mut self) {
        unsafe { libc::close(self.0) };
    }
}

/// Powtarza wywołanie, które przerwało tyknięcie zegara strażnika.
pub fn retry<F: FnMut() -> isize>(mut call: F) -> Res<usize> {
    loop {
        let n = call();
        if n >= 0 {
            return Ok(n as usize);
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e.into());
        }
    }
}

pub fn cstr(bytes: &[u8]) -> Res<CString> {
    CString::new(bytes).map_err(|_| Fail::Os(libc::EINVAL))
}

impl Fd {
    pub fn read_chunk(&self, buf: &mut [u8]) -> Res<usize> {
        retry(|| unsafe { libc::read(self.0, buf.as_mut_ptr().cast(), buf.len()) })
    }

    /// Treść do końca albo do `limit` bajtów.
    pub fn read(&self, limit: usize) -> Res<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        while out.len() < limit {
            let want = buf.len().min(limit - out.len());
            match self.read_chunk(&mut buf[..want])? {
                0 => break,
                n => out.extend_from_slice(&buf[..n]),
            }
        }
        Ok(out)
    }

    pub fn sha(&self, buf: &mut [u8]) -> Res<String> {
        let mut h = Sha256::new();
        loop {
            match self.read_chunk(buf)? {
                0 => return Ok(hex(&h.finalize())),
                n => h.update(&buf[..n]),
            }
        }
    }

    pub fn dup(&self) -> Res<Fd> {
        Ok(Fd(
            retry(|| unsafe { libc::fcntl(self.0, libc::F_DUPFD_CLOEXEC, 0) as isize })? as RawFd
        ))
    }

    pub fn stat(&self) -> Res<libc::stat> {
        let mut st = unsafe { std::mem::zeroed() };
        retry(|| unsafe { libc::fstat(self.0, &mut st) as isize })?;
        Ok(st)
    }

    pub fn stat_at(&self, name: &[u8]) -> Res<libc::stat> {
        let (name, mut st) = (cstr(name)?, unsafe { std::mem::zeroed() });
        retry(|| unsafe { libc::fstatat(self.0, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) as isize })?;
        Ok(st)
    }

    pub fn link(&self, name: &[u8]) -> Res<Vec<u8>> {
        let (name, mut buf) = (cstr(name)?, vec![0u8; 4096]);
        let n = retry(|| unsafe { libc::readlinkat(self.0, name.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) })?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Nazwy w katalogu. Zużywa deskryptor.
    pub fn names(self) -> Res<Vec<Vec<u8>>> {
        let dir = unsafe { libc::fdopendir(self.0) };
        if dir.is_null() {
            return Err(Fail::last());
        }
        std::mem::forget(self); // zamknie go closedir
        let mut out = Vec::new();
        loop {
            let entry = unsafe { libc::readdir(dir) };
            if entry.is_null() {
                break;
            }
            let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
            if name != b"." && name != b".." {
                out.push(name.to_vec());
            }
        }
        unsafe { libc::closedir(dir) };
        Ok(out)
    }
}

static END: AtomicBool = AtomicBool::new(false);

extern "C" fn on_end(_: libc::c_int) {
    END.store(true, Relaxed);
}

/// Od tej chwili SIGTERM nie zabija strażnika od razu: przy najbliższym czekaniu strażnik
/// kończy pracę sam (`crate::end`). Potomkowie to dziedziczą.
pub fn catch_end() {
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = on_end as extern "C" fn(libc::c_int) as usize;
        libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut());
    }
}

/// Czeka na deskryptor najdłużej do `deadline`. Zegar strażnika przerywa wywołania co
/// ćwierć sekundy, więc czas liczymy sami. To jedyne miejsce, w którym strażnik czeka,
/// więc tu dowiaduje się, że system go kończy.
pub fn wait(fd: RawFd, events: libc::c_short, deadline: Instant) -> Res<()> {
    loop {
        if END.swap(false, Relaxed) {
            crate::end();
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Fail::Os(libc::ETIMEDOUT));
        }
        let mut poll = libc::pollfd { fd, events, revents: 0 };
        match unsafe { libc::poll(&mut poll, 1, left.as_millis() as libc::c_int + 1) } {
            n if n > 0 => return Ok(()),
            n if n < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted => return Err(Fail::last()),
            _ => {}
        }
    }
}

pub fn sleep(time: Duration) {
    let _ = wait(-1, 0, Instant::now() + time);
}

/// Zamek na pliku albo katalogu, trzymany do końca procesu i przez jego potomków.
/// `flags` równe LOCK_NB: None, gdy ktoś inny już go trzyma.
pub fn lock(path: &str, flags: libc::c_int) -> Option<RawFd> {
    let path = cstr(path.as_bytes()).ok()?;
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    (fd >= 0 && retry(|| unsafe { libc::flock(fd, libc::LOCK_EX | flags) as isize }).is_ok()).then_some(fd)
}
