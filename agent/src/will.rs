//! Testament: strażnik zapisany na dysku na czas restartu instancji.
//!
//! Nadzorca zapowiada dziedzica tak jak potomka, tyle że dziedzic rodzi się po restarcie.
//! Z zapowiedzią przychodzi runda, którą strażnik wykona na samym końcu zamykania systemu,
//! gdy sieci już nie ma. Raport z niej podpisuje kluczem dziedzica, a na dysk idzie klucz
//! po tym obrocie zapadki: kto przeczyta testament, nie podpisze już innego raportu.
//! Dziedzic rusza z obrazu startowego, zanim wykona się cokolwiek z dysku, zabiera testament
//! i oddaje ten raport nadzorcy jako swoją pierwszą rundę. Co w nim ma być, ocenia nadzorca.
//!
//! Katalog ustawień linii leży na głównym systemie plików. Na końcu zamykania i w obrazie
//! startowym jest on tylko do odczytu, więc strażnik przełącza go do zapisu na jedną chwilę.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;

use crate::json::{self, J};

fn path(etc: &str) -> String {
    format!("{}/heir", etc)
}

fn remount(flags: libc::c_ulong) -> io::Result<()> {
    let done = unsafe { libc::mount(std::ptr::null(), c"/".as_ptr(), std::ptr::null(), libc::MS_REMOUNT | flags, std::ptr::null()) };
    if done < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Główny system plików jest wspólny dla wszystkich linii instancji, a przełączenie go
/// dotyczy każdej z nich. Dlatego linie robią to po kolei, pod zamkiem na jego katalogu:
/// inaczej jedna zamknęłaby go drugiej w połowie zapisu.
fn writable(work: impl Fn() -> io::Result<()>) -> io::Result<()> {
    let root = File::open("/")?;
    while unsafe { libc::flock(root.as_raw_fd(), libc::LOCK_EX) } < 0 {
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e); // sygnał końca przychodzi właśnie wtedy, gdy strażnik pisze testament
        }
    }
    match work() {
        Err(e) if e.raw_os_error() == Some(libc::EROFS) => {
            remount(0)?;
            let done = work();
            remount(libc::MS_RDONLY).and(done)
        }
        done => done,
    }
}

/// Zapisuje testament. Nie nadpisuje: pierwszy, który jest na dysku, zostaje.
pub fn write(etc: &str, will: &J) -> io::Result<()> {
    writable(|| {
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path(etc))?;
        file.write_all(will.dump().as_bytes())?;
        file.sync_all()?;
        File::open(etc)?.sync_all()
    })
}

/// Zabiera testament z dysku. Liczy się tylko taki, który udało się zamazać i usunąć:
/// klucz, który został na dysku, może mieć już ktoś inny.
pub fn take(etc: &str) -> Option<J> {
    let text = fs::read(path(etc)).ok()?;
    let erase = || {
        let mut file = OpenOptions::new().write(true).open(path(etc))?;
        file.write_all(&vec![0u8; text.len()])?;
        file.sync_all()?;
        fs::remove_file(path(etc))?;
        File::open(etc)?.sync_all()
    };
    writable(erase).ok()?;
    json::parse(&text)
}
