//! Obserwacje, które strażnik umie wykonać. To jest cały jego słownik.
//!
//! Na zewnątrz wychodzą tylko hashe i metadane, nigdy treść plików. Ścieżki spoza
//! policy.json w katalogu ustawień linii są odrzucane, więc o zasięgu decyduje właściciel instancji.
//! O procesach wychodzi też wiersz poleceń, a o połączeniach adresy obu końców.
//!
//! Strażnik nie chodzi po ścieżkach od korzenia. Przed pierwszą rundą linii otwiera uchwyt
//! do każdego zamontowanego systemu plików i potem czyta wyłącznie względem tych uchwytów,
//! z zakazem przechodzenia przez montowania i dowiązania (openat2). Coś zamontowanego
//! później na pilnowanej ścieżce albo na /proc nie zmienia więc tego, co strażnik widzi:
//! taki odczyt kończy się błędem EXDEV, a błąd jest alarmem.
//! Linia może się urodzić w obrazie startowym, zanim system cokolwiek zamontuje, dlatego
//! uchwyty powstają przy pierwszej rundzie, a nie przy narodzinach.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::RawFd;
use std::sync::OnceLock;

use crate::json::J;
use crate::sys::{cstr, retry, Fail, Fd, Res};
use crate::{audit, list, obj};

const CHUNK: usize = 1 << 20;
pub const ARGV_MAX: usize = 512;
const KERN: [(&str, &str); 7] = [
    ("ptrace_scope", "/proc/sys/kernel/yama/ptrace_scope"),
    ("lockdown", "/sys/kernel/security/lockdown"),
    ("core_pattern", "/proc/sys/kernel/core_pattern"),
    ("modprobe", "/proc/sys/kernel/modprobe"),
    ("cmdline", "/proc/cmdline"),
    ("tainted", "/proc/sys/kernel/tainted"),
    ("uevent_helper", "/sys/kernel/uevent_helper"),
];
const BINFMT: &str = "/proc/sys/fs/binfmt_misc";
// Nowsze jądra trzymają IMA w integrity/ima, a pod starą nazwą zostawiają dowiązanie.
// Lista pomiarów też bywa dowiązaniem do pliku z nazwą algorytmu. Strażnik dowiązań nie
// przechodzi, więc zna obie nazwy katalogu i sam dobiera plik listy.
const IMA_DIRS: [&str; 2] = ["/sys/kernel/security/integrity/ima", "/sys/kernel/security/ima"];
const IMA_LISTS: [&str; 5] = [
    "ascii_runtime_measurements",
    "ascii_runtime_measurements_sha256",
    "ascii_runtime_measurements_sha1",
    "ascii_runtime_measurements_sha384",
    "ascii_runtime_measurements_sha512",
];
const IMA_MAX: i64 = 5000;
const PF_KTHREAD: u64 = 0x0020_0000; // flaga procesu w /proc/PID/stat: wątek jądra
const PSEUDO_MAPS: [&str; 4] = ["[vdso]", "[vsyscall]", "[vvar]", "[vvar_vclock]"];

fn data<T>(v: Option<T>) -> Res<T> {
    v.ok_or(Fail::Data("format"))
}

/// Tekst z bajtów: to, co nie jest UTF-8, staje się znakiem zastępczym.
fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

// --- uchwyty zamiast ścieżek --------------------------------------------------------

const STRICT: u64 = 0x01 | 0x04 | 0x08; // RESOLVE_NO_XDEV | RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// Otwiera `rel` względem uchwytu: bez montowań, bez dowiązań, bez wyjścia powyżej.
fn openat2(dirfd: RawFd, rel: &[u8], flags: i32) -> Res<Fd> {
    let path = cstr(rel)?;
    let how = OpenHow {
        flags: (flags | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: STRICT,
    };
    let fd = retry(|| unsafe { libc::syscall(libc::SYS_openat2, dirfd, path.as_ptr(), &how, std::mem::size_of::<OpenHow>()) as isize })?;
    Ok(Fd(fd as RawFd))
}

fn dirname(path: &[u8]) -> &[u8] {
    match path.iter().rposition(|&c| c == b'/') {
        Some(0) | None => b"/",
        Some(i) => &path[..i],
    }
}

/// Uchwyty do korzeni wszystkich montowań, zebrane raz i dziedziczone przez potomków.
///
/// Ten jeden raz strażnik idzie po ścieżkach. Co wtedy było zamontowane, nadzorca widzi
/// w raporcie o montowaniach, więc podstawienie czegoś przed narodzinami linii nie jest ciche.
struct Handles(HashMap<Vec<u8>, RawFd>);

static HANDLES: OnceLock<Option<Handles>> = OnceLock::new();

impl Handles {
    fn collect() -> Res<Handles> {
        let mut fds = HashMap::new();
        let _ = std::fs::read_dir(BINFMT); // montowanie na żądanie: niech będzie na miejscu, zanim weźmiemy uchwyt
        for line in std::fs::read("/proc/self/mountinfo")?.split(|&c| c == b'\n') {
            let Some(field) = line.split(|&c| c == b' ').nth(4) else { continue };
            let point = unescape(field);
            let Ok(path) = cstr(&point) else { continue };
            let fd = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
            if fd < 0 {
                continue;
            }
            // przy kilku montowaniach w jednym miejscu wygrywa ostatnie, czyli widoczne
            if let Some(old) = fds.insert(point, fd) {
                unsafe { libc::close(old) };
            }
        }
        let root = *fds.get(&b"/"[..]).ok_or(Fail::Os(libc::ENOENT))?;
        openat2(root, b".", libc::O_PATH)?; // bez openat2 strażnik nie ma jak pilnować: błąd od razu
        Ok(Handles(fds))
    }
}

/// Woła to strażnik przed każdą rundą. Za pierwszym razem w linii zbiera uchwyty i ładuje
/// politykę pomiaru IMA: potomkowie dziedziczą jedno i drugie.
pub fn ready() {
    let mut first = false;
    HANDLES.get_or_init(|| {
        first = true;
        Handles::collect().ok()
    });
    // Dopiero teraz: plik polityki otwiera się przez uchwyty, a te są dostępne po zebraniu.
    if let (true, Some(policy)) = (first, IMA_POLICY.get()) {
        let _ = ima_load(policy);
    }
}

fn unescape(field: &[u8]) -> Vec<u8> {
    let (mut out, mut i) = (Vec::new(), 0);
    while i < field.len() {
        let octal = field
            .get(i + 1..i + 4)
            .filter(|d| field[i] == b'\\' && d.iter().all(|c| (b'0'..=b'7').contains(c)));
        match octal {
            Some(d) => {
                out.push(((d[0] - b'0') << 6) | ((d[1] - b'0') << 3) | (d[2] - b'0'));
                i += 4;
            }
            None => {
                out.push(field[i]);
                i += 1;
            }
        }
    }
    out
}

pub fn open(path: &[u8], flags: i32) -> Res<Fd> {
    let fds = &HANDLES.get().and_then(Option::as_ref).ok_or(Fail::Data("uchwyty"))?.0;
    let mut mp = path;
    while !fds.contains_key(mp) {
        mp = dirname(mp);
    }
    let rel = match &path[mp.len()..] {
        b"" => b".",
        rest => rest.strip_prefix(b"/").unwrap_or(rest),
    };
    openat2(fds[mp], rel, flags)
}

/// Plik własnego procesu w /proc. Po numerze, bo /proc/self jest dowiązaniem.
fn own(name: &str) -> String {
    format!("/proc/{}/{}", std::process::id(), name)
}

fn read(path: &str, limit: usize) -> Res<Vec<u8>> {
    open(path.as_bytes(), libc::O_RDONLY)?.read(limit)
}

static ALLOW: OnceLock<Vec<Vec<u8>>> = OnceLock::new(); // dopóki linia nie wczyta swojej polityki, nie wolno czytać niczego
static IMA_POLICY: OnceLock<Vec<u8>> = OnceLock::new();

/// Polityka pomiaru IMA od nadzorcy, po jednej regule na wpis. Do jądra trafia przed pierwszą
/// rundą linii (`ready`).
pub fn measure(rules: &J) {
    let rules: Vec<&[u8]> = rules.list().unwrap_or(&[]).iter().filter_map(J::bytes).collect();
    if !rules.is_empty() {
        let _ = IMA_POLICY.set([rules.join(&b'\n'), vec![b'\n']].concat());
    }
}

/// Zasięg odczytu linii z katalogu jej ustawień (policy.json): o nim decyduje właściciel
/// instancji. Raz, przy narodzinach linii, po ścieżce.
pub fn load_policy(etc: &str) {
    let Ok(raw) = std::fs::read(format!("{}/policy.json", etc)) else {
        return;
    };
    let Some(policy) = crate::json::parse(&raw) else { return };
    let Some(allow) = policy.get("allow").list() else { return };
    let dirs = allow.iter().filter_map(J::bytes).filter(|a| a.starts_with(b"/"));
    let end = |a: &[u8]| a.iter().rposition(|&c| c != b'/').map_or(0, |i| i + 1);
    let _ = ALLOW.set(dirs.map(|a| [&a[..end(a)], b"/"].concat()).collect());
}

/// Ścieżka w najprostszej postaci: od korzenia, bez pustych części, kropek i końcowego ukośnika.
fn plain(path: &[u8]) -> bool {
    path == b"/" || (path.starts_with(b"/") && path[1..].split(|&c| c == b'/').all(|part| !matches!(part, b"" | b"." | b"..")))
}

/// Dowiązań po drodze nie trzeba rozwijać: odczyt przez uchwyt i tak ich nie przejdzie.
fn allowed(path: &J) -> Option<&[u8]> {
    let path = path.bytes()?;
    let with_slash = [path, b"/"].concat();
    let ok = plain(path) && !path.contains(&0) && ALLOW.get()?.iter().any(|a| with_slash.starts_with(a));
    ok.then_some(path)
}

// --- dwie drogi do treści pliku ------------------------------------------------------

/// Bufor wyrównany do strony: tego wymaga odczyt z pominięciem pamięci podręcznej.
struct Buffer(*mut u8);

impl Buffer {
    fn new() -> Res<Buffer> {
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
        let p = unsafe { libc::mmap(std::ptr::null_mut(), CHUNK, libc::PROT_READ | libc::PROT_WRITE, flags, -1, 0) };
        if p == libc::MAP_FAILED {
            return Err(Fail::last());
        }
        Ok(Buffer(p.cast()))
    }

    fn slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.0, CHUNK) }
    }
}

impl Drop for Buffer {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.0.cast(), CHUNK) };
    }
}

fn hash_file(path: &J, via: &J) -> J {
    let Some(path) = allowed(path) else {
        return obj![("err", "policy")];
    };
    // "vfs": system plików i pamięć podręczna stron. "direct": z pominięciem tej pamięci.
    let flag = match via.str() {
        Some("vfs") => 0,
        Some("direct") => libc::O_DIRECT,
        _ => return obj![("err", "via")],
    };
    let hash = || -> Res<J> {
        // Najpierw sam uchwyt, bez otwierania treści: kolejka albo urządzenie w miejscu pliku
        // nie zawiesi strażnika.
        let st = open(path, libc::O_PATH | libc::O_NOFOLLOW)?.stat()?;
        if st.st_mode & libc::S_IFMT != libc::S_IFREG {
            return Ok(obj![("err", "type")]);
        }
        let fd = open(path, libc::O_RDONLY | libc::O_NOFOLLOW | flag)?;
        let now = fd.stat()?;
        if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino) {
            return Ok(obj![("err", "race")]); // między uchwytem a odczytem podstawiono inny plik
        }
        Ok(obj![("sha", fd.sha(Buffer::new()?.slice())?)])
    };
    hash().unwrap_or_else(|e| e.report())
}

// --- katalogi -----------------------------------------------------------------------

fn ls_dir(path: &J) -> J {
    let Some(path) = allowed(path) else {
        return obj![("err", "policy")];
    };
    let ls = || -> Res<J> {
        let dir = open(path, libc::O_RDONLY | libc::O_DIRECTORY)?;
        let mut names = dir.dup()?.names()?;
        names.sort();
        let mut out = Vec::new();
        for name in names {
            let st = dir.stat_at(&name)?;
            let kind = st.st_mode & libc::S_IFMT;
            let size = if kind == libc::S_IFREG { st.st_size } else { 0 };
            let mut item = vec![
                J::Str(name.clone()),
                J::Int(st.st_mode as i64),
                J::Int(st.st_uid as i64),
                J::Int(st.st_gid as i64),
                J::Int(size),
            ];
            if kind == libc::S_IFLNK {
                item.push(J::Str(dir.link(&name)?));
            }
            out.push(J::List(item));
        }
        Ok(obj![("e", out)])
    };
    ls().unwrap_or_else(|e| e.report())
}

// --- stan działającego systemu ------------------------------------------------------

/// Katalog jednego procesu w /proc, otwarty przez uchwyt. Pliki w nim czytamy tak samo
/// ściśle; wyjątkiem są dowiązania jądra (exe, root, ns), które z natury prowadzą na zewnątrz.
struct Proc(Fd);

struct Stat {
    state: String,
    ppid: i64,
    start: i64,
    flags: u64,
}

impl Stat {
    fn parse(raw: &[u8]) -> Res<Stat> {
        let all = text(raw);
        let rest: Vec<&str> = data(all.rfind(')'))?
            .checked_add(2)
            .and_then(|i| all.get(i..))
            .unwrap_or("")
            .split_whitespace()
            .collect();
        let field = |i: usize| data(rest.get(i).copied());
        Ok(Stat {
            state: field(0)?.to_string(),
            ppid: data(field(1)?.parse().ok())?,
            start: data(field(19)?.parse().ok())?,
            flags: data(field(6)?.parse().ok())?,
        })
    }
}

impl Proc {
    fn open(pid: i64) -> Res<Proc> {
        Ok(Proc(open(format!("/proc/{}", pid).as_bytes(), libc::O_PATH | libc::O_DIRECTORY)?))
    }

    fn read(&self, name: &str, limit: usize) -> Res<Vec<u8>> {
        openat2(self.0 .0, name.as_bytes(), libc::O_RDONLY)?.read(limit)
    }

    fn stat(&self) -> Res<Stat> {
        Stat::parse(&self.read("stat", usize::MAX)?)
    }

    fn threads(&self) -> Res<usize> {
        Ok(openat2(self.0 .0, b"task", libc::O_RDONLY | libc::O_DIRECTORY)?.names()?.len())
    }

    fn tracer(&self) -> Res<i64> {
        let status = text(&self.read("status", usize::MAX)?);
        let line = status.lines().find_map(|l| l.strip_prefix("TracerPid:"));
        Ok(line.and_then(|v| v.trim().parse().ok()).unwrap_or(0))
    }

    fn argv(&self) -> Res<String> {
        let mut raw = self.read("cmdline", ARGV_MAX)?;
        raw.iter_mut().filter(|c| **c == 0).for_each(|c| *c = b' ');
        Ok(text(&raw).trim().to_string())
    }

    /// Dopisuje pliki, które proces ma zmapowane jako wykonywalne.
    ///
    /// Zwraca też, czy wśród nich jest jego własny plik wykonywalny, i ile ma wykonywalnej
    /// pamięci bez pliku. Prawdziwy proces ma zmapowany swój plik, a kod bez pliku to kod,
    /// którego żaden hash nie obejmuje. Proces bez mapowań właśnie się kończy: (None, 0).
    fn exec_maps(&self, exe: &[u8], found: &mut HashMap<String, i64>, pid: i64) -> Res<(Option<bool>, i64)> {
        let (mut own, mut anon, mut lines) = (false, 0, 0);
        for line in text(&self.read("maps", usize::MAX)?).lines() {
            lines += 1;
            let mut rest = line;
            let mut parts = [""; 5];
            for part in parts.iter_mut() {
                rest = rest.trim_start();
                let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
                (*part, rest) = rest.split_at(end);
            }
            if !parts[1].contains('x') {
                continue;
            }
            let path = rest.trim_start();
            if path.starts_with('/') {
                found.entry(path.to_string()).or_insert(pid);
                own = own || path.as_bytes() == exe;
            } else if !PSEUDO_MAPS.contains(&path) {
                anon += 1;
            }
        }
        Ok(((lines > 0).then_some(own), anon))
    }
}

type ShaCache = HashMap<(u64, u64), String>;

/// Wszystkie procesy poza wątkami jądra, oraz pliki zmapowane przez nie jako wykonywalne.
///
/// Każdy proces ma pid, rodzica, czas startu, wiek i stan, a zakończony to, czy ma jeszcze
/// żywe wątki. Resztę (plik wykonywalny z hashem, wiersz poleceń, śledzącego, mapowania)
/// ma ten, którego da się obejrzeć: nie da się procesu, który właśnie się skończył, ani
/// takiego, którego wątek główny już nie żyje.
fn procs() -> Res<(Vec<J>, J)> {
    let (mut out, mut cache, mut maps) = (Vec::new(), ShaCache::new(), HashMap::new());
    let uptime = text(&read("/proc/uptime", usize::MAX)?);
    let up: f64 = data(uptime.split_whitespace().next().and_then(|v| v.parse().ok()))?;
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
    let init_ns = Proc::open(1).and_then(|p| p.0.link(b"ns/mnt")).ok();
    let mut pids: Vec<i64> = open(b"/proc", libc::O_RDONLY | libc::O_DIRECTORY)?
        .names()?
        .iter()
        .filter_map(|n| std::str::from_utf8(n).ok()?.parse().ok())
        .collect();
    pids.sort();
    for pid in pids {
        let mut entry = || -> Res<Option<J>> {
            let p = Proc::open(pid)?;
            let st = p.stat()?;
            if st.flags & PF_KTHREAD != 0 {
                return Ok(None);
            }
            let age = (up - st.start as f64 / hz).max(0.0) as i64;
            let mut entry = obj![
                ("pid", pid),
                ("ppid", st.ppid),
                ("uid", p.0.stat()?.st_uid as i64),
                ("start", st.start),
                ("age", age),
                ("state", st.state.as_str())
            ];
            if st.state == "Z" {
                // Wątek główny nie żyje, ale proces działa, dopóki ma inne wątki.
                entry = entry.with("live", p.threads()? > 1);
            }
            if let Ok(more) = details(&p, pid, &mut cache, &mut maps, &init_ns) {
                entry = entry.and(more);
            }
            Ok(Some(entry))
        };
        if let Ok(Some(entry)) = entry() {
            out.push(entry); // błąd: proces zdążył zniknąć
        }
    }
    Ok((out, J::Obj(maps.into_iter().map(|(path, pid)| (path, J::Int(pid))).collect())))
}

fn details(p: &Proc, pid: i64, cache: &mut ShaCache, maps: &mut HashMap<String, i64>, init_ns: &Option<Vec<u8>>) -> Res<J> {
    let exe = p.0.link(b"exe")?;
    let file = Fd(retry(|| unsafe { libc::openat(p.0 .0, c"exe".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) as isize })? as RawFd);
    let st = file.stat()?;
    let key = (st.st_dev as u64, st.st_ino as u64);
    if let std::collections::hash_map::Entry::Vacant(slot) = cache.entry(key) {
        slot.insert(file.sha(&mut vec![0u8; 1 << 16])?);
    }
    let (argv, tracer) = (p.argv()?, p.tracer()?);
    let (own, anon) = p.exec_maps(&exe, maps, pid)?;
    // własna przestrzeń montowań albo inny korzeń: proces może widzieć inne pliki niż strażnik
    let ns = Some(p.0.link(b"ns/mnt")?) == *init_ns;
    let out = obj![
        ("exe", exe.clone()),
        ("sha", cache[&key].as_str()),
        ("argv", argv),
        ("tracer", tracer),
        ("own", own),
        ("anon", anon),
        ("ns", ns),
        ("root", p.0.link(b"root")?)
    ];
    if p.0.link(b"exe")? != exe {
        return Err(Fail::Os(libc::ESRCH)); // w trakcie odczytu zmienił program: zobaczymy go następnym razem
    }
    Ok(out)
}

/// Tabela z /proc/PID/net. /proc/net jest dowiązaniem do własnego procesu, więc idziemy wprost.
fn net(name: &str) -> Vec<Vec<String>> {
    let Ok(raw) = read(&own(&format!("net/{}", name)), usize::MAX) else {
        return Vec::new();
    };
    text(&raw)
        .lines()
        .skip(1)
        .map(|l| l.split_whitespace().map(str::to_string).collect())
        .collect()
}

/// Adres i port z pola "ADRES:PORT", oba szesnastkowo.
fn endpoint(field: &str) -> Res<(&str, i64)> {
    let (addr, port) = data(field.rsplit_once(':'))?;
    Ok((addr, data(i64::from_str_radix(port, 16).ok())?))
}

fn sorted(mut items: Vec<J>) -> Vec<J> {
    items.sort_by(J::order);
    items
}

/// Wszystko, co czeka na ruch z zewnątrz: nasłuch TCP, gniazda UDP bez ustalonego
/// drugiego końca, gniazda surowe i pakietowe (te ostatnie widzą cały ruch interfejsu).
fn socks() -> Res<Vec<J>> {
    type Waiting = fn(&[String]) -> Res<bool>;
    let listening: Waiting = |f| Ok(f.len() > 3 && f[3] == "0A");
    let unbound: Waiting = |f| Ok(f.len() > 2 && endpoint(&f[2])?.1 == 0);
    let kinds = [
        ("tcp4", listening),
        ("tcp6", listening),
        ("udp4", unbound),
        ("udp6", unbound),
        ("raw4", unbound),
        ("raw6", unbound),
    ];
    let mut out = Vec::new();
    for (proto, waiting) in kinds {
        for f in net(proto.trim_end_matches('4')) {
            if waiting(&f)? {
                let (addr, port) = endpoint(&f[1])?;
                out.push(list![proto, addr, port]);
            }
        }
    }
    for f in net("packet") {
        if f.len() > 4 {
            out.push(list!["packet", f[3].as_str(), data(f[2].parse::<i64>().ok())?]);
            // protokół i typ gniazda
        }
    }
    Ok(sorted(out))
}

/// Adres z /proc/net: słowa 32-bitowe w kolejności bajtów maszyny.
fn ip(hexaddr: &str) -> Res<String> {
    let mut raw = data(crate::wire::unhex(hexaddr.as_bytes()))?;
    raw.chunks_mut(4).for_each(|word| word.reverse());
    if let Ok(v4) = <[u8; 4]>::try_from(&raw[..]) {
        return Ok(Ipv4Addr::from(v4).to_string());
    }
    let v6 = Ipv6Addr::from(data(<[u8; 16]>::try_from(&raw[..]).ok())?);
    Ok(v6.to_ipv4_mapped().map_or(v6.to_string(), |v4| v4.to_string()))
}

/// Połączenia TCP poza nasłuchem i gniazda UDP z ustalonym drugim końcem.
fn conns() -> Res<Vec<J>> {
    let mut out = Vec::new();
    for (proto, name) in [("tcp", "tcp"), ("tcp", "tcp6"), ("udp", "udp"), ("udp", "udp6")] {
        for f in net(name) {
            if f.len() < 4 || (proto == "tcp" && f[3] == "0A") {
                continue;
            }
            let ((laddr, lport), (raddr, rport)) = (endpoint(&f[1])?, endpoint(&f[2])?);
            if rport != 0 {
                out.push(list![proto, ip(laddr)?, lport, ip(raddr)?, rport]);
            }
        }
    }
    Ok(sorted(out))
}

/// Przypina całą pamięć procesu, obecną i przyszłą: klucz nie trafi do pliku wymiany,
/// a kod strażnika nie będzie drugi raz czytany z dysku.
/// Potomek tego nie dziedziczy, więc woła to każdy strażnik po narodzinach.
pub fn lock_memory() {
    unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) }; // czy się udało, mówi locked()
}

/// Czy pamięć tego strażnika jest przypięta.
fn locked() -> Res<Option<bool>> {
    let status = text(&read(&own("status"), usize::MAX)?);
    let line = status.lines().find_map(|l| l.strip_prefix("VmLck:"));
    Ok(line.and_then(|v| v.split_whitespace().next()?.parse::<u64>().ok()).map(|kb| kb > 0))
}

/// Ustawienia jądra: czy da się czytać pamięć strażników i co jądro uruchamia samo.
fn kern() -> Res<J> {
    let mut out = obj![("ima", ima_state()), ("audit", audit::state()), ("mlock", locked()?)];
    for (name, path) in KERN {
        out = out.with(name, read(path, 4096).ok().map(|v| text(&v).trim().to_string()));
    }
    let binfmt = open(BINFMT.as_bytes(), libc::O_RDONLY | libc::O_DIRECTORY)
        .and_then(Fd::names)
        .map(|mut names| {
            names.sort();
            names.join(&b' ')
        });
    Ok(out.with("binfmt", binfmt.ok()))
}

// --- lista pomiarów IMA --------------------------------------------------------------
// Jądro samo zapisuje hash każdego pliku w chwili, gdy staje się kodem. Listy nie da się
// skrócić ani poprawić bez zmiany jądra, a wpis powstaje przy użyciu pliku, nie przy
// odczycie przez strażnika: nie ma tu próbkowania ani okna między sprawdzeniami.

/// Otwiera pierwszy istniejący z plików IMA o podanych nazwach.
fn ima_open(names: &[&str], flags: i32) -> Res<Fd> {
    let mut last = Fail::Os(libc::ENOENT);
    for dir in IMA_DIRS {
        for name in names {
            match open(format!("{}/{}", dir, name).as_bytes(), flags) {
                Ok(fd) => return Ok(fd),
                Err(e) => last = e,
            }
        }
    }
    Err(last)
}

/// Jądro przyjmuje politykę raz na start systemu, po jednej regule na zapis. Gdy nie
/// pozwala dopisywać reguł, kolejna próba po prostu się nie udaje.
fn ima_load(policy: &[u8]) -> Res<()> {
    let fd = ima_open(&["policy"], libc::O_WRONLY)?;
    let mut rest = policy;
    while !rest.is_empty() {
        let n = retry(|| unsafe { libc::write(fd.0, rest.as_ptr().cast(), rest.len()) })?;
        rest = &rest[n.clamp(1, rest.len())..];
    }
    Ok(())
}

/// Bez IMA: None. Plik polityki istnieje, dopóki można ją podmienić: "open". Gdy jądro
/// nie pozwala dopisywać reguł, po załadowaniu polityki plik znika: "sealed".
fn ima_state() -> Option<&'static str> {
    ima_open(&["runtime_measurements_count"], libc::O_RDONLY).ok()?;
    Some(if ima_open(&["policy"], libc::O_PATH).is_ok() {
        "open"
    } else {
        "sealed"
    })
}

/// Wiersz listy pomiarów: [algorytm:hash, ścieżka]. Znane szablony to ima-ng i ima-sig;
/// wpis w innym nadzorca zobaczy jako nieznany format, zamiast zgadywać jego pola.
fn ima_entry(line: &str) -> J {
    let parts: Vec<&str> = line.splitn(5, ' ').collect();
    if parts.len() < 5 || !["ima-ng", "ima-sig"].contains(&parts[2]) {
        return list!["?", line.chars().take(200).collect::<String>()];
    }
    let mut path = parts[4];
    if parts[2] == "ima-sig" {
        // na końcu podpis pliku, zwykle pusty
        if let Some(head) = path.strip_suffix(' ') {
            path = head;
        } else if let Some((head, tail)) = path.rsplit_once(' ') {
            if tail.len() >= 16 && tail.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
                path = head;
            }
        }
    }
    list![parts[3], path]
}

/// Wpisy listy pomiarów od numeru `skip` i liczba wszystkich.
fn ima(skip: &J, limit: &J) -> Res<J> {
    let (Some(skip), Some(limit)) = (skip.int().filter(|n| *n >= 0), limit.int().filter(|n| (0..=IMA_MAX).contains(n))) else {
        return Ok(obj![("err", "arg")]);
    };
    let all = text(&ima_open(&IMA_LISTS, libc::O_RDONLY)?.read(usize::MAX)?);
    let out: Vec<J> = all.lines().skip(skip as usize).take(limit as usize).map(ima_entry).collect();
    Ok(obj![("n", all.lines().count() as i64), ("e", out)])
}

/// Montowania widziane przez strażnika: [punkt, typ, źródło, korzeń w źródle].
fn mounts() -> Res<Vec<J>> {
    let mut out = Vec::new();
    for line in text(&read(&own("mountinfo"), usize::MAX)?).lines() {
        let (left, right) = line.split_once(" - ").unwrap_or((line, ""));
        let (a, b): (Vec<&str>, Vec<&str>) = (left.split_whitespace().collect(), right.split_whitespace().collect());
        out.push(list![*data(a.get(4))?, *data(b.first())?, *data(b.get(1))?, *data(a.get(3))?]);
    }
    Ok(sorted(out))
}

fn mods() -> Res<Vec<J>> {
    let raw = match read("/proc/modules", usize::MAX) {
        Err(Fail::Os(libc::ENOENT)) => return Ok(Vec::new()), // jądro zbudowane bez obsługi modułów
        other => other?,
    };
    Ok(sorted(
        text(&raw)
            .lines()
            .filter_map(|l| l.split_whitespace().next())
            .map(J::from)
            .collect(),
    ))
}

/// Po czym nadzorca i inni strażnicy poznają ten proces: pid i czas startu.
/// Po ścieżce, bo strażnik przedstawia się nadzorcy przed pierwszą rundą.
pub fn identity() -> Res<(i64, i64)> {
    let pid = std::process::id() as i64;
    Ok((pid, Stat::parse(&std::fs::read(format!("/proc/{}/stat", pid))?)?.start))
}

// --- wejście ------------------------------------------------------------------------

/// Wykonuje jedno zadanie z rundy. Nieznane zadanie to błąd w wyniku, nie koniec strażnika.
pub fn run(task: &J) -> J {
    let many = |key: &str, max: usize, one: &dyn Fn(&J) -> J| match task.get(key).list() {
        Some(items) if items.len() <= max => obj![("r", items.iter().map(one).collect::<Vec<J>>())],
        _ => obj![("err", "arg")],
    };
    let result = || -> Res<J> {
        Ok(match task.get("op").str().unwrap_or("") {
            "hash" => many("paths", 1000, &|p| hash_file(p, task.get("via"))),
            "ls" => many("dirs", 200, &ls_dir),
            "procs" => {
                let (found, maps) = procs()?;
                obj![("p", found), ("x", maps)]
            }
            "conns" => obj![("c", conns()?)],
            "state" => obj![(
                "s",
                obj![("socks", socks()?), ("mods", mods()?), ("mounts", mounts()?), ("kern", kern()?)]
            )],
            "ima" => ima(task.get("skip"), task.get("max"))?,
            "deeds" => audit::deeds(task.get("max"))?,
            _ => obj![("err", "op")],
        })
    };
    result().unwrap_or_else(|e| e.report())
}
