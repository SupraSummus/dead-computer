//! Czyny procesów, zapisane przez jądro.
//!
//! Jądro zapisuje wybrane wywołania systemowe w chwili, gdy się kończą: proces nie zdąży
//! niczego o sobie zmienić, a krótkie życie go nie ukryje. Czyn to wszystko, czym proces
//! zmienia system: uruchomienie programu (narodziny), montowanie, moduł jądra, gniazdo
//! sieciowe, zapis do pliku.
//! Zapisy robi podsystem audytu. Strażnik czyta je z grupy rozgłoszeniowej, więc nie
//! zastępuje demona audytu i nikogo nie wstrzymuje: gdy nie nadąża, zapis przepada, a to widać.

use std::collections::HashMap;
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt;
use std::time::{Duration, Instant};

use crate::json::J;
use crate::obj;
use crate::observe::ARGV_MAX;
use crate::sys::{retry, wait, Fail, Fd, Res};
use crate::wire::{hex, sha256, unhex};

const NETLINK_AUDIT: i32 = 9;
const AUDIT_GET: u16 = 1000;
const AUDIT_SET: u16 = 1001;
const AUDIT_ADD_RULE: u16 = 1011;
const AUDIT_LIST_RULES: u16 = 1013;
const AUDIT_SYSCALL: u16 = 1300;
const AUDIT_PATH: u16 = 1302;
const AUDIT_CONFIG_CHANGE: u16 = 1305;
const AUDIT_CWD: u16 = 1307;
const AUDIT_EXECVE: u16 = 1309;
const AUDIT_EOE: u16 = 1320;
const AUDIT_FEATURE_CHANGE: u16 = 1328;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NLM_F_DUMP: u16 = 0x300;
/// Pole stanu audytu: bit, którym się je ustawia, i miejsce w odpowiedzi.
type Field = (u32, usize);
const ENABLED: Field = (1, 1);
const RATE: Field = (8, 4);
const BACKLOG_LIMIT: Field = (16, 5);
const BACKLOG_WAIT: Field = (32, 9);
const LOST: Field = (64, 6);
const BACKLOG: u32 = 8192;
const LOCKED: u32 = 2; // audyt włączony tak, że ustawień i reguł nie da się zmienić do restartu
                       // reguła: działanie, pola i sposoby porównania
const NEVER: u32 = 0;
const ALWAYS: u32 = 2;
const F_ARCH: u32 = 11;
const F_PERM: u32 = 106;
const F_DIR: u32 = 107;
const F_ARG0: u32 = 200;
const EQ: u32 = 0x4000_0000;
const NE: u32 = 0x3000_0000;
const PERM_WRITE_ATTR: u32 = 2 | 8; // zapis treści i zmiana atrybutów
const DEEDS_MAX: i64 = 4000;

/// Architektury wywołań systemowych: własna maszyny i ta, w której działają na niej programy
/// 32-bitowe. Liczba to kolumna w CALLS.
const ARCHS: [(u32, usize); 4] = [(0xC000_003E, 0), (0x4000_0003, 1), (0xC000_00B7, 2), (0x4000_0028, 3)];
#[cfg(target_arch = "x86_64")]
const MACHINE: &[(u32, usize)] = &[ARCHS[0], ARCHS[1]];
#[cfg(target_arch = "aarch64")]
const MACHINE: &[(u32, usize)] = &[ARCHS[2], ARCHS[3]];
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const MACHINE: &[(u32, usize)] = &[];

type Cond = (u32, u32, u32);

/// Opis czynu z dwóch pierwszych argumentów wywołania.
type Describe = fn(u64, u64) -> String;

/// Jedna reguła czynu: numery wywołań w kolumnach x86_64, i386, aarch64, arm; warunki na
/// argumenty; opis czynu z argumentów. Czyn bez opisu opisują ścieżki, których dotknął.
struct Call {
    name: &'static str,
    calls: [&'static [u32]; 4],
    conds: &'static [Cond],
    describe: Option<Describe>,
}

#[rustfmt::skip]
const fn call(name: &'static str, calls: [&'static [u32]; 4]) -> Call {
    Call { name, calls, conds: &[], describe: None }
}

#[rustfmt::skip]
impl Call {
    const fn when(self, conds: &'static [Cond]) -> Call {
        Call { name: self.name, calls: self.calls, conds, describe: self.describe }
    }

    const fn described(self, describe: Describe) -> Call {
        Call { name: self.name, calls: self.calls, conds: self.conds, describe: Some(describe) }
    }
}

/// Zapis do pliku albo zmiana jego atrybutów. Tu regułą nie jest wywołanie, tylko katalog,
/// więc tym czynem jest też każde zapisane wywołanie spoza słownika.
const WRITE: Call = call("write", [&[], &[], &[], &[]]);

/// Słownik czynów. Które z nich jądro ma zapisywać, mówi nadzorca przy narodzinach linii.
#[rustfmt::skip]
const CALLS: &[Call] = &[
    call("exec", [&[59, 322], &[11, 358], &[221, 281], &[11, 387]]), // execve, execveat
    // mount, umount2, pivot_root, move_mount, mount_setattr
    call("mount", [&[165, 166, 155, 429, 442], &[21, 52, 217, 429, 442], &[40, 39, 41, 429, 442], &[21, 52, 218, 429, 442]]),
    call("swap", [&[167, 168], &[87, 115], &[224, 225], &[87, 115]]), // swapon, swapoff
    call("module", [&[175, 313, 176], &[128, 350, 129], &[105, 273, 106], &[128, 379, 129]]), // init, finit, delete
    call("bpf", [&[321], &[357], &[280], &[386]]),
    // sięganie do cudzego procesu: ptrace, process_vm_readv, process_vm_writev, process_madvise
    call("ptrace", [&[101, 310, 311, 440], &[26, 347, 348, 440], &[117, 270, 271, 440], &[26, 376, 377, 440]]),
    call("boot", [&[246, 320, 169], &[283, 88], &[104, 294, 142], &[347, 401, 88]]), // kexec_load, kexec_file_load, reboot
    call("fanotify", [&[300], &[338], &[262], &[367]]), // fanotify_init: podgląd cudzych odczytów
    call("setns", [&[308], &[346], &[268], &[375]]),
    // Każde gniazdo poza lokalnym (1) i rozmową z jądrem (16). Programy 32-bitowe tworzą
    // gniazda też wywołaniem zbiorczym (102, z jedynką), w którym rodziny nie widać.
    call("socket", [&[41], &[359], &[198], &[281]]).when(&[(F_ARG0, NE, 1), (F_ARG0, NE, 16)]).described(socket_kind),
    call("socket", [&[], &[102], &[], &[102]]).when(&[(F_ARG0, EQ, 1)]),
    // prctl z PR_SET_MM (35): proces podmienia to, co pokazuje o sobie w /proc
    call("prctl_mm", [&[157], &[172], &[167], &[172]]).when(&[(F_ARG0, EQ, 35)]),
    WRITE,
];

/// Rodzina i rodzaj gniazda z argumentów wywołania.
fn socket_kind(a0: u64, a1: u64) -> String {
    let name = |names: &[(u64, &str)], n: u64| names.iter().find(|(k, _)| *k == n).map_or(n.to_string(), |(_, v)| v.to_string());
    format!(
        "{} {}",
        name(&[(2, "inet"), (10, "inet6"), (17, "packet")], a0),
        name(&[(1, "stream"), (2, "dgram"), (3, "raw")], a1 & 0xF)
    )
}

fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_ne_bytes()).collect()
}

fn word(data: &[u8], at: usize) -> u32 {
    data.get(at..at + 4).map_or(0, |b| u32::from_ne_bytes(b.try_into().unwrap()))
}

fn socket() -> Res<Fd> {
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, NETLINK_AUDIT) };
    if fd < 0 {
        return Err(Fail::last());
    }
    Ok(Fd(fd))
}

fn recv(fd: RawFd, flags: i32) -> Res<Vec<u8>> {
    let mut buf = vec![0u8; 65536];
    let n = retry(|| unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), flags) })?;
    buf.truncate(n);
    Ok(buf)
}

/// Jedna rozmowa z audytem. Polecenie (z treścią) kończy potwierdzenie, pytanie kończy
/// odpowiedź, a wyliczanie znak końca listy.
fn talk(kind: u16, payload: &[u8], dump: bool) -> Res<Vec<Vec<u8>>> {
    let sock = socket()?;
    let flags = NLM_F_REQUEST | if payload.is_empty() { 0 } else { NLM_F_ACK } | if dump { NLM_F_DUMP } else { 0 };
    let mut msg = Vec::new();
    msg.extend_from_slice(&(16 + payload.len() as u32).to_ne_bytes());
    msg.extend_from_slice(&kind.to_ne_bytes());
    msg.extend_from_slice(&flags.to_ne_bytes());
    msg.extend_from_slice(&words(&[1, 0]));
    msg.extend_from_slice(payload);
    retry(|| unsafe { libc::send(sock.0, msg.as_ptr().cast(), msg.len(), 0) })?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut out = Vec::new();
    loop {
        wait(sock.0, libc::POLLIN, deadline)?;
        let all = recv(sock.0, 0)?;
        let mut data = &all[..];
        while data.len() >= 16 {
            let (n, t) = (word(data, 0) as usize, u16::from_ne_bytes([data[4], data[5]]));
            let body = data.get(16..n).unwrap_or(&[]);
            let end = t == NLMSG_ERROR || t == NLMSG_DONE;
            if t == NLMSG_ERROR && word(body, 0) != 0 {
                return Err(Fail::Os(-(word(body, 0) as i32)));
            }
            if !end {
                out.push(body.to_vec());
            }
            if end || !(dump || !payload.is_empty()) {
                return Ok(out);
            }
            data = data.get((n + 3) & !3..).unwrap_or(&[]);
        }
    }
}

fn status() -> Res<[u32; 11]> {
    let reply = talk(AUDIT_GET, &[], false)?;
    let body = reply.first().ok_or(Fail::Data("audyt"))?;
    Ok(std::array::from_fn(|i| word(body, 4 * i)))
}

fn set(field: Field, value: u32) -> Res<()> {
    let mut st = [0u32; 11];
    st[0] = field.0;
    st[field.1] = value;
    talk(AUDIT_SET, &words(&st), false).map(|_| ())
}

/// Reguła przy wyjściu z wywołania. `calls` to numery wywołań (None: wszystkie),
/// `conds` to warunki [pole, porównanie, wartość], a `text` to napis ostatniego z nich.
fn rule(action: u32, calls: Option<&[u32]>, conds: &[Cond], text: &[u8]) -> Vec<u8> {
    // Ostatnie 16 bitów maski to nie wywołania, tylko ich klasy: jądro je zeruje.
    let mut mask = if calls.is_some() { [0u32; 64] } else { [0xFFFF_FFFF; 64] };
    mask[63] &= 0xFFFF;
    for nr in calls.unwrap_or(&[]) {
        mask[(nr / 32) as usize] |= 1 << (nr % 32);
    }
    let column = |pick: fn(&Cond) -> u32| -> [u32; 64] { std::array::from_fn(|i| conds.get(i).map_or(0, pick)) };
    let mut out = words(&[4, action, conds.len() as u32]);
    for part in [mask, column(|c| c.0), column(|c| c.2), column(|c| c.1)] {
        out.extend(words(&part));
    }
    out.extend(words(&[text.len() as u32]));
    out.extend_from_slice(text);
    out
}

fn is_dir(path: &[u8]) -> bool {
    std::fs::metadata(std::ffi::OsStr::from_bytes(path)).is_ok_and(|m| m.is_dir())
}

/// Reguły, o które prosi nadzorca. Kolejność ma znaczenie: jądro bierze pierwszą pasującą.
///
/// Najpierw wywołania: wyjątek katalogu nie może uciszyć wywołania, które tylko dotyka
/// w nim jakiejś ścieżki. Potem wyjątki, na końcu pilnowane katalogi.
/// Regułę dostaje tylko katalog, który istnieje. Wyjątki-pliki pojawiają się i znikają,
/// więc odsiewa je nadzorca.
fn rules(spec: &J) -> Res<Vec<Vec<u8>>> {
    let names: Vec<&str> = spec
        .get("calls")
        .list()
        .ok_or(Fail::Data("audyt"))?
        .iter()
        .filter_map(J::str)
        .collect();
    let mut out = Vec::new();
    for name in &names {
        if !CALLS.iter().any(|c| c.name == *name) {
            return Err(Fail::Data("nieznany czyn"));
        }
        for c in CALLS.iter().filter(|c| c.name == *name) {
            for (arch, col) in MACHINE {
                if !c.calls[*col].is_empty() {
                    let conds = [&[(F_ARCH, EQ, *arch)], c.conds].concat();
                    out.push(rule(ALWAYS, Some(c.calls[*col]), &conds, b""));
                }
            }
        }
    }
    if names.contains(&WRITE.name) {
        for (key, action) in [("skip", NEVER), ("watch", ALWAYS)] {
            for dir in spec
                .get(key)
                .list()
                .unwrap_or(&[])
                .iter()
                .filter_map(J::bytes)
                .filter(|d| is_dir(d))
            {
                out.push(rule(
                    action,
                    None,
                    &[(F_PERM, EQ, PERM_WRITE_ATTR), (F_DIR, EQ, dir.len() as u32)],
                    dir,
                ));
            }
        }
    }
    Ok(out)
}

/// Włącza w jądrze zapisy, o które prosi nadzorca. Zmienia tylko to, czego brakuje.
///
/// Pełna kolejka ma gubić zapisy, a nie wstrzymywać procesy: strażnik tylko obserwuje.
/// Zamknięcie ustawień idzie na końcu, bo po nim nie da się już nic zmienić: wtedy
/// zostaje to, co jest, a czy to dobre ustawienia, widzi nadzorca w stanie jądra.
/// Słuchanie zaczyna się po ustawieniach: zmiany, które strażnik zrobił sam, nie są czynem.
pub fn on(spec: &J) -> Res<()> {
    let (rules, st) = (rules(spec)?, status()?);
    if rules.is_empty() {
        return Err(Fail::Os(libc::ENOSYS)); // zapis audytu nie zna tej architektury
    }
    if st[ENABLED.1] != LOCKED {
        set_up(spec, &rules, &st)?;
    }
    listen()
}

fn set_up(spec: &J, rules: &[Vec<u8>], st: &[u32; 11]) -> Res<()> {
    for (field, value) in [(BACKLOG_WAIT, 0), (BACKLOG_LIMIT, st[BACKLOG_LIMIT.1].max(BACKLOG))] {
        if st[field.1] != value {
            set(field, value)?;
        }
    }
    let have = talk(AUDIT_LIST_RULES, &[], true)?;
    for rule in rules.iter().filter(|r| !have.contains(r)) {
        talk(AUDIT_ADD_RULE, rule, false)?;
    }
    let enabled = if spec.get("lock") == &J::Bool(true) {
        LOCKED
    } else {
        st[ENABLED.1].max(1)
    };
    if st[ENABLED.1] != enabled {
        set(ENABLED, enabled)?;
    }
    Ok(())
}

/// Ustawienia audytu jako jeden fakt: czy zapisuje, czy coś zgubił i jakie ma reguły.
/// Obca reguła potrafi wyłączyć naszą, a kolejność rozstrzyga, która wygra, więc liczy się
/// cała lista tak, jak podaje ją jądro.
pub fn state() -> Option<String> {
    let (st, rules) = (status().ok()?, talk(AUDIT_LIST_RULES, &[], true).ok()?);
    let fields = [
        ("włączony", ENABLED),
        ("limit", RATE),
        ("kolejka", BACKLOG_LIMIT),
        ("czekanie", BACKLOG_WAIT),
        ("zgubione", LOST),
    ];
    let mut facts: Vec<String> = fields.iter().map(|(name, field)| format!("{}={}", name, st[field.1])).collect();
    facts.push(format!("reguły={}", &hex(&sha256(&rules.concat()))[..16]));
    Some(facts.join(" "))
}

/// Napis z zapisu audytu: w cudzysłowie, a gdy ma spacje albo znaki specjalne, szesnastkowo.
fn audit_str(value: &str) -> String {
    if value.starts_with('"') {
        return value.trim_matches('"').to_string();
    }
    unhex(value.as_bytes()).map_or(value.to_string(), |raw| String::from_utf8_lossy(&raw).into_owned())
}

/// Ścieżka bez pustych części, kropek i cofnięć.
fn normal(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    format!("/{}", parts.join("/"))
}

fn cut(text: &str, chars: usize) -> String {
    text.chars().take(chars).collect()
}

/// Czyn, którego zapisy jeszcze przychodzą.
struct Event {
    call: &'static Call,
    who: Vec<J>,
    what: String,
    cwd: String,
    paths: Vec<String>,
}

/// Czyny w trakcie składania, po numerze zapisu.
#[derive(Default)]
struct Pending(HashMap<String, Event>);

impl Pending {
    /// Przyjmuje jeden zapis audytu. Zwraca czyny, gdy ten zapis je kończy.
    ///
    /// Czyn to kilka zapisów o wspólnym numerze: wywołanie (kto, jaki program i co zrobił),
    /// wiersz poleceń albo ścieżki, i znak końca. Zapisy różnych czynów mogą się przeplatać,
    /// więc niedokończone czekają.
    /// Gotowy czyn: [nazwa, pid, rodzic, uid, sesja, program, co]. `co` to opis z argumentów
    /// albo ścieżka, a czyn na kilku ścieżkach wraca raz dla każdej.
    /// Zapis wywołania, którego pól nie da się odczytać, nie zaczyna czynu.
    fn record(&mut self, kind: u16, text: &str) -> Vec<J> {
        let (ident, rest) = text.split_once("): ").unwrap_or((text, ""));
        let mut fields: Vec<(&str, &str)> = Vec::new();
        for (k, v) in rest.split(' ').filter_map(|w| w.split_once('=')) {
            match fields.iter_mut().find(|(have, _)| *have == k) {
                Some(field) => field.1 = v,
                None => fields.push((k, v)),
            }
        }
        let get = |key: &str| fields.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
        if kind == AUDIT_SYSCALL {
            if get("success") == Some("yes") {
                let event = || -> Option<Event> {
                    let hex = |key: &str| u64::from_str_radix(get(key)?, 16).ok();
                    let int = |key: &str| get(key)?.parse::<i64>().ok();
                    let (arch, nr) = (hex("arch")? as u32, int("syscall")? as u32);
                    // Wywołanie spoza słownika zapisała reguła katalogu: to zapis do pliku.
                    let column = ARCHS.iter().find(|(a, _)| *a == arch).map(|(_, col)| *col);
                    let call = column
                        .and_then(|col| CALLS.iter().find(|c| c.calls[col].contains(&nr)))
                        .unwrap_or(&WRITE);
                    let what = match call.describe {
                        Some(describe) => describe(hex("a0")?, hex("a1")?),
                        None => String::new(),
                    };
                    let who = [int("pid")?, int("ppid")?, int("uid")?, int("ses")?].map(J::Int);
                    let who = [&who[..], &[J::from(audit_str(get("exe")?))]].concat();
                    Some(Event {
                        call,
                        who,
                        what,
                        cwd: "/".to_string(),
                        paths: Vec::new(),
                    })
                };
                if let Some(event) = event() {
                    self.0.insert(ident.to_string(), event);
                }
            }
            return Vec::new();
        }
        let Some(ev) = self.0.get_mut(ident) else { return Vec::new() };
        match kind {
            AUDIT_EXECVE if get("argc").is_some() => {
                // Argument ze spacją jądro dzieli na kawałki a1[0], a1[1]: sklejamy je bez odstępu.
                // Bardzo długi wiersz poleceń ma dalszy ciąg w następnych zapisach: i tak go obcinamy.
                let mut argv = String::new();
                for (k, v) in fields.iter().filter(|(k, _)| *k != "argc" && !k.ends_with("_len")) {
                    if !k.contains('[') || k.ends_with("[0]") {
                        argv.push(' ');
                    }
                    argv.push_str(&audit_str(v));
                }
                ev.what = argv.chars().skip(1).take(ARGV_MAX).collect();
            }
            AUDIT_CWD => ev.cwd = audit_str(get("cwd").unwrap_or("/")),
            AUDIT_PATH if get("nametype") != Some("PARENT") => {
                // zapis przez otwarty uchwyt nie ma nazwy: zostaje sam fakt
                let path = match get("name") {
                    None | Some("(null)") => "?".to_string(),
                    Some(name) => match audit_str(name) {
                        name if name.starts_with('/') => cut(&normal(&name), ARGV_MAX),
                        name => cut(&normal(&format!("{}/{}", ev.cwd, name)), ARGV_MAX),
                    },
                };
                ev.paths.push(path);
            }
            AUDIT_EOE => {
                let mut ev = self.0.remove(ident).unwrap();
                ev.paths.sort();
                ev.paths.dedup();
                let mut whats = if ev.what.is_empty() { ev.paths } else { vec![ev.what] };
                // Zapis bez ścieżek to nie czyn: tak audyt opisuje własne sprawy, np. zmianę ustawień.
                if whats.is_empty() && ev.call.name != WRITE.name {
                    whats.push(String::new());
                }
                let deed = |what: String| J::List([&[J::from(ev.call.name)], &ev.who[..], &[J::from(what)]].concat());
                return whats.into_iter().map(deed).collect();
            }
            _ => {}
        }
        Vec::new()
    }
}

/// Zapisy audytu czytane przez jednego strażnika, z jego własnego gniazda.
struct Deeds {
    pending: Pending,
    sock: Fd,
}

impl Deeds {
    fn open() -> Res<Deeds> {
        let sock = socket()?;
        let size: libc::c_int = 16 << 20; // zapas na czas między rundami
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as u16;
        addr.nl_groups = 1; // grupa 1: kopie wszystkich zapisów audytu
        let done = unsafe {
            libc::setsockopt(
                sock.0,
                libc::SOL_SOCKET,
                libc::SO_RCVBUFFORCE,
                (&size as *const libc::c_int).cast(),
                4,
            );
            libc::bind(
                sock.0,
                (&addr as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as u32,
            )
        };
        if done < 0 {
            return Err(Fail::last());
        }
        Ok(Deeds {
            pending: Pending::default(),
            sock,
        })
    }

    fn read(&mut self, limit: usize) -> Res<J> {
        let (mut done, mut changes, mut over) = (Vec::new(), Vec::new(), false);
        while done.len() < limit {
            let data = match recv(self.sock.0, libc::MSG_DONTWAIT) {
                Ok(data) => data,
                Err(Fail::Os(libc::EAGAIN)) => break,
                Err(Fail::Os(libc::ENOBUFS)) => {
                    over = true; // jądro nie miało gdzie odłożyć zapisu
                    continue;
                }
                Err(e) => return Err(e),
            };
            let kind = data.get(4..6).map_or(0, |b| u16::from_ne_bytes([b[0], b[1]]));
            let body = data.get(16..).unwrap_or(&[]);
            let end = body.iter().rposition(|&c| c != 0).map_or(0, |i| i + 1);
            let text = String::from_utf8_lossy(&body[..end]);
            if kind == AUDIT_CONFIG_CHANGE || kind == AUDIT_FEATURE_CHANGE {
                changes.push(J::from(cut(&text, 200)));
            } else {
                done.extend(self.pending.record(kind, &text));
            }
        }
        Ok(obj![("e", done), ("c", changes), ("over", over)])
    }
}

static mut DEEDS: Option<Deeds> = None;

/// Gniazdo tego strażnika. Strażnik ma jeden wątek, więc nikt inny tej zmiennej nie dotyka.
fn own() -> &'static mut Option<Deeds> {
    unsafe { &mut *std::ptr::addr_of_mut!(DEEDS) }
}

/// Otwiera gniazdo zapisów tego strażnika.
///
/// Strażnik widzi wszystkie zapisy od chwili, gdy otworzył gniazdo, więc otwiera je od razu:
/// pierwszy w linii przed włączeniem zapisów, potomek zaraz po narodzinach.
/// Odziedziczonego gniazda potomek nie używa: dzieliłby zapisy z rodzicem.
fn listen() -> Res<()> {
    *own() = None;
    *own() = Some(Deeds::open()?);
    Ok(())
}

/// Woła to nowo narodzony strażnik: jeśli linia słucha zapisów, on też zaczyna.
/// Gdy mu się nie uda, zostaje bez gniazda i każde zadanie odczytu wraca z błędem.
pub fn born() {
    if own().is_some() {
        let _ = listen();
    }
}

/// Czyny od poprzedniego odczytu, zmiany ustawień audytu i to, czy jakiś zapis przepadł.
pub fn deeds(limit: &J) -> Res<J> {
    let Some(limit) = limit.int().filter(|n| (0..=DEEDS_MAX).contains(n)) else {
        return Ok(obj![("err", "arg")]);
    };
    own().as_mut().ok_or(Fail::Os(libc::ENOTCONN))?.read(limit as usize)
}

#[cfg(test)]
mod tests {
    //! Zapisy audytu z prawdziwego jądra (6.18): co z nich składa strażnik.
    use super::*;

    const HEXED: &str = "6563686F202761206227"; // napis ze spacją jądro podaje szesnastkowo

    fn call(nr: u32, success: &str) -> String {
        format!(
            "arch=c000003e syscall={} success={} exit=0 a0=7fdce0580490 a1=7fdce045d1d0 a2=3f10cb90 a3=ffffffff items=2 \
             ppid=568 pid=570 auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) \
             ses=7 comm=\"sh\" exe=\"/usr/bin/dash\" key=(null)",
            nr, success
        )
    }

    fn path(item: u32, name: &str, nametype: &str) -> String {
        format!(
            "item={} name={} inode=131 dev=fe:01 mode=0100644 ouid=0 ogid=0 rdev=00:00 nametype={} cap_fp=0",
            item, name, nametype
        )
    }

    fn feed(records: &[(u32, u16, String)]) -> (Vec<String>, Pending) {
        let mut pending = Pending::default();
        let got = records
            .iter()
            .map(|(n, kind, text)| J::List(pending.record(*kind, &format!("audit(1796688266.538:{}): {}", n, text))).dump());
        (got.collect(), pending)
    }

    #[test]
    fn birth_is_whole_at_its_end_mark() {
        let s = String::from;
        let (got, pending) = feed(&[
            (3, 1300, call(59, "yes")),
            (4, 1300, call(59, "yes")), // dwoje narodzin naraz
            (3, 1309, format!("argc=3 a0=\"/bin/sh\" a1=\"-c\" a2={}", HEXED)),
            (3, 1307, s("cwd=\"/\"")),
            (3, 1320, s("")),
            (4, 1309, s("argc=2 a0=\"x\" a1_len=4 a1[0]=6162 a1[1]=6364")),
            (4, 1309, s("a1[2]=6566")),
            (4, 1320, s("")),
        ]);
        assert_eq!(got[4], r#"[["exec",570,568,0,7,"/usr/bin/dash","/bin/sh -c echo 'a b'"]]"#);
        assert_eq!(got[7], r#"[["exec",570,568,0,7,"/usr/bin/dash","x abcd"]]"#);
        assert_eq!(got.iter().filter(|g| *g != "[]").count(), 2);
        assert!(pending.0.is_empty());
    }

    /// Nieudane wywołanie i wywołanie bez nazwy w słowniku i bez ścieżek: to nie są zdarzenia.
    #[test]
    fn other_calls_are_not_events() {
        let (got, _) = feed(&[
            (5, 1300, call(59, "no")),
            (5, 1320, String::new()),
            (6, 1300, call(44, "yes")),
            (6, 1320, String::new()),
        ]);
        assert_eq!(got, ["[]"; 4]);
    }

    /// Zmiana nazwy dotyka dwóch plików. Katalog nadrzędny nie jest zapisanym plikiem.
    #[test]
    fn write_is_one_event_per_path() {
        let (got, _) = feed(&[
            (7, 1300, call(82, "yes")),
            (7, 1307, String::from("cwd=\"/etc\"")),
            (7, 1302, path(0, "\"/etc\"", "PARENT")),
            (7, 1302, path(1, "\"nowy\"", "DELETE")),
            (7, 1302, path(2, "\"/etc/../etc/passwd\"", "CREATE")),
            (7, 1320, String::new()),
        ]);
        assert_eq!(
            got[5],
            r#"[["write",570,568,0,7,"/usr/bin/dash","/etc/nowy"],["write",570,568,0,7,"/usr/bin/dash","/etc/passwd"]]"#
        );
    }
}
