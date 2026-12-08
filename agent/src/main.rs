//! Strażnik: jeden proces, jedno połączenie do nadzorcy, jedna zapadka.
//!
//! Klucz zapadki istnieje tylko w pamięci tego procesu. Restart, podmiana albo cofnięcie
//! systemu gubią klucz, a nadzorca widzi to jako pękniętą zapadkę.
//!
//! Strażnik rodzi się ze strażnika. Tylko pierwszy w linii powstaje z pliku na dysku
//! i dostaje klucz od nadzorcy na słowo klucza instancji. Każdy następny jest kopią żywego
//! (fork, bez exec): dziedziczy kod w przypiętej pamięci i uchwyty do systemów plików,
//! a klucz ma wyliczony z klucza rodzica. Niczego nie czyta przy tym z dysku, więc podmiana
//! pliku strażnika nie daje wpływu na nowe pokolenie.
//!
//! Proces uruchomiony przez system sam nie jest strażnikiem. Rodzi pierwszego i czeka, aż
//! linia wygaśnie: wtedy kończy pracę, system uruchamia go ponownie i zaczyna się nowa linia.
//!
//!     guard KATALOG
//!
//! KATALOG to ustawienia linii: adres jej nadzorcy i klucze. Instancja może mieć kilka
//! linii, po jednej na nadzorcę. Każda jest osobnym zestawem procesów z własnym kluczem.
//!
//!     guard KATALOG ZADANIE
//!
//! Wykonuje jedno zadanie ze słownika (JSON) i wypisuje wynik. Bez linii i bez nadzorcy.

mod audit;
mod json;
mod observe;
mod sys;
mod wire;

use std::process::exit;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use zeroize::Zeroize;

use json::J;
use wire::{Config, Error, Key, Link};

const RECONNECT_LIMIT: Duration = Duration::from_secs(600);
const TICK_US: i64 = 250_000;

// --- zegar ----------------------------------------------------------------------------
// Własny zegar strażnika: czy między dwoma tyknięciami nikt go nie wstrzymał.
//
// Budzik jądra tyka co ćwierć sekundy także wtedy, gdy strażnik czeka na rundę albo liczy
// hash. Zamrożony proces tyknięć nie obsługuje, a zegar monotoniczny idzie dalej: po
// odmrożeniu widać przerwę. Najdłuższa trafia do raportu, pod podpisem zapadki. Potomek
// budzika nie dziedziczy, więc każdy strażnik nastawia własny.

static LAST_NS: AtomicU64 = AtomicU64::new(0);
static GAP_NS: AtomicU64 = AtomicU64::new(0);

fn monotonic_ns() -> u64 {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) };
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

extern "C" fn tick(_: libc::c_int) {
    let now = monotonic_ns();
    GAP_NS.fetch_max(now.saturating_sub(LAST_NS.swap(now, Relaxed)), Relaxed);
}

fn clock_start() {
    LAST_NS.store(monotonic_ns(), Relaxed);
    GAP_NS.store(0, Relaxed);
    let period = libc::timeval {
        tv_sec: 0,
        tv_usec: TICK_US,
    };
    let timer = libc::itimerval {
        it_interval: period,
        it_value: period,
    };
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = tick as extern "C" fn(libc::c_int) as usize;
        action.sa_flags = libc::SA_RESTART;
        libc::sigaction(libc::SIGALRM, &action, std::ptr::null_mut());
        libc::setitimer(libc::ITIMER_REAL, &timer, std::ptr::null_mut());
    }
}

/// Najdłuższa przerwa od poprzedniego raportu, w milisekundach.
fn clock_take() -> i64 {
    tick(0);
    (GAP_NS.swap(0, Relaxed) / 1_000_000) as i64
}

// --- linia ----------------------------------------------------------------------------

fn me(root: Option<i64>) -> J {
    let (pid, start) = observe::identity().unwrap_or_else(|_| exit(2));
    match root {
        Some(root) => obj![("t", "me"), ("pid", pid), ("start", start), ("root", root)],
        None => obj![("t", "me"), ("pid", pid), ("start", start)],
    }
}

/// Nowe połączenie strażnika, który już ma klucz: nowo narodzonego i wracającego po zerwaniu.
fn connect(cfg: &Config, guard_id: &str, auth: &Key) -> Link {
    let (start, mut delay) = (Instant::now(), 1);
    while start.elapsed() < RECONNECT_LIMIT {
        match wire::connect(cfg, Some(guard_id), auth, me(None)) {
            Ok(link) => return link,
            Err(Error::Unknown) => exit(5),
            Err(_) => {
                std::thread::sleep(Duration::from_secs(delay));
                delay = (delay * 2).min(15);
            }
        }
    }
    exit(3)
}

/// Narodziny widziane z obu stron: rodzic ma wynik zadania, potomek swoją tożsamość i klucz.
enum Fork {
    Parent(J),
    Child(String, Key),
}

fn fork(task: &J, key: &Key) -> Fork {
    let id = task.get("id").str().filter(|id| {
        let digits = id.strip_prefix('g').unwrap_or("");
        (1..=9).contains(&digits.len()) && digits.bytes().all(|c| c.is_ascii_digit())
    });
    let lower_hex = |s: &&[u8]| s.len() == 32 && !s.iter().any(u8::is_ascii_uppercase);
    let salt = task.get("salt").bytes().filter(lower_hex).and_then(wire::unhex);
    let (Some(id), Some(salt)) = (id, salt) else {
        return Fork::Parent(obj![("err", "arg")]);
    };
    let mut child_key = wire::derive(key, &[b"child", &salt[..]].concat());
    match unsafe { libc::fork() } {
        -1 => Fork::Parent(sys::Fail::last().report()),
        0 => {
            observe::lock_memory();
            audit::born();
            Fork::Child(id.to_string(), child_key)
        }
        pid => {
            child_key.zeroize();
            Fork::Parent(obj![("pid", pid as i64)])
        }
    }
}

fn reap(children: &mut Vec<libc::pid_t>) {
    children.retain(|pid| unsafe { libc::waitpid(*pid, std::ptr::null_mut(), libc::WNOHANG) } == 0);
}

/// Życie jednego strażnika: rundy aż do śmierci. Wraca tylko w nowo narodzonym potomku,
/// z jego tożsamością i kluczem.
fn serve(cfg: &Config, guard_id: &str, mut key: Key, mut link: Link) -> (String, Key) {
    clock_start();
    let auth = wire::derive(&key, b"auth");
    let (mut seq, mut last, mut children) = (0i64, None::<J>, Vec::new());
    loop {
        let mut round = || -> Result<Option<(String, Key)>, Error> {
            let msg = link.recv()?;
            if msg.get("t").str() != Some("round") {
                return Ok(None);
            }
            let n = msg.get("seq").int();
            if let (true, Some(last)) = (n == Some(seq), &last) {
                link.send(last)?; // nadzorca nie dostał poprzedniego raportu
                return Ok(None);
            }
            let (Some(n), Some(tasks)) = (n.filter(|n| *n == seq + 1), msg.get("tasks").list()) else {
                exit(4)
            };
            reap(&mut children);
            let began = Instant::now();
            let mut results = Vec::new();
            for task in tasks {
                if task.get("op").str() != Some("fork") {
                    results.push(observe::run(task));
                    continue;
                }
                match fork(task, &key) {
                    Fork::Child(id, key) => return Ok(Some((id, key))),
                    Fork::Parent(result) => {
                        children.extend(result.get("pid").int().map(|pid| pid as libc::pid_t));
                        results.push(result);
                    }
                }
            }
            // `took` to czas samej pracy: reszta czasu rundy u nadzorcy to droga przez sieć.
            let took = began.elapsed().as_millis() as i64;
            let body = obj![
                ("seq", n),
                ("nonce", msg.get("nonce").clone()),
                ("results", results),
                ("gap", clock_take()),
                ("took", took)
            ]
            .dump();
            let report = obj![("t", "report"), ("mac", wire::mac(&key, body.as_bytes())), ("body", body.as_str())];
            wire::advance(&mut key, body.as_bytes());
            seq = n;
            link.send(last.insert(report))?;
            Ok(None)
        };
        match round() {
            Ok(None) => {}
            Ok(Some(born)) => {
                key.zeroize(); // połączenie i klucz rodzica zostają rodzicowi
                return born;
            }
            Err(_) => link = connect(cfg, guard_id, &auth),
        }
    }
}

/// Początek linii: jedyny raz, gdy klucz przychodzi od nadzorcy, a nie od rodzica.
fn genesis(cfg: &Config, root: i64) -> Option<(String, Key, Link)> {
    let mut link = wire::connect(cfg, None, &cfg.instance_key, me(Some(root))).ok()?;
    let init = link.recv().ok()?;
    if init.get("t").str() != Some("init") {
        return None;
    }
    let key: Key = wire::unhex(init.get("k0").bytes()?)?.try_into().ok()?;
    if init.get("audit") != &J::Null {
        // bez zapisów jądra linia, która ma ich pilnować, nie powstaje
        if let Err(e) = audit::on(init.get("audit")) {
            eprintln!("strażnik: zapis czynów nie daje się włączyć: {:?}", e);
            exit(1);
        }
    }
    Some((init.get("guard_id").str()?.to_string(), key, link))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 3 {
        // jedno zadanie, bez linii
        observe::init().unwrap();
        observe::load_policy(&args[1]);
        println!("{}", observe::run(&json::parse(args[2].as_bytes()).unwrap_or(J::Null)).dump());
        return;
    }
    if args.len() != 2 {
        eprintln!("użycie: guard KATALOG [ZADANIE]");
        exit(64);
    }
    unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) }; // osieroceni strażnicy zostają pod tym procesem
    let root = std::process::id() as i64;
    if unsafe { libc::fork() } != 0 {
        while unsafe { libc::wait(std::ptr::null_mut()) } > 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {}
        exit(1); // linia wygasła
    }
    unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) }; // bez zrzutów pamięci; potomkowie to dziedziczą
    observe::lock_memory(); // zanim przyjdzie klucz
    if let Err(e) = observe::init() {
        eprintln!("strażnik: nie ma jak pilnować: {:?}", e);
        exit(1);
    }
    observe::load_policy(&args[1]);
    let Some(cfg) = Config::load(&args[1]) else {
        eprintln!("strażnik: ustawienia linii w {} są nieczytelne", args[1]);
        exit(1);
    };
    let (mut guard_id, mut key, mut link) = genesis(&cfg, root).unwrap_or_else(|| exit(2));
    loop {
        (guard_id, key) = serve(&cfg, &guard_id, key, link);
        link = connect(&cfg, &guard_id, &wire::derive(&key, b"auth"));
    }
}
