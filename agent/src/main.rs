//! Strażnik: jeden proces, jedno połączenie do nadzorcy, jedna zapadka.
//!
//! Klucz zapadki istnieje tylko w pamięci tego procesu. Podmiana albo cofnięcie systemu
//! gubią klucz, a nadzorca widzi to jako pękniętą zapadkę.
//!
//! Strażnik rodzi się ze strażnika. Tylko pierwszy w linii powstaje z pliku na dysku
//! i dostaje klucz od nadzorcy na słowo klucza instancji. Każdy następny jest kopią żywego
//! (fork, bez exec): dziedziczy kod w przypiętej pamięci i uchwyty do systemów plików,
//! a klucz ma wyliczony z klucza rodzica. Niczego nie czyta przy tym z dysku, więc podmiana
//! pliku strażnika nie daje wpływu na nowe pokolenie.
//! Przez restart instancji linia przechodzi testamentem (`will.rs`): dziedzic też ma klucz
//! od rodzica, tyle że rodzic zapisał go na dysk, gdy nikt inny już nie żył.
//!
//!     guard KATALOG
//!
//! KATALOG to ustawienia linii: adres jej nadzorcy i klucze. Instancja może mieć kilka
//! linii, po jednej na nadzorcę. Każda jest osobnym zestawem procesów z własnym kluczem.
//! Proces uruchomiony tym poleceniem sam nie jest strażnikiem. Trzyma zamek linii, rodzi
//! pierwszego strażnika i czeka, aż linia wygaśnie: wtedy zaczyna nową. Polecenie wydane
//! drugi raz przy żywej linii nie robi nic.
//!
//!     guard KATALOG end
//!
//! Mówi linii, że system się kończy, i czeka, aż strażnicy zapiszą testament.
//!
//!     guard KATALOG ZADANIE
//!
//! Wykonuje jedno zadanie ze słownika (JSON) i wypisuje wynik. Bez linii i bez nadzorcy.

mod audit;
mod json;
mod observe;
mod sys;
mod will;
mod wire;

use std::os::unix::fs::MetadataExt;
use std::process::exit;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use zeroize::Zeroize;

use json::J;
use wire::{Config, Error, Key, Link};

const RECONNECT_LIMIT: Duration = Duration::from_secs(600);
const RESTART: Duration = Duration::from_secs(5);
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

static ETC: OnceLock<String> = OnceLock::new();
static HOLDER: OnceLock<i64> = OnceLock::new(); // proces, który trzyma linię; nie jest strażnikiem

/// Strażnik: wszystko, co ma w pamięci między rundami. Testament to ten sam zapis na dysku.
struct Guard {
    id: String,
    /// Sekret każdego połączenia tego strażnika, z jego pierwszego klucza.
    auth: Key,
    key: Key,
    seq: i64,
    /// Ostatni raport: nadzorca może o niego poprosić jeszcze raz.
    last: Option<J>,
}

impl Guard {
    fn born(id: String, key: Key) -> Guard {
        Guard {
            id,
            auth: wire::derive(&key, b"auth"),
            key,
            seq: 0,
            last: None,
        }
    }

    /// Raport z rundy pod podpisem zapadki i jej obrót.
    /// `took` to czas samej pracy: reszta czasu rundy u nadzorcy to droga przez sieć.
    fn report(&mut self, round: &J, results: Vec<J>, took: Duration) -> &J {
        self.seq = round.get("seq").int().unwrap_or(self.seq + 1);
        let body = obj![
            ("seq", self.seq),
            ("nonce", round.get("nonce").clone()),
            ("results", results),
            ("gap", clock_take()),
            ("took", took.as_millis() as i64)
        ]
        .dump();
        let report = obj![("t", "report"), ("mac", wire::mac(&self.key, body.as_bytes())), ("body", body.as_str())];
        wire::advance(&mut self.key, body.as_bytes());
        self.last.insert(report)
    }

    fn dump(&self) -> J {
        obj![
            ("id", self.id.as_str()),
            ("auth", wire::hex(&self.auth)),
            ("key", wire::hex(&self.key)),
            ("seq", self.seq),
            ("last", self.last.clone().unwrap_or(J::Null))
        ]
    }

    fn load(will: &J) -> Option<Guard> {
        let key = |name: &str| -> Option<Key> { wire::unhex(will.get(name).bytes()?)?.try_into().ok() };
        Some(Guard {
            id: will.get("id").str()?.to_string(),
            auth: key("auth")?,
            key: key("key")?,
            seq: will.get("seq").int()?,
            last: Some(will.get("last").clone()),
        })
    }
}

/// Zapowiedziany dziedzic i to, co strażnik ma dla niego zrobić na końcu.
struct Will {
    heir: Guard,
    round: J,
    records: J,
}

static mut WILL: Option<Will> = None;

/// Strażnik ma jeden wątek, więc nikt inny tej zmiennej nie dotyka.
fn will() -> &'static mut Option<Will> {
    unsafe { &mut *std::ptr::addr_of_mut!(WILL) }
}

/// Kim jest ten proces. W obrazie startowym `/proc` pojawia się chwilę po narodzinach
/// strażnika: do tego czasu nie ma odpowiedzi, a połączenie trzeba ponowić.
fn me() -> Option<J> {
    let (pid, start) = observe::identity().ok()?;
    Some(obj![("t", "me"), ("pid", pid), ("start", start), ("root", *HOLDER.get().unwrap_or(&0))])
}

/// Nowe połączenie strażnika, który już ma klucz: nowo narodzonego i wracającego po zerwaniu.
fn connect(cfg: &Config, guard: &Guard) -> Link {
    let (start, mut delay) = (Instant::now(), 1);
    while start.elapsed() < RECONNECT_LIMIT {
        match me().map(|me| wire::connect(cfg, Some(&guard.id), &guard.auth, me)) {
            Some(Ok(link)) => return link,
            Some(Err(Error::Unknown)) => exit(5),
            _ => {
                sys::sleep(Duration::from_secs(delay));
                delay = (delay * 2).min(15);
            }
        }
    }
    exit(3)
}

/// Tożsamość i klucz potomka z zadania nadzorcy. Klucz wynika z klucza rodzica w tej rundzie.
fn child(task: &J, key: &Key) -> Option<Guard> {
    let id = task.get("id").str().filter(|id| {
        let digits = id.strip_prefix('g').unwrap_or("");
        (1..=9).contains(&digits.len()) && digits.bytes().all(|c| c.is_ascii_digit())
    })?;
    let lower_hex = |s: &&[u8]| s.len() == 32 && !s.iter().any(u8::is_ascii_uppercase);
    let salt = task.get("salt").bytes().filter(lower_hex).and_then(wire::unhex)?;
    Some(Guard::born(id.to_string(), wire::derive(key, &[b"child", &salt[..]].concat())))
}

/// Narodziny widziane z obu stron: rodzic ma wynik zadania, potomek siebie.
enum Fork {
    Parent(J),
    Child(Guard),
}

fn fork(task: &J, key: &Key) -> Fork {
    let Some(mut born) = child(task, key) else {
        return Fork::Parent(obj![("err", "arg")]);
    };
    match unsafe { libc::fork() } {
        -1 => Fork::Parent(sys::Fail::last().report()),
        0 => {
            observe::lock_memory();
            audit::born();
            *will() = None; // dziedzic należy do rodzica
            Fork::Child(born)
        }
        pid => {
            born.key.zeroize();
            born.auth.zeroize();
            Fork::Parent(obj![("pid", pid as i64)])
        }
    }
}

/// Zapowiedź dziedzica: strażnik zapamiętuje go razem z rundą na koniec. Nowa zastępuje starą.
fn heir(task: &J, key: &Key) -> J {
    let Some(heir) = child(task, key) else {
        return obj![("err", "arg")];
    };
    *will() = Some(Will {
        heir,
        round: task.get("round").clone(),
        records: task.get("records").clone(),
    });
    obj![("heir", true)]
}

/// Koniec strażnika na życzenie systemu. Kto ma dziedzica, wykonuje jego rundę i zapisuje
/// testament. Robi to każdy strażnik linii, a na dysku zostaje ten, który był pierwszy.
pub fn end() -> ! {
    if let (Some(mut will), Some(etc)) = (will().take(), ETC.get()) {
        let began = Instant::now();
        let results = will.round.get("tasks").list().unwrap_or(&[]).iter().map(observe::run).collect();
        will.heir.report(&will.round, results, began.elapsed());
        let _ = will::write(etc, &will.heir.dump().with("records", will.records));
    }
    exit(0)
}

fn reap(children: &mut Vec<libc::pid_t>) {
    children.retain(|pid| unsafe { libc::waitpid(*pid, std::ptr::null_mut(), libc::WNOHANG) } == 0);
}

/// Życie jednego strażnika: rundy aż do śmierci. Wraca tylko w nowo narodzonym potomku.
fn serve(cfg: &Config, mut me: Guard, mut link: Link) -> Guard {
    clock_start();
    let mut children = Vec::new();
    loop {
        let mut round = || -> Result<Option<Guard>, Error> {
            let msg = link.recv()?;
            if msg.get("t").str() != Some("round") {
                return Ok(None);
            }
            let n = msg.get("seq").int();
            if let (true, Some(last)) = (n == Some(me.seq), &me.last) {
                link.send(last)?; // nadzorca nie dostał poprzedniego raportu
                return Ok(None);
            }
            let (Some(_), Some(tasks)) = (n.filter(|n| *n == me.seq + 1), msg.get("tasks").list()) else {
                exit(4)
            };
            reap(&mut children);
            observe::ready();
            let began = Instant::now();
            let mut results = Vec::new();
            for task in tasks {
                results.push(match task.get("op").str() {
                    Some("fork") => match fork(task, &me.key) {
                        Fork::Child(born) => return Ok(Some(born)),
                        Fork::Parent(result) => {
                            children.extend(result.get("pid").int().map(|pid| pid as libc::pid_t));
                            result
                        }
                    },
                    Some("heir") => heir(task, &me.key),
                    _ => observe::run(task),
                });
            }
            link.send(me.report(&msg, results, began.elapsed()))?;
            Ok(None)
        };
        match round() {
            Ok(None) => {}
            Ok(Some(born)) => {
                me.key.zeroize(); // połączenie i klucz rodzica zostają rodzicowi
                me.auth.zeroize();
                return born;
            }
            Err(_) => link = connect(cfg, &me),
        }
    }
}

/// Zapisy jądra, o które prosi nadzorca: lista pomiarów i czyny procesów.
/// Bez czynów linia, która ma ich pilnować, nie powstaje.
fn watch(records: &J) {
    observe::measure(records.get("ima"));
    let spec = records.get("audit");
    if spec != &J::Null {
        if let Err(e) = audit::on(spec) {
            eprintln!("strażnik: zapis czynów nie daje się włączyć: {:?}", e);
            exit(1);
        }
    }
}

/// Początek linii: jedyny raz, gdy klucz przychodzi od nadzorcy, a nie od rodzica.
fn genesis(cfg: &Config) -> Option<(Guard, Link)> {
    let mut link = wire::connect(cfg, None, &cfg.instance_key, me()?).ok()?;
    let init = link.recv().ok()?;
    if init.get("t").str() != Some("init") {
        return None;
    }
    let key: Key = wire::unhex(init.get("k0").bytes()?)?.try_into().ok()?;
    watch(init.get("records"));
    Some((Guard::born(init.get("guard_id").str()?.to_string(), key), link))
}

/// Dziedzic: strażnik z testamentu. Zapisy jądra włącza od razu, na długo przed siecią,
/// więc to, co system uruchomi przy starcie, czeka w jego gnieździe na pierwszą rundę.
fn inherit(cfg: &Config, etc: &str) -> Option<(Guard, Link)> {
    let will = will::take(etc)?;
    let heir = Guard::load(&will)?;
    watch(will.get("records"));
    let link = connect(cfg, &heir);
    Some((heir, link))
}

/// `guard KATALOG end`: SIGTERM dla każdego procesu z tego samego pliku co ten, potem
/// czekanie na zamek linii. Zamek puszcza, gdy ostatni z nich skończy.
fn finish(etc: &str) -> ! {
    let file = |pid: &str| std::fs::metadata(format!("/proc/{}/exe", pid)).map(|m| (m.dev(), m.ino())).ok();
    let (own, me) = (file("self"), std::process::id().to_string());
    for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let name = entry.file_name();
        let pid = name.to_str().filter(|pid| *pid != me && own.is_some() && file(pid) == own);
        if let Some(pid) = pid.and_then(|pid| pid.parse().ok()) {
            unsafe { libc::kill(pid, libc::SIGTERM) };
        }
    }
    sys::lock(etc, 0);
    exit(0)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 3 && args[2] == "end" {
        finish(&args[1]);
    }
    if args.len() == 3 {
        // jedno zadanie, bez linii
        observe::load_policy(&args[1]);
        observe::ready();
        println!("{}", observe::run(&json::parse(args[2].as_bytes()).unwrap_or(J::Null)).dump());
        return;
    }
    if args.len() != 2 {
        eprintln!("użycie: guard KATALOG [end | ZADANIE]");
        exit(64);
    }
    let etc = ETC.get_or_init(|| args[1].clone());
    if !args[0].starts_with('@') {
        // Na końcu zamykania systemd zabija wszystko poza procesami o nazwie od `@`.
        // Strażnik ma wtedy jeszcze pracę, więc uruchamia się drugi raz pod taką nazwą.
        let argv = [sys::cstr(args[0].as_bytes()), sys::cstr(format!("@{}", args[0]).as_bytes()), sys::cstr(etc.as_bytes())];
        if let [Ok(path), Ok(name), Ok(etc)] = &argv {
            unsafe { libc::execv(path.as_ptr(), [name.as_ptr(), etc.as_ptr(), std::ptr::null()].as_ptr()) };
        }
    }
    if sys::lock(etc, libc::LOCK_NB).is_none() {
        return; // ta linia już żyje
    }
    unsafe {
        libc::setsid(); // nie należy do sesji, z której ją uruchomiono
        libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); // osieroceni strażnicy zostają pod tym procesem
    }
    let _ = HOLDER.set(std::process::id() as i64);
    while unsafe { libc::fork() } != 0 {
        while unsafe { libc::wait(std::ptr::null_mut()) } > 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {}
        std::thread::sleep(RESTART); // linia wygasła: następna powstaje z tego procesu, nie z dysku
    }
    sys::catch_end();
    unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) }; // bez zrzutów pamięci; potomkowie to dziedziczą
    observe::lock_memory(); // zanim przyjdzie klucz
    observe::load_policy(etc);
    let Some(cfg) = Config::load(etc) else {
        eprintln!("strażnik: ustawienia linii w {} są nieczytelne", etc);
        exit(1);
    };
    let (mut guard, mut link) = inherit(&cfg, etc).or_else(|| genesis(&cfg)).unwrap_or_else(|| exit(2));
    loop {
        guard = serve(&cfg, guard, link);
        link = connect(&cfg, &guard);
    }
}
