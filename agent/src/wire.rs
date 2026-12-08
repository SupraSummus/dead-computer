//! Połączenie z nadzorcą i zapadka kluczy, po stronie strażnika.
//! Protokół opisuje `supervisor/common.py`: tam jest druga połowa każdej z tych funkcji.

use std::io;
use std::net::{TcpStream, ToSocketAddrs};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::json::{self, J};
use crate::{obj, sys};

const MAX_FRAME: usize = 4 * 1024 * 1024;
const HELLO_TIMEOUT: Duration = Duration::from_secs(15);
const ROUND_TIMEOUT: Duration = Duration::from_secs(120);

pub type Key = [u8; 32];

pub enum Error {
    /// Połączenie zerwane albo druga strona mówi coś, czego strażnik nie rozumie.
    Failed,
    /// Nadzorca nie zna tego strażnika.
    Unknown,
}

impl From<sys::Fail> for Error {
    fn from(_: sys::Fail) -> Error {
        Error::Failed
    }
}

impl From<io::Error> for Error {
    fn from(_: io::Error) -> Error {
        Error::Failed
    }
}

pub fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

pub fn unhex(text: &[u8]) -> Option<Vec<u8>> {
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    if !text.len().is_multiple_of(2) {
        return None;
    }
    text.chunks(2).map(|p| Some(digit(p[0])? << 4 | digit(p[1])?)).collect()
}

fn key_from_hex(text: &[u8]) -> Option<Key> {
    unhex(text)?.try_into().ok()
}

// --- zapadka ------------------------------------------------------------------------

fn hmac(key: &[u8], parts: &[&[u8]]) -> Key {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

pub fn sha256(data: &[u8]) -> Key {
    Sha256::digest(data).into()
}

pub fn mac(key: &Key, body: &[u8]) -> String {
    hex(&hmac(key, &[body]))
}

pub fn advance(key: &mut Key, body: &[u8]) {
    let next = hmac(key, &[b"ratchet", &sha256(body)]);
    key.zeroize();
    *key = next;
}

pub fn derive(key: &[u8], label: &[u8]) -> Key {
    hmac(key, &[b"derive:", label])
}

// --- połączenie ----------------------------------------------------------------------

/// Ustawienia linii z jej katalogu.
pub struct Config {
    pub host: String,
    pub port: u16,
    /// Stały klucz publiczny nadzorcy.
    pub supervisor: Key,
    /// Klucz instancji: sekret pierwszego połączenia linii.
    pub instance_key: Vec<u8>,
}

impl Config {
    pub fn load(etc: &str) -> Option<Config> {
        let read = |name: &str| std::fs::read(format!("{}/{}", etc, name)).ok();
        let agent = json::parse(&read("agent.json")?)?;
        Some(Config {
            host: agent.get("host").str()?.to_string(),
            port: agent.get("port").int()?.try_into().ok()?,
            supervisor: key_from_hex(read("supervisor.pub")?.trim_ascii())?,
            instance_key: unhex(read("instance.key")?.trim_ascii())?,
        })
    }
}

fn random() -> Key {
    let mut key = [0u8; 32];
    let mut got = 0;
    while got < key.len() {
        let n = unsafe { libc::getrandom(key[got..].as_mut_ptr().cast(), key.len() - got, 0) };
        if n > 0 {
            got += n as usize;
        } else if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            panic!("jądro nie dało liczb losowych");
        }
    }
    key
}

fn shared(private: &Key, peer: &Key) -> Result<Key, Error> {
    let out = x25519_dalek::x25519(*private, *peer);
    if out == [0u8; 32] {
        return Err(Error::Failed);
    }
    Ok(out)
}

fn read(mut sock: &TcpStream, n: usize, deadline: Instant) -> Result<Vec<u8>, Error> {
    let mut buf = vec![0u8; n];
    let mut got = 0;
    while got < n {
        sys::wait(sock.as_raw_fd(), libc::POLLIN, deadline)?;
        match io::Read::read(&mut sock, &mut buf[got..]) {
            Ok(0) => return Err(Error::Failed),
            Ok(k) => got += k,
            Err(e) if matches!(e.kind(), io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock) => {}
            Err(_) => return Err(Error::Failed),
        }
    }
    Ok(buf)
}

fn write(mut sock: &TcpStream, data: &[u8], deadline: Instant) -> Result<(), Error> {
    let mut sent = 0;
    while sent < data.len() {
        sys::wait(sock.as_raw_fd(), libc::POLLOUT, deadline)?;
        match io::Write::write(&mut sock, &data[sent..]) {
            Ok(k) => sent += k,
            Err(e) if matches!(e.kind(), io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock) => {}
            Err(_) => return Err(Error::Failed),
        }
    }
    Ok(())
}

fn read_frame(sock: &TcpStream, deadline: Instant) -> Result<Vec<u8>, Error> {
    let header = read(sock, 4, deadline)?;
    let n = u32::from_be_bytes(header.try_into().unwrap()) as usize;
    if n > MAX_FRAME + 16 {
        return Err(Error::Failed);
    }
    read(sock, n, deadline)
}

fn frame(data: &[u8]) -> Result<Vec<u8>, Error> {
    if data.len() > MAX_FRAME + 16 {
        return Err(Error::Failed);
    }
    Ok([&(data.len() as u32).to_be_bytes()[..], data].concat())
}

fn message(data: &[u8]) -> Result<J, Error> {
    let msg = json::parse(data).ok_or(Error::Failed)?;
    match msg.get("t") {
        J::Str(_) if matches!(msg, J::Obj(_)) => Ok(msg),
        _ => Err(Error::Failed),
    }
}

fn nonce(counter: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[4..].copy_from_slice(&counter.to_be_bytes());
    out
}

/// Zaszyfrowane połączenie. Każdy kierunek ma własny klucz i licznik ramek.
pub struct Link {
    sock: TcpStream,
    out: ChaCha20Poly1305,
    inn: ChaCha20Poly1305,
    sent: u64,
    got: u64,
}

impl Link {
    pub fn send(&mut self, msg: &J) -> Result<(), Error> {
        let data = self.out.encrypt(&nonce(self.sent).into(), msg.dump().as_bytes()).unwrap();
        self.sent += 1;
        write(&self.sock, &frame(&data)?, Instant::now() + ROUND_TIMEOUT)
    }

    pub fn recv(&mut self) -> Result<J, Error> {
        let data = read_frame(&self.sock, Instant::now() + ROUND_TIMEOUT)?;
        let plain = self.inn.decrypt(&nonce(self.got).into(), &data[..]);
        self.got += 1;
        message(&plain.map_err(|_| Error::Failed)?)
    }
}

/// Powitanie. `guard_id` równe None to początek linii, a sekretem jest wtedy klucz instancji.
pub fn connect(cfg: &Config, guard_id: Option<&str>, secret: &[u8], me: J) -> Result<Link, Error> {
    let deadline = Instant::now() + HELLO_TIMEOUT;
    // Nazwa może mieć kilka adresów: bierzemy pierwszy, który odpowiada.
    let mut addrs = (cfg.host.as_str(), cfg.port).to_socket_addrs()?;
    let sock = addrs
        .find_map(|a| TcpStream::connect_timeout(&a, HELLO_TIMEOUT).ok())
        .ok_or(Error::Failed)?;
    sock.set_nonblocking(true)?;
    let on: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            (&on as *const libc::c_int).cast(),
            4,
        )
    };

    let mut private = random();
    let public = x25519_dalek::x25519(private, x25519_dalek::X25519_BASEPOINT_BYTES);
    let line = hex(&derive(&cfg.instance_key, b"line"));
    let hello = obj![("t", "hello"), ("line", line), ("guard", guard_id), ("e", hex(&public))];
    write(&sock, &frame(hello.dump().as_bytes())?, deadline)?;
    let reply = message(&read_frame(&sock, deadline)?)?;
    if reply.get("t").str() == Some("unknown") {
        return Err(Error::Unknown);
    }
    let e = reply.get("e").bytes().and_then(key_from_hex).ok_or(Error::Failed)?;
    let mut dh = [shared(&private, &e)?, shared(&private, &cfg.supervisor)?].concat();
    private.zeroize();
    let mut session = hmac(secret, &[b"session", &public, &e, &dh]);
    dh.zeroize();
    let cipher = |label: &[u8]| ChaCha20Poly1305::new(&derive(&session, label).into());
    let mut link = Link {
        sock,
        out: cipher(b"guard"),
        inn: cipher(b"supervisor"),
        sent: 0,
        got: 0,
    };
    session.zeroize();
    link.send(&me)?;
    Ok(link)
}
