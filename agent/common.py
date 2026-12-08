"""Części wspólne nadzorcy i strażnika: ramki, szyfrowane połączenie, zapadka kluczy.

Protokół nie używa TLS ani certyfikatów. Połączenie zaczyna się od jawnego powitania
z jednorazowymi kluczami X25519, a każda następna ramka jest zaszyfrowana kluczem, który
wynika z tej wymiany i z sekretu znanego obu stronom.
"""

import hashlib
import hmac
import json
import socket
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

MAX_FRAME = 4 * 1024 * 1024


class ProtocolError(Exception):
    pass


# --- ramki: 4 bajty długości + JSON -------------------------------------------------


def dump(msg):
    data = json.dumps(msg, separators=(",", ":")).encode()
    if len(data) > MAX_FRAME:
        raise ProtocolError("ramka za duża")
    return data


def pack(msg):
    data = dump(msg)
    return struct.pack(">I", len(data)) + data


def frame_len(header):
    (n,) = struct.unpack(">I", header)
    if n > MAX_FRAME + 16:  # szyfrogram jest o 16 bajtów dłuższy od treści
        raise ProtocolError("ramka za duża")
    return n


def parse(data):
    try:
        msg = json.loads(data)
    except (ValueError, RecursionError):
        raise ProtocolError("ramka nie jest poprawnym JSON-em")
    if not isinstance(msg, dict) or not isinstance(msg.get("t"), str):
        raise ProtocolError("ramka bez typu")
    return msg


def send(sock, msg):
    sock.sendall(pack(msg))


def _read(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("połączenie zamknięte")
        buf += chunk
    return bytes(buf)


def recv(sock):
    return parse(_read(sock, frame_len(_read(sock, 4))))


# --- zapadka ------------------------------------------------------------------------
# Raport rundy jest podpisany bieżącym kluczem, a następny klucz powstaje z bieżącego
# i z treści raportu. Starego klucza nie da się odtworzyć z nowego.


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def mac(key, body):
    return hmac.new(key, body, hashlib.sha256).hexdigest()


def advance(key, body):
    return hmac.new(key, b"ratchet" + hashlib.sha256(body).digest(), hashlib.sha256).digest()


def derive(key, label):
    """Klucz pochodny: sekret połączeń strażnika, klucz jego potomka, klucze kierunków."""
    return hmac.new(key, b"derive:" + label, hashlib.sha256).digest()


# --- szyfrowane połączenie ------------------------------------------------------------
# Strażnik: {"t": "hello", "line": ..., "guard": ..., "e": ...}, jawnie.
# Nadzorca: {"t": "hello", "e": ...} albo {"t": "unknown"}, jawnie.
# Dalej tylko ramki zaszyfrowane. Pierwszą wysyła strażnik: kto umie ją złożyć, ten zna sekret.
#
# Każde połączenie powstaje tak samo. Różni się tylko sekret: przy początku linii jest nim
# klucz instancji z dysku, a potem klucz, który istnieje tylko w pamięci strażnika.


def keypair():
    """Klucz X25519: prywatny jako obiekt, publiczny jako tekst szesnastkowy."""
    priv = X25519PrivateKey.generate()
    return priv, priv.public_key().public_bytes_raw().hex()


def private(text):
    return X25519PrivateKey.from_private_bytes(bytes.fromhex(text))


def shared(priv, peer):
    try:
        return priv.exchange(X25519PublicKey.from_public_bytes(bytes.fromhex(peer)))
    except (ValueError, TypeError):
        raise ProtocolError("zły klucz w powitaniu")


def session(secret, guard_e, supervisor_e, dh):
    """Klucz połączenia: z sekretu obu stron, obu jednorazowych kluczy i wyników wymiany.

    Wymiany są dwie. Jednorazowa z jednorazową: sekret odczytany z dysku nie wystarcza do
    odczytania podsłuchanego połączenia. Jednorazowa ze stałym kluczem nadzorcy: kto zna
    sekret, nadal nie podszyje się pod nadzorcę.
    """
    return hmac.new(secret, b"session" + bytes.fromhex(guard_e) + bytes.fromhex(supervisor_e) + dh, hashlib.sha256).digest()


class Channel:
    """Jedna strona zaszyfrowanego połączenia. Każdy kierunek ma własny klucz i licznik ramek."""

    def __init__(self, secret, guard_side):
        keys = [ChaCha20Poly1305(derive(secret, label)) for label in (b"guard", b"supervisor")]
        self.out, self.inn = keys if guard_side else reversed(keys)
        self.sent = self.got = 0

    def seal(self, msg):
        """Gotowa ramka: 4 bajty długości i szyfrogram."""
        data = self.out.encrypt(self.sent.to_bytes(12, "big"), dump(msg), None)
        self.sent += 1
        return struct.pack(">I", len(data)) + data

    def open(self, data):
        try:
            data = self.inn.decrypt(self.got.to_bytes(12, "big"), data, None)
        except InvalidTag:
            raise ProtocolError("ramka zaszyfrowana innym kluczem")
        self.got += 1
        return parse(data)


class Link:
    """Zaszyfrowane połączenie po stronie strażnika."""

    def __init__(self, sock, channel):
        self.sock, self.channel = sock, channel

    def send(self, msg):
        self.sock.sendall(self.channel.seal(msg))

    def recv(self):
        return self.channel.open(_read(self.sock, frame_len(_read(self.sock, 4))))

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


class Unknown(Exception):
    """Nadzorca nie zna tego strażnika."""


def load_config(etc):
    """Ustawienia linii z jej katalogu i osobno klucz instancji, potrzebny tylko pierwszemu strażnikowi."""
    with open(etc + "/agent.json") as f:
        cfg = json.load(f)
    with open(etc + "/supervisor.pub") as f:
        cfg["supervisor"] = f.read().strip()
    with open(etc + "/instance.key") as f:
        key = bytes.fromhex(f.read().strip())
    cfg["line"] = line_id(key)
    return cfg, key


def line_id(instance_key):
    """Jawna nazwa, po której nadzorca poznaje, o którą instancję chodzi."""
    return derive(instance_key, b"line").hex()


def connect(cfg, guard_id, secret, me, timeout=120):
    """Połowa powitania po stronie strażnika. `guard_id` równe None to początek linii."""
    sock = socket.create_connection((cfg["host"], cfg["port"]), timeout=15)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        priv, pub = keypair()
        send(sock, {"t": "hello", "line": cfg["line"], "guard": guard_id, "e": pub})
        msg = recv(sock)
        if msg["t"] == "unknown":
            raise Unknown()
        e = msg.get("e")
        dh = shared(priv, e) + shared(priv, cfg["supervisor"])
        sock.settimeout(timeout)
        link = Link(sock, Channel(session(secret, pub, e, dh), guard_side=True))
        link.send({"t": "me", **me})
        return link
    except BaseException:
        sock.close()
        raise


def answer(hello, secret, key):
    """Połowa powitania po stronie nadzorcy: jawna odpowiedź i kanał. `key` to jego stały klucz."""
    priv, pub = keypair()
    e = hello.get("e")
    dh = shared(priv, e) + shared(key, e)
    return {"t": "hello", "e": pub}, Channel(session(secret, e, pub, dh), guard_side=False)
