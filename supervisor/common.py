"""Protokół po stronie nadzorcy: ramki, szyfrowane połączenie, zapadka kluczy.
Stronę strażnika ma `agent/src/wire.rs`.

Protokół nie używa TLS ani certyfikatów. Połączenie zaczyna się od jawnego powitania
z jednorazowymi kluczami X25519, a każda następna ramka jest zaszyfrowana kluczem, który
wynika z tej wymiany i z sekretu znanego obu stronom.
"""

import hashlib
import hmac
import json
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


def line_id(instance_key):
    """Jawna nazwa, po której nadzorca poznaje, o którą instancję chodzi."""
    return derive(instance_key, b"line").hex()


def answer(hello, secret, key):
    """Połowa powitania po stronie nadzorcy: jawna odpowiedź i kanał. `key` to jego stały klucz."""
    priv, pub = keypair()
    e = hello.get("e")
    dh = shared(priv, e) + shared(key, e)
    return {"t": "hello", "e": pub}, Channel(session(secret, e, pub, dh), guard_side=False)
