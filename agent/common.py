"""Części wspólne nadzorcy i strażnika: ramki, zapadka kluczy, połączenie TLS strażnika."""

import hashlib
import hmac
import json
import os
import socket
import ssl
import struct

MAX_FRAME = 4 * 1024 * 1024
# Katalog ustawień strażnika. Zmienna jest dla testów: na instancji zostaje domyślny.
ETC = os.environ.get("GUARDIAN_ETC", "/etc/guardian")


class ProtocolError(Exception):
    pass


# --- ramki: 4 bajty długości + JSON -------------------------------------------------


def pack(msg):
    data = json.dumps(msg, separators=(",", ":")).encode()
    if len(data) > MAX_FRAME:
        raise ProtocolError("ramka za duża")
    return struct.pack(">I", len(data)) + data


def frame_len(header):
    (n,) = struct.unpack(">I", header)
    if n > MAX_FRAME:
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
    """Klucz pochodny: do dowodu tożsamości strażnika i dla jego potomka."""
    return hmac.new(key, b"derive:" + label, hashlib.sha256).digest()


def proof(auth, nonce, pid, start):
    """Dowód, że po drugiej stronie jest strażnik znający klucz, a nie ktoś z samym certyfikatem."""
    return mac(auth, canonical({"nonce": nonce, "pid": pid, "start": start}).encode())


# --- strona strażnika ------------------------------------------------------------------


def load_config():
    with open(ETC + "/agent.json") as f:
        cfg = json.load(f)
    cfg.setdefault("ca", ETC + "/supervisor.crt")
    cfg.setdefault("cert", ETC + "/agent.crt")
    cfg.setdefault("key", ETC + "/agent.key")
    return cfg


def context(cfg):
    """Ustawienia TLS. Ufamy wyłącznie przypiętemu certyfikatowi nadzorcy.

    Strażnik buduje je raz, przy narodzinach linii, i potem dziedziczy: pliki certyfikatów
    nie są czytane ponownie, więc ich podmiana na dysku niczego nie zmienia.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = False
    ctx.load_verify_locations(cfg["ca"])
    ctx.load_cert_chain(cfg["cert"], cfg["key"])
    return ctx


def connect(cfg, timeout=120, ctx=None):
    ctx = ctx or context(cfg)
    raw = socket.create_connection((cfg["host"], cfg["port"]), timeout=15)
    raw.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    sock = ctx.wrap_socket(raw)
    sock.settimeout(timeout)
    return sock
