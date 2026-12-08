#!/usr/bin/env python3
"""Strażnik: jeden proces, jedno połączenie do nadzorcy, jedna zapadka.

Klucz zapadki istnieje tylko w pamięci tego procesu. Restart, podmiana albo cofnięcie
systemu gubią klucz, a nadzorca widzi to jako pękniętą zapadkę.

Strażnik rodzi się ze strażnika. Tylko pierwszy w linii powstaje z plików na dysku
i dostaje klucz od nadzorcy na słowo certyfikatu. Każdy następny jest kopią żywego
(fork, bez exec): dziedziczy wczytany kod, uchwyty do systemów plików i ustawienia TLS,
a klucz ma wyliczony z klucza rodzica. Niczego nie czyta przy tym z dysku, więc podmiana
plików strażnika albo interpretera nie daje wpływu na nowe pokolenie.

Proces uruchomiony przez system sam nie jest strażnikiem. Rodzi pierwszego i czeka, aż
linia wygaśnie: wtedy kończy pracę, system uruchamia go ponownie i zaczyna się nowa linia.

    guard.py KATALOG

KATALOG to ustawienia linii: adres jej nadzorcy i certyfikaty. Instancja może mieć kilka
linii, po jednej na nadzorcę. Każda jest osobnym zestawem procesów z własnym kluczem.
"""

import ctypes
import os
import re
import signal
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # -I nie dodaje katalogu skryptu

import encodings.idna  # noqa: E402,F401  potrzebne przy nazwie hosta, a wczytywane dopiero przy użyciu

import common  # noqa: E402
import observe  # noqa: E402

RECONNECT_LIMIT = 600
CHILD_ID = re.compile(r"g[0-9]{1,9}")
SALT = re.compile(r"[0-9a-f]{32}")
PR_SET_DUMPABLE, PR_SET_CHILD_SUBREAPER = 4, 36
TICK = 0.25


class Clock:
    """Własny zegar strażnika: czy między dwoma tyknięciami nikt go nie wstrzymał.

    Budzik jądra tyka co ćwierć sekundy także wtedy, gdy strażnik czeka na rundę. Zamrożony
    proces tyknięć nie obsługuje, a zegar monotoniczny idzie dalej: po odmrożeniu widać
    przerwę. Najdłuższa trafia do raportu, pod podpisem zapadki. Potomek budzika nie
    dziedziczy, więc każdy strażnik nastawia własny.
    """

    def __init__(self):
        self.last, self.gap = time.monotonic(), 0.0
        signal.signal(signal.SIGALRM, self.tick)
        signal.setitimer(signal.ITIMER_REAL, TICK, TICK)

    def tick(self, *_):
        now = time.monotonic()
        self.gap, self.last = max(self.gap, now - self.last), now

    def take(self):
        """Najdłuższa przerwa od poprzedniego raportu, w milisekundach."""
        self.tick()
        gap, self.gap = self.gap, 0.0
        return int(gap * 1000)


class Sealed:
    """Po starcie linii żaden moduł nie jest już wczytywany z dysku. Próba importu jest
    błędem zadania, który nadzorca zobaczy, a nie cichym odczytem pliku."""

    @staticmethod
    def find_spec(name, path=None, target=None):
        raise ImportError("import po starcie linii: " + name)


class Rejected(Exception):
    """Nadzorca nie zna tego strażnika."""


def prove(cfg, ctx, guard_id, auth):
    """Nowe połączenie: nadzorca przysyła liczbę, strażnik odpowiada dowodem znajomości klucza.
    Tak samo zgłasza się nowo narodzony i ten, który wraca po zerwanym połączeniu."""
    me = observe.identity()
    sock = common.connect(cfg, ctx=ctx)
    try:
        common.send(sock, {"t": "guard", "guard_id": guard_id})
        msg = common.recv(sock)
        if msg["t"] != "challenge" or not isinstance(msg.get("nonce"), str):
            raise Rejected()
        common.send(sock, {"t": "proof", "mac": common.proof(auth, msg["nonce"], me["pid"], me["start"]), **me})
    except BaseException:
        sock.close()
        raise
    return sock


def connect(cfg, ctx, guard_id, auth):
    start, delay = time.monotonic(), 1
    while time.monotonic() - start < RECONNECT_LIMIT:
        try:
            return prove(cfg, ctx, guard_id, auth)
        except Rejected:
            sys.exit(5)
        except (OSError, common.ProtocolError):
            time.sleep(delay)
            delay = min(delay * 2, 15)
    sys.exit(3)


def fork(task, key):
    """Rodzi potomka. Rodzicowi zwraca wynik zadania, potomkowi jego tożsamość i klucz."""
    cid, salt = task.get("id"), task.get("salt")
    if not isinstance(cid, str) or not CHILD_ID.fullmatch(cid) or not isinstance(salt, str) or not SALT.fullmatch(salt):
        return {"err": "arg"}, None
    child_key = bytearray(common.derive(bytes(key), b"child" + bytes.fromhex(salt)))
    try:
        pid = os.fork()
    except OSError as e:
        return {"err": "fork", "what": e.errno}, None
    if pid:
        child_key[:] = bytes(len(child_key))
        return {"pid": pid}, None
    observe.lock_memory()
    return None, (cid, child_key)


def reap(children):
    for pid in list(children):
        try:
            if os.waitpid(pid, os.WNOHANG)[0]:
                children.discard(pid)
        except OSError:
            children.discard(pid)


def serve(cfg, ctx, guard_id, key, sock):
    """Życie jednego strażnika: rundy aż do śmierci. Wraca tylko w nowo narodzonym potomku,
    z jego tożsamością i kluczem."""
    clock = Clock()
    auth = common.derive(bytes(key), b"auth")
    seq, last, children = 0, None, set()
    while True:
        try:
            msg = common.recv(sock)
            if msg["t"] == "unknown":
                sys.exit(5)
            if msg["t"] != "round":
                continue
            n = msg.get("seq")
            if n == seq and last is not None:
                common.send(sock, last)  # nadzorca nie dostał poprzedniego raportu
                continue
            tasks = msg.get("tasks")
            if n != seq + 1 or not isinstance(tasks, list):
                sys.exit(4)
            reap(children)
            began = time.monotonic()
            results = []
            for task in tasks:
                if isinstance(task, dict) and task.get("op") == "fork":
                    res, born = fork(task, key)
                    if born:
                        sock.close()  # połączenie i klucz rodzica zostają rodzicowi
                        key[:] = bytes(len(key))
                        return born
                    if "pid" in res:
                        children.add(res["pid"])
                    results.append(res)
                else:
                    results.append(observe.run(task))
            # `took` to czas samej pracy: reszta czasu rundy u nadzorcy to droga przez sieć.
            took = int((time.monotonic() - began) * 1000)
            body = common.canonical({"seq": n, "nonce": msg.get("nonce"), "results": results,
                                     "gap": clock.take(), "took": took})
            raw = body.encode()
            last = {"t": "report", "body": body, "mac": common.mac(key, raw)}
            # Nadpisanie w miejscu to tylko staranność: Python nie gwarantuje, że po
            # starym kluczu nie zostanie kopia w pamięci.
            key[:] = common.advance(key, raw)
            seq = n
            common.send(sock, last)
        except (OSError, common.ProtocolError):
            try:
                sock.close()
            except OSError:
                pass
            sock = connect(cfg, ctx, guard_id, auth)


def genesis(cfg, ctx, root):
    """Początek linii: jedyny raz, gdy klucz przychodzi od nadzorcy, a nie od rodzica."""
    try:
        sock = common.connect(cfg, ctx=ctx)
        common.send(sock, {"t": "genesis", "root": root, **observe.identity()})
        init = common.recv(sock)
        if init["t"] != "init":
            sys.exit(2)
        guard_id, key = init["guard_id"], bytearray(bytes.fromhex(init["k0"]))
    except (OSError, common.ProtocolError, KeyError, ValueError):
        sys.exit(2)
    if init.get("audit"):
        observe.audit_on(init["audit"])  # bez zapisów jądra linia, która ma ich pilnować, nie powstaje
    return guard_id, key, sock


def main():
    libc = ctypes.CDLL(None)
    libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)  # osieroceni strażnicy zostają pod tym procesem
    root = os.getpid()
    if os.fork():
        try:
            while True:
                os.wait()
        except ChildProcessError:
            sys.exit(1)  # linia wygasła
    libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)  # bez zrzutów pamięci; potomkowie to dziedziczą
    observe.lock_memory()  # zanim przyjdzie klucz
    etc = sys.argv[1]
    observe.load_policy(etc)
    cfg = common.load_config(etc)
    ctx = common.context(cfg)
    guard_id, key, sock = genesis(cfg, ctx, root)
    sys.meta_path.insert(0, Sealed)
    while True:
        guard_id, key = serve(cfg, ctx, guard_id, key, sock)
        sock = connect(cfg, ctx, guard_id, common.derive(bytes(key), b"auth"))


if __name__ == "__main__":
    main()
