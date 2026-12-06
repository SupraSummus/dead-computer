#!/usr/bin/env python3
"""Strażnik: jeden proces, jedno połączenie do nadzorcy, jedna zapadka.

Klucz zapadki istnieje tylko w pamięci tego procesu. Restart, podmiana albo cofnięcie
systemu gubią klucz, a nadzorca widzi to jako pękniętą zapadkę.

Strażnik rodzi się ze strażnika. Tylko pierwszy w linii powstaje z plików na dysku,
uruchomiony przez agenta. Każdy następny jest kopią żywego (fork, bez exec): dziedziczy
wczytany kod, uchwyty do systemów plików i ustawienia TLS, a klucz dostaje wyliczony
z klucza rodzica. Niczego nie czyta przy tym z dysku, więc podmiana plików strażnika
albo interpretera nie daje wpływu na nowe pokolenie.
"""

import ctypes
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # -I nie dodaje katalogu skryptu

import encodings.idna  # noqa: E402,F401  potrzebne przy nazwie hosta, a wczytywane dopiero przy użyciu

import common  # noqa: E402
import observe  # noqa: E402

RECONNECT_LIMIT = 600
CHILD_ID = re.compile(r"g[0-9]{1,9}")
SALT = re.compile(r"[0-9a-f]{32}")


class Sealed:
    """Po starcie linii żaden moduł nie jest już wczytywany z dysku. Próba importu jest
    błędem zadania, który nadzorca zobaczy, a nie cichym odczytem pliku."""

    @staticmethod
    def find_spec(name, path=None, target=None):
        raise ImportError("import po starcie linii: " + name)


class Rejected(Exception):
    """Nadzorca nie zna tego strażnika."""


def prove(cfg, ctx, kind, guard_id, auth, extra):
    """Nowe połączenie: nadzorca przysyła liczbę, strażnik odpowiada dowodem znajomości klucza."""
    sock = common.connect(cfg, ctx=ctx)
    try:
        common.send(sock, {"t": kind, "guard_id": guard_id})
        msg = common.recv(sock)
        if msg["t"] != "challenge" or not isinstance(msg.get("nonce"), str):
            raise Rejected()
        common.send(sock, {"t": "proof", "mac": common.proof(auth, kind, msg["nonce"], extra), **extra})
    except BaseException:
        sock.close()
        raise
    return sock


def reconnect(cfg, ctx, guard_id, auth):
    start, delay = time.monotonic(), 1
    while time.monotonic() - start < RECONNECT_LIMIT:
        try:
            return prove(cfg, ctx, "resume", guard_id, auth, {})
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
    return None, (cid, child_key)


def reap(children):
    for pid in list(children):
        try:
            if os.waitpid(pid, os.WNOHANG)[0]:
                children.discard(pid)
        except OSError:
            children.discard(pid)


def main():
    token = sys.stdin.readline().strip()
    try:
        ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)  # PR_SET_DUMPABLE=0: bez zrzutów pamięci
    except Exception:
        pass
    cfg = common.load_config()
    ctx = common.context(cfg)
    me = observe.self_info()
    try:
        sock = common.connect(cfg, ctx=ctx)
        common.send(sock, {"t": "hello", "role": "guard", "token": token, "pid": me["pid"], "start": me["start"]})
        init = common.recv(sock)
        if init["t"] != "init":
            sys.exit(2)
        guard_id = init["guard_id"]
        key = bytearray(bytes.fromhex(init["k0"]))
    except (OSError, common.ProtocolError, KeyError, ValueError):
        sys.exit(2)
    del init, token
    sys.meta_path.insert(0, Sealed)

    auth = common.derive(bytes(key), b"auth")
    seq, last, children = 0, None, set()
    while True:
        try:
            msg = common.recv(sock)
            kind = msg["t"]
            if kind == "retire":
                sys.exit(0)
            if kind == "unknown":
                sys.exit(5)
            if kind != "round":
                continue
            n = msg.get("seq")
            if n == seq and last is not None:
                common.send(sock, last)  # nadzorca nie dostał poprzedniego raportu
                continue
            tasks = msg.get("tasks")
            if n != seq + 1 or not isinstance(tasks, list):
                sys.exit(4)
            reap(children)
            results, born = [], None
            for task in tasks:
                if isinstance(task, dict) and task.get("op") == "fork":
                    res, born = fork(task, key)
                    if born:
                        break
                    if "pid" in res:
                        children.add(res["pid"])
                    results.append(res)
                else:
                    results.append(observe.run(task))
            if born:
                # Potomek: połączenie rodzica zostaje rodzicowi, a z jego stanu bierzemy tylko
                # to, co wspólne dla linii. Własną zapadkę zaczynamy od klucza pochodnego.
                sock.close()
                key[:] = bytes(len(key))
                guard_id, key = born
                auth = common.derive(bytes(key), b"auth")
                seq, last, children = 0, None, set()
                observe.refresh()
                me = observe.self_info()
                try:
                    sock = prove(cfg, ctx, "born", guard_id, auth, {"pid": me["pid"], "start": me["start"]})
                except (Rejected, OSError, common.ProtocolError):
                    os._exit(6)
                continue
            body = common.canonical({"seq": n, "nonce": msg.get("nonce"), "results": results})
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
            sock = reconnect(cfg, ctx, guard_id, auth)


if __name__ == "__main__":
    main()
