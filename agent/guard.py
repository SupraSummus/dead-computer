#!/usr/bin/env python3
"""Strażnik: jeden proces, jedno połączenie do nadzorcy, jedna zapadka.

Klucz zapadki istnieje tylko w pamięci tego procesu. Restart, podmiana albo cofnięcie
systemu gubią klucz, a nadzorca widzi to jako pękniętą zapadkę.
"""

import ctypes
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # -I nie dodaje katalogu skryptu

import common  # noqa: E402
import observe  # noqa: E402

RECONNECT_LIMIT = 600


def reconnect(cfg, guard_id):
    start, delay = time.monotonic(), 1
    while time.monotonic() - start < RECONNECT_LIMIT:
        try:
            sock = common.connect(cfg)
            common.send(sock, {"t": "resume", "guard_id": guard_id})
            return sock
        except OSError:
            time.sleep(delay)
            delay = min(delay * 2, 15)
    sys.exit(3)


def main():
    token = sys.stdin.readline().strip()
    try:
        ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)  # PR_SET_DUMPABLE=0: bez zrzutów pamięci
    except Exception:
        pass
    cfg = common.load_config()
    me = observe.self_info()
    try:
        sock = common.connect(cfg)
        common.send(sock, {"t": "hello", "role": "guard", "token": token, "pid": me["pid"], "start": me["start"]})
        init = common.recv(sock)
        if init["t"] != "init":
            sys.exit(2)
        guard_id = init["guard_id"]
        key = bytearray(bytes.fromhex(init["k0"]))
    except (OSError, common.ProtocolError, KeyError, ValueError):
        sys.exit(2)
    del init, token

    seq, last = 0, None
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
            results = [observe.run(task) for task in tasks]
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
            sock = reconnect(cfg, guard_id)


if __name__ == "__main__":
    main()
