#!/usr/bin/env python3
"""Agent: trzyma połączenie sterujące z nadzorcą i na jego zlecenie zaczyna linię strażników.

Uruchamia tylko pierwszego strażnika linii, z plików na dysku. Następni rodzą się już ze
strażników, bez udziału agenta. Agent nie zna kluczy strażników ani ich zadań: dostaje
jednorazowy żeton, który przekazuje nowemu procesowi, a ten sam ustala resztę z nadzorcą.
"""

import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # -I nie dodaje katalogu skryptu

import common  # noqa: E402

MAX_GUARDS = 32
TOKEN = re.compile(r"[0-9a-f]{32}")
GUARD = os.path.join(os.path.dirname(os.path.abspath(__file__)), "guard.py")


def spawn(token):
    # -I: strażnik nie bierze modułów ani ustawień ze zmiennych środowiska
    proc = subprocess.Popen([sys.executable, "-I", "-B", GUARD], stdin=subprocess.PIPE, close_fds=True)
    proc.stdin.write((token + "\n").encode())
    proc.stdin.close()
    return proc


def identity():
    """Po czym nadzorca pozna, że to wciąż ten sam proces agenta. Sam pid nie wystarcza:
    po restarcie instancji agent często dostaje ten sam."""
    with open("/proc/self/stat") as f:
        data = f.read()
    with open("/proc/sys/kernel/random/boot_id") as f:
        boot = f.read().strip()
    return {"pid": os.getpid(), "start": int(data[data.rindex(")") + 2 :].split()[19]), "boot": boot}


def session(cfg, children):
    sock = common.connect(cfg, timeout=90)
    try:
        common.send(sock, {"t": "hello", "role": "spawner", **identity()})
        while True:
            msg = common.recv(sock)
            if msg["t"] == "spawn":
                token = msg.get("token")
                if isinstance(token, str) and TOKEN.fullmatch(token) and len(children) < MAX_GUARDS:
                    proc = spawn(token)
                    children[proc.pid] = proc
                    common.send(sock, {"t": "spawned", "pid": proc.pid})
            elif msg["t"] == "ping":
                common.send(sock, {"t": "pong", "guards": sorted(children)})
            for pid, proc in list(children.items()):
                code = proc.poll()
                if code is not None:
                    del children[pid]
                    common.send(sock, {"t": "exit", "pid": pid, "code": code})
    finally:
        sock.close()


def main():
    cfg = common.load_config()
    children, delay = {}, 1
    while True:
        started = time.monotonic()
        try:
            session(cfg, children)
        except (OSError, common.ProtocolError):
            pass
        if time.monotonic() - started > 60:
            delay = 1
        time.sleep(delay)
        delay = min(delay * 2, 30)


if __name__ == "__main__":
    main()
