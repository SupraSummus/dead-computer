#!/usr/bin/env python3
"""Agent: trzyma połączenie sterujące z nadzorcą i na jego zlecenie uruchamia strażników.

Nie zna kluczy strażników ani ich zadań. Dostaje tylko jednorazowy żeton, który
przekazuje nowemu procesowi, a ten sam ustala resztę z nadzorcą.
"""

import os
import re
import subprocess
import sys
import time

import common

MAX_GUARDS = 32
TOKEN = re.compile(r"[0-9a-f]{32}")
GUARD = os.path.join(os.path.dirname(os.path.abspath(__file__)), "guard.py")


def spawn(token):
    proc = subprocess.Popen([sys.executable, "-B", GUARD], stdin=subprocess.PIPE, close_fds=True)
    proc.stdin.write((token + "\n").encode())
    proc.stdin.close()
    return proc


def session(cfg, children):
    sock = common.connect(cfg, timeout=90)
    try:
        common.send(sock, {"t": "hello", "role": "spawner", "pid": os.getpid()})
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
