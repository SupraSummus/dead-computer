"""Fabryka strażników: z kilku klocków i losowości składa strażników i ich rundy.

Strażnik różni się drogą obserwacji (view), długością życia i tym, co dostaje do
sprawdzenia. Kod strażnika jest dziedziczony w linii, fabryka składa tylko parametry. Losowanie odbywa się u nadzorcy, runda po rundzie, więc instancja nie zna
z góry ani kolejności plików, ani chwili sprawdzenia.
"""

import re
import time

# pliki sprawdzane częściej niż wynika to z talii
HOT = re.compile(
    r"^/opt/guardian/|^/etc/guardian/|/authorized_keys$|^/etc/(passwd|shadow|group|sudoers|ld\.so\.preload)$"
    r"|^/etc/(sudoers\.d|ssh|pam\.d|cron[^/]*|systemd/system)/|^/usr/sbin/sshd$|^/usr/bin/(sudo|su|python3[^/]*)$"
    r"|^/usr/lib/systemd/systemd$|^/boot/[^/]+$|^/var/spool/cron/|^/(root|home/[^/]+)/\.[^/]+$"
)


# katalogi, w których nowy plik sam coś uruchamia: oglądane częściej niż wynika to z talii
HOT_DIRS = re.compile(
    r"^/etc$|^/etc/(cron[^/]*|systemd/system|sudoers\.d|ssh|pam\.d|profile\.d|udev/rules\.d|guardian)$"
    r"|^/(root|home/[^/]+)$|^/var/spool/cron(/.*)?$|^/run/|^/opt/guardian$"
)


class Deck:
    """Talia: każdy element wychodzi raz na przejście, w kolejności losowanej od nowa."""

    def __init__(self, items, rng):
        self.items = list(items)
        self.rng = rng
        self.pos = len(self.items)
        self.passes = -1
        self.pass_started = time.monotonic()
        self.last_pass_secs = None

    def draw(self, n):
        out = []
        while len(out) < n and self.items:
            if self.pos >= len(self.items):
                self.rng.shuffle(self.items)
                self.pos = 0
                self.passes += 1
                now = time.monotonic()
                if self.passes:
                    self.last_pass_secs = now - self.pass_started
                self.pass_started = now
            out.append(self.items[self.pos])
            self.pos += 1
        return out

    def progress(self):
        return self.pos / len(self.items) if self.items else 1.0


class Factory:
    def __init__(self, cfg, baseline, rng):
        self.cfg = cfg
        self.rng = rng
        files = baseline.regular_files()
        self.files = Deck(files, rng)
        self.dirs = Deck(baseline.dirs(), rng)
        self.hot = [p for p in files if HOT.search(p)]
        self.hot_dirs = [d for d in baseline.dirs() if HOT_DIRS.search(d)]
        self.ima_seen = 0  # ile wpisów listy pomiarów jądra nadzorca już ocenił

    def view(self):
        return self.rng.choice(self.cfg["views"])

    def lifetime(self):
        return self.rng.uniform(*self.cfg["guard_lifetime"])

    def tasks(self, guard, peers):
        rng, cfg = self.rng, self.cfg
        paths = self.files.draw(cfg["hash_batch"])
        if self.hot and rng.random() < 0.5:
            paths += rng.sample(self.hot, min(3, len(self.hot)))
        tasks = [{"op": "self"}, {"op": "hash", "paths": paths, "via": guard.view}]
        if rng.random() < 0.6:
            dirs = self.dirs.draw(cfg["ls_batch"])
            dirs += [d for d in rng.sample(self.hot_dirs, min(3, len(self.hot_dirs))) if d not in dirs]
            tasks.append({"op": "ls", "dirs": dirs})
        if rng.random() < 0.25:
            tasks.append({"op": "procs"})
        if rng.random() < 0.25:
            tasks.append({"op": "socks"})
        if rng.random() < 0.25:
            tasks.append({"op": "conns"})
        if rng.random() < 0.1:
            tasks.append({"op": "mods"})
        if rng.random() < 0.1:
            tasks.append({"op": "kern"})
        if cfg["ima"] and rng.random() < 0.5:
            tasks.append({"op": "ima", "skip": self.ima_seen, "max": 2000})
        if peers and rng.random() < 0.6:
            chosen = rng.sample(peers, min(2, len(peers)))
            tasks.append({"op": "peer", "targets": [{"pid": p.pid} for p in chosen], "ids": [p.id for p in chosen]})
        rng.shuffle(tasks)
        return tasks
