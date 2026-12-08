"""Fabryka rund: z kilku klocków i losowości składa to, co strażnik sprawdza w danej rundzie.

Strażnicy są jednakowi: kod dziedziczą w linii, a różni ich tylko to, co wylosują.
Losowanie odbywa się u nadzorcy, runda po rundzie, więc instancja nie zna
z góry ani kolejności plików, ani drogi odczytu, ani chwili sprawdzenia.
"""

import time

from baseline import globs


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
        hot = globs(cfg["hot"])
        files, dirs = baseline.regular_files(), baseline.dirs()
        self.files = Deck(files, rng)
        self.dirs = Deck(dirs, rng)
        # gorące pliki i katalogi wychodzą częściej, niż wynika to z talii
        self.hot_files = [p for p in files if hot.fullmatch(p)]
        self.hot_dirs = [d for d in dirs if hot.fullmatch(d)]

    def some(self, items, n=3):
        return self.rng.sample(items, min(n, len(items)))

    def tasks(self, ima_seen):
        """Zadania jednej rundy. `ima_seen` to miejsce, do którego lista pomiarów jest już oceniona."""
        rng, cfg = self.rng, self.cfg
        paths = self.files.draw(cfg["hash_batch"])
        if rng.random() < 0.5:
            paths += self.some(self.hot_files)
        tasks = [{"op": "hash", "paths": paths, "via": rng.choice(cfg["views"])}]
        if rng.random() < 0.6:
            dirs = self.dirs.draw(cfg["ls_batch"])
            tasks.append({"op": "ls", "dirs": dirs + [d for d in self.some(self.hot_dirs) if d not in dirs]})
        if rng.random() < 0.4:
            tasks.append({"op": "procs"})
        if rng.random() < 0.25:
            tasks.append({"op": "conns"})
        if rng.random() < 0.25:
            tasks.append({"op": "state"})
        if cfg["ima"] and rng.random() < 0.5:
            tasks.append({"op": "ima", "skip": ima_seen, "max": 2000})
        if cfg["births"] and rng.random() < 0.7:
            tasks.append({"op": "births", "max": 3000})
        rng.shuffle(tasks)
        return tasks
