"""Wzorzec: co nadzorca uznaje za znany stan instancji, i porównanie obserwacji z nim."""

import json
import os
import stat

DELETED = " (deleted)"


def dev(level, kind, **fields):
    return (level, kind, fields)


def _item(it):
    """Sprawdza wpis katalogu przysłany przez strażnika: [nazwa, tryb, uid, gid, rozmiar, cel?]."""
    if not isinstance(it, list) or len(it) < 5:
        raise ValueError("zły wpis katalogu")
    name, mode, uid, gid, size = it[:5]
    if not isinstance(name, str) or not name or "/" in name or name in (".", ".."):
        raise ValueError("zła nazwa")
    if not all(isinstance(v, int) and not isinstance(v, bool) for v in (mode, uid, gid, size)):
        raise ValueError("złe metadane")
    target = it[5] if len(it) > 5 else None
    if target is not None and not isinstance(target, str):
        raise ValueError("zły cel linku")
    return name, mode, uid, gid, size, target


class Baseline:
    def __init__(self):
        self.roots = []
        self.entries = {}  # ścieżka -> {"m": tryb, "u": uid, "g": gid, "s": rozmiar, "h": sha, "l": cel}
        self.socks = []
        self.mods = []
        self.children = {}

    # --- zapis i odczyt ---

    @classmethod
    def load(cls, path):
        if not os.path.exists(path):
            return None
        with open(path) as f:
            data = json.load(f)
        b = cls()
        b.roots, b.entries = data["roots"], data["entries"]
        b.socks, b.mods = data["socks"], data["mods"]
        b._index()
        return b

    def save(self, path):
        data = {"roots": self.roots, "entries": self.entries, "socks": self.socks, "mods": self.mods}
        tmp = path + ".tmp"
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(data, f, separators=(",", ":"))
        os.replace(tmp, path)

    def _index(self):
        self.children = {p: set() for p in self.dirs()}
        for p in self.entries:
            parent, _, name = p.rpartition("/")
            if parent in self.children:
                self.children[parent].add(name)

    # --- budowanie ---

    def add_dir(self, d, items):
        """Dopisuje zawartość katalogu, zwraca podkatalogi do dalszego przejścia."""
        self.entries.setdefault(d, {"m": None})
        subdirs = []
        for it in items:
            name, mode, uid, gid, size, target = _item(it)
            p = d + "/" + name
            e = {"m": mode, "u": uid, "g": gid, "s": size}
            if target is not None:
                e["l"] = target
            self.entries[p] = e
            if stat.S_ISDIR(mode):
                subdirs.append(p)
        return subdirs

    def set_hash(self, path, sha):
        self.entries[path]["h"] = sha

    def regular_files(self):
        return sorted(p for p, e in self.entries.items() if e["m"] is not None and stat.S_ISREG(e["m"]))

    def dirs(self):
        return sorted(p for p, e in self.entries.items() if e["m"] is None or stat.S_ISDIR(e["m"]))

    # --- porównania ---

    def check_hash(self, path, r, via):
        if "skip" in r:
            return []
        if "sha" not in r:
            return [dev("ALARM", "plik-nieczytelny", path=path, via=via, why=str(r.get("err")))]
        if r["sha"] != self.entries[path].get("h"):
            return [dev("ALARM", "zmieniona-tresc", path=path, via=via)]
        return []

    def check_ls(self, d, r):
        if "e" not in r:
            return [dev("ALARM", "katalog-nieczytelny", path=d, why=str(r.get("err")))]
        seen = {}
        for it in r["e"]:
            name, mode, uid, gid, size, target = _item(it)
            seen[name] = (mode, uid, gid, size, target)
        known = self.children.get(d, set())
        out = []
        for name in sorted(seen.keys() - known):
            mode, uid, gid, size, _ = seen[name]
            out.append(dev("ALARM", "nowy-plik", path=d + "/" + name, mode=oct(mode), owner="%d:%d" % (uid, gid), size=size))
        for name in sorted(known - seen.keys()):
            out.append(dev("ALARM", "usuniety-plik", path=d + "/" + name))
        for name in sorted(known & seen.keys()):
            p = d + "/" + name
            e = self.entries[p]
            mode, uid, gid, size, target = seen[name]
            if (mode, uid, gid) != (e["m"], e["u"], e["g"]):
                was = "%s %d:%d" % (oct(e["m"]), e["u"], e["g"])
                now = "%s %d:%d" % (oct(mode), uid, gid)
                out.append(dev("ALARM", "zmienione-uprawnienia", path=p, was=was, now=now))
            elif stat.S_ISREG(mode) and size != e["s"]:
                out.append(dev("ALARM", "zmieniony-rozmiar", path=p, was=e["s"], now=size))
            elif stat.S_ISLNK(mode) and target != e.get("l"):
                out.append(dev("ALARM", "zmieniony-link", path=p, was=e.get("l"), now=target))
        return out

    def check_procs(self, procs):
        out = []
        for p in procs:
            exe, sha, pid = p["exe"], p["sha"], p["pid"]
            if not isinstance(exe, str):
                raise ValueError("zła ścieżka procesu")
            if exe.endswith(DELETED):
                # zwykle skutek aktualizacji paczki, stary plik jeszcze działa
                out.append(dev("WARN", "proces-z-usunietego-pliku", path=exe[: -len(DELETED)], pid=pid))
                continue
            e = self.entries.get(exe)
            if e is None or "h" not in e:
                out.append(dev("ALARM", "proces-spoza-wzorca", path=exe, pid=pid, uid=p.get("uid")))
            elif e["h"] != sha:
                out.append(dev("ALARM", "proces-ze-zmienionego-pliku", path=exe, pid=pid))
        return out

    def check_socks(self, socks):
        base = {tuple(s) for s in self.socks}
        cur = {tuple(s) for s in socks}
        out = [dev("ALARM", "nowy-nasluch", what="%s %s:%d" % s) for s in sorted(cur - base)]
        out += [dev("WARN", "zniknal-nasluch", what="%s %s:%d" % s) for s in sorted(base - cur)]
        return out

    def check_mods(self, mods):
        base, cur = set(self.mods), set(mods)
        out = [dev("ALARM", "nowy-modul-jadra", what=str(m)) for m in sorted(cur - base)]
        out += [dev("WARN", "zniknal-modul-jadra", what=str(m)) for m in sorted(base - cur)]
        return out
