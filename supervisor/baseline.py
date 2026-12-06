"""Wzorzec: co nadzorca uznaje za znany stan instancji, i porównanie obserwacji z nim."""

import fnmatch
import ipaddress
import json
import os
import re
import stat

DELETED = " (deleted)"
RAW_SAFE = re.compile(r"^[A-Za-z0-9_./+@:,=%~-]+$")  # jak u strażnika: reszty nie czyta przez debugfs


def dev(level, kind, **fields):
    return (level, kind, fields)


def join(d, name):
    return d.rstrip("/") + "/" + name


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


def _from_ssh(p, by_pid):
    """Czy proces wyrasta z sesji SSH. Odpięcie się od sesji tę odpowiedź zmienia."""
    for _ in range(64):
        if p["exe"].rsplit("/", 1)[-1] == "sshd-session":
            return True
        p = by_pid.get(p.get("ppid"))
        if p is None:
            return False
    return False


class Baseline:
    def __init__(self):
        self.roots = []
        self.entries = {}  # ścieżka -> {"m": tryb, "u": uid, "g": gid, "s": rozmiar, "h": sha, "l": cel}
        self.socks = []
        self.mods = []
        self.exclude = []  # ścieżki i wzorce poza wzorcem: nie są zbierane ani sprawdzane
        self.procs = []  # [plik wykonywalny, wiersz poleceń, liczba]
        self.argv_free = []  # pliki wykonywalne, które same zmieniają swój wiersz poleceń
        self.kern = {}
        self.mounts = []
        self.skip_ok = []  # wzorce ścieżek, których nie da się czytać z pominięciem systemu plików
        self.children = {}
        self._excluded = None
        self._skip_ok = None
        self._hashes = None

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
        b.exclude, b.procs, b.kern = data.get("exclude", []), data.get("procs", []), data.get("kern", {})
        b.argv_free = data.get("argv_free", [])
        b.mounts, b.skip_ok = data.get("mounts", []), data.get("skip_ok", [])
        b._index()
        return b

    def save(self, path):
        data = {
            "roots": self.roots, "exclude": self.exclude, "entries": self.entries,
            "socks": self.socks, "mods": self.mods, "procs": self.procs, "argv_free": self.argv_free,
            "kern": self.kern, "mounts": self.mounts, "skip_ok": self.skip_ok,
        }
        tmp = path + ".tmp"
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(data, f, separators=(",", ":"))
        os.replace(tmp, path)

    def _index(self):
        self.children = {p: set() for p in self.dirs()}
        for p in self.entries:
            parent, _, name = p.rpartition("/")
            parent = parent or "/"
            if name and parent in self.children:
                self.children[parent].add(name)

    def excluded(self, path):
        if self._excluded is None:
            pattern = "|".join(fnmatch.translate(x) for x in self.exclude) or r"(?!)"
            self._excluded = re.compile(pattern)
        return self._excluded.match(path) is not None

    def under_excluded(self, path):
        """Czy ścieżka albo któryś z jej katalogów nadrzędnych jest wyjątkiem."""
        parts = path.split("/")
        return any(self.excluded("/".join(parts[:i]) or "/") for i in range(2, len(parts) + 1))

    # --- budowanie ---

    def add_dir(self, d, items):
        """Dopisuje zawartość katalogu, zwraca podkatalogi do dalszego przejścia."""
        self.entries.setdefault(d, {"m": None})
        subdirs = []
        for it in items:
            name, mode, uid, gid, size, target = _item(it)
            p = join(d, name)
            if self.excluded(p):
                continue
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
            # Strażnik może pominąć drogę odczytu tylko tam, gdzie ona nie istnieje. Inaczej
            # wystarczyłoby zamontować coś na pliku, żeby zniknął z widoku raw.
            if self._skip_ok is None:
                self._skip_ok = re.compile("|".join(fnmatch.translate(x) for x in self.skip_ok) or r"(?!)")
            if self._skip_ok.match(path) or (via == "raw" and not RAW_SAFE.match(path)):
                return []
            return [dev("ALARM", "odczyt-pominiety", path=path, via=via)]
        if "sha" not in r:
            return [dev("ALARM", "plik-nieczytelny", path=path, via=via, why=str(r.get("err")))]
        if r["sha"] != self.entries[path].get("h"):
            return [dev("ALARM", "zmieniona-tresc", path=path, via=via)]
        return []

    def check_ls(self, d, r):
        if r.get("err") == "ENOENT" and self.entries[d]["m"] is None and not self.children.get(d):
            # Korzeń bez zawartości we wzorcu może nie istnieć: /run/systemd/transient powstaje
            # dopiero z pierwszą jednostką. Gdy istnieje, każdy wpis w nim jest nowym plikiem.
            return []
        if "e" not in r:
            return [dev("ALARM", "katalog-nieczytelny", path=d, why=str(r.get("err")))]
        seen = {}
        for it in r["e"]:
            name, mode, uid, gid, size, target = _item(it)
            if not self.excluded(join(d, name)):
                seen[name] = (mode, uid, gid, size, target)
        known = self.children.get(d, set())
        out = []
        for name in sorted(seen.keys() - known):
            mode, uid, gid, size, _ = seen[name]
            out.append(dev("ALARM", "nowy-plik", path=join(d, name), mode=oct(mode), owner="%d:%d" % (uid, gid), size=size))
        for name in sorted(known - seen.keys()):
            out.append(dev("ALARM", "usuniety-plik", path=join(d, name)))
        for name in sorted(known & seen.keys()):
            p = join(d, name)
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

    def _sig(self, p):
        """Po czym poznajemy proces: plik, wiersz poleceń i to, jakie pliki widzi."""
        return (p["exe"], "*" if p["exe"] in self.argv_free else p["argv"], bool(p["ns"]), p["root"])

    def set_procs(self, procs, is_guard):
        """Zapamiętuje, jakie procesy działają przy zbieraniu wzorca. Strażników zna nadzorca."""
        counts = {}
        for p in procs:
            if not is_guard(p):
                sig = self._sig(p)
                counts[sig] = counts.get(sig, 0) + 1
        self.procs = sorted([*sig, n] for sig, n in counts.items())

    def check_procs(self, procs, maps, min_age, is_guard, guard_pids):
        """Pliki wykonywalne procesów, ich wiersze poleceń i zmapowany kod.

        Sam plik wykonywalny nie wystarcza: interpreter ze wzorca wykona dowolny skrypt.
        Dlatego proces starszy niż `min_age` sekund musi też mieć wiersz poleceń znany ze
        wzorca. Krótko żyjące procesy są pomijane, bo nie da się ich wyliczyć z góry.
        """
        out = []
        known = {tuple(sig): n for *sig, n in self.procs}
        by_pid = {p["pid"]: p for p in procs}
        counts = {}
        for p in procs:
            exe, sha, pid, argv, age = p["exe"], p["sha"], p["pid"], p["argv"], p["age"]
            if not isinstance(exe, str) or not isinstance(argv, str) or not isinstance(pid, int):
                raise ValueError("zły opis procesu")
            if exe.endswith(DELETED) and "h" in self.entries.get(exe[: -len(DELETED)], {}):
                # zwykle skutek aktualizacji paczki, stary plik jeszcze działa
                out.append(dev("WARN", "proces-z-usunietego-pliku", path=exe[: -len(DELETED)], pid=pid))
                continue
            e = self.entries.get(exe)
            if e is None or "h" not in e:
                out.append(dev("ALARM", "proces-spoza-wzorca", path=exe, pid=pid, uid=p.get("uid")))
            elif e["h"] != sha:
                out.append(dev("ALARM", "proces-ze-zmienionego-pliku", path=exe, pid=pid))
            if age < min_age:
                continue
            if p["own"] is False:
                # plik z /proc/PID/exe nie jest w pamięci procesu: dowiązanie podmieniono
                out.append(dev("ALARM", "proces-przebrany", path=exe, what=argv[:200], pid=pid))
            if p["anon"]:
                out.append(dev("ALARM", "kod-bez-pliku", path=exe, what=argv[:200], pid=pid, n=p["anon"]))
            if is_guard(p):
                if pid not in guard_pids:
                    out.append(dev("ALARM", "falszywy-straznik", what=argv[:200], pid=pid))
                continue
            sig = self._sig(p)
            if sig not in known:
                out.append(
                    dev(
                        "ALARM", "proces-nieznany", path=exe, what=argv[:200], pid=pid, uid=p.get("uid"),
                        ssh=_from_ssh(p, by_pid), ns=sig[2], root=sig[3],
                    )
                )
                continue
            counts[sig] = counts.get(sig, 0) + 1
        for sig, n in sorted(counts.items()):
            if n > known[sig]:
                out.append(dev("ALARM", "proces-nadliczbowy", path=sig[0], what=sig[1][:200], was=known[sig], now=n))
        for path, pid in sorted(maps.items()):
            if not isinstance(path, str):
                raise ValueError("złe mapowanie")
            if path.endswith(DELETED) and "h" in self.entries.get(path[: -len(DELETED)], {}):
                out.append(dev("WARN", "mapowanie-usunietego-pliku", path=path[: -len(DELETED)], pid=pid))
            elif "h" not in self.entries.get(path, {}):
                out.append(dev("ALARM", "obce-mapowanie", path=path, pid=pid))
        return out

    def check_conns(self, conns, allowed):
        """Połączenia, których drugi koniec nie jest nadzorcą ani wyjątkiem z konfiguracji.

        Połączenie na porcie, na którym instancja nasłuchuje, jest przychodzące: o tym, kto
        może się tak połączyć, decydują pliki ze wzorca, a nie ten test.
        """
        listening = {port for kind, _addr, port in self.socks if kind.startswith("tcp")}
        out = []
        for proto, laddr, lport, raddr, rport in conns:
            if ipaddress.ip_address(raddr).is_loopback or (proto == "tcp" and lport in listening):
                continue
            if any(a[0] == proto and a[1] in ("*", raddr) and a[2] == rport for a in allowed):
                continue
            out.append(dev("ALARM", "polaczenie-wychodzace", what="%s %s:%d" % (proto, raddr, rport), local="%s:%d" % (laddr, lport)))
        return out

    def check_ima(self, entries, ignore):
        """Wpisy listy pomiarów jądra: [algorytm:hash, ścieżka]. Polityka pomiaru obejmuje
        tylko kod, więc każdy wpis jest czymś, co zostało uruchomione albo zmapowane do
        wykonania, i musi mieć treść znaną ze wzorca."""
        if self._hashes is None:
            self._hashes = {e["h"] for e in self.entries.values() if "h" in e}
        skip = re.compile("|".join(fnmatch.translate(x) for x in ignore) or r"(?!)")
        out = []
        for it in entries:
            if not isinstance(it, list) or len(it) != 2 or not all(isinstance(v, str) for v in it):
                raise ValueError("zły wpis listy pomiarów")
            digest, path = it
            if path == "boot_aggregate" or skip.match(path):
                continue
            algo, _, sha = digest.rpartition(":")
            if digest == "?":
                out.append(dev("WARN", "ima-nieznany-format", what=path[:120]))
            elif sha and not sha.strip("0"):
                # jądro nie zmierzyło pliku, bo ktoś go w tej chwili zapisywał
                out.append(dev("WARN", "ima-pomiar-zaklocony", path=path))
            elif algo != "sha256":
                out.append(dev("WARN", "ima-inny-algorytm", what=algo or "?"))
            elif self.entries.get(path, {}).get("h") == sha:
                continue
            elif "h" in self.entries.get(path, {}):
                out.append(dev("ALARM", "ima-zmieniony-kod", path=path))
            elif sha in self._hashes:
                out.append(dev("WARN", "ima-znany-kod-w-innym-miejscu", path=path))
            else:
                out.append(dev("ALARM", "ima-nieznany-kod", path=path, sha=sha[:16]))
        return out

    def check_kern(self, kern):
        return [
            dev("ALARM", "zmieniony-stan-jadra", what=name, was=str(was)[:80], now=str(kern.get(name))[:80])
            for name, was in sorted(self.kern.items())
            if kern.get(name) != was
        ]

    def set_mounts(self, mounts):
        self.mounts = sorted(m for m in mounts if not self.under_excluded(m[0]))

    def check_mounts(self, mounts):
        """Montowanie na pilnowanej ścieżce pokazuje strażnikom inne pliki niż leżą na dysku."""
        base = {tuple(m) for m in self.mounts}
        cur = {tuple(m) for m in mounts if not self.under_excluded(m[0])}
        out = [dev("ALARM", "nowe-montowanie", path=m[0], what="%s %s %s" % m[1:]) for m in sorted(cur - base)]
        out += [dev("WARN", "zniknelo-montowanie", path=m[0], what="%s %s %s" % m[1:]) for m in sorted(base - cur)]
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
