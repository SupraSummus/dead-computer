"""Wzorzec: co nadzorca uznaje za znany stan instancji, i porównanie obserwacji z nim."""

import ipaddress
import json
import os
import re
import stat

DELETED = " (deleted)"

# Stan systemu poza plikami i procesami: zbiory faktów, które porównujemy tak samo.
# rodzaj -> (alarm o nowym fakcie, zdarzenie o zniknięciu faktu, poziom tego zdarzenia)
FACTS = {
    "socks": ("nowy-nasluch", "zniknal-nasluch", "WARN"),
    "mods": ("nowy-modul-jadra", "zniknal-modul-jadra", "WARN"),
    "mounts": ("nowe-montowanie", "zniknelo-montowanie", "WARN"),
    "kern": ("nowy-stan-jadra", "zniknal-stan-jadra", "ALARM"),
}


def dev(level, kind, **fields):
    return (level, kind, fields)


def join(d, name):
    return d.rstrip("/") + "/" + name


def globs(patterns):
    """Lista wzorców ścieżek jako jedno wyrażenie. `*` i `?` nie przechodzą przez `/`,
    `**` przechodzi. Tym samym językiem pisane są wszystkie listy ścieżek w konfiguracji."""
    wild = {"**": ".*", "*": "[^/]*", "?": "[^/]"}
    parts = ["".join(wild.get(t) or re.escape(t) for t in re.split(r"(\*\*|\*|\?)", p)) for p in patterns]
    return re.compile("|".join(parts) if parts else r"(?!)")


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
        if p.get("exe", "").rsplit("/", 1)[-1] == "sshd-session":
            return True
        p = by_pid.get(p.get("ppid"))
        if p is None:
            return False
    return False


class Baseline:
    """Wzorzec pamięta też ustawienia, z którymi był zbierany: od nich zależy, co w nim jest."""

    def __init__(self, roots=(), exclude=(), argv_free=()):
        self.roots = list(roots)
        self.exclude = list(exclude)  # wzorce ścieżek poza wzorcem: nie są zbierane ani sprawdzane
        self.argv_free = list(argv_free)  # pliki wykonywalne, które same zmieniają swój wiersz poleceń
        self.entries = {r: {"m": None} for r in self.roots}  # ścieżka -> tryb, uid, gid, rozmiar, sha, cel
        self.procs = []  # [plik wykonywalny, wiersz poleceń, własna przestrzeń montowań, korzeń, liczba]
        self.state = {"socks": [], "mods": [], "mounts": [], "kern": {}}  # tak, jak przysłał go strażnik
        self._excluded = globs(self.exclude)
        self.index()

    # --- zapis i odczyt ---

    @classmethod
    def load(cls, path):
        if not os.path.exists(path):
            return None
        with open(path) as f:
            data = json.load(f)
        b = cls(data["roots"], data["exclude"], data["argv_free"])
        b.entries, b.procs, b.state = data["entries"], data["procs"], data["state"]
        b.index()
        return b

    def save(self, path):
        data = {
            "roots": self.roots, "exclude": self.exclude, "argv_free": self.argv_free,
            "entries": self.entries, "procs": self.procs, "state": self.state,
        }
        tmp = path + ".tmp"
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(data, f, separators=(",", ":"))
        os.replace(tmp, path)

    def index(self):
        """To, co wynika z zebranych danych i przyspiesza porównania."""
        self.children = {p: set() for p in self.dirs()}
        for p in self.entries:
            parent, _, name = p.rpartition("/")
            if name and (parent or "/") in self.children:
                self.children[parent or "/"].add(name)
        self.hashes = {e["h"] for e in self.entries.values() if "h" in e}
        self.known = {tuple(sig): n for *sig, n in self.procs}
        self.facts = self._facts(self.state)

    def excluded(self, path):
        return self._excluded.fullmatch(path) is not None

    def covers(self, path):
        """Czy ścieżka leży we wzorcu: pod którymś korzeniem i bez wyjątku po drodze od niego.
        Korzeń wewnątrz wyjątku, np. /run/systemd/system w /run, jest więc we wzorcu."""
        parts = path.split("/")
        up = ["/".join(parts[:i]) or "/" for i in range(len(parts), 0, -1)]  # od ścieżki w górę
        for i, p in enumerate(up):
            if p in self.roots:
                return not any(self.excluded(q) for q in up[:i])
        return False

    # --- pliki i katalogi ---

    def listing(self, d, r):
        """Zawartość katalogu z raportu strażnika albo None, gdy nie dało się go odczytać.

        Korzeń, którego nie ma, jest pusty: /run/systemd/transient powstaje dopiero z pierwszą
        jednostką. Ta sama reguła obowiązuje przy zbieraniu wzorca i przy pilnowaniu.
        """
        if r.get("err") == "ENOENT" and d in self.roots:
            return []
        return r.get("e")

    def add_dir(self, d, items):
        """Dopisuje zawartość katalogu, zwraca podkatalogi do dalszego przejścia."""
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

    def check_hash(self, path, r, via):
        if "sha" not in r:
            return [dev("ALARM", "plik-nieczytelny", path=path, via=via, why=str(r.get("err")))]
        if r["sha"] != self.entries[path].get("h"):
            return [dev("ALARM", "zmieniona-tresc", path=path, via=via)]
        return []

    def check_ls(self, d, r):
        items = self.listing(d, r)
        if items is None:
            return [dev("ALARM", "katalog-nieczytelny", path=d, why=str(r.get("err")))]
        seen = {}
        for it in items:
            name, mode, uid, gid, size, target = _item(it)
            if not self.excluded(join(d, name)):
                seen[name] = (mode, uid, gid, size, target)
        known = self.children[d]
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

    def _hashed(self, path):
        """Ścieżka pliku ze wzorca, także gdy jądro dopisało, że plik już usunięto."""
        if path.endswith(DELETED):
            path = path[: -len(DELETED)]
        return path if "h" in self.entries.get(path, {}) else None

    # --- procesy ---

    def _sig(self, p):
        """Po czym poznajemy proces: plik, wiersz poleceń i to, jakie pliki widzi."""
        return (p["exe"], "*" if p["exe"] in self.argv_free else p["argv"], bool(p["ns"]), p["root"])

    def knows(self, p):
        return self._sig(p) in self.known

    def set_procs(self, procs, min_age, is_guard):
        """Zapamiętuje procesy działające przy zbieraniu wzorca i zwraca te, które pominął.

        Do wzorca wchodzi to samo, co potem jest z nim porównywane: procesy starsze niż
        `min_age`. Młodszy to zwykle przelotne połączenie albo zadanie, a nie usługa.
        Strażników zna nadzorca.
        """
        counts, young = {}, []
        for p in procs:
            if "exe" not in p or is_guard(p):
                continue
            if p["age"] < min_age:
                young.append(p)
            else:
                counts[self._sig(p)] = counts.get(self._sig(p), 0) + 1
        self.procs = sorted([*sig, n] for sig, n in counts.items())
        return young

    def check_procs(self, procs, maps, min_age, is_guard):
        """Pliki wykonywalne procesów, ich wiersze poleceń i zmapowany kod.

        Sam plik wykonywalny nie wystarcza: interpreter ze wzorca wykona dowolny skrypt.
        Dlatego proces starszy niż `min_age` sekund musi też mieć wiersz poleceń znany ze
        wzorca. Krótko żyjące procesy są pomijane, bo nie da się ich wyliczyć z góry.
        Procesy z kodem strażnika ocenia nadzorca, bo tylko on wie, kto należy do linii.
        """
        out = []
        by_pid = {p["pid"]: p for p in procs}
        counts = {}
        for p in procs:
            pid, age = p["pid"], p["age"]
            if "exe" not in p:
                # Zwykle proces, który właśnie się kończy. Starszy to taki, którego wątek główny
                # już nie żyje, a reszta działa dalej bez pliku, po którym dałoby się ją poznać.
                # Jądro pokazuje go jak zakończony: zdradzają go tylko żywe wątki.
                if (p["state"] != "Z" or p.get("live")) and age >= min_age:
                    out.append(dev("ALARM", "proces-bez-pliku", what="pid %d" % pid, pid=pid, uid=p.get("uid")))
                continue
            exe, sha, argv = p["exe"], p["sha"], p["argv"]
            if not isinstance(exe, str) or not isinstance(argv, str) or not isinstance(pid, int):
                raise ValueError("zły opis procesu")
            known = self._hashed(exe)
            if known is None:
                out.append(dev("ALARM", "proces-spoza-wzorca", path=exe, pid=pid, uid=p.get("uid")))
            elif known != exe:
                # zwykle skutek aktualizacji paczki, stary plik jeszcze działa
                out.append(dev("WARN", "proces-z-usunietego-pliku", path=known, pid=pid))
                continue
            elif self.entries[exe]["h"] != sha:
                out.append(dev("ALARM", "proces-ze-zmienionego-pliku", path=exe, pid=pid))
            if age < min_age:
                continue
            if p["own"] is False:
                # plik z /proc/PID/exe nie jest w pamięci procesu: dowiązanie podmieniono
                out.append(dev("ALARM", "proces-przebrany", path=exe, what=argv[:200], pid=pid))
            if p["anon"]:
                out.append(dev("ALARM", "kod-bez-pliku", path=exe, what=argv[:200], pid=pid, n=p["anon"]))
            if is_guard(p):
                continue
            sig = self._sig(p)
            if sig in self.known:
                counts[sig] = counts.get(sig, 0) + 1
            else:
                out.append(
                    dev(
                        "ALARM", "proces-nieznany", path=exe, what=argv[:200], pid=pid, uid=p.get("uid"),
                        ssh=_from_ssh(p, by_pid), ns=sig[2], root=sig[3],
                    )
                )
        for sig, n in sorted(counts.items()):
            if n > self.known[sig]:
                out.append(dev("ALARM", "proces-nadliczbowy", path=sig[0], what=sig[1][:200], was=self.known[sig], now=n))
        for path, pid in sorted(maps.items()):
            if not isinstance(path, str):
                raise ValueError("złe mapowanie")
            known = self._hashed(path)
            if known is None:
                out.append(dev("ALARM", "obce-mapowanie", path=path, pid=pid))
            elif known != path:
                out.append(dev("WARN", "mapowanie-usunietego-pliku", path=known, pid=pid))
        return out

    # --- sieć, jądro, montowania ---

    def _facts(self, state):
        """Stan systemu jako zbiory napisów, gotowe do porównania i do pokazania w zdarzeniu.
        Montowania pod ścieżkami spoza wzorca przychodzą i znikają razem z sesjami i usługami."""
        return {
            "socks": {"%s %s:%d" % tuple(s) for s in state["socks"]},
            "mods": {"%s" % m for m in state["mods"]},
            "mounts": {" ".join(m) for m in state["mounts"] if self.covers(m[0])},
            "kern": {"%s=%s" % (name, str(value)[:200]) for name, value in state["kern"].items()},
        }

    def check_state(self, state):
        """Każdy nowy fakt jest alarmem. Zniknięcie faktu jest nim tam, gdzie fakt był zabezpieczeniem."""
        cur, out = self._facts(state), []
        for name, (new, gone, level) in FACTS.items():
            out += [dev("ALARM", new, what=w) for w in sorted(cur[name] - self.facts[name])]
            out += [dev(level, gone, what=w) for w in sorted(self.facts[name] - cur[name])]
        return out

    def check_conns(self, conns, allowed):
        """Połączenia, których drugi koniec nie jest nadzorcą ani wyjątkiem z konfiguracji.

        Połączenie na porcie, na którym instancja nasłuchuje, jest przychodzące: o tym, kto
        może się tak połączyć, decydują pliki ze wzorca, a nie ten test.
        """
        listening = {port for kind, _addr, port in self.state["socks"] if kind.startswith("tcp")}
        out = []
        for proto, laddr, lport, raddr, rport in conns:
            if ipaddress.ip_address(raddr).is_loopback or (proto == "tcp" and lport in listening):
                continue
            if any(a[0] == proto and a[1] in ("*", raddr) and a[2] == rport for a in allowed):
                continue
            out.append(dev("ALARM", "polaczenie-wychodzace", what="%s %s:%d" % (proto, raddr, rport), local="%s:%d" % (laddr, lport)))
        return out

    # --- lista pomiarów jądra ---

    def check_ima(self, entries, ignore):
        """Wpisy listy pomiarów jądra: [algorytm:hash, ścieżka]. Polityka pomiaru obejmuje
        tylko kod, więc każdy wpis jest czymś, co zostało uruchomione albo zmapowane do
        wykonania, i musi mieć treść znaną ze wzorca."""
        out = []
        for it in entries:
            if not isinstance(it, list) or len(it) != 2 or not all(isinstance(v, str) for v in it):
                raise ValueError("zły wpis listy pomiarów")
            digest, path = it
            if path == "boot_aggregate" or ignore.fullmatch(path):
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
            elif sha in self.hashes:
                out.append(dev("WARN", "ima-znany-kod-w-innym-miejscu", path=path))
            else:
                out.append(dev("ALARM", "ima-nieznany-kod", path=path, sha=sha[:16]))
        return out
