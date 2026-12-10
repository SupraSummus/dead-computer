"""Nadzorca: przyjmuje połączenia z instancji, prowadzi rundy strażników, ocenia raporty.

Front to jeden nasłuch dla wszystkich instancji. Supervisor to nadzór nad jedną z nich:
jej wzorzec, jej linia strażników i jej dziennik.

Wszystko, co przychodzi z instancji, jest niezaufane: ramki mają limit rozmiaru, każda
wartość jest sprawdzana przed użyciem, a błąd formatu jest zdarzeniem, nie wyjątkiem.
"""

import asyncio
import hmac
import json
import os
import random
import secrets
import sys
import time
from datetime import datetime
from pathlib import Path

import common
from baseline import Baseline, globs
from factory import Factory

IO_ERRORS = (OSError, asyncio.IncompleteReadError, common.ProtocolError)
BAD_REPORT = (KeyError, TypeError, ValueError, AttributeError, IndexError)
NO_SESSION = 0xFFFFFFFF  # tak audyt oznacza proces, który nie wyrasta z żadnego logowania


class RatchetBreak(Exception):
    pass


class GuardLost(Exception):
    pass


async def read_frame(reader):
    return await reader.readexactly(common.frame_len(await reader.readexactly(4)))


class Stream:
    """Zaszyfrowane połączenie z jednym strażnikiem, od strony nadzorcy."""

    def __init__(self, reader, writer, channel):
        self.reader, self.writer, self.channel = reader, writer, channel

    async def send(self, msg):
        self.writer.write(self.channel.seal(msg))
        await self.writer.drain()

    async def recv(self):
        return self.channel.open(await read_frame(self.reader))

    def close(self):
        self.writer.close()


class Events:
    """Dziennik zdarzeń: wszystko do pliku JSONL, na ekran bez powtórek."""

    def __init__(self, path, name=""):
        self.file = open(path, "a", buffering=1)
        self.tag = "[%s] " % name if name else ""
        self.seen = {}
        self.counts = {"INFO": 0, "WARN": 0, "ALARM": 0}

    def emit(self, level, kind, dedupe=None, **fields):
        ts = datetime.now().astimezone().isoformat(timespec="seconds")
        self.file.write(json.dumps({"ts": ts, "level": level, "kind": kind, **fields}, ensure_ascii=False) + "\n")
        self.counts[level] += 1
        if dedupe is not None:
            self.seen[dedupe] = self.seen.get(dedupe, 0) + 1
            if self.seen[dedupe] > 1:
                return
        text = " ".join("%s=%s" % kv for kv in fields.items())
        print("%s %-5s %s%s %s" % (ts[11:19], level, self.tag, kind, text), flush=True)


class Guard:
    """Strażnik od zapowiedzi do śmierci. Dopóki sam się nie zgłosił, nie ma pid."""

    SAVED = ("id", "origin", "pid", "start", "since", "seq", "pending", "asked", "heir")

    def __init__(self, gid, key, origin, expires):
        self.id, self.key, self.origin = gid, key, origin
        self.auth = common.derive(key, b"auth")  # sekret każdego połączenia tego strażnika
        self.expires = expires  # do kiedy zapowiedziany strażnik ma się zgłosić
        self.pid = self.start = self.since = None
        self.stream = None
        self.seq = 0
        self.pending = None  # runda, na którą nie ma jeszcze raportu
        self.asked = None  # kiedy ta runda powstała
        self.heir = None  # zapowiedziany dziedzic tego strażnika
        self.rounds = 0
        self.reconnected = asyncio.Event()
        self.rtask = None
        self.task = None

    @property
    def inherits(self):
        """Dziedzic to zapowiedziany strażnik, który ma już swoją pierwszą rundę: zgłosi się
        po restarcie instancji, z raportem z jej końca. Czeka na to tak długo, jak trwa linia."""
        return self.pid is None and self.pending is not None

    def dump(self):
        return {"key": self.key.hex(), "auth": self.auth.hex(), **{name: getattr(self, name) for name in self.SAVED}}

    @classmethod
    def load(cls, data, expires):
        g = cls(data["id"], bytes.fromhex(data["key"]), data["origin"], expires)
        g.auth = bytes.fromhex(data["auth"])  # powstał z pierwszego klucza, a zapadka poszła już dalej
        for name in cls.SAVED:
            setattr(g, name, data.get(name))
        return g


class Line:
    """Linia strażników: od pierwszego, który powstał z dysku, do wygaśnięcia.

    Wszystko, co nadzorca wie o ciągłości instancji, należy do linii i przepada razem z nią.
    """

    def __init__(self, holder):
        self.holder = holder  # proces, który trzyma linię przy życiu; nie jest strażnikiem
        self.guards = {}  # zapowiedziani i żywi
        self.kin = set()  # pid każdego strażnika linii, także takiego, który się jeszcze nie zgłosił
        self.proc_ids = None  # (pid, start) procesów ze wzorca widzianych od początku linii
        self.ima_seen = 0  # ile wpisów listy pomiarów jądra nadzorca już ocenił

    def born(self):
        return [g for g in self.guards.values() if g.pid is not None]

    def dump(self):
        return {
            "holder": self.holder, "kin": list(self.kin), "ima_seen": self.ima_seen,
            "proc_ids": None if self.proc_ids is None else list(self.proc_ids),
            "guards": [g.dump() for g in self.guards.values()],
        }

    @classmethod
    def load(cls, data, expires):
        line = cls(data["holder"])
        line.kin, line.ima_seen = set(data["kin"]), data["ima_seen"]
        line.proc_ids = None if data["proc_ids"] is None else {tuple(p) for p in data["proc_ids"]}
        line.guards = {g["id"]: Guard.load(g, expires) for g in data["guards"]}
        return line


class Front:
    """Jeden nasłuch dla wszystkich instancji. Instancję poznajemy po nazwie linii z powitania,
    a adres musi być jednym z jej adresów. Nazwa niczego nie dowodzi: dowodem jest dopiero
    pierwsza zaszyfrowana ramka."""

    def __init__(self, cfg, state_dir, instances):
        self.cfg = cfg
        self.instances = instances
        self.events = Events(Path(state_dir) / "events.jsonl")
        self.key = common.private((Path(state_dir) / "keys" / "supervisor.key").read_text().strip())
        self.by_line = {common.line_id(sup.instance_key): sup for sup in instances}

    async def serve(self):
        server = await asyncio.start_server(self.on_conn, self.cfg["listen_host"], self.cfg["listen_port"])
        self.events.emit("INFO", "nadzorca-start", port=self.cfg["listen_port"],
                         instancje=",".join(s.name for s in self.instances))
        tickers = [asyncio.create_task(s.run()) for s in self.instances]
        try:
            async with server:
                await server.serve_forever()
        finally:
            for t in tickers:
                t.cancel()

    async def on_conn(self, reader, writer):
        ip = writer.get_extra_info("peername")[0]
        if not any(ip in s.cfg["agent_ips"] for s in self.instances):
            # port jest wystawiony na świat: obcy adres odpada, zanim cokolwiek przeczytamy
            self.events.emit("WARN", "obce-polaczenie", dedupe=("ip", ip), ip=ip)
            writer.close()
            return
        try:
            hello = common.parse(await asyncio.wait_for(read_frame(reader), 10))
        except (*IO_ERRORS, asyncio.TimeoutError) as e:
            self.events.emit("WARN", "nieudane-polaczenie", ip=ip, why=type(e).__name__)
            writer.close()
            return
        line = hello.get("line")
        sup = self.by_line.get(line) if isinstance(line, str) else None
        if sup is None or ip not in sup.cfg["agent_ips"]:
            self.events.emit("WARN", "obce-polaczenie", dedupe=("ip", ip), ip=ip, instancja=sup and sup.name)
            writer.close()
            return
        try:
            await sup.on_conn(reader, writer, hello, self.key)
        except (*IO_ERRORS, asyncio.TimeoutError) as e:
            sup.events.emit("WARN", "nieudane-polaczenie", ip=ip, why=type(e).__name__)
            writer.close()


class Supervisor:
    def __init__(self, cfg, state_dir, name):
        self.cfg = cfg
        self.name = name
        self.state = Path(state_dir)
        self.rng = random.SystemRandom()
        self.events = Events(self.state / "events.jsonl", name)
        self.instance_key = bytes.fromhex((self.state / "keys" / "instance.key").read_text().strip())
        self.baseline_path = str(self.state / "baseline.json")
        self.baseline = Baseline.load(self.baseline_path)
        self.factory = Factory(cfg, self.baseline, self.rng) if self.baseline else None
        self.ima_ignore = globs(cfg["ima_ignore"])
        self.deed_known = [(name, globs([exe]), globs([what])) for name, exe, what in cfg["deed_known"]]
        self.line_path = str(self.state / "line.json")
        self.line, self.counter = self.load()
        self.rounds = 0
        self.enrolling = asyncio.Lock()
        mode = "pilnowanie" if self.baseline else "brak wzorca, pierwszy strażnik go zbierze"
        self.events.emit("INFO", "instancja-start", tryb=mode, guards=len(self.born()))

    # --- pamięć linii -----------------------------------------------------------------
    # Ciągłość ma dwie strony. Strażnik trzyma klucz tylko w pamięci, bo jego maszynie nie
    # ufamy: restart ma go zgubić. Nadzorcy ufamy, więc on swoją połowę trzyma na dysku,
    # a jego restart jest dla linii zerwaniem połączenia, nie nowym początkiem.
    # Strażnik czeka na nadzorcę tyle, ile na każde zerwane połączenie (`RECONNECT_LIMIT`
    # w agent/src/main.rs): dłuższa przerwa kończy linię.

    def save(self):
        """Zapisuje linię. Dzieje się to przed wysłaniem każdej rundy, więc plik mówi zawsze
        o chwili między rundami: po starcie z tego pliku nadzorca wysyła tę samą rundę jeszcze
        raz, a strażnik wykona ją albo powtórzy raport, który już wysłał.

        Plik starszy niż ostatnia runda, np. po awarii zasilania nadzorcy, ma klucze, których
        strażnicy już nie mają: linia wtedy pęka i zaczyna się od nowa, z alarmem.
        """
        tmp = self.line_path + ".tmp"
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump({"counter": self.counter, **self.line.dump()}, f)
        os.replace(tmp, self.line_path)

    def load(self):
        """Linia i licznik strażników sprzed restartu nadzorcy. Zapowiedziani strażnicy
        dostają nowy termin na zgłoszenie."""
        try:
            with open(self.line_path) as f:
                data = json.load(f)
        except FileNotFoundError:
            return None, 0
        return Line.load(data, time.monotonic() + self.cfg["round_timeout"] + 30), data["counter"]

    def born(self):
        return self.line.born() if self.line else []

    # --- sieć -----------------------------------------------------------------------

    async def on_conn(self, reader, writer, hello, key):
        """Powitanie i pierwsza zaszyfrowana ramka. Początek linii stoi na kluczu instancji.
        Każde inne połączenie stoi na kluczu, który istnieje tylko w pamięci strażnika:
        klucz instancji tu nie wystarcza, bo root może go przeczytać z dysku.
        """
        line, gid = self.line, hello.get("guard")
        g = line.guards.get(gid) if line and isinstance(gid, str) else None
        if gid is not None and g is None:
            # zwykle strażnik z poprzedniej linii: jego klucza już nie znamy
            self.events.emit("WARN", "nieznany-straznik", guard=str(gid)[:16])
            writer.write(common.pack({"t": "unknown"}))
            writer.close()
            return
        reply, channel = common.answer(hello, g.auth if g else self.instance_key, key)
        stream = Stream(reader, writer, channel)
        writer.write(common.pack(reply))
        await writer.drain()
        try:
            me = await asyncio.wait_for(stream.recv(), 10)
        except common.ProtocolError:
            if g:
                self.events.emit("ALARM", "falszywy-dowod", guard=g.id)
            raise
        pid, start, holder = me.get("pid"), me.get("start"), me.get("root")
        if not all(isinstance(v, int) and not isinstance(v, bool) for v in (pid, start, holder)):
            writer.close()
        elif g is None:
            await self.genesis(stream, pid, start, holder)
        elif line.guards.get(g.id) is not g:
            writer.close()  # w czasie powitania strażnik albo cała linia przestały istnieć
        else:
            self.attach(line, g, pid, start, stream, holder)

    async def run(self):
        """Nadzór nad instancją w tle: rundy linii sprzed restartu nadzorcy i terminy narodzin."""
        for g in self.born():
            g.task = asyncio.create_task(self.guard_life(self.line, g))
        n = 0
        while True:
            await asyncio.sleep(10)
            n += 1
            now = time.monotonic()
            for g in list(self.line.guards.values()) if self.line else ():
                if g.pid is None and not g.inherits and now > g.expires:
                    del self.line.guards[g.id]
                    self.events.emit("WARN", "narodziny-nieudane", guard=g.id, parent=g.origin)
            if n % 6 == 0:
                self.status()

    def status(self):
        guards = " ".join("%s:%d" % (g.id, g.rounds) for g in self.born())
        cover = ""
        if self.factory:
            d = self.factory.files
            cover = " pliki=%d%% przejścia=%d" % (100 * d.progress(), max(d.passes, 0))
            if d.last_pass_secs:
                cover += " ostatnie=%ds" % d.last_pass_secs
        c = self.events.counts
        print(
            "--- %sstrażnicy: %s | rundy=%d%s | WARN=%d ALARM=%d"
            % (self.events.tag, guards or "brak", self.rounds, cover, c["WARN"], c["ALARM"]),
            flush=True,
        )

    # --- linia strażników -------------------------------------------------------------

    def expect(self, line, key, origin):
        """Zapowiada strażnika: od tej chwili nadzorca zna jego klucz i czeka, aż się zgłosi."""
        self.counter += 1
        g = Guard("g%d" % self.counter, key, origin, time.monotonic() + self.cfg["round_timeout"] + 30)
        line.guards[g.id] = g
        return g

    def fresh(self, holder):
        """Nowa linia w miejsce starej. Strażnicy starej zostają bez rund, a wszystko, co
        nadzorca wiedział o procesach i o jądrze, przepada razem z nią."""
        for g in self.born():
            g.task.cancel()
        self.line = Line(holder)
        return self.line

    def attach(self, line, g, pid, start, stream, holder):
        """Daje strażnikowi połączenie. Pierwsze ustala, którym jest procesem; każde następne
        musi przyjść z tego samego."""
        if g.pid is None:
            if g.inherits:
                # Instancja przeszła restart: linia zaczyna się od nowa, ale z kluczem, który zna.
                # Przeszedł klucz, a nie świadek: tego, co działało w przerwie, nikt nie widział,
                # więc restart zawsze jest do oceny przez właściciela (docs/pomysly.md).
                line = self.fresh(holder)
                line.guards[g.id] = g
                self.events.emit("WARN", "linia-po-restarcie", guard=g.id, z=g.origin)
            g.pid, g.start, g.since = pid, start, time.time()
            line.kin.add(pid)
            g.stream = stream
            self.events.emit("INFO", "straznik-start", guard=g.id, pid=pid, z=g.origin)
            g.task = asyncio.create_task(self.guard_life(line, g))
        elif (pid, start) == (g.pid, g.start):
            self.drop_stream(g)
            g.stream = stream
            g.reconnected.set()
        else:
            self.events.emit("ALARM", "straznik-podmieniony", what=g.id, pid=pid)
            stream.close()

    async def genesis(self, stream, pid, start, holder):
        """Początek linii: jedyny strażnik, który powstaje z plików instancji i dostaje klucz
        na słowo klucza z dysku. Dlatego każdy początek poza pierwszym jest alarmem: poprzednia
        linia przepadła razem ze swoją ciągłością, niezależnie od tego, kto zaczyna nową.
        Nadzorca pamięta linię przez własny restart, więc „pierwszy" znaczy: pierwszy w ogóle.
        """
        if self.line is not None:
            self.events.emit("ALARM", "linia-przerwana", guards=len(self.born()), pid=pid)
        line = self.fresh(holder)
        g = self.expect(line, secrets.token_bytes(32), "dysk")
        await stream.send({"t": "init", "guard_id": g.id, "k0": g.key.hex(), "records": self.records()})
        self.attach(line, g, pid, start, stream, holder)
        self.save()

    def records(self):
        """Co jądro instancji ma zapisywać dla tej linii: czyny procesów i listę pomiarów.
        Włącza to pierwszy strażnik linii, a dziedzic dostaje to samo w testamencie."""
        return {"audit": self.audit_spec(), "ima": self.cfg["ima"]}

    def audit_spec(self):
        """Reguły audytu dla czynów z `deeds`.

        Zapis do plików jądro zapisuje pod korzeniami wzorca. O tym, czy zapis leży we wzorcu,
        rozstrzyga nadzorca (`covers`). Wyjątki przekazane jądru tylko zmniejszają ruch, więc
        idą tam jedynie te, które jądro rozumie i które nie mają w środku korzenia.

        Korzeń leżący pod innym korzeniem nie dostaje własnej reguły: reguła katalogu obejmuje
        wszystko pod nim, także inne systemy plików. Taki korzeń bywa katalogiem, którego po
        starcie systemu jeszcze nie ma, a lista reguł ma być po każdym starcie ta sama.
        """
        cfg = self.cfg
        if not cfg["deeds"]:
            return None
        skip = [e for e in cfg["exclude"] if not set("*?") & set(e) and not any(r.startswith(e + "/") for r in cfg["roots"])]
        watch = [r for r in cfg["roots"] if not any(r != o and r.startswith(o.rstrip("/") + "/") for o in cfg["roots"])]
        return {"calls": cfg["deeds"], "watch": watch, "skip": skip, "lock": cfg["audit_lock"]}

    def want_birth(self, line):
        """Czy w tej rundzie ma się urodzić potomek. Linia sama dopełnia się do zadanej liczby."""
        return self.baseline is not None and sum(not g.inherits for g in line.guards.values()) < self.cfg["guards"]

    def announce_birth(self, line, parent):
        """Zadanie narodzin. Klucz potomka wynika z klucza rodzica w tej rundzie, więc zna go
        tylko rodzic i nadzorca: nie przechodzi przez sieć ani przez dysk."""
        salt = secrets.token_hex(16)
        g = self.expect(line, common.derive(parent.key, b"child" + bytes.fromhex(salt)), parent.id)
        return {"op": "fork", "id": g.id, "salt": salt}

    def announce_heir(self, line, parent):
        """Zapowiedź dziedzica, czyli potomka, który urodzi się po restarcie instancji.

        Jego pierwsza runda powstaje już teraz. Strażnik wykona ją na samym końcu zamykania
        systemu i zostawi raport w testamencie (agent/src/will.rs), a dziedzic odda go jak
        każdy raport z rundy wysłanej przed zerwaniem połączenia. Zapisy jądra, które dziedzic
        ma włączyć zaraz po narodzinach (`records`), idą razem z zapowiedzią: nadzorcy przy tym nie będzie.
        """
        task = self.announce_birth(line, parent)
        parent.heir = task["id"]
        self.ask(line.guards[parent.heir], self.last_tasks())
        return {**task, "op": "heir", "round": line.guards[parent.heir].pending, "records": self.records()}

    def last_tasks(self):
        """Ostatnia runda przed restartem: kto jeszcze żyje, co wykona się w przerwie bez
        świadka (`gap`) i czyny z zamykania, których strażnik nie miał już jak oddać.
        Pliki z przerwy i sam strażnik są czytane prosto z dysku."""
        b, cfg = self.baseline, self.cfg
        under = globs([p for d in (*cfg["gap"], cfg["agent_dir"], cfg["agent_etc"]) for p in (d, d + "/**")])
        files, dirs = ([p for p in ps if under.fullmatch(p)] for ps in (b.regular_files(), b.dirs()))
        via = "direct" if "direct" in cfg["views"] else "vfs"
        return [
            {"op": "procs", "alone": True},
            *([{"op": "deeds", "max": 3000}] if cfg["deeds"] else []),
            *({"op": "hash", "paths": files[i:i + 500], "via": via} for i in range(0, len(files), 500)),
            *({"op": "ls", "dirs": dirs[i:i + 100]} for i in range(0, len(dirs), 100)),
        ]

    # --- rundy ------------------------------------------------------------------------

    def drop_stream(self, g):
        if g.rtask is not None:
            g.rtask.cancel()
            g.rtask = None
        if g.stream is not None:
            g.stream.close()
        g.stream = None

    async def guard_life(self, line, g):
        """Rundy jednego strażnika, aż odpadnie. Zaczyna od rundy, którą zastał: po restarcie
        nadzorcy to runda wysłana przed nim."""
        try:
            while True:
                if g.pending is None:
                    async with self.enrolling:
                        if not os.path.exists(self.baseline_path):  # nie było go albo właściciel go usunął
                            await self.enroll(line, g)
                    tasks = self.factory.tasks(line.ima_seen)
                    if self.want_birth(line):
                        tasks.append(self.announce_birth(line, g))
                    if g.heir not in line.guards:
                        tasks.append(self.announce_heir(line, g))
                    self.ask(g, tasks)
                tasks, asked = g.pending["tasks"], g.asked
                results = await self.answer(g, self.cfg["round_timeout"])
                if self.factory:  # runda sprzed restartu nadzorcy mogła zbierać wzorzec, którego nie dokończył
                    self.evaluate(line, g, tasks, results, asked)
                await asyncio.sleep(self.rng.uniform(*self.cfg["round_interval"]))
        except RatchetBreak as e:
            self.events.emit("ALARM", "zapadka-peknieta", guard=g.id, seq=g.seq, why=str(e))
        except GuardLost:
            self.events.emit("ALARM", "straznik-utracony", guard=g.id, seq=g.seq)
        except BAD_REPORT as e:
            self.events.emit("ALARM", "raport-nieczytelny", guard=g.id, why=type(e).__name__)
        except IO_ERRORS:
            pass
        finally:
            self.drop_stream(g)
        # Tu dochodzi tylko strażnik, który sam odpadł. Przerwane zadanie to koniec pracy
        # nadzorcy albo strażnik, którego ktoś już zdjął z linii.
        line.guards.pop(g.id, None)
        self.save()

    def ask(self, g, tasks):
        """Układa rundę i zapisuje linię razem z nią, zanim cokolwiek pójdzie do strażnika."""
        g.pending = {"t": "round", "seq": g.seq + 1, "nonce": secrets.token_hex(16), "tasks": tasks}
        g.asked = time.time()
        self.save()

    async def round(self, g, tasks, timeout):
        self.ask(g, tasks)
        return await self.answer(g, timeout)

    async def answer(self, g, timeout):
        """Jeden obrót zapadki: wysłana runda, podpisany raport, nowy klucz.

        Od raportu do końca oceny wyników nadzorca nie oddaje sterowania, więc zapis linii
        nigdy nie trafia między nowy klucz a ocenę.
        """
        rnd, tasks = g.pending, g.pending["tasks"]
        sent = time.monotonic()
        msg = await self.exchange(g, rnd, timeout)
        body, sig = msg.get("body"), msg.get("mac")
        if not isinstance(body, str) or not isinstance(sig, str):
            raise RatchetBreak("zły format raportu")
        raw = body.encode()
        if not hmac.compare_digest(common.mac(g.key, raw).encode(), sig.encode()):
            raise RatchetBreak("zły podpis raportu")
        try:
            rep = json.loads(body)
        except (ValueError, RecursionError):
            raise RatchetBreak("raport nie jest JSON-em")
        if not isinstance(rep, dict) or rep.get("seq") != rnd["seq"] or rep.get("nonce") != rnd["nonce"]:
            raise RatchetBreak("raport nie odpowiada rundzie")
        results, gap, took = rep.get("results"), rep.get("gap"), rep.get("took")
        if not isinstance(results, list) or len(results) != len(tasks):
            raise RatchetBreak("raport nie odpowiada zadaniom")
        if not all(isinstance(v, int) and not isinstance(v, bool) for v in (gap, took)):
            raise RatchetBreak("raport bez zegara strażnika")
        self.check_hold(g, gap / 1000, time.monotonic() - sent - took / 1000)
        g.key = common.advance(g.key, raw)
        g.seq += 1
        g.pending = None
        g.rounds += 1
        self.rounds += 1
        return results

    def check_hold(self, g, gap, road):
        """Strażnik obserwuje wtedy, gdy dostanie rundę, więc kto umie go wstrzymać albo
        przytrzymać rundę w drodze, ten wybiera chwilę obserwacji. `gap` to najdłuższa przerwa
        we własnym zegarze strażnika, a `road` to czas rundy poza jego pracą."""
        limit = self.cfg["hold_max"]
        if gap > limit:
            self.events.emit("ALARM", "straznik-wstrzymany", guard=g.id, przerwa="%.1fs" % gap)
        if road > limit:
            self.events.emit("ALARM", "runda-przytrzymana", guard=g.id, seq=g.seq + 1, droga="%.1fs" % road)

    async def exchange(self, g, rnd, timeout):
        """Wysyła rundę i czeka na raport, także przez zerwanie i wznowienie połączenia.

        Po `timeout` sekundach bez raportu podnosi alarm ciszy, ale czeka dalej: raport
        z dobrym podpisem po przerwie dowodzi, że to wciąż ten sam strażnik.
        """
        t0 = time.monotonic()
        alarm_at, lost_at = t0 + timeout, t0 + max(timeout, self.cfg["give_up"])
        silent, sent_to = False, None
        while True:
            now = time.monotonic()
            if now >= lost_at:
                raise GuardLost()
            if not silent and now >= alarm_at:
                silent = True
                self.events.emit("ALARM", "cisza", guard=g.id, seq=rnd["seq"], po="%ds" % timeout)
            limit = (lost_at if silent else alarm_at) - now
            cur = g.stream
            if cur is None:
                try:
                    await asyncio.wait_for(g.reconnected.wait(), limit)
                except asyncio.TimeoutError:
                    pass
                g.reconnected.clear()
                continue
            try:
                if sent_to is not cur:
                    await cur.send(rnd)  # każde połączenie szyfruje rundę własnym kluczem
                    sent_to = cur
                rt = g.rtask
                if rt is None:
                    rt = g.rtask = asyncio.ensure_future(cur.recv())
                done, _ = await asyncio.wait({rt}, timeout=limit)
                if not done:
                    continue
                if g.rtask is rt:
                    g.rtask = None
                if rt.cancelled():
                    continue
                msg = rt.result()
            except IO_ERRORS as e:
                if g.stream is cur:
                    self.drop_stream(g)
                    self.events.emit("WARN", "zerwane-polaczenie", guard=g.id, why=type(e).__name__)
                continue
            if msg["t"] != "report":
                raise RatchetBreak("nieoczekiwana wiadomość")
            if silent:
                self.events.emit("WARN", "wznowienie-po-ciszy", guard=g.id, przerwa="%ds" % (time.monotonic() - t0))
            return msg

    # --- zbieranie wzorca ---------------------------------------------------------------

    async def enroll(self, line, g):
        """Strażnik zbiera wzorzec tymi samymi zadaniami, których potem pilnuje. Reszta linii
        w tym czasie czeka."""
        cfg, timeout = self.cfg, self.cfg["enroll_timeout"]
        self.events.emit("INFO", "wzorzec-start", guard=g.id, roots=",".join(cfg["roots"]))
        b = Baseline(cfg["roots"], cfg["exclude"], cfg["argv_free"])
        queue = list(b.roots)
        while queue:
            batch, queue = queue[:40], queue[40:]
            (res,) = await self.round(g, [{"op": "ls", "dirs": batch}], timeout)
            for d, r in zip(batch, res["r"]):
                items = b.listing(d, r)
                if items is None:
                    self.events.emit("WARN", "wzorzec-pominiety-katalog", path=d, why=str(r.get("err")))
                else:
                    queue.extend(b.add_dir(d, items))
        files = b.regular_files()
        i = 0
        while i < len(files):
            batch, size = [], 0
            while i < len(files) and len(batch) < 150 and size < 96 * 1024 * 1024:
                batch.append(files[i])
                size += b.entries[files[i]]["s"]
                i += 1
            (res,) = await self.round(g, [{"op": "hash", "paths": batch, "via": "vfs"}], timeout)
            for p, r in zip(batch, res["r"]):
                if isinstance(r.get("sha"), str):
                    b.set_hash(p, r["sha"])
                else:
                    self.events.emit("WARN", "wzorzec-plik-bez-hasha", path=p, why=str(r.get("err")))
        state, procs = await self.round(g, [{"op": "state"}, {"op": "procs"}], timeout)
        b.state = state["s"]
        for p in b.set_procs(procs["p"], cfg["proc_age"], self.is_guard):
            self.events.emit("WARN", "wzorzec-pominiety-proces", path=p["exe"], what=p["argv"][:200], age=p["age"])
        b.index()
        b.save(self.baseline_path)
        line.proc_ids = None  # ciągłość procesów liczymy od nowego wzorca
        for o in line.born():  # testament mówi o plikach wzorca: do nowego wzorca nowi dziedzice
            line.guards.pop(o.heir, None)
        self.baseline = b
        self.factory = Factory(cfg, b, self.rng)
        self.events.emit(
            "INFO", "wzorzec-gotowy", pliki=len(files), katalogi=len(b.dirs()), procesy=len(b.procs),
            **{name: len(items) for name, items in b.state.items()},
        )

    # --- ocena raportów -----------------------------------------------------------------

    def evaluate(self, line, g, tasks, results, asked):
        for task, res in zip(tasks, results):
            try:
                devs = self.check(line, task, res, asked)
            except BAD_REPORT:
                devs = [("ALARM", "raport-nieczytelny", {"what": task["op"]})]
            for level, kind, fields in devs:
                ident = fields.get("path") or fields.get("what")
                self.events.emit(level, kind, dedupe=(kind, ident, fields.get("via")), guard=g.id, **fields)

    def check(self, line, task, res, asked):
        b, op = self.baseline, task["op"]
        if not isinstance(res, dict):
            raise TypeError("wynik nie jest obiektem")
        if "err" in res:
            return [("ALARM", "zadanie-odrzucone", {"what": "%s: %s" % (op, res["err"])})]
        if op == "hash":
            return [d for path, r in zip(task["paths"], res["r"]) for d in b.check_hash(path, r, task["via"])]
        if op == "ls":
            return [d for path, r in zip(task["dirs"], res["r"]) for d in b.check_ls(path, r)]
        if op == "procs" and task.get("alone"):
            return self.check_alone(res["p"], res["x"])
        if op == "procs":
            out = b.check_procs(res["p"], res["x"], self.cfg["proc_age"], self.is_guard)
            return out + self.check_line(line, res["p"], asked) + self.check_continuity(line, res["p"])
        if op == "conns":
            allowed = [["tcp", self.cfg["public_host"], self.cfg["listen_port"]], *self.cfg["allow_out"]]
            return b.check_conns(res["c"], allowed)
        if op == "state":
            return b.check_state(res["s"])
        if op == "ima":
            return self.check_ima(line, task, res)
        if op == "deeds":
            return self.check_deeds(line, res)
        if op == "fork":
            line.kin.add(res["pid"])  # narodziny strażnika: potomek zgłosi się sam, tu jest tylko jego pid
        return []

    def is_guard(self, p):
        """Proces z kodem strażnika tego nadzorcy. Czy należy do linii, wie tylko nadzorca.
        Strażnik innego nadzorcy jest zwykłym procesem i ocenia go wzorzec.
        Strażnik sam dopisuje sobie `@` do nazwy (agent/src/main.rs)."""
        return p.get("argv") == "@%s/guard %s" % (self.cfg["agent_dir"], self.cfg["agent_etc"])

    def check_alone(self, procs, maps):
        """Ostatnia runda przed restartem: strażnik zapisuje klucz na dysk, więc nie może tam
        żyć nic, co by go przeczytało. Poza linią wolno żyć tylko programom z `last_alive`,
        czyli temu, co kończy system. Każdy z tych procesów ma mieć w pamięci swój plik ze
        wzorca i żadnego kodu spoza plików, a cudzy kod zdradza też plik, który mapuje.
        """
        guard = self.cfg["agent_dir"] + "/guard"
        ours = ("@%s %s" % (guard, self.cfg["agent_etc"]), "%s %s end" % (guard, self.cfg["agent_etc"]))
        out, guards = [], set()
        for p in procs:
            if p["state"] == "Z" and not p.get("live"):
                continue  # zakończony, czeka tylko na odebranie
            exe, argv = p.get("exe"), p.get("argv")
            known = exe in self.cfg["last_alive"] or (exe == guard and argv in ours)
            if not (known and p["own"] and not p["anon"] and p["sha"] == self.baseline.entries.get(exe, {}).get("h")):
                out.append(("ALARM", "restart-ze-swiadkiem", {"path": str(exe), "what": str(argv)[:200], "pid": p["pid"]}))
            elif exe == guard:
                guards.add(p["pid"])
        for path, pid in sorted(maps.items()):
            if pid in guards and path != guard:
                out.append(("ALARM", "restart-ze-swiadkiem", {"path": path, "what": "kod zmapowany przez strażnika", "pid": pid}))
        return out

    def check_line(self, line, procs, asked):
        """Linia i procesy z kodem strażnika mają być tym samym zbiorem.

        O strażniku mówi tu inny strażnik, a nie on sam. Strażnicy, którzy zgłosili się po
        wysłaniu tej rundy, mogli jeszcze nie istnieć w chwili obserwacji.
        """
        out = []
        pids = {g.pid for g in line.born()} | {line.holder}
        for p in procs:
            if self.is_guard(p) and p["pid"] not in pids and p["age"] >= self.cfg["proc_age"]:
                out.append(("ALARM", "falszywy-straznik", {"what": p["argv"][:200], "pid": p["pid"]}))
        by_pid = {p["pid"]: p for p in procs}
        for g in line.born():
            if g.since > asked:
                continue
            p = by_pid.get(g.pid)
            if p is None or p["state"] == "Z":
                out.append(("ALARM", "straznik-martwy", {"what": g.id, "pid": g.pid}))
                line.guards.pop(g.id, None)  # martwy proces nie wróci: linia może od razu urodzić następcę
                g.task.cancel()
            elif p["start"] != g.start or not self.is_guard(p):
                out.append(("ALARM", "straznik-bez-procesu", {"what": g.id, "pid": g.pid}))
            elif p.get("tracer"):
                out.append(("ALARM", "straznik-sledzony", {"what": g.id, "tracer": p["tracer"]}))
            elif p["state"] in ("T", "t"):
                out.append(("ALARM", "straznik-zatrzymany", {"what": g.id, "pid": g.pid, "state": p["state"]}))
        return out

    def check_continuity(self, line, procs):
        """Proces ze wzorca, który pojawił się na nowo. Martwy system nie restartuje usług,
        a usługa uruchomiona ponownie mogła dostać inne środowisko niż ta ze wzorca."""
        ids = {(p["pid"], p["start"]): p for p in procs if "exe" in p and self.baseline.knows(p)}
        if line.proc_ids is None:
            line.proc_ids = set(ids)
            return []
        out = []
        for key, p in ids.items():
            if key not in line.proc_ids and p["age"] >= self.cfg["proc_age"]:
                line.proc_ids.add(key)
                out.append(("ALARM", "proces-zrestartowany", {"path": p["exe"], "what": p["argv"][:200], "pid": p["pid"]}))
        return out

    def check_ima(self, line, task, res):
        """Lista pomiarów jądra tylko rośnie. Kilku strażników czyta ją na zmianę, więc
        liczy się raport, który zaczyna dokładnie tam, gdzie skończył poprzedni."""
        n, entries = res["n"], res["e"]
        if not isinstance(n, int) or not isinstance(entries, list):
            raise TypeError("zła lista pomiarów")
        if n < line.ima_seen:
            line.ima_seen = 0
            return [("ALARM", "ima-lista-cofnieta", {"what": "było %d, jest %d" % (task["skip"], n)})]
        if task["skip"] != line.ima_seen:
            return []
        line.ima_seen += len(entries)
        return self.baseline.check_ima(entries, self.ima_ignore)

    def check_deeds(self, line, res):
        """Czyny procesów zapisane przez jądro: każdy ma być wyjaśniony w `deed_known`.
        Każdy strażnik czyta zapisy osobno, więc ten sam czyn przychodzi od każdego z nich."""
        out = [("ALARM", "audyt-zmieniony", {"what": str(text)[:200]}) for text in res["c"]]
        if res["over"]:
            out.append(("ALARM", "czyny-zgubione", {"what": "strażnik nie nadążył z odczytem"}))
        for name, pid, ppid, uid, ses, exe, what in res["e"]:
            if not all(isinstance(v, str) for v in (name, exe, what)):
                raise TypeError("zły zapis audytu")
            if name not in self.cfg["deeds"]:
                continue  # zapis, o który prosił inny nadzorca tej instancji
            if name == "socket" and pid in line.kin:
                continue  # jedyny czyn strażnika: połączenie z nadzorcą
            if name == "write" and what.startswith("/") and not self.baseline.covers(what):
                continue  # zapis poza wzorcem; zapis bez znanej ścieżki zostaje
            if not any(n == name and e.fullmatch(exe) and w.fullmatch(what) for n, e, w in self.deed_known):
                # `ses` to numer logowania, z którego proces wyrasta: zostaje przy nim także po odpięciu od sesji
                who = {"pid": pid, "ppid": ppid, "uid": uid, "ses": None if ses == NO_SESSION else ses}
                out.append(("ALARM", "czyn-niewyjasniony", {"call": name, "path": exe, "what": what[:200], **who}))
        return out
