"""Nadzorca: przyjmuje połączenia z instancji, prowadzi rundy strażników, ocenia raporty.

Wszystko, co przychodzi z instancji, jest niezaufane: ramki mają limit rozmiaru, każda
wartość jest sprawdzana przed użyciem, a błąd formatu jest zdarzeniem, nie wyjątkiem.
"""

import asyncio
import hmac
import json
import random
import secrets
import ssl
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "agent"))

import common  # noqa: E402
from baseline import Baseline  # noqa: E402
from factory import Factory  # noqa: E402

IO_ERRORS = (OSError, asyncio.IncompleteReadError, common.ProtocolError)
BAD_REPORT = (KeyError, TypeError, ValueError, AttributeError, IndexError)


class RatchetBreak(Exception):
    pass


class GuardLost(Exception):
    pass


async def read_frame(reader):
    n = common.frame_len(await reader.readexactly(4))
    return common.parse(await reader.readexactly(n))


class Events:
    """Dziennik zdarzeń: wszystko do pliku JSONL, na ekran bez powtórek."""

    def __init__(self, path):
        self.file = open(path, "a", buffering=1)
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
        print("%s %-5s %s %s" % (ts[11:19], level, kind, text), flush=True)


class Guard:
    def __init__(self, gid, key, pid, start, reader, writer):
        self.id, self.key = gid, key
        self.auth = common.derive(key, b"auth")  # dowód tożsamości przy nowym połączeniu
        self.pid, self.start = pid, start
        self.reader, self.writer = reader, writer
        self.seq = 0
        self.rounds = 0
        self.alive = True
        self.since = time.monotonic()
        self.reconnected = asyncio.Event()
        self.rtask = None
        self.task = None


class Supervisor:
    def __init__(self, cfg, state_dir):
        self.cfg = cfg
        self.state = Path(state_dir)
        self.rng = random.SystemRandom()
        self.events = Events(self.state / "events.jsonl")
        self.baseline_path = str(self.state / "baseline.json")
        self.baseline = Baseline.load(self.baseline_path)
        self.factory = Factory(cfg, self.baseline, self.rng) if self.baseline else None
        self.guards = {}
        self.births = {}  # zapowiedziane narodziny: id potomka -> klucz, rodzic, termin
        self.lines = 0  # ile linii strażników zaczęło się, odkąd działa nadzorca
        self.root_pid = None  # proces, który trzyma usługę przy życiu; nie jest strażnikiem
        self.proc_ids = None  # (pid, start) procesów ze wzorca widzianych od początku linii
        self.rounds = 0
        self.counter = 0

    # --- sieć -----------------------------------------------------------------------

    def tls_context(self):
        pki = self.state / "pki"
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_cert_chain(pki / "supervisor.crt", pki / "supervisor.key")
        ctx.load_verify_locations(pki / "agent.crt")
        return ctx

    async def serve(self):
        self.tls = self.tls_context()
        server = await asyncio.start_server(self.on_conn, self.cfg["listen_host"], self.cfg["listen_port"])
        mode = "pilnowanie" if self.baseline else "brak wzorca, pierwszy strażnik go zbierze"
        self.events.emit("INFO", "nadzorca-start", port=self.cfg["listen_port"], tryb=mode)
        ticker = asyncio.create_task(self.ticker())
        try:
            async with server:
                await server.serve_forever()
        finally:
            ticker.cancel()

    async def on_conn(self, reader, writer):
        ip = writer.get_extra_info("peername")[0]
        if ip not in self.cfg["agent_ips"]:
            # port jest wystawiony na świat: obcy adres odpada jeszcze przed TLS
            self.events.emit("WARN", "obce-polaczenie", dedupe=("ip", ip), ip=ip)
            writer.close()
            return
        try:
            await writer.start_tls(self.tls, ssl_handshake_timeout=10)
            hello = await asyncio.wait_for(read_frame(reader), 10)
        except (*IO_ERRORS, asyncio.TimeoutError) as e:
            self.events.emit("WARN", "nieudane-polaczenie", ip=ip, why=type(e).__name__)
            writer.close()
            return
        try:
            if hello["t"] == "genesis":
                await self.genesis(reader, writer, hello)
            elif hello["t"] == "guard":
                await self.guard_prove(reader, writer, hello)
            else:
                writer.close()
        except IO_ERRORS:
            writer.close()

    async def ticker(self):
        n = 0
        while True:
            await asyncio.sleep(10)
            n += 1
            now = time.monotonic()
            for gid, b in list(self.births.items()):
                if now > b["expires"]:
                    del self.births[gid]
                    self.events.emit("WARN", "narodziny-nieudane", guard=gid, parent=b["parent"].id)
            if n % 6 == 0:
                self.status()

    def status(self):
        guards = " ".join("%s:%d" % (g.id, g.rounds) for g in self.guards.values())
        cover = ""
        if self.factory:
            d = self.factory.files
            cover = " pliki=%d%% przejścia=%d" % (100 * d.progress(), max(d.passes, 0))
            if d.last_pass_secs:
                cover += " ostatnie=%ds" % d.last_pass_secs
        c = self.events.counts
        print(
            "--- strażnicy: %s | rundy=%d%s | WARN=%d ALARM=%d"
            % (guards or "brak", self.rounds, cover, c["WARN"], c["ALARM"]),
            flush=True,
        )

    # --- linia strażników -------------------------------------------------------------

    async def genesis(self, reader, writer, hello):
        """Początek linii: jedyny strażnik, który powstaje z plików instancji i dostaje klucz
        na słowo certyfikatu. Dlatego każdy początek poza pierwszym jest alarmem: poprzednia
        linia przepadła razem ze swoją ciągłością, niezależnie od tego, kto zaczyna nową.
        """
        pid, start, root = hello.get("pid"), hello.get("start"), hello.get("root")
        if not all(isinstance(v, int) and not isinstance(v, bool) for v in (pid, start, root)):
            writer.close()
            return
        if self.lines:
            self.events.emit("ALARM", "linia-przerwana", guards=len(self.alive()), pid=pid)
        self.lines += 1
        for g in self.alive():
            g.task.cancel()
        self.births.clear()
        self.root_pid, self.proc_ids = root, None
        if self.factory:
            self.factory.ima_seen = 0  # po restarcie instancji lista pomiarów zaczyna się od nowa
        self.counter += 1
        gid, key = "g%d" % self.counter, secrets.token_bytes(32)
        writer.write(common.pack({"t": "init", "guard_id": gid, "k0": key.hex()}))
        await writer.drain()
        self.admit(gid, key, pid, start, reader, writer, "dysk")

    def alive(self):
        return [g for g in self.guards.values() if g.alive]

    def want_birth(self):
        """Czy w tej rundzie ma się urodzić potomek. Linia sama dopełnia się do zadanej liczby."""
        return self.baseline is not None and len(self.alive()) + len(self.births) < self.cfg["guards"]

    def announce_birth(self, g):
        """Zadanie narodzin. Klucz potomka wynika z klucza rodzica w tej rundzie, więc zna go
        tylko rodzic i nadzorca: nie przechodzi przez sieć ani przez dysk."""
        self.counter += 1
        gid, salt = "g%d" % self.counter, secrets.token_hex(16)
        self.births[gid] = {
            "key": common.derive(g.key, b"child" + bytes.fromhex(salt)), "parent": g, "pid": None,
            "expires": time.monotonic() + self.cfg["round_timeout"] + 30,
        }
        return {"op": "fork", "id": gid, "salt": salt}

    def admit(self, gid, key, pid, start, reader, writer, origin):
        g = Guard(gid, key, pid, start, reader, writer)
        self.guards[g.id] = g
        self.events.emit("INFO", "straznik-start", guard=g.id, pid=pid, z=origin)
        g.task = asyncio.create_task(self.guard_life(g))

    async def guard_prove(self, reader, writer, hello):
        """Każde połączenie strażnika po początku linii: nowo narodzonego i wracającego po zerwaniu.

        Sam certyfikat instancji tu nie wystarcza, bo root może go przeczytać z dysku.
        Trzeba odpowiedzieć na świeżą liczbę kluczem, który istnieje tylko w pamięci strażnika.
        """
        gid = hello.get("guard_id")
        g = self.guards.get(gid) if isinstance(gid, str) else None
        b = self.births.get(gid) if isinstance(gid, str) else None
        if (g is None or not g.alive) and b is None:
            # zwykle strażnik sprzed restartu nadzorcy: jego klucza już nie znamy
            self.events.emit("WARN", "nieznany-straznik", guard=str(gid)[:16])
            writer.write(common.pack({"t": "unknown"}))
            writer.close()
            return
        auth = g.auth if g else common.derive(b["key"], b"auth")
        nonce = secrets.token_hex(16)
        writer.write(common.pack({"t": "challenge", "nonce": nonce}))
        try:
            await writer.drain()
            msg = await asyncio.wait_for(read_frame(reader), 10)
        except (*IO_ERRORS, asyncio.TimeoutError):
            writer.close()
            return
        pid, start, sig = msg.get("pid"), msg.get("start"), msg.get("mac")
        good = isinstance(sig, str) and hmac.compare_digest(common.proof(auth, nonce, pid, start).encode(), sig.encode())
        if not good or not isinstance(pid, int) or not isinstance(start, int):
            self.events.emit("ALARM", "falszywy-dowod", guard=str(gid)[:16])
            writer.close()
            return
        if g:  # wraca po zerwanym połączeniu: musi być tym samym procesem
            same = g.alive and (pid, start) == (g.pid, g.start)
        else:  # nowo narodzony: rodzic, jeśli już zdał raport, musiał widzieć ten sam pid
            same = self.births.pop(gid, None) is not None and b["pid"] in (None, pid)
        if not same:
            self.events.emit("ALARM", "straznik-podmieniony", what=str(gid)[:16], pid=pid)
            writer.close()
        elif g:
            self.drop_stream(g)
            g.reader, g.writer = reader, writer
            g.reconnected.set()
        else:
            self.admit(gid, b["key"], pid, start, reader, writer, b["parent"].id)

    # --- rundy ------------------------------------------------------------------------

    def drop_stream(self, g):
        if g.rtask is not None:
            g.rtask.cancel()
            g.rtask = None
        if g.writer is not None:
            g.writer.close()
        g.reader = g.writer = None

    async def guard_life(self, g):
        try:
            if self.baseline is None:
                await self.enroll(g)
            while True:
                peers = [o for o in self.guards.values() if o is not g and o.alive]
                tasks = self.factory.tasks(peers)
                if self.want_birth():
                    tasks.append(self.announce_birth(g))
                asked = time.monotonic()
                results = await self.round(g, tasks, self.cfg["round_timeout"])
                self.evaluate(g, tasks, results, asked)
                await asyncio.sleep(self.rng.uniform(*self.cfg["round_interval"]))
        except RatchetBreak as e:
            self.events.emit("ALARM", "zapadka-peknieta", guard=g.id, seq=g.seq, why=str(e))
        except GuardLost:
            self.events.emit("ALARM", "straznik-utracony", guard=g.id, seq=g.seq)
        except BAD_REPORT as e:
            self.events.emit("ALARM", "raport-nieczytelny", guard=g.id, why=type(e).__name__)
        except IO_ERRORS:
            pass
        except asyncio.CancelledError:
            pass
        finally:
            g.alive = False
            self.drop_stream(g)
            self.guards.pop(g.id, None)

    async def round(self, g, tasks, timeout):
        """Jeden obrót zapadki: zadania, podpisany raport, nowy klucz."""
        rnd = {"t": "round", "seq": g.seq + 1, "nonce": secrets.token_hex(16), "tasks": tasks}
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
        results = rep.get("results")
        if not isinstance(results, list) or len(results) != len(tasks):
            raise RatchetBreak("raport nie odpowiada zadaniom")
        g.key = common.advance(g.key, raw)
        g.seq += 1
        g.rounds += 1
        self.rounds += 1
        return results

    async def exchange(self, g, rnd, timeout):
        """Wysyła rundę i czeka na raport, także przez zerwanie i wznowienie połączenia.

        Po `timeout` sekundach bez raportu podnosi alarm ciszy, ale czeka dalej: raport
        z dobrym podpisem po przerwie dowodzi, że to wciąż ten sam strażnik.
        """
        frame = common.pack(rnd)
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
            cur = g.writer
            if cur is None:
                try:
                    await asyncio.wait_for(g.reconnected.wait(), limit)
                except asyncio.TimeoutError:
                    pass
                g.reconnected.clear()
                continue
            try:
                if sent_to is not cur:
                    cur.write(frame)
                    await cur.drain()
                    sent_to = cur
                rt = g.rtask
                if rt is None:
                    rt = g.rtask = asyncio.ensure_future(read_frame(g.reader))
                done, _ = await asyncio.wait({rt}, timeout=limit)
                if not done:
                    continue
                if g.rtask is rt:
                    g.rtask = None
                if rt.cancelled():
                    continue
                msg = rt.result()
            except IO_ERRORS as e:
                if g.writer is cur:
                    self.drop_stream(g)
                    self.events.emit("WARN", "zerwane-polaczenie", guard=g.id, why=type(e).__name__)
                continue
            if msg["t"] != "report":
                raise RatchetBreak("nieoczekiwana wiadomość")
            if silent:
                self.events.emit("WARN", "wznowienie-po-ciszy", guard=g.id, przerwa="%ds" % (time.monotonic() - t0))
            return msg

    # --- zbieranie wzorca ---------------------------------------------------------------

    async def enroll(self, g):
        """Pierwszy strażnik zbiera wzorzec tymi samymi zadaniami, których potem pilnuje."""
        cfg, timeout = self.cfg, self.cfg["enroll_timeout"]
        self.events.emit("INFO", "wzorzec-start", guard=g.id, roots=",".join(cfg["roots"]))
        b = Baseline()
        b.roots = list(cfg["roots"])
        b.exclude = list(cfg["exclude"])
        b.argv_free = list(cfg["argv_free"])
        b.skip_ok = list(cfg["skip_ok"])
        for root in b.roots:
            b.entries[root] = {"m": None}
        queue = list(cfg["roots"])
        while queue:
            batch, queue = queue[:40], queue[40:]
            (res,) = await self.round(g, [{"op": "ls", "dirs": batch}], timeout)
            for d, r in zip(batch, res["r"]):
                if "e" not in r:
                    if not (d in b.roots and r.get("err") == "ENOENT"):  # korzeń, którego nie ma, jest pusty
                        self.events.emit("WARN", "wzorzec-pominiety-katalog", path=d, why=str(r.get("err")))
                    continue
                queue.extend(b.add_dir(d, r["e"]))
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
        socks, mods, procs, kern = await self.round(
            g, [{"op": "socks"}, {"op": "mods"}, {"op": "procs"}, {"op": "kern"}], timeout
        )
        b.socks, b.mods, b.kern = socks["l"], mods["m"], kern["k"]
        b.set_mounts(kern["mnt"])
        b.set_procs(procs["p"], self.is_guard)
        b._index()
        b.save(self.baseline_path)
        self.baseline = b
        self.factory = Factory(cfg, b, self.rng)
        self.events.emit(
            "INFO", "wzorzec-gotowy", pliki=len(files), katalogi=len(b.dirs()), nasluchy=len(b.socks), moduly=len(b.mods),
            procesy=len(b.procs),
        )

    # --- ocena raportów -----------------------------------------------------------------

    def evaluate(self, g, tasks, results, asked):
        for task, res in zip(tasks, results):
            try:
                devs = self.check(g, task, res, asked)
            except BAD_REPORT:
                devs = [("ALARM", "raport-nieczytelny", {"what": task["op"]})]
            for level, kind, fields in devs:
                ident = fields.get("path") or fields.get("what")
                self.events.emit(level, kind, dedupe=(kind, ident, fields.get("via")), guard=g.id, **fields)

    def check(self, g, task, res, asked):
        b, op = self.baseline, task["op"]
        if not isinstance(res, dict):
            raise TypeError("wynik nie jest obiektem")
        if "err" in res and op != "hash":
            return [("ALARM", "zadanie-odrzucone", {"what": "%s: %s" % (op, res["err"])})]
        if op == "hash":
            out = []
            for path, r in zip(task["paths"], res["r"]):
                out += b.check_hash(path, r, task["via"])
            return out
        if op == "ls":
            out = []
            for d, r in zip(task["dirs"], res["r"]):
                out += b.check_ls(d, r)
            return out
        if op == "procs":
            pids = {o.pid for o in self.guards.values()} | {self.root_pid}
            out = b.check_procs(res["p"], res["x"], self.cfg["proc_age"], self.is_guard, pids)
            return out + self.check_guard_procs(res["p"], asked) + self.check_continuity(res["p"])
        if op == "conns":
            allowed = [["tcp", self.cfg["public_host"], self.cfg["listen_port"]], *self.cfg["allow_out"]]
            return b.check_conns(res["c"], allowed)
        if op == "kern":
            return b.check_kern(res["k"]) + b.check_mounts(res["mnt"])
        if op == "socks":
            return b.check_socks(res["l"])
        if op == "mods":
            return b.check_mods(res["m"])
        if op == "fork":
            return self.check_birth(g, task, res)
        if op == "ima":
            return self.check_ima(task, res)
        if op == "peer":
            return self.check_peers(task["ids"], res["r"])
        return []

    def is_guard(self, p):
        """Strażnika poznajemy po wierszu poleceń, a potem pytamy, czy należy do linii."""
        return p["argv"].endswith(" " + self.cfg["agent_dir"] + "/guard.py")

    def check_guard_procs(self, procs, asked):
        """Każdy strażnik musi być żywym procesem z kodem strażnika.

        O tym, czy nim jest, mówi tu inny strażnik, a nie on sam. Strażnicy, którzy
        zgłosili się po wysłaniu tej rundy, mogli jeszcze nie istnieć w chwili obserwacji.
        """
        by_pid = {p["pid"]: p for p in procs}
        out = []
        for o in self.guards.values():
            if not o.alive or o.since > asked:
                continue
            p = by_pid.get(o.pid)
            if p is None or p["start"] != o.start or not self.is_guard(p):
                out.append(("ALARM", "straznik-bez-procesu", {"what": o.id, "pid": o.pid}))
        return out

    def check_continuity(self, procs):
        """Proces ze wzorca, który pojawił się na nowo. Martwy system nie restartuje usług,
        a usługa uruchomiona ponownie mogła dostać inne środowisko niż ta ze wzorca."""
        known = {tuple(sig) for *sig, _n in self.baseline.procs}
        ids = {(p["pid"], p["start"]): p for p in procs if self.baseline._sig(p) in known}
        if self.proc_ids is None:
            self.proc_ids = set(ids)
            return []
        out = []
        for key, p in ids.items():
            if key not in self.proc_ids and p["age"] >= self.cfg["proc_age"]:
                self.proc_ids.add(key)
                out.append(("ALARM", "proces-zrestartowany", {"path": p["exe"], "what": p["argv"][:200], "pid": p["pid"]}))
        return out

    def check_birth(self, g, task, res):
        """Rodzic podaje pid potomka. Potomek zgłasza się sam i musi podać ten sam."""
        pid = res["pid"]
        if not isinstance(pid, int):
            raise TypeError("zły pid potomka")
        b = self.births.get(task["id"])
        if b is not None:
            b["pid"] = pid
            return []
        o = self.guards.get(task["id"])
        if o is not None and o.pid != pid:
            return [("ALARM", "straznik-podmieniony", {"what": o.id, "pid": o.pid})]
        return []

    def check_ima(self, task, res):
        """Lista pomiarów jądra tylko rośnie. Kilku strażników czyta ją na zmianę, więc
        liczy się raport, który zaczyna dokładnie tam, gdzie skończył poprzedni."""
        f = self.factory
        n, entries = res["n"], res["e"]
        if not isinstance(n, int) or not isinstance(entries, list):
            raise TypeError("zła lista pomiarów")
        if n < f.ima_seen:
            f.ima_seen = 0
            return [("ALARM", "ima-lista-cofnieta", {"what": "było %d, jest %d" % (task["skip"], n)})]
        if task["skip"] != f.ima_seen:
            return []
        f.ima_seen += len(entries)
        return self.baseline.check_ima(entries, self.cfg["ima_ignore"])


    def check_peers(self, ids, results):
        """Strażnicy pilnują siebie nawzajem: co jeden widzi o drugim, a co nadzorca wie."""
        out = []
        for gid, r in zip(ids, results):
            o = self.guards.get(gid)
            if o is None or not o.alive:
                continue  # zdążył przejść na emeryturę
            if not r["alive"]:
                out.append(("ALARM", "straznik-martwy", {"what": gid, "pid": o.pid}))
                o.task.cancel()  # martwy proces nie wróci: linia może od razu urodzić następcę
            elif r["start"] != o.start:
                out.append(("ALARM", "straznik-podmieniony", {"what": gid, "pid": o.pid}))
            elif r["tracer"] != 0:
                out.append(("ALARM", "straznik-sledzony", {"what": gid, "tracer": r["tracer"]}))
            elif r["state"] in ("T", "t", "Z"):
                out.append(("ALARM", "straznik-zatrzymany", {"what": gid, "pid": o.pid, "state": r["state"]}))
        return out
