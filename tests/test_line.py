"""Cała droga na jednej maszynie: prawdziwy nadzorca i prawdziwa linia strażników.

    python3 -m unittest discover tests

Sprawdza to, czego nie widać z czytania jednej strony protokołu: narodziny, dowód klucza,
wznowienie połączenia i początek nowej linii. Wymaga Linuksa 5.6+.
"""

import asyncio
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "supervisor"))

import common  # noqa: E402
import main  # noqa: E402
from baseline import Baseline  # noqa: E402
from core import Front, Supervisor  # noqa: E402

GUARDS = 3
TARGET = os.uname().machine + "-unknown-linux-musl"  # ten sam statyczny program, który idzie na instancję
GUARD = ROOT / "agent" / "target" / TARGET / "release" / "guard"
DEEDS = ["exec", "mount", "swap", "module", "bpf", "ptrace", "boot", "fanotify", "setns", "socket", "prctl_mm", "write"]


def cargo(*args):
    return subprocess.run(["cargo", *args, "--quiet", "--release", "--target", TARGET], cwd=ROOT / "agent", capture_output=True, text=True)


def setUpModule():
    built = cargo("build")
    assert built.returncode == 0, built.stderr


def task(**what):
    """Jedno zadanie wykonane przez strażnika, bez linii."""
    done = subprocess.run([GUARD, "/", json.dumps(what)], capture_output=True, check=True)
    return json.loads(done.stdout)


def start(etc):
    """To, co na instancji robi systemd: uruchamia linię w osobnej grupie procesów."""
    return subprocess.Popen([GUARD, etc], start_new_session=True)


def stop(service):
    try:
        os.killpg(service.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    service.wait()


def read_frame(sock):
    def read(n):
        buf = b""
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("połączenie zamknięte")
            buf += chunk
        return buf

    return read(common.frame_len(read(4)))


def connect(etc, guard_id, me):
    """Ktoś, kto ma pliki linii z dysku, łączy się jako strażnik `guard_id`.
    Zwraca gniazdo albo None, gdy nadzorca takiego strażnika nie zna."""
    cfg = json.loads((etc / "agent.json").read_text())
    key = bytes.fromhex((etc / "instance.key").read_text())
    sock = socket.create_connection((cfg["host"], cfg["port"]), timeout=15)
    priv, pub = common.keypair()
    sock.sendall(common.pack({"t": "hello", "line": common.line_id(key), "guard": guard_id, "e": pub}))
    reply = common.parse(read_frame(sock))
    if reply["t"] == "unknown":
        sock.close()
        return None
    dh = common.shared(priv, reply["e"]) + common.shared(priv, (etc / "supervisor.pub").read_text())
    sock.sendall(common.Channel(common.session(key, pub, reply["e"], dh), guard_side=True).seal({"t": "me", **me}))
    return sock


# --- audyt jądra: tyle, ile test potrzebuje, żeby po sobie posprzątać ----------------------

AUDIT_GET, AUDIT_SET, AUDIT_ADD_RULE, AUDIT_DEL_RULE, AUDIT_LIST_RULES = 1000, 1001, 1011, 1012, 1013
AUDIT_FIELDS = ((1, 1), (16, 5), (32, 9))  # włączenie, długość kolejki, czekanie: [bit, miejsce w stanie]


def audit(kind, payload=b"", dump=False):
    """Jedna rozmowa z audytem: treści odpowiedzi."""
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 9) as s:
        s.settimeout(5)
        flags = 1 | (4 if payload else 0) | (0x300 if dump else 0)
        s.send(struct.pack("=IHHII", 16 + len(payload), kind, flags, 1, 0) + payload)
        out = []
        while True:
            data = s.recv(65536)
            while len(data) >= 16:
                n, t = struct.unpack_from("=IH", data)
                body, data = data[16:n], data[(n + 3) & ~3:]
                if t == 2 and struct.unpack_from("=i", body)[0]:
                    raise OSError(-struct.unpack_from("=i", body)[0], "audyt odmówił")
                if t not in (2, 3):
                    out.append(body)
                if t in (2, 3) or not (payload or dump):
                    return out


def audit_rules():
    return audit(AUDIT_LIST_RULES, dump=True)


def audit_before():
    """Stan i reguły audytu sprzed testu albo None, gdy zapisów jądra nie da się tu sprawdzić."""
    if os.geteuid() != 0 or os.uname().machine not in ("x86_64", "aarch64"):
        return None
    try:
        return struct.unpack_from("=11I", audit(AUDIT_GET)[0].ljust(44, b"\0")), audit_rules()
    except OSError:
        return None


def audit_restore(status, rules):
    """Cofa to, co strażnik ustawił w jądrze tej maszyny."""
    for rule in audit_rules():
        if rule not in rules:
            audit(AUDIT_DEL_RULE, rule)
    for bit, at in AUDIT_FIELDS:
        fields = [0] * 11
        fields[0], fields[at] = bit, status[at]
        audit(AUDIT_SET, struct.pack("=11I", *fields))


def wait(cond, why, timeout=20):
    end = time.monotonic() + timeout
    while not cond():
        if time.monotonic() > end:
            raise AssertionError(why)
        time.sleep(0.05)


class Guard(unittest.TestCase):
    def test_guard_passes_its_own_tests(self):
        """Składanie czynów z zapisów jądra i JSON strażnika są sprawdzane w jego kodzie."""
        done = cargo("test")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)


class Hidden(unittest.TestCase):
    def test_process_with_dead_main_thread_is_seen(self):
        """Proces, którego wątek główny skończył pracę, wygląda w /proc jak zakończony: bez pliku,
        bez wiersza poleceń, bez mapowań. Działa dalej, więc nie może ujść ocenie."""
        code = "import ctypes,threading,time\nthreading.Thread(target=time.sleep,args=(60,)).start()\n" \
               "print(flush=True)\nctypes.CDLL(None).pthread_exit(None)"
        child = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE)
        self.addCleanup(child.wait)
        self.addCleanup(child.kill)
        self.addCleanup(child.stdout.close)
        child.stdout.readline()
        seen = lambda: next(p for p in task(op="procs")["p"] if p["pid"] == child.pid)
        wait(lambda: seen()["state"] == "Z", "wątek główny nie skończył pracy")
        judge = lambda p: [kind for _, kind, _ in Baseline().check_procs([dict(p, age=1000)], {}, 180, lambda p: False)]
        self.assertNotIn("exe", seen())
        self.assertEqual(judge(seen()), ["proces-bez-pliku"])
        self.assertEqual(judge(dict(seen(), live=False)), [])  # naprawdę zakończony, czeka tylko na rodzica


class Hello(unittest.TestCase):
    def test_instance_key_alone_does_not_make_a_supervisor(self):
        """Kto zna klucz instancji, ale nie stały klucz nadzorcy, nie przeczyta pierwszej ramki strażnika."""
        secret = b"k" * 32
        real, pub = common.keypair()
        fake, _ = common.keypair()
        server = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(server.close)

        def first_frame(key):
            etc = Path(tempfile.mkdtemp())  # każda linia ma swój katalog, a z nim swój zamek
            self.addCleanup(shutil.rmtree, etc)
            (etc / "agent.json").write_text(json.dumps({"host": "127.0.0.1", "port": server.getsockname()[1]}))
            (etc / "instance.key").write_text(secret.hex())
            (etc / "supervisor.pub").write_text(pub)
            self.addCleanup(stop, start(etc))
            conn = server.accept()[0]
            self.addCleanup(conn.close)
            reply, channel = common.answer(common.parse(read_frame(conn)), secret, key)
            conn.sendall(common.pack(reply))
            return channel.open(read_frame(conn))

        self.assertEqual(first_frame(real)["t"], "me")
        with self.assertRaises(common.ProtocolError):
            first_frame(fake)


class Line(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, cls.tmp)
        cls.tree, state, etc = cls.tmp / "tree", cls.tmp / "state", cls.tmp / "etc"
        home, other = cls.tmp / "instancje" / "proba", cls.tmp / "instancje" / "druga"
        cls.etc_other = cls.tmp / "etc-druga"  # druga instancja: te same ustawienia, własny klucz
        for d in (cls.tree, state, etc, cls.etc_other, home, other):
            d.mkdir(parents=True)
        for i in range(5):
            (cls.tree / ("f%d" % i)).write_text("plik %d\n" % i)

        null = open(os.devnull, "w")
        cls.addClassCleanup(null.close)
        cls.enterClassContext(unittest.mock.patch("sys.stdout", null))  # dziennik nadzorcy czytamy z pliku
        for d in (home, other):
            (d / "config.json").write_text("{}")
        cls.enterClassContext(unittest.mock.patch.multiple(main, STATE=state, INSTANCES=home.parent))
        main.cmd_keys()
        (etc / "policy.json").write_text('{"allow": ["/"]}')

        cls.audit = audit_before()
        if cls.audit:
            cls.addClassCleanup(audit_restore, *cls.audit)
        cfg = dict(main.DEFAULTS, listen_host="127.0.0.1", listen_port=0, agent_ips=["127.0.0.1"],
                   public_host="127.0.0.1", agent_dir=str(GUARD.parent), agent_etc=str(etc), roots=[str(cls.tree), str(cls.tree / "przerwa")], gap=[str(cls.tree / "przerwa")], exclude=[],
                   guards=GUARDS, round_interval=[0.05, 0.2], round_timeout=5, hold_max=1,
                   deeds=DEEDS if cls.audit else [],
                   deed_known=[["exec", "/**", "** znany-czyn"], ["write", "/**", "**/znany-czyn"]])
        cls.cfg, cls.home = cfg, home
        cls.sup = Supervisor(cfg, home / "state", "proba")
        cls.other = Supervisor(cfg, other / "state", "druga")
        cls.front = front = Front(cfg, state, [cls.sup, cls.other])
        cls.loop = asyncio.new_event_loop()
        ready = threading.Event()

        async def serve():
            server = await asyncio.start_server(front.on_conn, "127.0.0.1", 0)
            cls.port = server.sockets[0].getsockname()[1]
            cfg["listen_port"] = cls.port
            ready.set()
            await asyncio.gather(server.serve_forever(), cls.sup.run())

        threading.Thread(target=lambda: cls.loop.run_until_complete(serve()), daemon=True).start()
        ready.wait(5)
        for d, keys in ((etc, home / "state" / "keys"), (cls.etc_other, other / "state" / "keys")):
            # to, co deploy.sh kładzie w /etc/guardian
            for src in (keys / "instance.key", state / "keys" / "supervisor.pub"):
                shutil.copy(src, d)
            (d / "agent.json").write_text(json.dumps({"host": "127.0.0.1", "port": cls.port}))
        cls.etc = etc
        cls.services = []
        cls.addClassCleanup(cls.stop_services)
        cls.start_service(etc)
        wait(lambda: len(cls.sup.born()) == GUARDS, "linia nie urosła do zadanej liczby")

    @classmethod
    def start_service(cls, etc):
        cls.services.append(start(etc))

    @classmethod
    def stop_services(cls):
        for service in cls.services:
            stop(service)

    def events(self):
        with open(self.sup.state / "events.jsonl") as f:
            return [json.loads(line) for line in f]

    def kinds(self):
        return [e["kind"] for e in self.events()]

    def saw(self, kind):
        wait(lambda: kind in self.kinds(), "brak zdarzenia " + kind)

    def test_1_line_grows_from_one_guard(self):
        """Z dysku powstaje jeden strażnik, reszta rodzi się z niego, bez żadnego alarmu o linii."""
        self.assertEqual([g.origin for g in self.sup.born()].count("dysk"), 1)
        alarms = {"linia-przerwana", "straznik-podmieniony", "falszywy-dowod", "zapadka-peknieta", "zadanie-odrzucone"}
        alarms |= {"straznik-wstrzymany", "runda-przytrzymana"}
        self.assertFalse(alarms & set(self.kinds()))

    def test_2_changed_file_is_seen(self):
        (self.tree / "f1").write_text("zmiana\n")
        self.saw("zmieniona-tresc")

    def test_2_every_deed_is_seen(self):
        """Czyn jest zapisany w chwili, gdy się dzieje: proces może żyć ułamek sekundy, plik
        wrócić do dawnej treści, a gniazdo zniknąć, zanim strażnik zrobi następną próbkę."""
        if not self.audit:
            self.skipTest("zapis czynów wymaga roota i jądra z audytem")
        for name in ("obcy", "znany"):
            subprocess.run(["/bin/sh", "-c", "exit 0 # %s-czyn" % name])
            (self.tree / (name + "-czyn")).write_text("x")
            (self.tree / (name + "-czyn")).unlink()
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM).close()
        deeds = lambda: {(e["call"], e["what"]) for e in self.events() if e["kind"] == "czyn-niewyjasniony"}
        want = {("exec", "/bin/sh -c exit 0 # obcy-czyn"), ("write", str(self.tree / "obcy-czyn")), ("socket", "inet dgram")}
        wait(lambda: want <= deeds(), "czyn nie został zapisany")
        self.assertFalse([what for _, what in deeds() if what.endswith("znany-czyn")])
        guards = {g.pid for g in self.sup.born()}  # połączenie strażnika z nadzorcą nie jest obcym czynem
        self.assertFalse([e for e in self.events() if e["kind"] == "czyn-niewyjasniony" and e["pid"] in guards])
        self.assertFalse({"czyny-zgubione", "audyt-zmieniony", "nowy-stan-jadra"} & set(self.kinds()))

    def test_2_held_guard_is_seen_by_its_own_clock(self):
        """Wstrzymany strażnik nie obserwuje. Po wznowieniu sam mówi, jak długo stał."""
        victim = self.sup.born()[0]
        os.kill(victim.pid, signal.SIGSTOP)
        time.sleep(1.5)
        os.kill(victim.pid, signal.SIGCONT)
        self.saw("straznik-wstrzymany")
        rounds = victim.rounds
        wait(lambda: victim.rounds > rounds + 2, "strażnik nie wrócił do pracy po wstrzymaniu")

    def test_2_silenced_deeds_are_an_alarm(self):
        """Wyłączenie zapisu zostawia ślad w samym zapisie, a jego brak widać w stanie jądra."""
        if not self.audit:
            self.skipTest("zapis czynów wymaga roota i jądra z audytem")
        rule = next(r for r in audit_rules() if r not in self.audit[1])  # jedna z reguł strażnika
        audit(AUDIT_DEL_RULE, rule)
        self.saw("audyt-zmieniony")
        self.saw("nowy-stan-jadra")
        audit(AUDIT_ADD_RULE, rule)

    def test_3_instances_do_not_mix(self):
        """Ten sam port, inny klucz instancji: połączenie trafia do swojej instancji i tylko do niej."""
        victim = self.sup.born()[0]
        self.assertIsNone(connect(self.etc_other, victim.id, {}))
        with open(self.other.state / "events.jsonl") as f:
            self.assertIn("nieznany-straznik", f.read())
        self.assertNotIn("nieznany-straznik", self.kinds())

    def test_4_instance_key_alone_does_not_take_a_stream(self):
        """Kto ma klucz instancji z dysku, ale nie klucz strażnika, nie przejmie jego połączenia."""
        victim = self.sup.born()[0]
        self.addCleanup(connect(self.etc, victim.id, {"pid": victim.pid, "start": victim.start}).close)
        self.saw("falszywy-dowod")
        rounds = victim.rounds
        wait(lambda: victim.rounds > rounds + 2, "strażnik przestał raportować po próbie przejęcia")

    def test_5_guard_returns_after_lost_connection(self):
        victim = self.sup.born()[0]
        old, rounds = victim.stream, victim.rounds
        self.loop.call_soon_threadsafe(old.close)
        wait(lambda: victim.stream not in (old, None) and victim.rounds > rounds + 2,
                  "strażnik nie wrócił z dowodem klucza")
        self.assertIn(victim, self.sup.born())

    def test_6_dead_guard_is_replaced_from_the_line(self):
        victim = self.sup.born()[-1]
        os.kill(victim.pid, signal.SIGKILL)
        self.saw("straznik-martwy")
        wait(lambda: len(self.sup.born()) == GUARDS and victim not in self.sup.born(), "linia się nie dopełniła")
        self.assertNotIn("linia-przerwana", self.kinds())

    def test_7_new_baseline_keeps_the_line(self):
        """Usunięty wzorzec jest zbierany od nowa przez żywą linię."""
        line, before = self.sup.line, self.kinds().count("wzorzec-gotowy")
        os.remove(self.sup.baseline_path)
        wait(lambda: self.kinds().count("wzorzec-gotowy") > before, "nowy wzorzec nie powstał")
        self.assertIs(self.sup.line, line)
        self.assertEqual(len(self.sup.born()), GUARDS)

    def test_7_supervisor_restart_keeps_the_line(self):
        """Nadzorca pamięta linię na dysku: po jego restarcie wracają ci sami strażnicy,
        z tymi samymi kluczami, i kończą rundę, którą restart przerwał."""
        cls, old, done = type(self), self.sup, threading.Event()
        before = {g.id: (g.pid, g.seq) for g in old.born()}

        def restart():
            for g in old.line.guards.values():  # proces nadzorcy ginie razem z połączeniami
                if g.task:
                    g.task.cancel()
            cls.sup = Supervisor(self.cfg, self.home / "state", "proba")
            self.front.instances[0] = cls.sup
            self.front.by_line[common.line_id(cls.sup.instance_key)] = cls.sup
            self.loop.create_task(cls.sup.run())
            done.set()

        self.loop.call_soon_threadsafe(restart)
        done.wait(5)
        self.assertEqual({g.id: g.pid for g in self.sup.born()}, {gid: pid for gid, (pid, _) in before.items()})
        wait(lambda: all(g.stream and g.seq > before[g.id][1] + 2 for g in self.sup.born()), "strażnicy nie wrócili do nadzorcy")
        self.assertEqual(set(before), {g.id for g in self.sup.born()})
        self.assertFalse({"linia-przerwana", "nieznany-straznik", "zapadka-peknieta", "cisza"} & set(self.kinds()))

    def test_8_testament_carries_the_line(self):
        """Koniec systemu i jego start na jednej maszynie. Strażnicy zostawiają testament,
        a następny start jest dziedzicem, nie początkiem linii. Maszyna testu nie jest pusta,
        więc ostatnia runda ma świadków i nadzorca to zgłasza.
        Ostatnia runda obejmuje też przerwę bez świadka: katalogu, z którego system coś wtedy
        uruchomi, jeszcze nie ma, a dowiązanie w jego miejscu jest alarmem."""
        old, will = {g.id for g in self.sup.born()}, Path(self.etc) / "heir"
        wait(lambda: all(g.heir in self.sup.line.guards for g in self.sup.born()), "strażnicy nie dostali dziedziców")
        heirs = {g.heir for g in self.sup.born()}
        (self.tree / "przerwa").symlink_to(self.tmp)
        subprocess.run([GUARD, self.etc, "end"], check=True, timeout=30)  # to, co robi system na końcu zamykania
        self.assertTrue(will.exists())
        self.start_service(self.etc)
        self.saw("linia-po-restarcie")
        self.saw("restart-ze-swiadkiem")
        # raport dziedzica to ostatnia runda: zwykłe rundy przychodzą od jego rodziców
        wait(lambda: any(e["kind"] == "katalog-nieczytelny" and e["guard"] in heirs for e in self.events()),
             "ostatnia runda nie objęła przerwy")
        wait(lambda: len(self.sup.born()) == GUARDS and not old & {g.id for g in self.sup.born()}, "linia nie odrosła z dziedzica")
        self.assertFalse(will.exists())
        self.assertNotIn("linia-przerwana", self.kinds())

    def test_9_second_start_from_disk_is_an_alarm(self):
        """Nowy początek z dysku, gdy nadzorca zna już linię: alarm, niezależnie od tego, kto go zaczął."""
        old = {g.id for g in self.sup.born()}
        self.stop_services()
        subprocess.run([GUARD, self.etc, "end"], check=True, timeout=30)  # czeka, aż zabici puszczą zamek linii
        self.start_service(self.etc)
        self.saw("linia-przerwana")
        wait(lambda: len(self.sup.born()) == GUARDS and not old & {g.id for g in self.sup.born()},
                  "nowa linia nie zastąpiła starej")


if __name__ == "__main__":
    unittest.main()
