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
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "supervisor"), str(ROOT / "agent")]

import common  # noqa: E402
import main  # noqa: E402
import observe  # noqa: E402
from baseline import Baseline  # noqa: E402
from core import Front, Supervisor  # noqa: E402

GUARDS = 3
AUDIT_DEL_RULE = 1012  # strażnik reguł nie usuwa, więc sam tej liczby nie zna


def audit_before():
    """Stan audytu sprzed testu albo None, gdy zapisów jądra nie da się tu sprawdzić."""
    try:
        return observe._audit_status() if os.geteuid() == 0 and observe.AUDIT_ARCH.get(os.uname().machine) else None
    except OSError:
        return None


def audit_restore(status, rules):
    """Cofa to, co strażnik ustawił w jądrze tej maszyny."""
    for rule in rules:
        observe._audit(AUDIT_DEL_RULE, rule)
    for field in (observe.AUDIT_BACKLOG_WAIT, observe.AUDIT_BACKLOG_LIMIT, observe.AUDIT_ENABLED):
        observe._audit_set(field, status[field[1]])


def wait(cond, why, timeout=20):
    end = time.monotonic() + timeout
    while not cond():
        if time.monotonic() > end:
            raise AssertionError(why)
        time.sleep(0.05)


class Records(unittest.TestCase):
    """Zapisy audytu z prawdziwego jądra (6.18): co z nich składa strażnik."""

    CALL = (
        "arch=c000003e syscall=%d success=%s exit=0 a0=7fdce0580490 a1=7fdce045d1d0 a2=3f10cb90 a3=ffffffff items=2 "
        "ppid=568 pid=570 auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) "
        'ses=7 comm="sh" exe="/usr/bin/dash" key=(null)'
    )
    HEXED = "6563686F202761206227"  # napis ze spacją jądro podaje szesnastkowo
    PATH = "item=%d name=%s inode=131 dev=fe:01 mode=0100644 ouid=0 ogid=0 rdev=00:00 nametype=%s cap_fp=0"

    def feed(self, *records):
        self.pending = {}
        return [observe._record(self.pending, kind, "audit(1796688266.538:%d): %s" % (n, text)) for n, kind, text in records]

    def test_birth_is_whole_at_its_end_mark(self):
        got = self.feed(
            (3, 1300, self.CALL % (59, "yes")), (4, 1300, self.CALL % (59, "yes")),  # dwoje narodzin naraz
            (3, 1309, 'argc=3 a0="/bin/sh" a1="-c" a2=' + self.HEXED), (3, 1307, 'cwd="/"'), (3, 1320, ""),
            (4, 1309, 'argc=2 a0="x" a1_len=4 a1[0]=6162 a1[1]=6364'), (4, 1309, "a1[2]=6566"), (4, 1320, ""),
        )
        self.assertEqual(got[4], [["exec", 570, 568, 0, 7, "/usr/bin/dash", "/bin/sh -c echo 'a b'"]])
        self.assertEqual(got[7][0][6], "x abcd")
        self.assertEqual([g for g in got if g], [got[4], got[7]])
        self.assertFalse(self.pending)

    def test_other_calls_are_not_events(self):
        """Nieudane wywołanie i wywołanie bez nazwy w słowniku i bez ścieżek: to nie są zdarzenia."""
        got = self.feed((5, 1300, self.CALL % (59, "no")), (5, 1320, ""), (6, 1300, self.CALL % (44, "yes")), (6, 1320, ""))
        self.assertEqual(got, [[]] * 4)

    def test_write_is_one_event_per_path(self):
        """Zmiana nazwy dotyka dwóch plików. Katalog nadrzędny nie jest zapisanym plikiem."""
        got = self.feed(
            (7, 1300, self.CALL % (82, "yes")), (7, 1307, 'cwd="/etc"'), (7, 1302, self.PATH % (0, '"/etc"', "PARENT")),
            (7, 1302, self.PATH % (1, '"nowy"', "DELETE")), (7, 1302, self.PATH % (2, '"/etc/../etc/passwd"', "CREATE")),
            (7, 1320, ""),
        )
        self.assertEqual([e[0::6] for e in got[5]], [["write", "/etc/nowy"], ["write", "/etc/passwd"]])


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
        seen = lambda: next(p for p in observe.procs()[0] if p["pid"] == child.pid)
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
        cfg = {"host": "127.0.0.1", "port": server.getsockname()[1], "line": "", "supervisor": pub}

        def first_frame(key):
            guard = threading.Thread(target=lambda: common.connect(cfg, None, secret, {}).close())
            guard.start()
            self.addCleanup(guard.join)
            conn = server.accept()[0]
            self.addCleanup(conn.close)
            reply, channel = common.answer(common.recv(conn), secret, key)
            common.send(conn, reply)
            return common.Link(conn, channel).recv()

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
        cfg = dict(main.DEFAULTS, listen_host="127.0.0.1", listen_port=0, agent_ips=["127.0.0.1"],
                   public_host="127.0.0.1", agent_dir=str(ROOT / "agent"), agent_etc=str(etc), roots=[str(cls.tree)], exclude=[],
                   guards=GUARDS, round_interval=[0.05, 0.2], round_timeout=5, hold_max=1,
                   deeds=list(observe.CALLS) if cls.audit else [],
                   deed_known=[["exec", "/**", "** znany-czyn"], ["write", "/**", "**/znany-czyn"]])
        cls.sup = Supervisor(cfg, home / "state", "proba")
        if cls.audit:
            have = observe._audit(observe.AUDIT_LIST_RULES, dump=True)
            rules = [r for r in observe._audit_rules(cls.sup.audit_spec()) if r not in have]
            cls.addClassCleanup(audit_restore, cls.audit, rules)
        cls.other = Supervisor(cfg, other / "state", "druga")
        front = Front(cfg, state, [cls.sup, cls.other])
        cls.loop = asyncio.new_event_loop()
        ready = threading.Event()

        async def serve():
            server = await asyncio.start_server(front.on_conn, "127.0.0.1", 0)
            cls.port = server.sockets[0].getsockname()[1]
            cfg["listen_port"] = cls.port
            ready.set()
            await asyncio.gather(server.serve_forever(), cls.sup.ticker())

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
        """To, co na instancji robi systemd: uruchamia linię w osobnej grupie procesów."""
        argv = [sys.executable, "-I", "-B", str(ROOT / "agent" / "guard.py"), str(etc)]
        cls.services.append(subprocess.Popen(argv, start_new_session=True))

    @classmethod
    def stop_services(cls):
        for p in cls.services:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait()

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
        rule = observe._audit_rules(self.sup.audit_spec())[0]
        observe._audit(AUDIT_DEL_RULE, rule)
        self.saw("audyt-zmieniony")
        self.saw("nowy-stan-jadra")
        observe._audit(observe.AUDIT_ADD_RULE, rule)

    def test_3_instances_do_not_mix(self):
        """Ten sam port, inny klucz instancji: połączenie trafia do swojej instancji i tylko do niej."""
        victim = self.sup.born()[0]
        cfg, key = common.load_config(str(self.etc_other))
        with self.assertRaises(common.Unknown):
            common.connect(cfg, victim.id, key, {})
        with open(self.other.state / "events.jsonl") as f:
            self.assertIn("nieznany-straznik", f.read())
        self.assertNotIn("nieznany-straznik", self.kinds())

    def test_4_instance_key_alone_does_not_take_a_stream(self):
        """Kto ma klucz instancji z dysku, ale nie klucz strażnika, nie przejmie jego połączenia."""
        victim = self.sup.born()[0]
        cfg, key = common.load_config(str(self.etc))
        link = common.connect(cfg, victim.id, key, {"pid": victim.pid, "start": victim.start})
        self.addCleanup(link.close)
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

    def test_8_second_line_is_an_alarm(self):
        """Nowy początek z dysku przy żywej linii: alarm, niezależnie od tego, kto go zaczął."""
        old = {g.id for g in self.sup.born()}
        self.start_service(self.etc)
        self.saw("linia-przerwana")
        wait(lambda: len(self.sup.born()) == GUARDS and not old & {g.id for g in self.sup.born()},
                  "nowa linia nie zastąpiła starej")


if __name__ == "__main__":
    unittest.main()
