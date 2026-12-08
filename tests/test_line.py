"""Cała droga na jednej maszynie: prawdziwy nadzorca i prawdziwa linia strażników.

    python3 -m unittest discover tests

Sprawdza to, czego nie widać z czytania jednej strony protokołu: narodziny, dowód klucza,
wznowienie połączenia i początek nowej linii. Wymaga Linuksa 5.6+ i programu openssl.
"""

import asyncio
import json
import os
import shutil
import signal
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
from core import Front, Supervisor  # noqa: E402

GUARDS = 3
AUDIT_DEL_RULE = 1012  # strażnik reguł nie usuwa, więc sam tej liczby nie zna


def audit_before():
    """Stan audytu sprzed testu albo None, gdy zapisu narodzin nie da się tu sprawdzić."""
    try:
        return observe._audit_status() if os.geteuid() == 0 and observe._audit_rules() else None
    except OSError:
        return None


def audit_restore(status, rules):
    """Cofa to, co strażnik ustawił w jądrze tej maszyny."""
    for rule in rules:
        observe._audit(AUDIT_DEL_RULE, rule)
    for field in (observe.AUDIT_BACKLOG_WAIT, observe.AUDIT_BACKLOG_LIMIT, observe.AUDIT_ENABLED):
        observe._audit_set(field, status[field[1]])


class Records(unittest.TestCase):
    """Zapisy audytu z prawdziwego jądra (6.18): co z nich składa strażnik."""

    CALL = (
        "arch=c000003e syscall=%d success=%s exit=0 a0=7fdce0580490 a1=7fdce045d1d0 a2=3f10cb90 a3=ffffffff items=2 "
        "ppid=568 pid=570 auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) "
        'ses=7 comm="sh" exe="/usr/bin/dash" key=(null)'
    )
    HEXED = "6563686F202761206227"  # napis ze spacją jądro podaje szesnastkowo

    def feed(self, *records):
        self.pending = {}
        return [observe._birth(self.pending, kind, "audit(1796688266.538:%d): %s" % (n, text)) for n, kind, text in records]

    def test_birth_is_whole_at_its_end_mark(self):
        got = self.feed(
            (3, 1300, self.CALL % (59, "yes")), (4, 1300, self.CALL % (59, "yes")),  # dwoje narodzin naraz
            (3, 1309, 'argc=3 a0="/bin/sh" a1="-c" a2=' + self.HEXED), (3, 1307, 'cwd="/"'), (3, 1320, ""),
            (4, 1309, 'argc=2 a0="x" a1_len=4 a1[0]=6162 a1[1]=6364'), (4, 1309, "a1[2]=6566"), (4, 1320, ""),
        )
        self.assertEqual(got[4], [570, 568, 0, 7, "/usr/bin/dash", "/bin/sh -c echo 'a b'"])
        self.assertEqual(got[7][5], "x abcd")
        self.assertEqual([g for g in got if g], [got[4], got[7]])
        self.assertFalse(self.pending)

    def test_other_calls_are_not_births(self):
        got = self.feed((5, 1300, self.CALL % (59, "no")), (5, 1320, ""), (6, 1300, self.CALL % (44, "yes")), (6, 1320, ""))
        self.assertEqual(got, [None] * 4)


class Line(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, cls.tmp)
        cls.tree, state, etc = cls.tmp / "tree", cls.tmp / "state", cls.tmp / "etc"
        home, other = cls.tmp / "instancje" / "proba", cls.tmp / "instancje" / "druga"
        cls.etc_other = cls.tmp / "etc-druga"  # druga instancja: te same ustawienia, własny certyfikat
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
        main.cmd_pki()
        (etc / "policy.json").write_text('{"allow": ["/"]}')

        cls.audit = audit_before()
        if cls.audit:
            have = observe._audit(observe.AUDIT_LIST_RULES, dump=True)
            cls.addClassCleanup(audit_restore, cls.audit, [r for r in observe._audit_rules() if r not in have])
        cfg = dict(main.DEFAULTS, listen_host="127.0.0.1", listen_port=0, agent_ips=["127.0.0.1"],
                   public_host="127.0.0.1", agent_dir=str(ROOT / "agent"), agent_etc=str(etc), roots=[str(cls.tree)], exclude=[],
                   guards=GUARDS, round_interval=[0.05, 0.2], round_timeout=5,
                   births=bool(cls.audit), birth_known=[["/**", "** znane-narodziny"]])
        cls.sup = Supervisor(cfg, home / "state", "proba")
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
        for d, pki in ((etc, home / "state" / "pki"), (cls.etc_other, other / "state" / "pki")):
            # to, co deploy.sh kładzie w /etc/guardian
            for src in (pki / "agent.key", pki / "agent.crt", state / "pki" / "supervisor.crt"):
                shutil.copy(src, d)
            (d / "agent.json").write_text(json.dumps({"host": "127.0.0.1", "port": cls.port}))
        cls.etc = etc
        cls.services = []
        cls.addClassCleanup(cls.stop_services)
        cls.start_service(etc)
        cls.wait(lambda: len(cls.sup.born()) == GUARDS, "linia nie urosła do zadanej liczby")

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

    @staticmethod
    def wait(cond, why, timeout=20):
        end = time.monotonic() + timeout
        while not cond():
            if time.monotonic() > end:
                raise AssertionError(why)
            time.sleep(0.05)

    def events(self):
        with open(self.sup.state / "events.jsonl") as f:
            return [json.loads(line) for line in f]

    def kinds(self):
        return [e["kind"] for e in self.events()]

    def saw(self, kind):
        self.wait(lambda: kind in self.kinds(), "brak zdarzenia " + kind)

    def test_1_line_grows_from_one_guard(self):
        """Z dysku powstaje jeden strażnik, reszta rodzi się z niego, bez żadnego alarmu o linii."""
        self.assertEqual([g.origin for g in self.sup.born()].count("dysk"), 1)
        alarms = {"linia-przerwana", "straznik-podmieniony", "falszywy-dowod", "zapadka-peknieta", "zadanie-odrzucone"}
        self.assertFalse(alarms & set(self.kinds()))

    def test_2_changed_file_is_seen(self):
        (self.tree / "f1").write_text("zmiana\n")
        self.saw("zmieniona-tresc")

    def test_2_every_birth_is_seen(self):
        """Proces, który żyje ułamek sekundy, i tak jest zapisany: z programem i wierszem poleceń."""
        if not self.audit:
            self.skipTest("zapis narodzin wymaga roota i jądra z audytem")
        subprocess.run(["/bin/sh", "-c", "exit 0 # obce narodziny"])
        subprocess.run(["/bin/sh", "-c", "exit 0 # znane-narodziny"])
        births = lambda: [e["what"] for e in self.events() if e["kind"] == "narodziny-niewyjasnione"]
        self.wait(lambda: "/bin/sh -c exit 0 # obce narodziny" in births(), "narodziny nie zostały zapisane")
        self.assertNotIn("/bin/sh -c exit 0 # znane-narodziny", births())
        self.assertFalse({"narodziny-zgubione", "audyt-zmieniony", "nowy-stan-jadra"} & set(self.kinds()))

    def test_2_silenced_births_are_an_alarm(self):
        """Wyłączenie zapisu zostawia ślad w samym zapisie, a jego brak widać w stanie jądra."""
        if not self.audit:
            self.skipTest("zapis narodzin wymaga roota i jądra z audytem")
        rule = observe._audit_rules()[0]
        observe._audit(AUDIT_DEL_RULE, rule)
        self.saw("audyt-zmieniony")
        self.saw("nowy-stan-jadra")
        observe._audit(observe.AUDIT_ADD_RULE, rule)

    def test_3_instances_do_not_mix(self):
        """Ten sam port, inny certyfikat: połączenie trafia do swojej instancji i tylko do niej."""
        victim = self.sup.born()[0]
        sock = common.connect(common.load_config(str(self.etc_other)))
        self.addCleanup(sock.close)
        common.send(sock, {"t": "guard", "guard_id": victim.id})
        self.assertEqual(common.recv(sock)["t"], "unknown")
        with open(self.other.state / "events.jsonl") as f:
            self.assertIn("nieznany-straznik", f.read())
        self.assertNotIn("nieznany-straznik", self.kinds())

    def test_4_certificate_alone_does_not_take_a_stream(self):
        """Kto ma certyfikat instancji, ale nie klucz strażnika, nie przejmie jego połączenia."""
        victim = self.sup.born()[0]
        sock = common.connect(common.load_config(str(self.etc)))
        self.addCleanup(sock.close)
        common.send(sock, {"t": "guard", "guard_id": victim.id})
        self.assertEqual(common.recv(sock)["t"], "challenge")
        common.send(sock, {"t": "proof", "mac": "00" * 32, "pid": victim.pid, "start": victim.start})
        self.saw("falszywy-dowod")
        rounds = victim.rounds
        self.wait(lambda: victim.rounds > rounds + 2, "strażnik przestał raportować po próbie przejęcia")

    def test_5_guard_returns_after_lost_connection(self):
        victim = self.sup.born()[0]
        old, rounds = victim.writer, victim.rounds
        self.loop.call_soon_threadsafe(old.close)
        self.wait(lambda: victim.writer not in (old, None) and victim.rounds > rounds + 2,
                  "strażnik nie wrócił z dowodem klucza")
        self.assertIn(victim, self.sup.born())

    def test_6_dead_guard_is_replaced_from_the_line(self):
        victim = self.sup.born()[-1]
        os.kill(victim.pid, signal.SIGKILL)
        self.saw("straznik-martwy")
        self.wait(lambda: len(self.sup.born()) == GUARDS and victim not in self.sup.born(), "linia się nie dopełniła")
        self.assertNotIn("linia-przerwana", self.kinds())

    def test_7_new_baseline_keeps_the_line(self):
        """Usunięty wzorzec jest zbierany od nowa przez żywą linię."""
        line, before = self.sup.line, self.kinds().count("wzorzec-gotowy")
        os.remove(self.sup.baseline_path)
        self.wait(lambda: self.kinds().count("wzorzec-gotowy") > before, "nowy wzorzec nie powstał")
        self.assertIs(self.sup.line, line)
        self.assertEqual(len(self.sup.born()), GUARDS)

    def test_8_second_line_is_an_alarm(self):
        """Nowy początek z dysku przy żywej linii: alarm, niezależnie od tego, kto go zaczął."""
        old = {g.id for g in self.sup.born()}
        self.start_service(self.etc)
        self.saw("linia-przerwana")
        self.wait(lambda: len(self.sup.born()) == GUARDS and not old & {g.id for g in self.sup.born()},
                  "nowa linia nie zastąpiła starej")


if __name__ == "__main__":
    unittest.main()
