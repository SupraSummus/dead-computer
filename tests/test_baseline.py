"""Porównania ze wzorcem na danych z ręki: wzorce ścieżek i stan systemu."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "supervisor"))

import main  # noqa: E402
from baseline import Baseline, globs  # noqa: E402

STATE = {
    "socks": [["tcp4", "00000000", 22]],
    "mods": ["ext4"],
    "mounts": [["/", "ext4", "/dev/sda1", "/"], ["/run/user/1000", "tmpfs", "tmpfs", "/"]],
    "kern": {"lockdown": "[confidentiality]"},
}


class Patterns(unittest.TestCase):
    def test_star_stays_in_one_name(self):
        rx = globs(["/run/systemd/transient/session-*.scope*", "/etc/cron*/**", "/boot/*"])
        self.assertTrue(rx.fullmatch("/run/systemd/transient/session-5.scope.d"))
        self.assertFalse(rx.fullmatch("/run/systemd/transient/session-5.scope/x.service"))
        self.assertTrue(rx.fullmatch("/etc/cron.d/a/b"))
        self.assertFalse(rx.fullmatch("/etc/cron.d"))
        self.assertFalse(rx.fullmatch("/boot/grub/grub.cfg"))

    def test_session_exception_hides_no_units(self):
        """Wyjątek dla zakresów sesji nie może objąć usługi ani timera o podobnej nazwie."""
        rx = globs(main.DEFAULTS["exclude"])
        self.assertTrue(rx.fullmatch("/run/systemd/transient/session-5.scope"))
        self.assertTrue(rx.fullmatch("/run/systemd/transient/session-5.scope.d"))
        self.assertFalse(rx.fullmatch("/run/systemd/transient/session-5.scope.service"))
        self.assertFalse(rx.fullmatch("/run/systemd/transient/session-5.scope.timer"))

    def test_no_patterns_match_nothing(self):
        self.assertFalse(globs([]).fullmatch(""))

    def test_root_inside_an_exception_is_covered(self):
        """Wyjątek chowa wszystko pod sobą poza korzeniem, który ktoś w nim jawnie wskazał."""
        b = Baseline(["/", "/run/systemd/system"], ["/run", "/var/lib/*/status"], [])
        covered = ["/etc/passwd", "/run/systemd/system", "/run/systemd/system/x.service", "/var/lib/a/b/status"]
        hidden = ["/run", "/run/systemd/x", "/var/lib/a/status", "/var/lib/a/status/x"]
        self.assertEqual([p for p in covered + hidden if b.covers(p)], covered)


class State(unittest.TestCase):
    def setUp(self):
        self.b = Baseline(["/"], ["/run"], [])
        self.b.state = STATE
        self.b.index()

    def kinds(self, **change):
        return sorted((level, kind) for level, kind, _ in self.b.check_state({**STATE, **change}))

    def test_same_state_is_quiet(self):
        self.assertEqual(self.kinds(), [])

    def test_new_fact_is_an_alarm_and_missing_one_is_reported(self):
        self.assertEqual(self.kinds(socks=[["udp4", "00000000", 4444]]), [("ALARM", "nowy-nasluch"), ("WARN", "zniknal-nasluch")])
        self.assertEqual(self.kinds(kern={"lockdown": "[none]"}), [("ALARM", "nowy-stan-jadra"), ("ALARM", "zniknal-stan-jadra")])

    def test_mounts_outside_the_baseline_come_and_go(self):
        self.assertEqual(self.kinds(mounts=[["/", "ext4", "/dev/sda1", "/"]]), [])
        self.assertEqual(self.kinds(mounts=STATE["mounts"] + [["/usr/bin", "tmpfs", "tmpfs", "/"]]), [("ALARM", "nowe-montowanie")])

    def test_missing_root_is_an_empty_directory(self):
        b = Baseline(["/", "/run/x"], [], [])
        self.assertEqual(b.check_ls("/run/x", {"err": "ENOENT"}), [])
        self.assertEqual([k for _, k, _ in b.check_ls("/run/x", {"e": [["evil.service", 0o100644, 0, 0, 3]]})], ["nowy-plik"])
        self.assertEqual([k for _, k, _ in b.check_ls("/", {"err": "ENOENT"})], [])


if __name__ == "__main__":
    unittest.main()
