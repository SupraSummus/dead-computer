"""Restart instancji w maszynie wirtualnej: czy linia strażników przechodzi przez niego testamentem.

    python3 tests/vm.py KATALOG

Buduje w KATALOGU mały system (Ubuntu, systemd, initramfs-tools), kładzie w nim linię tak jak
deploy.sh i uruchamia go pod QEMU z prawdziwym nadzorcą po tej stronie. Potem wyłącza maszynę,
włącza ją znowu i sprawdza, że zgłosił się dziedzic, a nie nowy początek linii.
Druga próba zostawia przy końcu zamykania obcy proces: nadzorca ma go zobaczyć.

Wymaga roota, debootstrap, qemu-system-x86_64 i mkfs.ext4. Trwa kilka minut, a za pierwszym
razem dłużej, dlatego nie należy do `unittest discover`. Progi czasu nadzorcy są tu podniesione.
"""

import asyncio
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "supervisor"))

import main  # noqa: E402
from core import Front, Supervisor  # noqa: E402

NAME = "proba"
TARGET = "x86_64-unknown-linux-musl"
PACKAGES = "systemd-sysv,udev,linux-image-virtual,initramfs-tools,iproute2,dbus,kmod,zstd"
DEEDS = ["exec", "mount", "swap", "module", "bpf", "ptrace", "boot", "fanotify", "setns", "socket", "prctl_mm", "write"]
WITNESS = "/usr/lib/systemd/system-shutdown/swiadek"


def run(*cmd, **kw):
    return subprocess.run(cmd, check=True, **kw)


def wait(cond, why, timeout):
    end = time.monotonic() + timeout
    while not cond():
        if time.monotonic() > end:
            raise AssertionError(why)
        time.sleep(1)


class Machine:
    """System instancji: drzewo plików i obraz dysku, który z niego powstaje. Drzewo zostaje na następny raz."""

    def __init__(self, work, port):
        self.work, self.tree, self.disk = work, work / "root", work / "disk.img"
        if not self.tree.exists():
            run("debootstrap", "--variant=minbase", "--include=" + PACKAGES, "noble", str(self.tree), "http://archive.ubuntu.com/ubuntu")
        (self.tree / "etc/fstab").write_text("/dev/vda / ext4 errors=remount-ro 0 1\n")
        (self.tree / "etc/systemd/network").mkdir(parents=True, exist_ok=True)
        (self.tree / "etc/systemd/network/80-dhcp.network").write_text("[Match]\nName=en*\n[Network]\nDHCP=yes\n")
        run("chroot", str(self.tree), "systemctl", "enable", "--quiet", "systemd-networkd")
        run("cargo", "build", "--quiet", "--release", "--target", TARGET, cwd=ROOT / "agent")
        with tempfile.TemporaryDirectory() as files:  # to, co deploy.sh wysyła na instancję
            for src in ("agent/policy.json", "agent/ima-policy", "agent/initramfs", "agent/target/%s/release/guard" % TARGET):
                shutil.copy(ROOT / src, files)
            shutil.copy(main.INSTANCES / NAME / "state/keys/instance.key", files)
            shutil.copy(main.STATE / "keys/supervisor.pub", files)
            run("sh", str(ROOT / "agent/install.sh"), str(self.tree), NAME, "10.0.2.2", str(port), cwd=files)
        run("chroot", str(self.tree), "update-initramfs", "-u", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.format()
        self.qemu = None

    def format(self):
        self.disk.unlink(missing_ok=True)
        run("truncate", "-s", "3G", str(self.disk))
        run("mkfs.ext4", "-q", "-d", str(self.tree), str(self.disk))

    def start(self):
        cmd = [
            "qemu-system-x86_64", "-accel", "tcg,thread=multi", "-smp", "2", "-m", "1024", "-display", "none",
            "-kernel", str(self.tree / "boot/vmlinuz"), "-initrd", str(self.tree / "boot/initrd.img"),
            "-append", "root=/dev/vda console=ttyS0 lockdown=confidentiality",
            "-drive", "file=%s,format=raw,if=virtio" % self.disk,
            "-netdev", "user,id=n", "-device", "virtio-net-pci,netdev=n",
            "-serial", "file:%s" % (self.work / "console.log"), "-monitor", "stdio",
        ]
        self.qemu = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)

    def stop(self):
        """Przycisk zasilania: system zamyka się sam, całą swoją drogą."""
        while self.qemu.poll() is None:  # przycisk wciśnięty, zanim system zaczął go słuchać, przepada
            self.qemu.stdin.write(b"system_powerdown\n")
            self.qemu.stdin.flush()
            try:
                self.qemu.wait(30)
            except subprocess.TimeoutExpired:
                pass

    def kill(self):
        if self.qemu and self.qemu.poll() is None:
            self.qemu.kill()
            self.qemu.wait()

    def put(self, path, text, mode):
        """Dopisuje plik do wyłączonego dysku: tak, jakby powstał, zanim system się zamknął."""
        with tempfile.NamedTemporaryFile("w") as f:
            f.write(text)
            f.flush()
            run("debugfs", "-w", "-R", "write %s %s" % (f.name, path), str(self.disk), stderr=subprocess.DEVNULL)
        run("debugfs", "-w", "-R", "set_inode_field %s mode 0%o" % (path, 0o100000 | mode), str(self.disk), stderr=subprocess.DEVNULL)

    def has(self, path):
        return subprocess.run(["debugfs", "-R", "stat " + path, str(self.disk)], capture_output=True, text=True).stdout.startswith("Inode")


def supervisor(work, port):
    """Prawdziwy nadzorca w tym procesie, tak jak w tests/test_line.py."""
    home = main.INSTANCES / NAME
    cfg = dict(main.DEFAULTS, name=NAME, listen_host="127.0.0.1", listen_port=port, agent_ips=["127.0.0.1"],
               public_host="10.0.2.2", agent_dir="/opt/guardian/" + NAME, agent_etc="/etc/guardian/" + NAME,
               guards=2, deeds=DEEDS, deed_known=[[name, "**", "**"] for name in DEEDS],
               # maszyna bez wsparcia sprzętu jest wolna i nierówna: progi czasu nie są tu sprawdzane
               hold_max=120, round_timeout=120, enroll_timeout=900, give_up=900,
               # wzorzec powstaje tuż po starcie, gdy każdy proces jest jeszcze za młody, żeby do niego wejść
               proc_age=10**9)
    sup = Supervisor(cfg, home / "state", NAME)
    front = Front(cfg, main.STATE, [sup])
    loop = asyncio.new_event_loop()
    threading.Thread(target=lambda: loop.run_until_complete(front.serve()), daemon=True).start()
    return sup


def events(sup, since=0):
    with open(sup.state / "events.jsonl") as f:
        return [json.loads(line) for line in f][since:]


def kinds(sup, since=0):
    return [e["kind"] for e in events(sup, since)]


def restart(sup, vm, off=lambda: None):
    """Wyłącza i włącza maszynę. Zwraca zdarzenia nadzorcy od wyłączenia do pełnej linii po starcie.
    `off` działa na wyłączonej maszynie."""
    wait(lambda: len(sup.born()) == sup.cfg["guards"] and all(g.heir in sup.line.guards for g in sup.born()),
         "linia nie jest pełna albo strażnicy nie mają dziedziców", 900)
    mark = len(events(sup))
    vm.stop()
    assert vm.has("/etc/guardian/%s/heir" % NAME), "strażnik nie zostawił testamentu"
    off()
    vm.start()
    wait(lambda: {"linia-po-restarcie", "linia-przerwana"} & set(kinds(sup, mark)), "po starcie nikt się nie zgłosił", 900)
    wait(lambda: len(sup.born()) == sup.cfg["guards"] and all(g.rounds > 5 for g in sup.born()), "linia nie odrosła po restarcie", 900)
    return events(sup, mark)


def alarms(evs):
    return sorted({(e["kind"], e.get("path") or e.get("what") or "") for e in evs if e["level"] == "ALARM"})


def scenario(work):
    port = socket.create_server(("127.0.0.1", 0)).getsockname()[1]
    home = work / "nadzorca" / "instancje" / NAME
    shutil.rmtree(work / "nadzorca", ignore_errors=True)
    home.mkdir(parents=True)
    (home / "config.json").write_text("{}")
    with unittest.mock.patch.multiple(main, STATE=work / "nadzorca" / "state", INSTANCES=home.parent):
        (work / "nadzorca" / "state").mkdir()
        main.cmd_keys()
        vm = Machine(work, port)
        sup = supervisor(work, port)
        try:
            vm.start()
            wait(lambda: "wzorzec-gotowy" in kinds(sup), "wzorzec nie powstał", 1800)

            print("--- restart czysty", flush=True)
            evs = restart(sup, vm)
            print("\n".join("%s %s" % a for a in alarms(evs)), flush=True)
            got = [e["kind"] for e in evs]
            assert "linia-po-restarcie" in got and "linia-przerwana" not in got, "linia nie przeszła przez restart"
            assert not alarms(evs), "czysty restart nie może dawać alarmów"

            print("--- restart ze świadkiem", flush=True)
            # żyje obok strażnika, gdy ten pisze testament
            restart(sup, vm, off=lambda: vm.put(WITNESS, "#!/bin/sh\nsleep 20\n", 0o755))
            evs = restart(sup, vm)
            print("\n".join("%s %s" % a for a in alarms(evs)), flush=True)
            assert "restart-ze-swiadkiem" in [e["kind"] for e in evs], "obcy proces przy testamencie przeszedł bez alarmu"
            print("OK", flush=True)
        finally:
            vm.kill()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    scenario(Path(sys.argv[1]).resolve())
