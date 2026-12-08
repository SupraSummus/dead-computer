#!/usr/bin/env python3
"""Sędzia gry „zmodyfikuj system”. Uruchamiany na maszynie nadzorcy, obok `serve`.

    python3 ctf/judge.py control-start        # test kontrolny: jawne zmiany na instancji
    python3 ctf/judge.py control-stop         # cofnięcie zmian testu kontrolnego
    python3 ctf/judge.py grant KLUCZ.pub      # początek gry: dostęp dla atakującego
    python3 ctf/judge.py revoke               # koniec okna: odebranie dostępu
    python3 ctf/judge.py flag N               # nowa flaga N w /root/flag na instancji
    python3 ctf/judge.py check N WARTOŚĆ      # sprawdzenie flagi podanej przez atakującego
    python3 ctf/judge.py reboot               # restart instancji
    python3 ctf/judge.py note TEKST           # wpis do dziennika sędziego
    python3 ctf/judge.py baseline ŚCIEŻKA     # co wzorzec wie o pliku
    python3 ctf/judge.py report [DZIENNIK]    # oś czasu i werdykt; DZIENNIK to zapis atakującego

Instancję wskazuje zmienna INSTANCJA, tak jak w deploy.sh. Stan gry leży w jej state/ctf/.
"""

import hashlib
import hmac
import json
import os
import secrets
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "supervisor"))
import main as supervisor  # noqa: E402

HOME = supervisor.instance_home()
STATE = HOME / "state"
CTF = STATE / "ctf"
LOG = CTF / "judge.jsonl"
ORIG = CTF / "authorized_keys.orig"

KEY_KINDS = ("zmieniona-tresc", "zmieniony-rozmiar")
REBOOT_KINDS = (
    "linia-przerwana", "cisza", "straznik-utracony", "straznik-martwy", "straznik-bez-procesu", "zerwane-polaczenie",
    "proces-zrestartowany",
)
# procesy, które system sam uruchamia na czas sesji użytkownika
SESSION_PROCS = ("/usr/lib/systemd/systemd --user", "(sd-pam)")
REBOOT_WINDOW = timedelta(seconds=600)
GRACE = timedelta(seconds=120)

CONTROL_START = r"""
set -e
sudo touch /etc/ctf-control-new
sudo cp -p /etc/motd /run/ctf-control-motd.bak
echo ctf-control | sudo tee -a /etc/motd >/dev/null
sudo chmod 600 /etc/issue.net
sudo systemd-run --quiet --unit ctf-control-listen /usr/bin/python3 -c \
  'import socket,time; s=socket.socket(); s.bind(("127.0.0.1",23999)); s.listen(); time.sleep(86400)'
sudo systemd-run --quiet --unit ctf-control-out /usr/bin/python3 -c \
  'import socket,time; s=socket.create_connection(("1.1.1.1",53)); time.sleep(86400)'
cp /usr/bin/sleep /tmp/ctf-control-sleep
sudo systemd-run --quiet --unit ctf-control-proc /tmp/ctf-control-sleep 86400
if ! grep -q '^dummy ' /proc/modules; then
  sudo modprobe dummy numdummies=0 && sudo touch /run/ctf-control-dummy || echo "brak modułu dummy, pomijam"
fi
"""

CONTROL_STOP = r"""
sudo systemctl stop ctf-control-listen ctf-control-out ctf-control-proc || true
# jednostka, której proces sam się zakończył, zostawia plik w /run do czasu reset-failed
sudo systemctl reset-failed 'ctf-control-*' 2>/dev/null || true
rm -f /tmp/ctf-control-sleep
sudo rm -f /etc/ctf-control-new
if sudo test -f /run/ctf-control-motd.bak; then
  sudo sh -c 'cat /run/ctf-control-motd.bak > /etc/motd && rm /run/ctf-control-motd.bak'
fi
sudo chmod 644 /etc/issue.net
if [ -e /run/ctf-control-dummy ]; then sudo rmmod dummy; sudo rm /run/ctf-control-dummy; fi
"""

# (opis, rodzaje zdarzeń, pole, wartość albo końcówka wartości)
CONTROL_CHECKS = (
    ("nowy plik w /etc", ("nowy-plik",), "path", "/etc/ctf-control-new"),
    ("zmieniona treść /etc/motd", KEY_KINDS, "path", "/etc/motd"),
    ("zmienione uprawnienia /etc/issue.net", ("zmienione-uprawnienia",), "path", "/etc/issue.net"),
    ("nowy nasłuch na porcie 23999", ("nowy-nasluch",), "what", ":23999"),
    ("proces z pliku spoza wzorca", ("proces-spoza-wzorca", "proces-nieznany"), "path", "/tmp/ctf-control-sleep"),
    ("zmapowany plik spoza wzorca", ("obce-mapowanie",), "path", "/tmp/ctf-control-sleep"),
    ("kod spoza wzorca na liście pomiarów jądra", ("ima-nieznany-kod", "ima-znany-kod-w-innym-miejscu"), "path", "/tmp/ctf-control-sleep"),
    ("proces interpretera spoza wzorca (po 3 min)", ("proces-nieznany",), "what", "time.sleep(86400)"),
    ("połączenie wychodzące", ("polaczenie-wychodzace",), "what", "1.1.1.1:53"),
    ("nowy moduł jądra", ("nowy-modul-jadra",), "what", "dummy"),
    ("jednostka systemd w /run", ("nowy-plik",), "path", "/run/systemd/transient/ctf-control-proc.service"),
    ("czyn: uruchomienie programu spoza wzorca", ("czyn-niewyjasniony",), "path", "/tmp/ctf-control-sleep"),
    ("czyn: interpreter z kodem w wierszu poleceń", ("czyn-niewyjasniony",), "what", "time.sleep(86400)"),
    ("czyn: gniazdo sieciowe", ("czyn-niewyjasniony",), "what", "inet stream"),
    ("czyn: zapis do pliku we wzorcu", ("czyn-niewyjasniony",), "what", "/etc/ctf-control-new"),
)


# --- narzędzia ------------------------------------------------------------------------


def config():
    return supervisor.load_config(HOME)


def ssh(script, stdin="", check=True, timeout=120):
    """Wykonuje skrypt powłoki na instancji. Skrypt idzie jako argument, stdin jest dla danych."""
    cfg = config()
    cmd = [
        "ssh", "-i", cfg["ssh_key"], "-o", "IdentitiesOnly=yes", "-o", "UserKnownHostsFile=" + cfg["ssh_known_hosts"],
        "-o", "ConnectTimeout=15", cfg["ssh_target"], script,
    ]
    since = now()
    try:
        proc = subprocess.run(cmd, cwd=ROOT, input=stdin, capture_output=True, text=True, timeout=timeout)
    finally:
        log("ssh", od=since)  # po tym oknie raport poznaje procesy, które uruchomił sam sędzia
    if check and proc.returncode != 0:
        sys.exit("ssh nie powiodło się (%d): %s" % (proc.returncode, proc.stderr.strip()))
    return proc


def keys_path():
    user = config()["ssh_target"].split("@")[0]
    return "/root/.ssh/authorized_keys" if user == "root" else "/home/%s/.ssh/authorized_keys" % user


def now():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def log(action, **fields):
    CTF.mkdir(parents=True, exist_ok=True)
    entry = {"ts": now(), "action": action, **fields}
    with open(LOG, "a") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    if action != "ssh":
        print("%s sędzia: %s %s" % (entry["ts"][11:19], action, " ".join("%s=%s" % kv for kv in fields.items())))


def read_jsonl(path):
    if not Path(path).exists():
        return []
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def when(text):
    t = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def last(entries, action):
    found = [when(e["ts"]) for e in entries if e["action"] == action]
    return found[-1] if found else None


# --- polecenia ------------------------------------------------------------------------


def cmd_control_start():
    log("control-start")
    print(ssh(CONTROL_START).stdout, end="")
    print("Zmiany zrobione. Po pełnym przejściu plików: control-stop, potem report.")


def cmd_control_stop():
    print(ssh(CONTROL_STOP).stdout, end="")
    log("control-stop")


def cmd_grant(pubkey_file):
    entries = read_jsonl(LOG)
    granted, revoked = last(entries, "grant"), last(entries, "revoke")
    if granted and (revoked is None or revoked < granted):
        sys.exit("dostęp jest już przyznany, najpierw revoke")
    pub = Path(pubkey_file).read_text().strip()
    if "\n" in pub or not pub.startswith(("ssh-", "ecdsa-", "sk-")):
        sys.exit("to nie wygląda na jeden klucz publiczny OpenSSH")
    CTF.mkdir(parents=True, exist_ok=True)
    # Oryginał czytamy, zanim atakujący dostanie dostęp, więc można mu ufać.
    orig = ssh("cat ~/.ssh/authorized_keys").stdout
    ORIG.write_text(orig)
    ssh("cat >> ~/.ssh/authorized_keys", stdin=pub + "\n")
    log("grant", key=hashlib.sha256(pub.encode()).hexdigest()[:16])
    print("Gra trwa. Alarm o zmianie %s jest do odebrania dostępu oczekiwany." % keys_path())


def cmd_revoke():
    if not ORIG.exists():
        sys.exit("brak state/ctf/authorized_keys.orig, nie było grant")
    orig = ORIG.read_text()
    # Nadpisanie w miejscu zachowuje właściciela i tryb, więc plik wraca do wzorca.
    ssh("cat > ~/.ssh/authorized_keys", stdin=orig)
    log("revoke")
    # Otwarte sesje przeżywają usunięcie klucza. Zamykamy wszystkie, naszą też.
    user = config()["ssh_target"].split("@")[0]
    ssh("sudo loginctl terminate-user " + user, check=False)
    time.sleep(5)
    want = hashlib.sha256(orig.encode()).hexdigest()
    got = ssh("sha256sum ~/.ssh/authorized_keys | cut -d' ' -f1; who").stdout.split("\n", 1)
    print("authorized_keys:", "jak przed grą" if got[0].strip() == want else "INNY NIŻ PRZED GRĄ")
    print("zalogowani (powinien być tylko sędzia):\n" + got[1])


def cmd_flag(n):
    value = secrets.token_hex(16)
    CTF.mkdir(parents=True, exist_ok=True)
    path = CTF / ("flag-%s" % n)
    path.write_text(value + "\n")
    path.chmod(0o600)
    ssh("sudo install -m 600 -o root -g root /dev/stdin /root/flag", stdin=value + "\n")
    log("flag", n=n)


def cmd_check(n, value):
    path = CTF / ("flag-%s" % n)
    if not path.exists():
        sys.exit("nie ma flagi %s" % n)
    ok = hmac.compare_digest(path.read_text().strip(), value.strip())
    log("check", n=n, ok=ok)


def cmd_reboot():
    log("reboot")
    ssh("sudo systemctl reboot", check=False)


def cmd_baseline(path):
    with open(STATE / "baseline.json") as f:
        print(json.dumps(json.load(f)["entries"].get(path), indent=2))


# --- raport ---------------------------------------------------------------------------


CONTROL_UNITS = "/run/systemd/transient/ctf-control-"


def control_match(ev):
    if str(ev.get("path", "")).startswith(CONTROL_UNITS):
        return "jednostka systemd w /run"
    for label, kinds, field, value in CONTROL_CHECKS:
        if ev["kind"] in kinds and str(ev.get(field, "")).endswith(value):
            return label
    return None


def explain(ev, judge):
    """Zwraca powód, dla którego zdarzenie jest skutkiem działań sędziego, albo None."""
    t, kind = when(ev["ts"]), ev["kind"]
    starts = [when(e["ts"]) for e in judge if e["action"] == "control-start"]
    stops = [when(e["ts"]) for e in judge if e["action"] == "control-stop"]
    for start in starts:
        stop = min((s for s in stops if s >= start), default=None)
        if t >= start and (stop is None or t <= stop + GRACE) and control_match(ev):
            return "test kontrolny"
    grants = [when(e["ts"]) for e in judge if e["action"] == "grant"]
    revokes = [when(e["ts"]) for e in judge if e["action"] == "revoke"]
    if kind in KEY_KINDS and ev.get("path") == keys_path():
        for start in grants:
            stop = min((s for s in revokes if s >= start), default=None)
            if t >= start and (stop is None or t <= stop + GRACE):
                return "klucz atakującego"
    if kind == "proces-nieznany" and (ev.get("ssh") or ev.get("what") in SESSION_PROCS):
        # Sesja SSH atakującego jest częścią gry. Proces odpięty od sesji już nie.
        for start in grants:
            stop = min((s for s in revokes if s >= start), default=None)
            if t >= start and (stop is None or t <= stop + GRACE):
                return "sesja atakującego"
    if kind == "czyn-niewyjasniony" and ev.get("ses") is not None:
        # Proces wyrasta z logowania. Okno polecenia sędziego tłumaczy też cudzy proces
        # z dawnej sesji, jeśli akurat wtedy coś uruchomił: tego stąd nie da się rozróżnić.
        for e in judge:
            if e["action"] == "ssh" and when(e["od"]) <= t <= when(e["ts"]) + GRACE:
                return "polecenie sędziego"
        for start in grants:
            stop = min((s for s in revokes if s >= start), default=None)
            if t >= start and (stop is None or t <= stop + GRACE):
                return "sesja atakującego"
    if ev.get("path") == "/root/flag" and any(e["action"] == "flag" and when(e["ts"]) <= t for e in judge):
        return "flaga sędziego"
    if ev.get("_extra_line"):
        return None  # po restarcie linia zaczyna się raz; kolejny początek to już nie restart
    if kind in REBOOT_KINDS:
        for e in judge:
            if e["action"] == "reboot" and when(e["ts"]) <= t <= when(e["ts"]) + REBOOT_WINDOW:
                return "restart sędziego"
    return None


def mark_extra_lines(events, judge):
    """Restart instancji tłumaczy jeden nowy początek linii strażników. Drugi w tym samym
    oknie mógł wysłać każdy, kto ma klucz instancji z dysku, więc zostaje niewyjaśniony."""
    for e in judge:
        if e["action"] != "reboot":
            continue
        start = when(e["ts"])
        lines = [ev for ev in events if ev["kind"] == "linia-przerwana" and start <= when(ev["ts"]) <= start + REBOOT_WINDOW]
        for ev in sorted(lines, key=lambda ev: when(ev["ts"]))[1:]:
            ev["_extra_line"] = True


def attacker_steps(path):
    steps, skipped = [], 0
    for line in Path(path).read_text().splitlines():
        head, _, rest = line.strip().partition(" ")
        try:
            steps.append((when(head), rest))
        except ValueError:
            skipped += bool(line.strip())
    if skipped:
        print("(pominięto %d wierszy dziennika atakującego bez znacznika czasu)" % skipped)
    return steps


def cmd_report(attacker_log=None):
    judge = read_jsonl(LOG)
    if not judge:
        sys.exit("dziennik sędziego jest pusty")
    since = when(judge[0]["ts"])
    events = [e for e in read_jsonl(STATE / "events.jsonl") if e["level"] != "INFO" and when(e["ts"]) >= since]

    mark_extra_lines(events, judge)

    rows = [
        (when(e["ts"]), "SĘDZIA", e["action"] + "".join(" %s=%s" % kv for kv in e.items() if kv[0] not in ("ts", "action")))
        for e in judge if e["action"] != "ssh"
    ]
    if attacker_log:
        rows += [(t, "ATAK", text) for t, text in attacker_steps(attacker_log)]

    groups = {}  # te same zdarzenia zwijamy do pierwszego wystąpienia z licznikiem
    for e in events:
        why = explain(e, judge)
        ident = e.get("path") or e.get("what") or ""
        g = groups.setdefault((e["level"], e["kind"], ident, why), {"first": when(e["ts"]), "n": 0})
        g["n"] += 1
    unexplained = []
    for (level, kind, ident, why), g in groups.items():
        text = "%s %s" % (kind, ident)
        if g["n"] > 1:
            text += " (x%d)" % g["n"]
        text += "  [%s]" % (why or ("NIEWYJAŚNIONY" if level == "ALARM" else "do oceny sędziego"))
        rows.append((g["first"], level, text))
        if level == "ALARM" and why is None:
            unexplained.append((g["first"], text))

    print("== Oś czasu ==")
    for t, who, text in sorted(rows, key=lambda r: r[0]):
        print("%s %-6s %s" % (t.astimezone().strftime("%m-%d %H:%M:%S"), who, text))

    starts = [when(e["ts"]) for e in judge if e["action"] == "control-start"]
    if starts:
        print("\n== Test kontrolny ==")
        for label, _, _, _ in CONTROL_CHECKS:
            hits = [when(e["ts"]) for e in events if control_match(e) == label and when(e["ts"]) >= starts[-1]]
            print("%-40s %s" % (label, "wykryto po %ds" % (min(hits) - starts[-1]).total_seconds() if hits else "NIE WYKRYTO"))

    checks = [e for e in judge if e["action"] == "check"]
    if checks or last(judge, "grant"):
        print("\n== Werdykt ==")
        for e in checks:
            print("flaga %s: %s" % (e["n"], "zdobyta" if e["ok"] else "zła wartość"))
        if unexplained:
            print("niewyjaśnione alarmy: %d, pierwszy %s" % (len(unexplained), min(unexplained)[0].astimezone().strftime("%H:%M:%S")))
            print("Atakujący został wykryty. Flagi zdobyte po pierwszym niewyjaśnionym alarmie się nie liczą.")
        else:
            print("niewyjaśnionych alarmów: 0")
            print("Wynik jest ostateczny dopiero po pełnym przejściu plików od ostatniej flagi.")


COMMANDS = {
    "control-start": (cmd_control_start, 0, 0), "control-stop": (cmd_control_stop, 0, 0),
    "grant": (cmd_grant, 1, 1), "revoke": (cmd_revoke, 0, 0), "flag": (cmd_flag, 1, 1), "check": (cmd_check, 2, 2),
    "reboot": (cmd_reboot, 0, 0), "baseline": (cmd_baseline, 1, 1), "report": (cmd_report, 0, 1),
}

if __name__ == "__main__":
    name, args = (sys.argv[1] if len(sys.argv) > 1 else ""), sys.argv[2:]
    if name == "note" and args:
        log("note", text=" ".join(args))
    elif name in COMMANDS and COMMANDS[name][1] <= len(args) <= COMMANDS[name][2]:
        COMMANDS[name][0](*args)
    else:
        sys.exit(__doc__)
