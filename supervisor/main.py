#!/usr/bin/env python3
"""Nadzorca.

    python3 supervisor/main.py pki      # certyfikaty obu stron do state/pki/
    ./deploy.sh                         # agent na instancję
    python3 supervisor/main.py serve    # nasłuch; bez wzorca najpierw go zbiera

Wymagania wobec instancji: Linux 5.6 lub nowszy (openat2) i Python 3. Reszta jest
ustawieniem: drogi odczytu w `views`, lista pomiarów jądra w `ima`.

Ustawienia są w config.json (wzór: config.example.json). Wzorzec, klucze i dziennik
zdarzeń leżą w state/. Nowy wzorzec: usuń state/baseline.json i uruchom serve.
"""

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATE = ROOT / "state"

DEFAULTS = {
    "listen_host": "0.0.0.0",
    "listen_port": 23799,
    "agent_ips": [],
    "agent_dir": "/opt/guardian",
    # Wzorzec obejmuje cały dysk. Wyjątki to to, co zmienia się samo w zdrowym systemie:
    # każdy z nich jest miejscem, którego nadzorca nie widzi.
    # Z /run pilnujemy tylko katalogów, z których systemd, udev i tmpfiles biorą
    # konfigurację: plik położony tam działa jak plik w /etc, tyle że do restartu.
    "roots": [
        "/",
        "/run/systemd/system", "/run/systemd/system.control", "/run/systemd/transient",
        "/run/systemd/generator", "/run/systemd/generator.early", "/run/systemd/generator.late",
        "/run/udev/rules.d", "/run/tmpfiles.d",
    ],
    "exclude": [
        "/proc", "/sys", "/dev", "/run", "/tmp", "/var/tmp", "/var/log", "/var/cache",
        # zapisywane przy każdym starcie systemu
        "/var/lib/systemd/random-seed",
        "/var/lib/cloud/data/status.json",
        "/var/lib/cloud/instances/*/boot-finished",
        # zakresy sesji logowania: powstają i znikają razem z sesją SSH, niczego nie uruchamiają
        "/run/systemd/transient/session-*.scope*",
    ],
    # Wzorce ścieżek, gdzie odczyt z pominięciem pamięci podręcznej nie istnieje. Na jądrze 6.12
    # działa wszędzie, także na FAT i tmpfs; starsze jądra potrzebują tu "/run/*".
    "skip_ok": [],
    # Proces starszy niż tyle sekund musi mieć wiersz poleceń znany ze wzorca. Próg leży
    # powyżej 120 s, bo tyle sshd trzyma nieuwierzytelnione połączenie.
    "proc_age": 180,
    # sshd wpisuje do wiersza poleceń liczbę otwartych połączeń, więc oceniamy sam plik
    "argv_free": ["/usr/sbin/sshd"],
    # dozwolone połączenia wychodzące poza nadzorcą: [protokół, adres albo "*", port]
    "allow_out": [],
    # Drogi odczytu treści pliku, z których losuje fabryka: przez pamięć podręczną stron
    # i z jej pominięciem. Zapis prosto na urządzenie blokowe rozjeżdża te dwa widoki.
    "views": ["vfs", "direct"],
    # Lista pomiarów IMA: jądro zapisuje hash każdego pliku w chwili, gdy staje się kodem.
    # Włączone oznacza, że instancja ma IMA z polityką z agent/ima-policy; jej brak to alarm.
    "ima": False,
    # wzorce ścieżek z listy pomiarów, których nadzorca nie ocenia
    "ima_ignore": [],
    # pokrętła kompromisu: więcej strażników i częstsze rundy to więcej zasobów instancji
    "guards": 2,
    "round_interval": [2, 6],
    "hash_batch": 40,
    "ls_batch": 16,
    "round_timeout": 30,
    "enroll_timeout": 180,
    "give_up": 300,
}


def load_config():
    cfg = dict(DEFAULTS)
    with open(ROOT / "config.json") as f:
        cfg.update(json.load(f))
    return cfg


def cmd_pki():
    pki = STATE / "pki"
    pki.mkdir(parents=True, exist_ok=True)
    os.chmod(pki, 0o700)
    for name in ("supervisor", "agent"):
        key, crt = pki / (name + ".key"), pki / (name + ".crt")
        if key.exists():
            print("jest już:", key)
            continue
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-days", "3650", "-subj", "/CN=guardian-" + name, "-keyout", str(key), "-out", str(crt)],
            check=True, stderr=subprocess.DEVNULL,
        )
        os.chmod(key, 0o600)
        print("utworzono:", key)


def cmd_serve():
    from core import Supervisor

    STATE.mkdir(exist_ok=True)
    try:
        asyncio.run(Supervisor(load_config(), STATE).serve())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "pki":
        cmd_pki()
    elif cmd == "serve":
        cmd_serve()
    else:
        sys.exit(__doc__)
