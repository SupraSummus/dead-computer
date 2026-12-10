#!/usr/bin/env python3
"""Nadzorca: jeden proces i jeden port dla wszystkich instancji.

    python3 supervisor/main.py keys             # klucz nadzorcy i klucz każdej instancji
    INSTANCJA=nazwa ./deploy.sh                 # linia strażników na instancję
    python3 supervisor/main.py serve            # nasłuch; instancja bez wzorca najpierw go zbiera

Wymaganie wobec instancji: Linux 5.6 lub nowszy (openat2). Reszta jest
ustawieniem: drogi odczytu w `views`, lista pomiarów jądra w `ima`, czyny procesów
w `deeds`.

Instancja to katalog instancje/NAZWA z własnym config.json i state/ (wzorzec, dziennik
zdarzeń, klucz instancji). W config.json nadzorcy są ustawienia wspólne: jego nazwa,
adres i port oraz wszystko, co ma być takie samo dla każdej instancji. Ustawienie instancji
ma pierwszeństwo. Wzory: config.example.json i instancje.example/.

Instancję może pilnować kilku nadzorców. Każdy ma na niej własną linię strażników pod
swoją nazwą, a cudza linia jest dla niego zwykłą usługą ze wzorca.

Nowy wzorzec: usuń instancje/NAZWA/state/baseline.json. Działający nadzorca zbierze go
od nowa, bez przerywania linii. Wzorzec zbieraj na systemie, który działa dłużej niż
`proc_age`: młodsze procesy do niego nie wchodzą.

Katalogiem nadzorcy (config.json, state/, instancje/) jest repo. Zmienna NADZORCA wskazuje
inny: tak z jednej maszyny przygotowuje się nadzorców, którzy będą działać gdzie indziej,
a deploy-nadzorca.sh ich tam stawia.
"""

import asyncio
import json
import os
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOME = Path(os.environ.get("NADZORCA") or ROOT).resolve()
STATE = HOME / "state"
INSTANCES = HOME / "instancje"

DEFAULTS = {
    "listen_host": "0.0.0.0",
    "listen_port": 23799,
    "agent_ips": [],
    # Listy ścieżek są wzorcami: `*` i `?` nie przechodzą przez `/`, `**` przechodzi.
    #
    # Wzorzec obejmuje cały dysk. Wyjątki to to, co zmienia się samo w zdrowym systemie:
    # każdy z nich jest miejscem, którego nadzorca nie widzi.
    # Z /run pilnujemy tylko katalogów, z których systemd, udev i tmpfiles biorą
    # konfigurację: plik położony tam działa jak plik w /etc, tyle że do restartu.
    "roots": [
        "/",
        "/run/systemd/system", "/run/systemd/system.control", "/run/systemd/transient",
        "/run/systemd/generator", "/run/systemd/generator.early", "/run/systemd/generator.late",
        "/run/udev/rules.d", "/run/tmpfiles.d",
        # stąd systemd bierze program, który uruchamia na samym końcu zamykania (`gap`)
        "/run/initramfs",
    ],
    "exclude": [
        "/proc", "/sys", "/dev", "/run", "/tmp", "/var/tmp", "/var/log", "/var/cache",
        # zapisywane przy każdym starcie systemu
        "/var/lib/systemd/random-seed", "/run/initramfs/fsck.log",
        # zapisywane przy każdym obrocie dzienników
        "/var/lib/logrotate/status",
        # poprawka zegara, którą chrony zapisuje co godzinę
        "/var/lib/chrony/chrony.drift",
        "/var/lib/cloud/data/status.json",
        "/var/lib/cloud/instances/*/boot-finished",
        # nadzorca postawiony na instancji przez deploy-nadzorca.sh: jego dzienniki, wzorce i stan linii
        "/opt/nadzorca/state/events.jsonl",
        "/opt/nadzorca/instancje/*/state/events.jsonl",
        "/opt/nadzorca/instancje/*/state/baseline.json*",
        "/opt/nadzorca/instancje/*/state/line.json*",
        # Zakresy sesji logowania: powstają i znikają razem z sesją SSH, niczego nie uruchamiają.
        # Sama gwiazdka na końcu chowałaby też session-x.scope.service, a to już zwykła usługa.
        "/run/systemd/transient/session-*.scope", "/run/systemd/transient/session-*.scope.d",
    ],
    # Pliki i katalogi oglądane częściej, niż wynika to z kolejki: to, od czego zależy logowanie,
    # uprawnienia i start systemu, oraz katalogi, w których nowy plik sam coś uruchamia.
    "hot": [
        "/opt/guardian", "/opt/guardian/**", "/etc/guardian", "/etc/guardian/**",
        "/etc", "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/ld.so.preload",
        "/etc/sudoers.d", "/etc/sudoers.d/**", "/etc/ssh", "/etc/ssh/**", "/etc/pam.d", "/etc/pam.d/**",
        "/etc/cron*", "/etc/cron*/**", "/etc/systemd/system", "/etc/systemd/system/**",
        "/etc/profile.d", "/etc/udev/rules.d", "/var/spool/cron", "/var/spool/cron/**", "/run/**",
        "/root", "/root/.*", "/home/*", "/home/*/.*", "**/authorized_keys",
        "/usr/sbin/sshd", "/usr/bin/sudo", "/usr/bin/su", "/usr/bin/python3*", "/usr/lib/systemd/systemd", "/boot/*",
    ],
    # Proces starszy niż tyle sekund musi mieć wiersz poleceń znany ze wzorca. Próg leży
    # powyżej 120 s, bo tyle sshd trzyma nieuwierzytelnione połączenie.
    "proc_age": 180,
    # sshd wpisuje do wiersza poleceń liczbę otwartych połączeń, więc oceniamy sam plik
    "argv_free": ["/usr/sbin/sshd"],
    # dozwolone połączenia wychodzące poza nadzorcą: [protokół, adres albo "*", port]
    "allow_out": [],
    # Drogi odczytu treści pliku, z których losuje fabryka: przez pamięć podręczną stron
    # i z jej pominięciem. Zapis prosto na urządzenie blokowe rozjeżdża te dwa widoki.
    # Jądro starsze niż 6.6 nie czyta z pominięciem pamięci podręcznej plików w /run:
    # tam zostaje sama droga "vfs".
    "views": ["vfs", "direct"],
    # Lista pomiarów IMA: jądro zapisuje hash każdego pliku w chwili, gdy staje się kodem.
    # To reguły polityki pomiaru, które pierwszy strażnik linii ładuje do jądra, np.
    # "measure func=BPRM_CHECK". Mają obejmować tylko kod, bez zwykłych odczytów: wtedy każdy
    # wpis jest czymś, co zostało uruchomione. Niepusta lista oznacza, że jądro instancji ma IMA.
    # Jądro przyjmuje politykę raz na start systemu, więc zmiana listy wymaga restartu instancji.
    "ima": [],
    # wzorce ścieżek z listy pomiarów, których nadzorca nie ocenia
    "ima_ignore": [],
    # Czyny procesów: jądro zapisuje wywołania, którymi proces zmienia system, a nadzorca
    # wymaga, żeby każde było wyjaśnione. Lista nazw ze słownika strażnika: CALLS w
    # agent/src/audit.rs i "write". Niepusta oznacza, że jądro instancji ma audyt: bez niego linia
    # strażników nie powstanie. Ustawienia audytu należą do stanu jądra we wzorcu, więc
    # po zmianie tej listy zbierz nowy wzorzec. Reguły włącza pierwszy strażnik linii:
    # zmiana tej listy, `roots` albo `exclude` dociera do jądra z nową linią (`deploy.sh`)
    # albo po restarcie instancji.
    "deeds": [],
    # Wyjaśnione czyny: [nazwa, wzorzec pliku wykonywalnego, wzorzec tego, co zrobił].
    # Dla "exec" to wiersz poleceń, dla "socket" rodzina i rodzaj, dla reszty ścieżka, np.
    # ["exec", "/usr/lib/openssh/sshd-session", "**"], ["socket", "/usr/sbin/chronyd", "inet dgram"].
    # Wpis ma być tak wąski, jak się da: interpreter z dowolnym wierszem poleceń wyjaśnia wszystko.
    "deed_known": [],
    # Zamknięcie ustawień audytu: po starcie linii reguł nie zmieni nikt, także strażnik,
    # aż do restartu instancji. Zmiana `deeds`, `roots` albo `exclude` wymaga wtedy restartu.
    "audit_lock": False,
    # Przerwa bez świadka: katalogi z tym, co wykona się po ostatniej rundzie strażnika i przed
    # narodzinami dziedzica. Po jednej stronie restartu to program, do którego systemd przechodzi
    # na końcu zamykania, po drugiej jądro, obraz startowy i program rozruchowy.
    # Strażnik czyta je w swojej ostatniej rundzie.
    "gap": ["/run/initramfs", "/boot"],
    # Programy, które w tej ostatniej rundzie mogą jeszcze żyć poza strażnikami.
    "last_alive": ["/usr/lib/systemd/systemd-shutdown"],
    # pokrętła kompromisu: więcej strażników i częstsze rundy to więcej zasobów instancji
    "guards": 2,
    "round_interval": [2, 6],
    "hash_batch": 40,
    "ls_batch": 16,
    "round_timeout": 30,
    # Ile sekund strażnik może stać, a runda być w drodze, zanim będzie to alarm. Kto wstrzymuje
    # strażnika albo jego pakiety, ten wybiera chwilę obserwacji: to okno ma być krótkie.
    "hold_max": 5,
    "enroll_timeout": 180,
    "give_up": 300,
}


def instances():
    return sorted(d for d in INSTANCES.iterdir() if (d / "config.json").exists()) if INSTANCES.is_dir() else []


def instance_home():
    """Katalog instancji, na której pracują deploy.sh i sędzia."""
    home = INSTANCES / os.environ.get("INSTANCJA", "")
    if not (home / "config.json").is_file():
        sys.exit("podaj instancję: INSTANCJA=nazwa (katalog instancje/NAZWA z config.json)")
    return home


def load_config(home=None):
    cfg = dict(DEFAULTS)
    for d in (HOME, home):
        if d and (d / "config.json").exists():
            with open(d / "config.json") as f:
                cfg.update(json.load(f))
    if "name" not in cfg:
        sys.exit("config.json: brak nazwy nadzorcy (name)")
    if not isinstance(cfg["ima"], list):  # dawniej przełącznik: z nim strażnik nie załadowałby żadnej polityki
        sys.exit("config.json: `ima` to lista reguł polityki pomiaru (wzór: instancje.example/)")
    # Kod i ustawienia linii leżą na instancji pod nazwą jej nadzorcy.
    cfg.setdefault("agent_dir", "/opt/guardian/" + cfg["name"])
    cfg.setdefault("agent_etc", "/etc/guardian/" + cfg["name"])
    return cfg


def write_key(path, text):
    """Zapisuje klucz, chyba że już jest: nowy klucz zrywa wszystko, co stało na starym."""
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    if path.exists():
        print("jest już:", path)
        return False
    path.touch(mode=0o600)
    path.write_text(text + "\n")
    print("utworzono:", path)
    return True


def cmd_keys():
    import common

    priv, pub = common.keypair()
    keys = STATE / "keys"
    if write_key(keys / "supervisor.key", priv.private_bytes_raw().hex()):
        (keys / "supervisor.pub").write_text(pub + "\n")
    for d in instances():
        write_key(d / "state" / "keys" / "instance.key", secrets.token_hex(32))


def cmd_serve():
    from core import Front, Supervisor

    homes = instances()
    if not homes:
        sys.exit("brak instancji: utwórz instancje/NAZWA/config.json")
    sups = [Supervisor(load_config(d), d / "state", d.name) for d in homes]
    try:
        asyncio.run(Front(load_config(), STATE, sups).serve())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "keys":
        cmd_keys()
    elif cmd == "serve":
        cmd_serve()
    elif cmd == "cfg":  # dla deploy.sh: jedno ustawienie instancji
        print(load_config(instance_home())[sys.argv[2]])
    elif cmd == "own":  # dla deploy-nadzorca.sh: gdzie ten nadzorca ma stanąć
        print(load_config()["deploy"][sys.argv[2]])
    else:
        sys.exit(__doc__)
