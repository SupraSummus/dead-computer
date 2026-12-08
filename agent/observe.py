"""Obserwacje, które strażnik umie wykonać. To jest cały jego słownik.

Na zewnątrz wychodzą tylko hashe i metadane, nigdy treść plików. Ścieżki spoza
policy.json w katalogu ustawień linii są odrzucane, więc o zasięgu decyduje właściciel instancji.
O procesach wychodzi też wiersz poleceń, a o połączeniach adresy obu końców.

Strażnik nie chodzi po ścieżkach od korzenia. Przy narodzinach linii otwiera uchwyt do
każdego zamontowanego systemu plików i potem czyta wyłącznie względem tych uchwytów,
z zakazem przechodzenia przez montowania i dowiązania (openat2). Coś zamontowanego
później na pilnowanej ścieżce albo na /proc nie zmienia więc tego, co strażnik widzi:
taki odczyt kończy się błędem EXDEV, a błąd jest alarmem.
"""

import ctypes
import errno
import hashlib
import ipaddress
import json
import mmap
import os
import re
import socket
import stat
import struct


CHUNK = 1 << 20
ARGV_MAX = 512
HZ = os.sysconf("SC_CLK_TCK")
KERN = {
    "ptrace_scope": "/proc/sys/kernel/yama/ptrace_scope",
    "lockdown": "/sys/kernel/security/lockdown",
    "core_pattern": "/proc/sys/kernel/core_pattern",
    "modprobe": "/proc/sys/kernel/modprobe",
    "cmdline": "/proc/cmdline",
    "tainted": "/proc/sys/kernel/tainted",
    "uevent_helper": "/sys/kernel/uevent_helper",
}
BINFMT = "/proc/sys/fs/binfmt_misc"
# Nowsze jądra trzymają IMA w integrity/ima, a pod starą nazwą zostawiają dowiązanie.
# Lista pomiarów też bywa dowiązaniem do pliku z nazwą algorytmu. Strażnik dowiązań nie
# przechodzi, więc zna obie nazwy katalogu i sam dobiera plik listy.
IMA_DIRS = ("/sys/kernel/security/integrity/ima", "/sys/kernel/security/ima")
IMA_LISTS = ("ascii_runtime_measurements",) + tuple(
    "ascii_runtime_measurements_" + a for a in ("sha256", "sha1", "sha384", "sha512")
)
IMA_MAX = 5000
HEX = re.compile(r"^[0-9a-f]{16,}$")
PF_KTHREAD = 0x00200000  # flaga procesu w /proc/PID/stat: wątek jądra
PSEUDO_MAPS = ("[vdso]", "[vsyscall]", "[vvar]", "[vvar_vclock]")


def _err(e):
    return {"err": errno.errorcode.get(e.errno, "EIO")}


# --- uchwyty zamiast ścieżek --------------------------------------------------------

SYS_OPENAT2 = 437  # ten sam numer na wszystkich architekturach, jądro 5.6 i nowsze
RESOLVE_NO_XDEV, RESOLVE_NO_SYMLINKS, RESOLVE_BENEATH = 0x01, 0x04, 0x08
STRICT = RESOLVE_NO_XDEV | RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH

_libc = ctypes.CDLL(None, use_errno=True)
_libc.syscall.restype = ctypes.c_long
_libc.syscall.argtypes = [ctypes.c_long, ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t]


class _OpenHow(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_uint64), ("mode", ctypes.c_uint64), ("resolve", ctypes.c_uint64)]


def _openat2(dirfd, rel, flags):
    """Otwiera `rel` względem uchwytu: bez montowań, bez dowiązań, bez wyjścia powyżej."""
    how = _OpenHow(flags | os.O_CLOEXEC, 0, STRICT)
    fd = _libc.syscall(SYS_OPENAT2, dirfd, os.fsencode(rel), ctypes.byref(how), ctypes.sizeof(how))
    if fd < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e), rel)
    return fd


def _unescape(field):
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), field)


class Handles:
    """Uchwyty do korzeni wszystkich montowań, zebrane raz i dziedziczone przez potomków.

    Ten jeden raz strażnik idzie po ścieżkach. Co wtedy było zamontowane, nadzorca widzi
    w raporcie o montowaniach, więc podstawienie czegoś przed narodzinami linii nie jest ciche.
    """

    def __init__(self):
        self.fds = {}
        try:
            os.listdir(BINFMT)  # montowanie na żądanie: niech będzie na miejscu, zanim weźmiemy uchwyt
        except OSError:
            pass
        with open("/proc/self/mountinfo") as f:
            points = [_unescape(line.split()[4]) for line in f]
        for mp in points:  # przy kilku montowaniach w jednym miejscu wygrywa ostatnie, czyli widoczne
            try:
                fd = os.open(mp, os.O_PATH | os.O_CLOEXEC)
            except OSError:
                continue
            if mp in self.fds:
                os.close(self.fds[mp])
            self.fds[mp] = fd
        _openat2(self.fds["/"], ".", os.O_PATH)  # bez openat2 strażnik nie ma jak pilnować: błąd od razu

    def open(self, path, flags=os.O_RDONLY):
        mp = path
        while mp not in self.fds:
            mp = os.path.dirname(mp)
        return _openat2(self.fds[mp], os.path.relpath(path, mp), flags)


H = Handles()


def _own(name):
    """Plik własnego procesu w /proc. Po numerze, bo /proc/self jest dowiązaniem."""
    return "/proc/%d/%s" % (os.getpid(), name)


def _read(path, limit=-1):
    with os.fdopen(H.open(path), "rb") as f:
        return f.read(limit)


def _text(path, limit=-1):
    return _read(path, limit).decode("utf-8", "replace")


ALLOW = ()  # dopóki linia nie wczyta swojej polityki, nie wolno czytać niczego


def load_policy(etc):
    """Zasięg odczytu z policy.json w katalogu ustawień linii. Raz, przy jej narodzinach."""
    global ALLOW
    try:
        allow = json.loads(_read(etc + "/policy.json"))["allow"]
    except (OSError, ValueError, KeyError, TypeError):
        return
    ALLOW = tuple(a.rstrip("/") + "/" for a in allow if isinstance(a, str) and a.startswith("/"))


def allowed(path):
    """Dowiązań po drodze nie trzeba rozwijać: odczyt przez uchwyt i tak ich nie przejdzie."""
    if not isinstance(path, str) or not path.startswith("/") or "\0" in path:
        return False
    return os.path.normpath(path) == path and any((path + "/").startswith(a) for a in ALLOW)


def _sha_stream(f):
    h = hashlib.sha256()
    for chunk in iter(lambda: f.read(CHUNK), b""):
        h.update(chunk)
    return h.hexdigest()


# --- dwie drogi do treści pliku ------------------------------------------------------


def _hash_vfs(fd):
    """Zwykły odczyt: system plików i pamięć podręczna stron."""
    with os.fdopen(os.dup(fd), "rb") as f:
        return _sha_stream(f)


def _hash_direct(fd):
    """O_DIRECT: system plików, ale z pominięciem pamięci podręcznej stron."""
    buf = mmap.mmap(-1, CHUNK)
    try:
        h = hashlib.sha256()
        while True:
            n = os.readv(fd, [buf])
            if n == 0:
                return h.hexdigest()
            h.update(buf[:n])
    finally:
        buf.close()


VIEWS = {"vfs": (0, _hash_vfs), "direct": (os.O_DIRECT, _hash_direct)}


def hash_file(path, via):
    if not allowed(path):
        return {"err": "policy"}
    if via not in VIEWS:
        return {"err": "via"}
    flag, read = VIEWS[via]
    try:
        # Najpierw sam uchwyt, bez otwierania treści: kolejka albo urządzenie w miejscu pliku
        # nie zawiesi strażnika.
        probe = H.open(path, os.O_PATH | os.O_NOFOLLOW)
        try:
            st = os.fstat(probe)
        finally:
            os.close(probe)
        if not stat.S_ISREG(st.st_mode):
            return {"err": "type"}
        fd = H.open(path, os.O_RDONLY | os.O_NOFOLLOW | flag)
        try:
            now = os.fstat(fd)
            if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino):
                return {"err": "race"}  # między uchwytem a odczytem podstawiono inny plik
            return {"sha": read(fd)}
        finally:
            os.close(fd)
    except OSError as e:
        return _err(e)


# --- katalogi -----------------------------------------------------------------------


def ls_dir(path):
    if not allowed(path):
        return {"err": "policy"}
    out = []
    try:
        fd = H.open(path, os.O_RDONLY | os.O_DIRECTORY)
    except OSError as e:
        return _err(e)
    try:
        with os.scandir(fd) as it:
            for e in it:
                st = e.stat(follow_symlinks=False)
                item = [e.name, st.st_mode, st.st_uid, st.st_gid, st.st_size if stat.S_ISREG(st.st_mode) else 0]
                if stat.S_ISLNK(st.st_mode):
                    item.append(os.readlink(e.name, dir_fd=fd))
                out.append(item)
    except OSError as e:
        return _err(e)
    finally:
        os.close(fd)
    out.sort(key=lambda i: i[0])
    return {"e": out}


# --- stan działającego systemu ------------------------------------------------------


class _Proc:
    """Katalog jednego procesu w /proc, otwarty przez uchwyt. Pliki w nim czytamy tak samo
    ściśle; wyjątkiem są dowiązania jądra (exe, root, ns), które z natury prowadzą na zewnątrz."""

    def __init__(self, pid):
        self.fd = H.open("/proc/%d" % pid, os.O_PATH | os.O_DIRECTORY)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        os.close(self.fd)

    def read(self, name, limit=-1):
        with os.fdopen(_openat2(self.fd, name, os.O_RDONLY), "rb") as f:
            return f.read(limit)

    def text(self, name):
        return self.read(name).decode("utf-8", "replace")

    def link(self, name):
        return os.readlink(name, dir_fd=self.fd)

    def stat_fields(self):
        data = self.text("stat")
        rest = data[data.rindex(")") + 2 :].split()
        return rest[0], int(rest[1]), int(rest[19]), int(rest[6])  # stan, ppid, czas startu, flagi

    def tracer(self):
        for line in self.text("status").splitlines():
            if line.startswith("TracerPid:"):
                return int(line.split()[1])
        return 0

    def argv(self):
        return self.read("cmdline", ARGV_MAX).replace(b"\0", b" ").decode("utf-8", "replace").strip()

    def exec_maps(self, exe, found, pid):
        """Dopisuje pliki, które proces ma zmapowane jako wykonywalne.

        Zwraca też, czy wśród nich jest jego własny plik wykonywalny, i ile ma wykonywalnej
        pamięci bez pliku. Prawdziwy proces ma zmapowany swój plik, a kod bez pliku to kod,
        którego żaden hash nie obejmuje. Proces bez mapowań właśnie się kończy: (None, 0).
        """
        own, anon, lines = False, 0, 0
        for line in self.text("maps").splitlines():
            lines += 1
            parts = line.split(None, 5)
            if "x" not in parts[1]:
                continue
            path = parts[5] if len(parts) == 6 else ""
            if path.startswith("/"):
                found.setdefault(path, pid)
                own = own or path == exe
            elif path not in PSEUDO_MAPS:
                anon += 1
        return (own if lines else None), anon


def procs():
    """Wszystkie procesy poza wątkami jądra, oraz pliki zmapowane przez nie jako wykonywalne.

    Każdy proces ma pid, rodzica, czas startu, wiek i stan. Resztę (plik wykonywalny z hashem,
    wiersz poleceń, śledzącego, mapowania) ma ten, którego da się obejrzeć: nie da się
    procesu, który właśnie się skończył, ani takiego, którego wątek główny już nie żyje.
    """
    out, cache, maps = [], {}, {}
    up = float(_text("/proc/uptime").split()[0])
    try:
        with _Proc(1) as p:
            init_ns = p.link("ns/mnt")
    except OSError:
        init_ns = None
    fd = H.open("/proc", os.O_RDONLY | os.O_DIRECTORY)
    try:
        names = os.listdir(fd)
    finally:
        os.close(fd)
    for name in names:
        if not name.isdigit():
            continue
        try:
            with _Proc(int(name)) as p:
                state, ppid, start, flags = p.stat_fields()
                if flags & PF_KTHREAD:
                    continue
                entry = {
                    "pid": int(name), "ppid": ppid, "uid": os.fstat(p.fd).st_uid, "start": start,
                    "age": max(0, int(up - start / HZ)), "state": state,
                }
                try:
                    entry.update(_details(p, entry["pid"], cache, maps, init_ns))
                except OSError:
                    pass
                out.append(entry)
        except (OSError, ValueError):  # proces zdążył zniknąć
            continue
    out.sort(key=lambda p: p["pid"])
    return out, maps


def _details(p, pid, cache, maps, init_ns):
    exe = p.link("exe")
    with os.fdopen(os.open("exe", os.O_RDONLY, dir_fd=p.fd), "rb") as f:
        st = os.fstat(f.fileno())
        key = (st.st_dev, st.st_ino)
        if key not in cache:
            cache[key] = _sha_stream(f)
    argv, tracer = p.argv(), p.tracer()
    own, anon = p.exec_maps(exe, maps, pid)
    out = {
        "exe": exe, "sha": cache[key], "argv": argv, "tracer": tracer, "own": own, "anon": anon,
        # własna przestrzeń montowań albo inny korzeń: proces może widzieć inne pliki niż strażnik
        "ns": p.link("ns/mnt") == init_ns, "root": p.link("root"),
    }
    if p.link("exe") != exe:
        raise ProcessLookupError()  # w trakcie odczytu zmienił program: zobaczymy go następnym razem
    return out


def _net(name):
    """Tabela z /proc/PID/net. /proc/net jest dowiązaniem do własnego procesu, więc idziemy wprost."""
    try:
        return [line.split() for line in _text(_own("net/" + name)).splitlines()[1:]]
    except OSError:
        return []


def socks():
    """Wszystko, co czeka na ruch z zewnątrz: nasłuch TCP, gniazda UDP bez ustalonego
    drugiego końca, gniazda surowe i pakietowe (te ostatnie widzą cały ruch interfejsu)."""
    out = []
    for proto in ("tcp4", "tcp6"):
        for f in _net(proto.rstrip("4")):
            if len(f) > 3 and f[3] == "0A":  # LISTEN
                addr, port = f[1].rsplit(":", 1)
                out.append([proto, addr, int(port, 16)])
    for proto in ("udp4", "udp6", "raw4", "raw6"):
        for f in _net(proto.rstrip("4")):
            if len(f) > 2 and int(f[2].rsplit(":", 1)[1], 16) == 0:
                addr, port = f[1].rsplit(":", 1)
                out.append([proto, addr, int(port, 16)])
    for f in _net("packet"):
        if len(f) > 4:
            out.append(["packet", f[3], int(f[2])])  # protokół i typ gniazda
    return sorted(out)


def _ip(hexaddr):
    """Adres z /proc/net: słowa 32-bitowe w kolejności bajtów maszyny."""
    raw = bytes.fromhex(hexaddr)
    if len(raw) == 4:
        return str(ipaddress.IPv4Address(raw[::-1]))
    addr = ipaddress.IPv6Address(b"".join(raw[i : i + 4][::-1] for i in range(0, 16, 4)))
    return str(addr.ipv4_mapped or addr)


def conns():
    """Połączenia TCP poza nasłuchem i gniazda UDP z ustalonym drugim końcem."""
    out = []
    for proto, name in (("tcp", "tcp"), ("tcp", "tcp6"), ("udp", "udp"), ("udp", "udp6")):
        for f in _net(name):
            if len(f) < 4 or (proto == "tcp" and f[3] == "0A"):
                continue
            (laddr, lport), (raddr, rport) = f[1].rsplit(":", 1), f[2].rsplit(":", 1)
            if int(rport, 16) == 0:
                continue
            out.append([proto, _ip(laddr), int(lport, 16), _ip(raddr), int(rport, 16)])
    return sorted(out)


def kern():
    """Ustawienia jądra: czy da się czytać pamięć strażników i co jądro uruchamia samo."""
    out = {}
    for name, path in KERN.items():
        try:
            out[name] = _text(path, 4096).strip()
        except OSError:
            out[name] = None
    try:
        fd = H.open(BINFMT, os.O_RDONLY | os.O_DIRECTORY)
        try:
            out["binfmt"] = " ".join(sorted(os.listdir(fd)))
        finally:
            os.close(fd)
    except OSError:
        out["binfmt"] = None
    out["ima"] = _ima_state()
    out["audit"] = _audit_state()
    return out


# --- lista pomiarów IMA --------------------------------------------------------------
# Jądro samo zapisuje hash każdego pliku w chwili, gdy staje się kodem. Listy nie da się
# skrócić ani poprawić bez zmiany jądra, a wpis powstaje przy użyciu pliku, nie przy
# odczycie przez strażnika: nie ma tu próbkowania ani okna między sprawdzeniami.


def _ima_open(names, flags=os.O_RDONLY):
    """Otwiera pierwszy istniejący z plików IMA o podanych nazwach."""
    last = OSError(errno.ENOENT, "brak IMA")
    for d in IMA_DIRS:
        for name in names:
            try:
                return H.open(d + "/" + name, flags)
            except OSError as e:
                last = e
    raise last


def _ima_state():
    """Bez IMA: None. Plik polityki istnieje, dopóki można ją podmienić: "open". Gdy jądro
    nie pozwala dopisywać reguł, po załadowaniu polityki plik znika: "sealed"."""
    try:
        os.close(_ima_open(("runtime_measurements_count",)))
    except OSError:
        return None
    try:
        os.close(_ima_open(("policy",), os.O_PATH))
    except OSError:
        return "sealed"
    return "open"


def _ima_entry(line):
    """Wiersz listy pomiarów: [algorytm:hash, ścieżka]. Znane szablony to ima-ng i ima-sig;
    wpis w innym nadzorca zobaczy jako nieznany format, zamiast zgadywać jego pola."""
    parts = line.split(" ", 4)
    if len(parts) < 5 or parts[2] not in ("ima-ng", "ima-sig"):
        return ["?", line[:200]]
    digest, path = parts[3], parts[4]
    if parts[2] == "ima-sig":  # na końcu podpis pliku, zwykle pusty
        if path.endswith(" "):
            path = path[:-1]
        else:
            head, sep, tail = path.rpartition(" ")
            if sep and HEX.match(tail):
                path = head
    return [digest, path]


def ima(skip, limit):
    """Wpisy listy pomiarów od numeru `skip` i liczba wszystkich."""
    if not isinstance(skip, int) or not isinstance(limit, int) or skip < 0 or not 0 <= limit <= IMA_MAX:
        return {"err": "arg"}
    out, n = [], 0
    with os.fdopen(_ima_open(IMA_LISTS), "r", errors="replace") as f:
        for line in f:
            if n >= skip and len(out) < limit:
                out.append(_ima_entry(line.rstrip("\n")))
            n += 1
    return {"n": n, "e": out}


# --- narodziny procesów -------------------------------------------------------------
# Jądro zapisuje każde uruchomienie programu (execve) razem z wierszem poleceń, w chwili
# wywołania: proces nie zdąży niczego o sobie zmienić, a krótkie życie go nie ukryje.
# Zapisy robi podsystem audytu. Strażnik czyta je z grupy rozgłoszeniowej, więc nie
# zastępuje demona audytu i nikogo nie wstrzymuje: gdy nie nadąża, zapis przepada, a to widać.

NETLINK_AUDIT = 9
AUDIT_GET, AUDIT_SET, AUDIT_ADD_RULE, AUDIT_LIST_RULES = 1000, 1001, 1011, 1013
AUDIT_SYSCALL, AUDIT_CONFIG_CHANGE, AUDIT_EXECVE, AUDIT_EOE, AUDIT_FEATURE_CHANGE = 1300, 1305, 1309, 1320, 1328
NLMSG_ERROR, NLMSG_DONE = 2, 3
NLM_F_REQUEST, NLM_F_ACK, NLM_F_DUMP = 1, 4, 0x300
# pola stanu audytu: [bit, którym się je ustawia, miejsce w odpowiedzi]
AUDIT_ENABLED, AUDIT_RATE, AUDIT_BACKLOG_LIMIT, AUDIT_BACKLOG_WAIT, AUDIT_LOST = (1, 1), (8, 4), (16, 5), (32, 9), (64, 6)
AUDIT_BACKLOG = 8192
# Architektura wywołań systemowych i numery execve oraz execveat: własna maszyny i ta,
# w której działają na niej programy 32-bitowe.
AUDIT_ARCH = {
    "x86_64": ((0xC000003E, (59, 322)), (0x40000003, (11, 358))),
    "aarch64": ((0xC00000B7, (221, 281)), (0x40000028, (11, 387))),
}
EXEC_CALLS = {(arch, nr) for rules in AUDIT_ARCH.values() for arch, calls in rules for nr in calls}
BIRTHS_MAX = 4000


def _audit(kind, payload=b"", dump=False):
    """Jedna rozmowa z audytem. Polecenie (z treścią) kończy potwierdzenie, pytanie kończy
    odpowiedź, a wyliczanie znak końca listy."""
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_AUDIT) as s:
        s.settimeout(5)
        flags = NLM_F_REQUEST | (NLM_F_ACK if payload else 0) | (NLM_F_DUMP if dump else 0)
        s.send(struct.pack("=IHHII", 16 + len(payload), kind, flags, 1, 0) + payload)
        out = []
        while True:
            data = s.recv(65536)
            while len(data) >= 16:
                n, t = struct.unpack_from("=IH", data)
                body, data = data[16:n], data[(n + 3) & ~3 :]
                if t == NLMSG_ERROR and struct.unpack_from("=i", body)[0]:
                    e = -struct.unpack_from("=i", body)[0]
                    raise OSError(e, os.strerror(e))
                if t not in (NLMSG_ERROR, NLMSG_DONE):
                    out.append(body)
                if t in (NLMSG_ERROR, NLMSG_DONE) or not (payload or dump):
                    return out


def _audit_status():
    return struct.unpack_from("=11I", _audit(AUDIT_GET)[0].ljust(44, b"\0"))


def _audit_set(field, value):
    status = [0] * 11
    status[0], status[field[1]] = field[0], value
    _audit(AUDIT_SET, struct.pack("=11I", *status))


def _audit_rules():
    """Reguły strażnika: każde execve i execveat, przy wyjściu z wywołania."""
    out = []
    for arch, calls in AUDIT_ARCH.get(os.uname().machine, ()):
        mask = [0] * 64
        for nr in calls:
            mask[nr // 32] |= 1 << (nr % 32)
        # lista 4: wyjście z wywołania, działanie 2: zawsze, jedno pole: architektura (11) równa
        out.append(struct.pack("=3I64I64I64I64II", 4, 2, 1, *mask, 11, *[0] * 63, arch, *[0] * 63, 0x40000000, *[0] * 63, 0))
    return out


def audit_on():
    """Włącza w jądrze zapis narodzin. Zmienia tylko to, czego brakuje.

    Pełna kolejka ma gubić zapisy, a nie wstrzymywać procesy: strażnik tylko obserwuje.
    """
    rules, status = _audit_rules(), _audit_status()
    if not rules:
        raise OSError(errno.ENOSYS, "zapis narodzin nie zna tej architektury")
    want = {AUDIT_ENABLED: status[AUDIT_ENABLED[1]] or 1, AUDIT_BACKLOG_WAIT: 0,
            AUDIT_BACKLOG_LIMIT: max(status[AUDIT_BACKLOG_LIMIT[1]], AUDIT_BACKLOG)}
    for field, value in want.items():
        if status[field[1]] != value:
            _audit_set(field, value)
    have = _audit(AUDIT_LIST_RULES, dump=True)
    for rule in rules:
        if rule not in have:
            _audit(AUDIT_ADD_RULE, rule)


def _audit_state():
    """Ustawienia audytu jako jeden fakt: czy zapisuje, czy coś zgubił i jakie ma reguły.
    Obca reguła potrafi wyłączyć naszą, więc liczy się cała lista."""
    try:
        status, rules = _audit_status(), _audit(AUDIT_LIST_RULES, dump=True)
    except OSError:
        return None
    names = {"włączony": AUDIT_ENABLED, "limit": AUDIT_RATE, "kolejka": AUDIT_BACKLOG_LIMIT,
             "czekanie": AUDIT_BACKLOG_WAIT, "zgubione": AUDIT_LOST}
    facts = ["%s=%d" % (name, status[field[1]]) for name, field in names.items()]
    return " ".join(facts + ["reguły=" + hashlib.sha256(b"".join(sorted(rules))).hexdigest()[:16]])


def _audit_str(value):
    """Napis z zapisu audytu: w cudzysłowie, a gdy ma spacje albo znaki specjalne, szesnastkowo."""
    if value.startswith('"'):
        return value.strip('"')
    try:
        return bytes.fromhex(value).decode("utf-8", "replace")
    except ValueError:
        return value


def _birth(pending, kind, text):
    """Przyjmuje jeden zapis audytu. Zwraca całe narodziny, gdy ten zapis je kończy.

    Narodziny to kilka zapisów o wspólnym numerze: wywołanie (kto i jaki program), wiersz
    poleceń i znak końca. Zapisy różnych narodzin mogą się przeplatać, więc niedokończone
    czekają w `pending`: numer -> [pid, rodzic, uid, sesja, program, wiersz poleceń].
    """
    ident, _, rest = text.partition("): ")
    words = [w.partition("=") for w in rest.split(" ")]
    if kind == AUDIT_SYSCALL:
        f = {k: v for k, _, v in words}
        # Audyt opisuje wywołaniem także inne zdarzenia, np. zmianę własnych ustawień.
        if f.get("success") == "yes" and (int(f["arch"], 16), int(f["syscall"])) in EXEC_CALLS:
            pending[ident] = [*[int(f[k]) for k in ("pid", "ppid", "uid", "ses")], _audit_str(f["exe"]), ""]
    elif kind == AUDIT_EXECVE and ident in pending and words[0][0] == "argc":
        # Bardzo długi wiersz poleceń ma dalszy ciąg w następnych zapisach: i tak go obcinamy.
        argv = ""
        for k, _, v in words[1:]:
            if not k.endswith("_len"):
                argv += ("" if "[" in k and not k.endswith("[0]") else " ") + _audit_str(v)
        pending[ident][5] = argv[1 : ARGV_MAX + 1]
    elif kind == AUDIT_EOE:
        return pending.pop(ident, None)


class Births:
    """Zapisy audytu czytane przez jednego strażnika, z jego własnego gniazda."""

    def __init__(self):
        self.pid = os.getpid()
        self.pending = {}
        self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_AUDIT)
        self.sock.setsockopt(socket.SOL_SOCKET, 33, 16 << 20)  # SO_RCVBUFFORCE: zapas na czas między rundami
        self.sock.bind((0, 1))  # grupa 1: kopie wszystkich zapisów audytu
        self.sock.setblocking(False)

    def read(self, limit):
        born, changes, over = [], [], False
        while len(born) < limit:
            try:
                data = self.sock.recv(65536)
            except BlockingIOError:
                break
            except OSError as e:
                if e.errno != errno.ENOBUFS:
                    raise
                over = True  # jądro nie miało gdzie odłożyć zapisu
                continue
            (kind,) = struct.unpack_from("=H", data, 4)
            text = data[16:].rstrip(b"\0").decode("utf-8", "replace")
            if kind in (AUDIT_CONFIG_CHANGE, AUDIT_FEATURE_CHANGE):
                changes.append(text[:200])
            else:
                done = _birth(self.pending, kind, text)
                if done:
                    born.append(done)
        return {"e": born, "c": changes, "over": over}


_births = None


def births(limit):
    """Narodziny od poprzedniego odczytu, zmiany ustawień audytu i to, czy jakiś zapis przepadł.

    Każdy strażnik ma własne gniazdo i widzi wszystkie zapisy od chwili, gdy je otworzył.
    Potomek odziedziczonego gniazda nie używa: dzieliłby zapisy z rodzicem.
    """
    global _births
    if not isinstance(limit, int) or not 0 <= limit <= BIRTHS_MAX:
        return {"err": "arg"}
    if _births is None or _births.pid != os.getpid():
        if _births:
            _births.sock.close()
        _births = Births()
    return _births.read(limit)


def mounts():
    """Montowania widziane przez strażnika: [punkt, typ, źródło, korzeń w źródle]."""
    out = []
    for line in _text(_own("mountinfo")).splitlines():
        left, _, right = line.partition(" - ")
        a, b = left.split(), right.split()
        out.append([a[4], b[0], b[1], a[3]])
    return sorted(out)


def mods():
    try:
        data = _text("/proc/modules")
    except FileNotFoundError:
        return []  # jądro zbudowane bez obsługi modułów
    return sorted(line.split()[0] for line in data.splitlines() if line.strip())


def identity():
    """Po czym nadzorca i inni strażnicy poznają ten proces: pid i czas startu."""
    with _Proc(os.getpid()) as p:
        return {"pid": os.getpid(), "start": p.stat_fields()[2]}


# --- wejście ------------------------------------------------------------------------


def run(task):
    """Wykonuje jedno zadanie z rundy. Nieznane zadanie to błąd, nie wyjątek."""
    if not isinstance(task, dict):
        return {"err": "arg"}
    op = task.get("op")
    try:
        if op == "hash":
            paths = task.get("paths")
            if not isinstance(paths, list) or len(paths) > 1000:
                return {"err": "arg"}
            return {"r": [hash_file(p, task.get("via")) for p in paths]}
        if op == "ls":
            dirs = task.get("dirs")
            if not isinstance(dirs, list) or len(dirs) > 200:
                return {"err": "arg"}
            return {"r": [ls_dir(d) for d in dirs]}
        if op == "procs":
            found, maps = procs()
            return {"p": found, "x": maps}
        if op == "conns":
            return {"c": conns()}
        if op == "state":
            return {"s": {"socks": socks(), "mods": mods(), "mounts": mounts(), "kern": kern()}}
        if op == "ima":
            return ima(task.get("skip"), task.get("max"))
        if op == "births":
            return births(task.get("max"))
    except OSError as e:
        return _err(e)
    except Exception as e:  # jedno zadanie nie może zabić strażnika
        return {"err": "exc", "what": type(e).__name__}
    return {"err": "op"}
