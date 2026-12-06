"""Obserwacje, które strażnik umie wykonać. To jest cały słownik agenta.

Na zewnątrz wychodzą tylko hashe i metadane, nigdy treść plików. Ścieżki spoza
/etc/guardian/policy.json są odrzucane, więc o zasięgu decyduje właściciel instancji.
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
import stat
import subprocess

POLICY_PATH = "/etc/guardian/policy.json"
DEBUGFS = "/usr/sbin/debugfs"
CHUNK = 1 << 20
RAW_SAFE = re.compile(r"^[A-Za-z0-9_./+@:,=%~-]+$")
CODE_FILES = ("common.py", "observe.py", "guard.py", "agent.py")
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
IMA = "/sys/kernel/security/ima"
IMA_MAX = 5000
HEX = re.compile(r"^[0-9a-f]{16,}$")
PSEUDO_MAPS = ("[vdso]", "[vsyscall]", "[vvar]", "[vvar_vclock]")
HERE = os.path.dirname(os.path.abspath(__file__))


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
PID = os.getpid()


def refresh():
    """Po narodzinach potomka: jego własny pid, bo /proc/self jest dowiązaniem."""
    global PID
    PID = os.getpid()


def _read(path, limit=-1):
    with os.fdopen(H.open(path), "rb") as f:
        return f.read(limit)


def _text(path, limit=-1):
    return _read(path, limit).decode("utf-8", "replace")


def _load_policy():
    try:
        allow = json.loads(_read(POLICY_PATH))["allow"]
    except (OSError, ValueError, KeyError, TypeError):
        return ()
    return tuple(a.rstrip("/") + "/" for a in allow if isinstance(a, str) and a.startswith("/"))


def _root_device():
    try:
        for line in _text("/proc/%d/mounts" % PID).splitlines():
            dev, mnt = line.split()[:2]
            if mnt == "/" and dev.startswith("/dev/"):
                return dev, os.stat(H.fds["/"]).st_dev
    except OSError:
        pass
    return None, None


ALLOW = _load_policy()
ROOT_DEV, ROOT_ST_DEV = _root_device()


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


# --- trzy drogi do treści pliku -----------------------------------------------------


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


def _hash_raw(path, size):
    """debugfs: prosto z urządzenia blokowego, z pominięciem systemu plików jądra.

    -D (O_DIRECT) omija też bufor urządzenia blokowego. Zapis pliku idzie obok tego bufora,
    więc bez -D debugfs potrafi oddać dawną treść bloku zamiast tego, co leży na dysku.
    -c nie wczytuje bitmap przy otwarciu. Na dysku bitmapa i jej suma w deskryptorze grupy
    bywają chwilowo niezgodne (zgodność trzyma dziennik), a wtedy debugfs odmawia otwarcia.

    To jedyna droga, która wciąż idzie po ścieżkach: debugfs jest osobnym programem z dysku
    i sam otwiera urządzenie po nazwie.
    """
    proc = subprocess.Popen(
        [DEBUGFS, "-c", "-D", "-R", "cat " + path, ROOT_DEV], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
    )
    h = hashlib.sha256()
    n = 0
    for chunk in iter(lambda: proc.stdout.read(CHUNK), b""):
        h.update(chunk)
        n += len(chunk)
    proc.wait()
    return h.hexdigest() if n == size else None


def hash_file(path, via):
    if not allowed(path):
        return {"err": "policy"}
    if via not in ("vfs", "direct", "raw"):
        return {"err": "via"}
    try:
        # Najpierw sam uchwyt, bez otwierania treści: kolejka albo urządzenie w miejscu pliku
        # nie zawiesi strażnika.
        probe = H.open(path, os.O_PATH | os.O_NOFOLLOW)
    except OSError as e:
        return _err(e)
    try:
        st = os.fstat(probe)
    finally:
        os.close(probe)
    meta = {"m": st.st_mode, "u": st.st_uid, "g": st.st_gid, "s": st.st_size}
    if not stat.S_ISREG(st.st_mode):
        return {"err": "type", **meta}
    try:
        if via == "raw":
            if ROOT_DEV is None or st.st_dev != ROOT_ST_DEV or not RAW_SAFE.match(path):
                return {"skip": "raw", **meta}
            sha = _hash_raw(path, st.st_size)
            return {"sha": sha, **meta} if sha else {"err": "raw", **meta}
        fd = H.open(path, os.O_RDONLY | os.O_NOFOLLOW | (os.O_DIRECT if via == "direct" else 0))
        try:
            now = os.fstat(fd)
            if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino):
                return {"err": "race", **meta}  # między uchwytem a odczytem podstawiono inny plik
            sha = _hash_vfs(fd) if via == "vfs" else _hash_direct(fd)
        finally:
            os.close(fd)
    except OSError as e:
        if via == "direct" and e.errno == errno.EINVAL:
            return {"skip": "direct", **meta}
        return {**_err(e), **meta}
    return {"sha": sha, **meta}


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
        return rest[0], int(rest[1]), int(rest[19])  # stan, ppid, czas startu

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
    """Procesy z plikiem wykonywalnym, wierszem poleceń i wiekiem oraz mapowania wykonywalne."""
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
        pid = int(name)
        try:
            p = _Proc(pid)
        except OSError:
            continue
        with p:
            try:
                exe = p.link("exe")  # wątki jądra nie mają exe
                _state, ppid, start = p.stat_fields()
                uid = os.fstat(p.fd).st_uid
                with os.fdopen(os.open("exe", os.O_RDONLY, dir_fd=p.fd), "rb") as f:
                    st = os.fstat(f.fileno())
                    key = (st.st_dev, st.st_ino)
                    if key not in cache:
                        cache[key] = _sha_stream(f)
            except (OSError, ValueError):
                continue
            try:
                argv = p.argv()
                own, anon = p.exec_maps(exe, maps, pid)
                # własna przestrzeń montowań albo inny korzeń: proces może widzieć inne pliki niż strażnik
                ns = p.link("ns/mnt") == init_ns
                root = p.link("root")
                if p.link("exe") != exe:
                    continue  # w trakcie odczytu zmienił program, zobaczymy go następnym razem
            except OSError:  # proces zdążył się skończyć
                continue
        age = max(0, int(up - start / HZ))
        out.append(
            {
                "pid": pid, "ppid": ppid, "uid": uid, "start": start, "age": age, "exe": exe, "argv": argv,
                "sha": cache[key], "own": own, "anon": anon, "ns": ns, "root": root,
            }
        )
    out.sort(key=lambda p: p["pid"])
    return out, maps


def _net(name):
    """Tabela z /proc/PID/net. /proc/net jest dowiązaniem do własnego procesu, więc idziemy wprost."""
    try:
        return [line.split() for line in _text("/proc/%d/net/%s" % (PID, name)).splitlines()[1:]]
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
    """Ustawienia jądra, od których zależy, czy da się czytać pamięć strażników."""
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
    return out


# --- lista pomiarów IMA --------------------------------------------------------------
# Jądro samo zapisuje hash każdego pliku w chwili, gdy staje się kodem. Listy nie da się
# skrócić ani poprawić bez zmiany jądra, a wpis powstaje przy użyciu pliku, nie przy
# odczycie przez strażnika: nie ma tu próbkowania ani okna między sprawdzeniami.


def _ima_state():
    """Bez IMA: None. Plik polityki istnieje, dopóki można ją podmienić: "open". Gdy jądro
    nie pozwala dopisywać reguł, po załadowaniu polityki plik znika: "sealed"."""
    try:
        os.close(H.open(IMA + "/runtime_measurements_count"))
    except OSError:
        return None
    try:
        os.close(H.open(IMA + "/policy", os.O_PATH))
    except OSError:
        return "sealed"
    return "open"


def _ima_entry(line):
    """Wiersz listy pomiarów: [algorytm:hash, ścieżka]. Znane szablony to ima-ng i ima-sig."""
    parts = line.split(" ", 4)
    if len(parts) < 5 or parts[2] not in ("ima-ng", "ima-sig", "ima-ngv2", "ima-sigv2"):
        return ["?", line[:200]]
    digest, path = parts[3], parts[4]
    if "sig" in parts[2]:  # na końcu podpis pliku, zwykle pusty
        if path.endswith(" "):
            path = path[:-1]
        else:
            head, sep, tail = path.rpartition(" ")
            if sep and HEX.match(tail):
                path = head
    if parts[2].endswith("v2"):
        digest = digest.split(":", 1)[-1]  # przed algorytmem stoi jeszcze rodzaj hasha
    return [digest, path]


def ima(skip, limit):
    """Wpisy listy pomiarów od numeru `skip` i liczba wszystkich."""
    if not isinstance(skip, int) or not isinstance(limit, int) or skip < 0 or not 0 <= limit <= IMA_MAX:
        return {"err": "arg"}
    out, n = [], 0
    with os.fdopen(H.open(IMA + "/ascii_runtime_measurements"), "r", errors="replace") as f:
        for line in f:
            if n >= skip and len(out) < limit:
                out.append(_ima_entry(line.rstrip("\n")))
            n += 1
    return {"n": n, "e": out}


def mounts():
    """Montowania widziane przez strażnika: [punkt, typ, źródło, korzeń w źródle]."""
    out = []
    for line in _text("/proc/%d/mountinfo" % PID).splitlines():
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


def peer(targets):
    out = []
    for t in targets[:16]:
        pid = t.get("pid") if isinstance(t, dict) else None
        if not isinstance(pid, int) or pid <= 0:
            out.append({"err": "arg"})
            continue
        try:
            with _Proc(pid) as p:
                state, ppid, start = p.stat_fields()
                out.append({"alive": True, "start": start, "state": state, "ppid": ppid, "tracer": p.tracer()})
        except (OSError, ValueError):
            out.append({"alive": False})
    return out


def self_info():
    with _Proc(PID) as p:
        _state, ppid, start = p.stat_fields()
        tracer = p.tracer()
    code = {}
    for name in CODE_FILES:
        try:
            with os.fdopen(H.open(os.path.join(HERE, name)), "rb") as f:
                code[name] = _sha_stream(f)
        except OSError:
            code[name] = None
    return {"pid": PID, "ppid": ppid, "start": start, "tracer": tracer, "code": code}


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
        if op == "kern":
            return {"k": kern(), "mnt": mounts()}
        if op == "socks":
            return {"l": socks()}
        if op == "mods":
            return {"m": mods()}
        if op == "peer":
            targets = task.get("targets")
            if not isinstance(targets, list):
                return {"err": "arg"}
            return {"r": peer(targets)}
        if op == "ima":
            return ima(task.get("skip"), task.get("max"))
        if op == "self":
            return self_info()
    except OSError as e:
        return _err(e)
    except Exception as e:  # jedno zadanie nie może zabić strażnika
        return {"err": "exc", "what": type(e).__name__}
    return {"err": "op"}
