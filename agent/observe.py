"""Obserwacje, które strażnik umie wykonać. To jest cały słownik agenta.

Na zewnątrz wychodzą tylko hashe i metadane, nigdy treść plików. Ścieżki spoza
/etc/guardian/policy.json są odrzucane, więc o zasięgu decyduje właściciel instancji.
O procesach wychodzi też wiersz poleceń, a o połączeniach adresy obu końców.
"""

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
PSEUDO_MAPS = ("[vdso]", "[vsyscall]", "[vvar]", "[vvar_vclock]")
HERE = os.path.dirname(os.path.abspath(__file__))


def _load_policy():
    try:
        with open(POLICY_PATH) as f:
            allow = json.load(f)["allow"]
    except (OSError, ValueError, KeyError, TypeError):
        return ()
    return tuple(a.rstrip("/") + "/" for a in allow if isinstance(a, str) and a.startswith("/"))


def _root_device():
    try:
        with open("/proc/self/mounts") as f:
            for line in f:
                dev, mnt = line.split()[:2]
                if mnt == "/" and dev.startswith("/dev/"):
                    return dev, os.stat("/").st_dev
    except OSError:
        pass
    return None, None


ALLOW = _load_policy()
ROOT_DEV, ROOT_ST_DEV = _root_device()


def _in_policy(path):
    return any((path + "/").startswith(a) for a in ALLOW)


def allowed(path):
    if not isinstance(path, str) or not path.startswith("/") or "\0" in path:
        return False
    if os.path.normpath(path) != path:
        return False
    # katalog nadrzędny po rozwinięciu linków też musi być w polityce
    parent = os.path.realpath(os.path.dirname(path))
    return _in_policy(path) and _in_policy(os.path.join(parent, os.path.basename(path)))


def _err(e):
    return {"err": errno.errorcode.get(e.errno, "EIO")}


def _sha_stream(f):
    h = hashlib.sha256()
    for chunk in iter(lambda: f.read(CHUNK), b""):
        h.update(chunk)
    return h.hexdigest()


# --- trzy drogi do treści pliku -----------------------------------------------------


def _hash_vfs(path):
    """Zwykły odczyt: system plików i pamięć podręczna stron."""
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as f:
        return _sha_stream(f)


def _hash_direct(path):
    """O_DIRECT: system plików, ale z pominięciem pamięci podręcznej stron."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECT)
    buf = mmap.mmap(-1, CHUNK)
    try:
        h = hashlib.sha256()
        while True:
            n = os.readv(fd, [buf])
            if n == 0:
                return h.hexdigest()
            h.update(buf[:n])
    finally:
        os.close(fd)
        buf.close()


def _hash_raw(path, size):
    """debugfs: prosto z urządzenia blokowego, z pominięciem systemu plików jądra.

    -D (O_DIRECT) omija też bufor urządzenia blokowego. Zapis pliku idzie obok tego bufora,
    więc bez -D debugfs potrafi oddać dawną treść bloku zamiast tego, co leży na dysku.
    -c nie wczytuje bitmap przy otwarciu. Na dysku bitmapa i jej suma w deskryptorze grupy
    bywają chwilowo niezgodne (zgodność trzyma dziennik), a wtedy debugfs odmawia otwarcia.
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
    try:
        st = os.lstat(path)
    except OSError as e:
        return _err(e)
    meta = {"m": st.st_mode, "u": st.st_uid, "g": st.st_gid, "s": st.st_size}
    if not stat.S_ISREG(st.st_mode):
        return {"err": "type", **meta}
    try:
        if via == "vfs":
            sha = _hash_vfs(path)
        elif via == "direct":
            sha = _hash_direct(path)
        elif via == "raw":
            if ROOT_DEV is None or st.st_dev != ROOT_ST_DEV or not RAW_SAFE.match(path):
                return {"skip": "raw", **meta}
            sha = _hash_raw(path, st.st_size)
            if sha is None:
                return {"err": "raw", **meta}
        else:
            return {"err": "via"}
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
        if not stat.S_ISDIR(os.lstat(path).st_mode):
            return {"err": "type"}
        with os.scandir(path) as it:
            for e in it:
                st = e.stat(follow_symlinks=False)
                item = [e.name, st.st_mode, st.st_uid, st.st_gid, st.st_size if stat.S_ISREG(st.st_mode) else 0]
                if stat.S_ISLNK(st.st_mode):
                    item.append(os.readlink(e.path))
                out.append(item)
    except OSError as e:
        return _err(e)
    out.sort(key=lambda i: i[0])
    return {"e": out}


# --- stan działającego systemu ------------------------------------------------------


def _stat_fields(pid):
    with open("/proc/%d/stat" % pid) as f:
        data = f.read()
    rest = data[data.rindex(")") + 2 :].split()
    return rest[0], int(rest[1]), int(rest[19])  # stan, ppid, czas startu


def _tracer(pid):
    with open("/proc/%d/status" % pid) as f:
        for line in f:
            if line.startswith("TracerPid:"):
                return int(line.split()[1])
    return 0


def _argv(pid):
    with open("/proc/%d/cmdline" % pid, "rb") as f:
        return f.read(ARGV_MAX).replace(b"\0", b" ").decode("utf-8", "replace").strip()


def _exec_maps(pid, exe, found):
    """Dopisuje pliki, które proces ma zmapowane jako wykonywalne.

    Zwraca też, czy wśród nich jest jego własny plik wykonywalny, i ile ma wykonywalnej
    pamięci bez pliku. Prawdziwy proces ma zmapowany swój plik, a kod bez pliku to kod,
    którego żaden hash nie obejmuje. Proces bez mapowań właśnie się kończy: (None, 0).
    """
    own, anon, lines = False, 0, 0
    with open("/proc/%d/maps" % pid) as f:
        for line in f:
            lines += 1
            parts = line.rstrip("\n").split(None, 5)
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
    with open("/proc/uptime") as f:
        up = float(f.read().split()[0])
    try:
        init_ns = os.readlink("/proc/1/ns/mnt")
    except OSError:
        init_ns = None
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        pid = int(name)
        try:
            exe = os.readlink("/proc/%d/exe" % pid)  # wątki jądra nie mają exe
            _state, ppid, start = _stat_fields(pid)
            uid = os.stat("/proc/%d" % pid).st_uid
            with open("/proc/%d/exe" % pid, "rb") as f:
                st = os.fstat(f.fileno())
                key = (st.st_dev, st.st_ino)
                if key not in cache:
                    cache[key] = _sha_stream(f)
        except (OSError, ValueError):
            continue
        try:
            argv = _argv(pid)
            own, anon = _exec_maps(pid, exe, maps)
            # własna przestrzeń montowań albo inny korzeń: proces może widzieć inne pliki niż strażnik
            ns = os.readlink("/proc/%d/ns/mnt" % pid) == init_ns
            root = os.readlink("/proc/%d/root" % pid)
            if os.readlink("/proc/%d/exe" % pid) != exe:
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


def _net_lines(fn):
    try:
        with open(fn) as f:
            return [line.split() for line in f.read().splitlines()[1:]]
    except OSError:
        return []


def socks():
    """Wszystko, co czeka na ruch z zewnątrz: nasłuch TCP, gniazda UDP bez ustalonego
    drugiego końca, gniazda surowe i pakietowe (te ostatnie widzą cały ruch interfejsu)."""
    out = []
    for proto in ("tcp4", "tcp6"):
        for f in _net_lines("/proc/net/" + proto.rstrip("4")):
            if len(f) > 3 and f[3] == "0A":  # LISTEN
                addr, port = f[1].rsplit(":", 1)
                out.append([proto, addr, int(port, 16)])
    for proto in ("udp4", "udp6", "raw4", "raw6"):
        for f in _net_lines("/proc/net/" + proto.rstrip("4")):
            if len(f) > 2 and int(f[2].rsplit(":", 1)[1], 16) == 0:
                addr, port = f[1].rsplit(":", 1)
                out.append([proto, addr, int(port, 16)])
    for f in _net_lines("/proc/net/packet"):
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
    for proto, fn in (("tcp", "/proc/net/tcp"), ("tcp", "/proc/net/tcp6"), ("udp", "/proc/net/udp"), ("udp", "/proc/net/udp6")):
        try:
            with open(fn) as f:
                lines = f.read().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            f = line.split()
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
            with open(path) as f:
                out[name] = f.read(4096).strip()
        except OSError:
            out[name] = None
    try:
        out["binfmt"] = " ".join(sorted(os.listdir(BINFMT)))
    except OSError:
        out["binfmt"] = None
    return out


def mounts():
    """Montowania widziane przez strażnika: [punkt, typ, źródło, korzeń w źródle]."""
    out = []
    with open("/proc/self/mountinfo") as f:
        for line in f:
            left, _, right = line.partition(" - ")
            a, b = left.split(), right.split()
            out.append([a[4], b[0], b[1], a[3]])
    return sorted(out)


def mods():
    with open("/proc/modules") as f:
        return sorted(line.split()[0] for line in f if line.strip())


def peer(targets):
    out = []
    for t in targets[:16]:
        pid = t.get("pid") if isinstance(t, dict) else None
        if not isinstance(pid, int) or pid <= 0:
            out.append({"err": "arg"})
            continue
        try:
            state, ppid, start = _stat_fields(pid)
            out.append({"alive": True, "start": start, "state": state, "ppid": ppid, "tracer": _tracer(pid)})
        except (OSError, ValueError):
            out.append({"alive": False})
    return out


def self_info():
    pid = os.getpid()
    _state, ppid, start = _stat_fields(pid)
    code = {}
    for name in CODE_FILES:
        try:
            with open(os.path.join(HERE, name), "rb") as f:
                code[name] = _sha_stream(f)
        except OSError:
            code[name] = None
    return {"pid": pid, "ppid": ppid, "start": start, "tracer": _tracer(pid), "code": code}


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
        if op == "self":
            return self_info()
    except Exception as e:  # jedno zadanie nie może zabić strażnika
        return {"err": "exc", "what": type(e).__name__}
    return {"err": "op"}
