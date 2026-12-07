#!/usr/bin/env python3
"""Porównanie dysku instancji ze wzorcem, z zewnątrz działającego systemu.

    python3 offline.py baseline.json /mnt

Do uruchomienia w trybie ratunkowym, z dyskiem instancji zamontowanym tylko do odczytu
pod /mnt. Czyta dysk bez udziału jądra i narzędzi instancji, więc pokazuje, co zewnętrzny
weryfikator widzi inaczej niż strażnicy. Nie zależy od reszty repo.
"""

import hashlib
import json
import os
import re
import stat
import sys


def globs(patterns):
    """Wzorce ścieżek jak u nadzorcy: `*` i `?` nie przechodzą przez `/`, `**` przechodzi."""
    wild = {"**": ".*", "*": "[^/]*", "?": "[^/]"}
    parts = ["".join(wild.get(t) or re.escape(t) for t in re.split(r"(\*\*|\*|\?)", p)) for p in patterns]
    return re.compile("|".join(parts) if parts else r"(?!)")


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main(baseline_path, mount):
    with open(baseline_path) as f:
        data = json.load(f)
    entries = data["entries"]
    excluded = globs(data["exclude"])
    mount = mount.rstrip("/")
    found = 0

    def report(kind, path, detail=""):
        nonlocal found
        found += 1
        print("%-22s %s %s" % (kind, path, detail))

    for path, e in sorted(entries.items()):
        try:
            st = os.lstat(mount + path)
        except OSError:
            report("usuniety-plik", path)
            continue
        if e["m"] is None:  # korzeń wzorca, znamy tylko jego zawartość
            is_dir = stat.S_ISDIR(st.st_mode)
        else:
            is_dir = stat.S_ISDIR(e["m"])
            if (st.st_mode, st.st_uid, st.st_gid) != (e["m"], e["u"], e["g"]):
                report("zmienione-uprawnienia", path, "%s %d:%d" % (oct(st.st_mode), st.st_uid, st.st_gid))
                continue
        if is_dir:
            for name in sorted(os.listdir(mount + path)):
                child = path.rstrip("/") + "/" + name
                if child not in entries and not excluded.fullmatch(child):
                    report("nowy-plik", child)
        elif stat.S_ISLNK(st.st_mode):
            if os.readlink(mount + path) != e.get("l"):
                report("zmieniony-link", path)
        elif stat.S_ISREG(st.st_mode) and "h" in e:
            if st.st_size != e["s"] or sha(mount + path) != e["h"]:
                report("zmieniona-tresc", path)
    print("wpisów we wzorcu: %d, odstępstw: %d" % (len(entries), found))
    return 1 if found else 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2]))
