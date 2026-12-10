#!/usr/bin/env bash
# Przygotowuje instancję, wgrywa linię strażników nadzorcy i zaczyna ją od nowa.
# Instancję wskazuje zmienna INSTANCJA (katalog instancje/NAZWA u nadzorcy). Każdy krok
# można powtarzać: bez zmian w repo nie zmienia nic na instancji.
#
# Linia leży na instancji pod nazwą swojego nadzorcy, więc kilku nadzorców nie wchodzi
# sobie w drogę. Wspólne są utwardzenie systemu i skrypt obrazu startowego.
# Zakłada Debiana albo Ubuntu: GRUB, initramfs-tools i systemd.
set -euo pipefail
export NADZORCA=$(realpath "${NADZORCA:-$(dirname "$0")}")  # katalog nadzorcy: domyślnie repo
cd "$(dirname "$0")"

cfg() { python3 supervisor/main.py cfg "$1"; }
TARGET=$(cfg ssh_target)
HOST=$(cfg public_host)
PORT=$(cfg listen_port)
NAME=$(cfg name)
DIR=$(cfg agent_dir)
ETC=$(cfg agent_etc)
SSH=(ssh -i "$(cfg ssh_key)" -o IdentitiesOnly=yes -o UserKnownHostsFile="$(cfg ssh_known_hosts)")

# Strażnik jest jednym statycznym programem, zbudowanym tutaj dla architektury instancji.
RUST_TARGET="$("${SSH[@]}" "$TARGET" uname -m)-unknown-linux-musl"
(cd agent && cargo build --quiet --release --target "$RUST_TARGET")

tar -cf - \
  -C "$PWD/agent" policy.json initramfs install.sh \
  -C "$PWD/agent/target/$RUST_TARGET/release" guard \
  -C "$NADZORCA/instancje/$INSTANCJA/state/keys" instance.key \
  -C "$NADZORCA/state/keys" supervisor.pub |
  "${SSH[@]}" "$TARGET" "
    set -e
    T=\$(mktemp -d)
    tar -xf - -C \$T

    # Instancja ma się nie zmieniać sama: bez automatycznych aktualizacji.
    sudo systemctl disable --quiet --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service 2>/dev/null || true

    # cloud-init wlewa przy każdym starcie polecenia do powłoki potokiem. Takiego czynu nie da
    # się wąsko wyjaśnić: `sh` bez argumentów wykona cokolwiek. Po pierwszym starcie instancja
    # go nie potrzebuje, więc od następnego startu nie rusza.
    if [ -d /etc/cloud ]; then sudo touch /etc/cloud/cloud-init.disabled; fi

    # Pamięć strażników: root nie przeczyta jej przez ptrace ani /proc/PID/mem (Yama),
    # ani przez /proc/kcore, /dev/mem i BPF (lockdown). Obu ustawień nie da się cofnąć
    # bez restartu, a restart nadzorca widzi.
    echo 'kernel.yama.ptrace_scope = 3' | sudo install -m 644 /dev/stdin /etc/sysctl.d/90-guardian.conf
    sudo sysctl -q -p /etc/sysctl.d/90-guardian.conf
    # Nazwa ma być ostatnia w katalogu: pliki dostawcy potrafią ustawiać tę zmienną od zera.
    G=/etc/default/grub.d/zz-guardian.cfg
    L='GRUB_CMDLINE_LINUX=\"\$GRUB_CMDLINE_LINUX lockdown=confidentiality\"'
    if [ \"\$(cat \$G 2>/dev/null)\" != \"\$L\" ]; then
      echo \"\$L\" | sudo install -m 644 /dev/stdin \$G
      sudo update-grub 2>/dev/null
    fi
    grep -q '\[confidentiality\]' /sys/kernel/security/lockdown ||
      echo confidentiality | sudo tee /sys/kernel/security/lockdown >/dev/null

    # Stara linia kończy pracę, zanim zmieni się jej plik: po nim to polecenie ją poznaje.
    # Wdrożenie zaczyna nową linię, więc testament starej nie może zostać.
    if [ -x $DIR/guard ]; then sudo $DIR/guard $ETC end >/dev/null 2>&1 || true; fi
    sudo rm -f $ETC/heir $ETC/ima-policy  # polityka pomiaru przychodzi dziś od nadzorcy
    # linia sprzed przejścia do obrazu startowego była usługą systemd
    sudo systemctl disable --quiet --now guardian@$NAME 2>/dev/null || true
    sudo rm -f /etc/systemd/system/guardian@.service

    BOOT=/etc/initramfs-tools/scripts/init-bottom/guardian
    sudo cmp -s \$T/initramfs \$BOOT || NEW=1
    (cd \$T && sudo sh install.sh / $NAME $HOST $PORT)
    if [ -n \"\$NEW\" ]; then sudo update-initramfs -u; fi
    rm -rf \$T

    # Linia rusza tak samo jak w obrazie startowym: poza usługami i sesjami, w głównej
    # grupie procesów. Inaczej systemd zabiłby ją przy zamykaniu razem z tą sesją SSH.
    sudo sh -c 'echo \$\$ > /sys/fs/cgroup/cgroup.procs 2>/dev/null; $DIR/guard $ETC </dev/null >/dev/null 2>&1 &'
    sleep 2
    pgrep -f '^@$DIR/guard ' >/dev/null && echo aktywna
  "
