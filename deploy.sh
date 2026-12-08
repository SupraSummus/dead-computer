#!/usr/bin/env bash
# Przygotowuje instancję, wgrywa linię strażników nadzorcy i (re)startuje jej usługę.
# Instancję wskazuje zmienna INSTANCJA (katalog instancje/NAZWA u nadzorcy). Każdy krok
# można powtarzać: bez zmian w repo nie zmienia nic na instancji.
#
# Linia leży na instancji pod nazwą swojego nadzorcy, więc kilku nadzorców nie wchodzi
# sobie w drogę. Wspólne są utwardzenie systemu i szablon usługi.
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
  -C "$PWD/agent" policy.json ima-policy guardian@.service \
  -C "$PWD/agent/target/$RUST_TARGET/release" guard \
  -C "$NADZORCA/instancje/$INSTANCJA/state/keys" instance.key \
  -C "$NADZORCA/state/keys" supervisor.pub |
  "${SSH[@]}" "$TARGET" "
    set -e
    T=\$(mktemp -d)
    tar -xf - -C \$T

    # Instancja ma się nie zmieniać sama: bez automatycznych aktualizacji.
    sudo systemctl disable --quiet --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service 2>/dev/null || true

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

    sudo install -d -m 755 $DIR
    sudo install -d -m 700 $ETC
    sudo install -m 755 \$T/guard $DIR/
    sudo install -m 600 \$T/instance.key \$T/supervisor.pub \$T/policy.json \$T/ima-policy $ETC/
    echo '{\"host\": \"$HOST\", \"port\": $PORT}' | sudo install -m 600 /dev/stdin $ETC/agent.json
    sudo install -m 644 \$T/guardian@.service /etc/systemd/system/
    rm -rf \$T
    sudo systemctl daemon-reload
    sudo systemctl enable --quiet guardian@$NAME
    sudo systemctl restart guardian@$NAME
    systemctl is-active guardian@$NAME
  "
