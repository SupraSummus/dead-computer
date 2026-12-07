#!/usr/bin/env bash
# Przygotowuje instancję, wgrywa strażników i (re)startuje ich usługę. Instancję wskazuje
# zmienna INSTANCJA (katalog instancje/NAZWA). Każdy krok można powtarzać: bez zmian w repo
# nie zmienia nic na instancji.
set -euo pipefail
cd "$(dirname "$0")"

cfg() { python3 supervisor/main.py cfg "$1"; }
TARGET=$(cfg ssh_target)
HOST=$(cfg public_host)
PORT=$(cfg listen_port)
SSH=(ssh -i "$(cfg ssh_key)" -o IdentitiesOnly=yes -o UserKnownHostsFile="$(cfg ssh_known_hosts)")

tar -cf - \
  -C "$PWD/agent" common.py observe.py guard.py policy.json ima-policy guardian-agent.service \
  -C "$PWD/instancje/$INSTANCJA/state/pki" agent.key agent.crt \
  -C "$PWD/state/pki" supervisor.crt |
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

    sudo install -d -m 755 /opt/guardian
    sudo install -d -m 700 /etc/guardian
    sudo install -m 644 \$T/common.py \$T/observe.py \$T/guard.py /opt/guardian/
    sudo install -m 600 \$T/agent.key \$T/agent.crt \$T/supervisor.crt \$T/policy.json \$T/ima-policy /etc/guardian/
    echo '{\"host\": \"$HOST\", \"port\": $PORT}' | sudo install -m 600 /dev/stdin /etc/guardian/agent.json
    sudo install -m 644 \$T/guardian-agent.service /etc/systemd/system/
    rm -rf \$T
    sudo systemctl daemon-reload
    sudo systemctl enable --quiet guardian-agent
    sudo systemctl restart guardian-agent
    systemctl is-active guardian-agent
  "
