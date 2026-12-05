#!/usr/bin/env bash
# Wgrywa agenta na instancję i (re)startuje jego usługę. Ustawienia bierze z config.json.
set -euo pipefail
cd "$(dirname "$0")"

cfg() { python3 -c 'import json,sys; print(json.load(open("config.json"))[sys.argv[1]])' "$1"; }
TARGET=$(cfg ssh_target)
HOST=$(cfg public_host)
PORT=$(cfg listen_port)
SSH=(ssh -i "$(cfg ssh_key)" -o IdentitiesOnly=yes -o UserKnownHostsFile="$(cfg ssh_known_hosts)")

tar -cf - \
  -C agent common.py observe.py guard.py agent.py policy.json guardian-agent.service \
  -C ../state/pki agent.key agent.crt supervisor.crt |
  "${SSH[@]}" "$TARGET" "
    set -e
    T=\$(mktemp -d)
    tar -xf - -C \$T
    sudo install -d -m 755 /opt/guardian
    sudo install -d -m 700 /etc/guardian
    sudo install -m 644 \$T/common.py \$T/observe.py \$T/guard.py \$T/agent.py /opt/guardian/
    sudo install -m 600 \$T/agent.key \$T/agent.crt \$T/supervisor.crt \$T/policy.json /etc/guardian/
    echo '{\"host\": \"$HOST\", \"port\": $PORT}' | sudo install -m 600 /dev/stdin /etc/guardian/agent.json
    sudo install -m 644 \$T/guardian-agent.service /etc/systemd/system/
    rm -rf \$T
    sudo systemctl daemon-reload
    sudo systemctl enable --quiet guardian-agent
    sudo systemctl restart guardian-agent
    systemctl is-active guardian-agent
  "
