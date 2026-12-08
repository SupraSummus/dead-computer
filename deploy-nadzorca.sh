#!/usr/bin/env bash
# Stawia nadzorcę na innej maszynie i (re)startuje jego usługę. Katalog nadzorcy wskazuje
# zmienna NADZORCA, a maszynę wpis `deploy` w jego config.json (ssh_target, ssh_key,
# ssh_known_hosts). Wpis jest osobny, żeby żadna instancja nie odziedziczyła tego adresu.
#
# Na maszynę idzie kod, ustawienia, klucz nadzorcy i klucze instancji.
# Dostęp SSH do instancji zostaje tutaj: stąd wdraża się linie przez deploy.sh.
set -euo pipefail
export NADZORCA=$(realpath "${NADZORCA:?podaj katalog nadzorcy: NADZORCA=katalog ./deploy-nadzorca.sh}")
cd "$(dirname "$0")"

own() { python3 supervisor/main.py own "$1"; }
TARGET=$(own ssh_target)
SSH=(ssh -i "$(own ssh_key)" -o IdentitiesOnly=yes -o UserKnownHostsFile="$(own ssh_known_hosts)")
D=/opt/nadzorca

tar -cf - \
  supervisor/*.py supervisor/nadzorca.service agent/common.py \
  -C "$NADZORCA" config.json state/keys $(cd "$NADZORCA" && ls instancje/*/config.json instancje/*/state/keys/instance.key) |
  "${SSH[@]}" "$TARGET" "
    set -e
    python3 -c 'import cryptography' 2>/dev/null || sudo apt-get install -y -q python3-cryptography >/dev/null
    id -u nadzorca >/dev/null 2>&1 || sudo useradd --system --home-dir $D --shell /usr/sbin/nologin nadzorca
    sudo install -d -m 755 $D
    sudo tar -xf - -C $D --no-same-owner
    # Kod i ustawienia należą do roota. Nadzorca pisze tylko do swojego stanu.
    sudo chown -R nadzorca: $D/state $D/instancje/*/state
    sudo install -m 644 $D/supervisor/nadzorca.service /etc/systemd/system/
    sudo systemctl daemon-reload
    sudo systemctl enable --quiet nadzorca
    sudo systemctl restart nadzorca
    systemctl is-active nadzorca
  "
