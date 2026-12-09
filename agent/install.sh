#!/bin/sh
# Kładzie linię strażników w drzewie systemu: sh install.sh KORZEŃ NAZWA HOST PORT.
# Uruchamiany w katalogu z plikami linii. KORZEŃ to `/` na instancji albo katalog z jej obrazem.
# Układ katalogów jest ten sam wszędzie; to, co zależy od dystrybucji, robi deploy.sh.
set -e
R=${1%/} NAME=$2 HOST=$3 PORT=$4
DIR=/opt/guardian/$NAME ETC=/etc/guardian/$NAME

install -d -m 755 "$R$DIR"
install -d -m 700 "$R$ETC"
install -m 755 guard "$R$DIR/"
install -m 600 instance.key supervisor.pub policy.json ima-policy "$R$ETC/"
echo "{\"host\": \"$HOST\", \"port\": $PORT}" | install -m 600 /dev/stdin "$R$ETC/agent.json"

# Start: w obrazie startowym, przed wszystkim z dysku. Jeden skrypt dla wszystkich linii.
install -D -m 755 initramfs "$R/etc/initramfs-tools/scripts/init-bottom/guardian"
# Koniec: systemd uruchamia to, gdy poza nim nic już nie żyje, i czeka na wynik.
# Bez powłoki w tle: w ostatniej rundzie strażnika każdy obcy proces jest świadkiem.
printf '#!/bin/sh\nexec %s/guard %s end\n' "$DIR" "$ETC" | install -D -m 755 /dev/stdin "$R/usr/lib/systemd/system-shutdown/guardian-$NAME"
