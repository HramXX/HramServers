#!/bin/bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 022
cd "$(dirname "$0")"
[[ $EUID == 0 && $# -ge 2 && $# -le 3 ]] || { echo 'sudo bash install.sh /absolute/public.pem SHA256 [https://host]'; exit 2; }
for tool in python3 openssl systemctl useradd runuser install sha256sum; do command -v "$tool" >/dev/null; done
test -d /run/systemd/system
test -t 0
python3 -I -c 'import sqlite3,ssl,sys,socket;assert sys.version_info>=(3,11);socket.socket().bind(("127.0.0.1",4183))'
openssl version | grep -q '^OpenSSL 3\.'
[[ $1 == /* && -f $1 && $(sha256sum "$1" | cut -d" " -f1) == "$2" ]]
openssl pkey -pubin -in "$1" -text -noout | grep -q '^ED25519'
origin=${3:-}
[[ -z $origin || $origin =~ ^https://[a-zA-Z0-9.-]+(:[0-9]+)?$ ]]
base=/opt/hramservers
etc=/etc/hramservers
data=/var/lib/hramservers
for p in "$base" "$etc" "$data" /usr/local/sbin/hramctl /etc/systemd/system/hramservers*; do
  [[ ! -e $p && ! -L $p ]] || { echo "Existing path $p"; exit 1; }
done
if id hramservers >/dev/null 2>&1; then echo 'Account exists'; exit 1; fi
ver=$(python3 -EBs -c 'from hramctl import version;v=open("VERSION").read().strip();version(v);print(v)')
read -rp 'Логин администратора: ' login
[[ $login =~ ^[a-zA-Z0-9_.-]{3,64}$ ]]
useradd --system --user-group --no-create-home --home-dir "$data" --shell /usr/sbin/nologin hramservers
install -d -m 0755 "$base/versions/$ver/public" "$etc"
install -d -m 0700 "$base/backups"
install -d -o hramservers -g hramservers -m 0700 "$data"
install -m 0644 hramctl.py launch.py "$base/"
install -m 0644 "$1" "$etc/release.pem"
printf '%s\n' "$origin" > "$etc/origin"
printf '%s\n' '{"channel":"stable","auto":false}' > "$etc/settings.json"
printf '%s\n' '{"channel":"stable","auto":false,"state":"Ожидается проверка"}' > "$base/status.json" 
printf '%s\n' "$ver" > "$base/active"
app="$base/versions/$ver"
install -m 0644 VERSION server.py migrate.py manage.py node_agent.py checkout.py bot.py profile_node.py THIRD_PARTY.txt "$app/"
install -m 0644 public/{app.js,index.html,portal.html,portal.js,style.css,icon.svg,qrcode.js} "$app/public/"
install -m 0755 linux/hramctl /usr/local/sbin/hramctl
install -m 0644 linux/hramservers* /etc/systemd/system/
cd /
umask 077
until runuser -u hramservers -- python3 -EBs "$app/server.py" --db "$data/grid.db" --init --login "$login"; do
  read -rp 'Повторить ввод пароля? [y/N] ' retry
  [[ $retry == y ]] || exit 1
done
systemctl daemon-reload
systemctl enable --now hramservers.service
if [[ ${HRAM_OFFLINE:-0} != 1 ]]; then systemctl enable --now hramservers-update.timer; fi
python3 -I -c 'import time,urllib.request,json;time.sleep(2);assert json.load(urllib.request.urlopen("http://127.0.0.1:4183/healthz",timeout=4))["ready"]'
echo 'Ready on 127.0.0.1:4183'
