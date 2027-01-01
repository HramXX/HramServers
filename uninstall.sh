#!/bin/bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID == 0 && $# == 0 ]] || exit 2
test -f /opt/hramservers/hramctl.py
systemctl disable --now hramservers-update.timer
systemctl stop hramservers-update.service
/usr/local/sbin/hramctl recover
systemctl disable --now hramservers.service
systemctl stop hramservers-recover.service
for unit in hramservers.service hramservers-update.service hramservers-update.timer hramservers-recover.service; do
  rm -f -- "/etc/systemd/system/$unit"
done
rm -f -- /usr/local/sbin/hramctl
systemctl daemon-reload
stamp=$(date -u +%Y%m%dT%H%M%SZ)
for dir in /opt/hramservers /etc/hramservers /var/lib/hramservers; do
  [[ ! -L $dir && -d $dir && ! -e $dir.removed-$stamp ]]
  mv -T -- "$dir" "$dir.removed-$stamp"
  chown root:root "$dir.removed-$stamp"
  chmod 700 "$dir.removed-$stamp"
done
userdel hramservers
echo "Службы удалены. Данные и копии сохранены в каталогах с окончанием .removed-$stamp"
