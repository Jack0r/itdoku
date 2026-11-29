# ITDoku Linux-Collector (Etappe 4a). Nur lesend, POSIX-sh, per "sh -s" übertragen; nichts wird geschrieben.
# Aufruf: sh -s            nur was das Konto selbst lesen darf
#         sh -s -- sudo    zusätzlich "sudo -n" für die mit $SUDO markierten Lesebefehle (je Lauf gewählt)
# Jeder Abschnitt beginnt mit "@@itdoku <name>"; ITDoku wertet nur bekannte Abschnitte aus. Fehler werden
# verschluckt (fehlende Befehle, fehlende Rechte), Ausgaben sind begrenzt (head). Änderungen an diesem Skript
# ändern seine Prüfsumme: Sie steht fest im LinuxCollector und muss bewusst nachgezogen werden.

LC_ALL=C
export LC_ALL
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
SUDO=
if [ "$1" = sudo ]; then SUDO="sudo -n"; fi
# PRIV: Abschnitte, die root-Rechte brauchen, laufen mit sudo oder bei Anmeldung als root.
PRIV=
if [ -n "$SUDO" ] || [ "$(id -u 2>/dev/null)" = 0 ]; then PRIV=1; fi

sec() { printf '\n@@itdoku %s\n' "$1"; }
have() { command -v "$1" >/dev/null 2>&1; }

sec meta
printf 'version=1\nsudo=%s\nuid=%s\n' "${SUDO:+an}" "$(id -u 2>/dev/null)"

sec os-release
cat /etc/os-release 2>/dev/null | head -n 50

sec uname
uname -srm 2>/dev/null

sec hostname
hostname 2>/dev/null
hostname -f 2>/dev/null

sec uptime
cat /proc/uptime 2>/dev/null

sec timezone
readlink /etc/localtime 2>/dev/null

sec time-sync
if have timedatectl; then timedatectl show -p NTPSynchronized -p NTP -p Timezone 2>/dev/null | head -n 5; fi

sec virt
if have systemd-detect-virt; then systemd-detect-virt 2>/dev/null; fi

sec dmi
for f in sys_vendor product_name bios_vendor bios_version bios_date chassis_type; do
  printf '%s=%s\n' "$f" "$(cat /sys/class/dmi/id/$f 2>/dev/null | head -n 1)"
done
if [ -n "$PRIV" ]; then printf 'product_serial=%s\n' "$($SUDO cat /sys/class/dmi/id/product_serial 2>/dev/null | head -n 1)"; fi

sec cpu
grep -m 1 '^model name' /proc/cpuinfo 2>/dev/null
printf 'cpus=%s\n' "$(nproc 2>/dev/null)"

sec memory
grep -E '^(MemTotal|SwapTotal):' /proc/meminfo 2>/dev/null

sec filesystems
df -PTk -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null | head -n 200

sec disks
if have lsblk; then lsblk -bdnP -o NAME,TYPE,SIZE,MODEL,ROTA 2>/dev/null | head -n 200; fi

sec mdstat
cat /proc/mdstat 2>/dev/null | head -n 100

sec lvm
if [ -n "$PRIV" ] && have lvs; then $SUDO lvs --noheadings --units b --nosuffix --separator '|' -o vg_name,lv_name,lv_size 2>/dev/null | head -n 200; fi

sec links
if have ip; then ip -o link show 2>/dev/null | head -n 200; fi

sec addresses
if have ip; then ip -o addr show 2>/dev/null | head -n 400; fi

sec routes
if have ip; then ip -4 route show 2>/dev/null | head -n 200; fi

sec dns
grep -E '^(nameserver|search|domain)' /etc/resolv.conf 2>/dev/null | head -n 20

sec listening
if have ss; then ss -Htuln 2>/dev/null | head -n 500; fi

sec services-running
if have systemctl; then systemctl list-units --type=service --state=running --no-pager --no-legend --plain 2>/dev/null | head -n 500; fi

sec services-failed
if have systemctl; then systemctl list-units --type=service --state=failed --no-pager --no-legend --plain 2>/dev/null | head -n 200; fi

sec services-enabled
if have systemctl; then systemctl list-unit-files --type=service --state=enabled --no-pager --no-legend 2>/dev/null | head -n 500; fi

sec timers
if have systemctl; then systemctl list-timers --all --no-pager --no-legend 2>/dev/null | head -n 200; fi

sec packages
if have dpkg-query; then printf 'dpkg=%s\n' "$(dpkg-query -W -f='.\n' 2>/dev/null | wc -l)"; fi
if have rpm; then printf 'rpm=%s\n' "$(rpm -qa 2>/dev/null | wc -l)"; fi
if have apk; then printf 'apk=%s\n' "$(apk info 2>/dev/null | wc -l)"; fi
if [ -f /var/run/reboot-required ]; then printf 'reboot-required=ja\n'; fi

# Ausstehende Updates nur aus dem vorhandenen Paket-Cache, nie aktualisieren: apt liest ihn ohne Root. dnf/yum
# legen ohne Root einen eigenen Cache an (Spur), daher nur mit sudo und -C (nur Cache).
sec updates-apt
if have apt; then apt list --upgradable 2>/dev/null | head -n 1000; fi

sec updates-dnf
if [ -n "$PRIV" ] && have dnf; then $SUDO dnf -C -q check-update 2>/dev/null | head -n 1000;
elif [ -n "$PRIV" ] && have yum; then $SUDO yum -C -q check-update 2>/dev/null | head -n 1000; fi

sec firewall
if have systemctl; then
  for u in firewalld ufw nftables iptables netfilter-persistent; do printf '%s=%s\n' "$u" "$(systemctl is-active "$u" 2>/dev/null)"; done
fi

sec firewall-rules
if [ -n "$PRIV" ] && have ufw; then $SUDO ufw status 2>/dev/null | head -n 200; fi
if [ -n "$PRIV" ] && have firewall-cmd; then $SUDO firewall-cmd --list-all 2>/dev/null | head -n 200; fi

sec security
if have getenforce; then printf 'selinux=%s\n' "$(getenforce 2>/dev/null)"; fi
printf 'apparmor=%s\n' "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)"
if [ ! -r /etc/ssh/sshd_config ]; then printf 'sshd_config=unlesbar\n'; fi
# Drop-ins zuerst: Sie stehen per Include am Anfang der sshd_config, und bei sshd gilt die erste Angabe.
grep -Eih '^[[:space:]]*(PermitRootLogin|PasswordAuthentication)[[:space:]]' /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config 2>/dev/null | head -n 20

# Cron: nur Zeitfelder, Benutzer und das erste Wort des Befehls verlassen den Server; Argumente können Kennwörter
# enthalten und werden gar nicht erst ausgegeben.
sec cron
for f in /etc/crontab /etc/cron.d/*; do
  if [ -f "$f" ] && [ -r "$f" ]; then
    grep -Ev '^[[:space:]]*(#|$|[A-Za-z_][A-Za-z0-9_]*=)' "$f" 2>/dev/null | awk -v f="$f" '{ if (substr($1, 1, 1) == "@") print f "\t" $1, $2, $3; else print f "\t" $1, $2, $3, $4, $5, $6, $7 }' | head -n 200
  fi
done

sec cron-periodic
for d in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
  if [ -d "$d" ]; then ls -1 "$d" 2>/dev/null | awk -v d="$d" '{ print d "\t" $0 }' | head -n 100; fi
done

sec cron-users
# -p markiert Ordner (Debian: atjobs, crontabs unter /var/spool/cron), die keine Benutzer sind.
if [ -n "$PRIV" ]; then $SUDO ls -1p /var/spool/cron/crontabs /var/spool/cron/tabs /var/spool/cron 2>/dev/null | head -n 200; fi

# Lokale Benutzer ohne Kommentarfeld (Klarnamen) und ohne Kennwort-Hashes (stehen in /etc/shadow, wird nicht gelesen).
sec users
awk -F: '{ print $1 ":" $3 ":" $6 ":" $7 }' /etc/passwd 2>/dev/null | head -n 1000

sec admin-groups
for g in sudo wheel admin; do
  if have getent; then getent group "$g" 2>/dev/null; else grep "^$g:" /etc/group 2>/dev/null; fi
done

# Container: Docker nur, wenn der Dienst schon läuft (über die Socket-Aktivierung würde der Zugriff ihn sonst starten,
# samt Containern mit Neustart-Regel) und docker keine Hülle für podman ist; ohne eigene Konfiguration (DOCKER_CONFIG
# zeigt ins Leere). podman legt ohne Root eigenen Speicher im Profil an, daher nur mit sudo.
sec containers
if have docker && [ "$(systemctl is-active docker 2>/dev/null)" = active ] && { ! have podman || ! grep -qs podman "$(command -v docker)"; }; then
  DOCKER_CONFIG=/nonexistent/itdoku $SUDO docker ps -a --format '{{.Names}}|{{.Image}}|{{.Status}}' 2>/dev/null | head -n 500 | awk '{ print "docker\t" $0 }'
fi
if [ -n "$PRIV" ] && have podman; then
  $SUDO podman ps -a --format '{{.Names}}|{{.Image}}|{{.Status}}' 2>/dev/null | head -n 500 | awk '{ print "podman\t" $0 }'
fi

sec lldp
if have lldpctl; then $SUDO lldpctl -f keyvalue 2>/dev/null | head -n 500; fi

sec end
