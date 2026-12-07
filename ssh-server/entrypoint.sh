#!/bin/sh
set -e
: "${SSH_LAB_USER:?SSH_LAB_USER wajib di-set}"
: "${SSH_LAB_PASSWORD:?SSH_LAB_PASSWORD wajib di-set}"

ssh-keygen -A >/dev/null
if ! id "$SSH_LAB_USER" >/dev/null 2>&1; then
  adduser -D -s /bin/sh "$SSH_LAB_USER"
fi
echo "$SSH_LAB_USER:$SSH_LAB_PASSWORD" | chpasswd >/dev/null

mkdir -p /var/log/ssh
touch /var/log/ssh/auth.log
chmod 644 /var/log/ssh/auth.log

# -E: tulis log sshd ke file (dibaca Filebeat & demo-app lewat volume bersama)
exec /usr/sbin/sshd -D -E /var/log/ssh/auth.log
