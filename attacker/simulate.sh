#!/usr/bin/env bash
# =============================================================
# Generator traffic normal + serangan SIMULASI (khusus lab).
#   docker compose --profile attack run --rm attacker [mode] [durasi_detik]
# mode: normal | scan | unauth | errors | weblogin | ssh | burst | all
#
# Header X-Forwarded-For dipakai untuk mensimulasikan IP publik
# penyerang (nginx mempercayai XFF hanya dari jaringan Docker),
# sehingga GeoIP enrichment di Logstash bisa didemonstrasikan.
# IP di bawah ini contoh/simulasi, bukan penyerang sungguhan.
# =============================================================
set -u
HTTP=${TARGET_HTTP:-http://nginx}
SSH_HOST=${TARGET_SSH:-ssh-server}
MODE=${1:-all}
DURATION=${2:-180}

LEGIT_IPS=(36.68.12.40 114.124.180.7 182.253.44.19 103.47.132.88)
ATTACK_IPS=(185.220.101.34 45.155.205.233 91.240.118.172 194.26.29.113)
UA_LEGIT="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0 Safari/537.36"
UA_SCAN=("sqlmap/1.7.11#stable" "Nikto/2.5.0" "Mozilla/5.0 zgrab/0.x" "python-requests/2.31")

pick() { local a=("$@"); echo "${a[RANDOM % ${#a[@]}]}"; }
req()  { curl -s -o /dev/null -w '%{http_code}\n' -H "X-Forwarded-For: $1" -A "$2" "${@:3}"; }

normal() {   # pengguna biasa
  local end=$((SECONDS + $1))
  while [ $SECONDS -lt $end ]; do
    ip=$(pick "${LEGIT_IPS[@]}")
    req "$ip" "$UA_LEGIT" "$HTTP/" >/dev/null
    req "$ip" "$UA_LEGIT" "$HTTP/api/products" >/dev/null
    req "$ip" "$UA_LEGIT" "$HTTP/api/users/$((RANDOM % 50))" >/dev/null
    req "$ip" "$UA_LEGIT" "$HTTP/api/search?q=router" >/dev/null
    req "$ip" "$UA_LEGIT" "$HTTP/api/report" >/dev/null
    sleep 0.5
  done
}

scan() {     # directory/vuln scanning -> banyak 404
  local paths=(/.env /wp-login.php /phpmyadmin/ /admin/config.php /.git/config /backup.zip
               /server-status /api/v1/debug /etc/passwd "/?id=1%27%20OR%201=1--" /cgi-bin/test.cgi)
  for i in $(seq 1 "${1:-120}"); do
    req "$(pick "${ATTACK_IPS[@]}")" "$(pick "${UA_SCAN[@]}")" "$HTTP$(pick "${paths[@]}")" >/dev/null
  done
  echo "[scan] selesai"
}

unauth() {   # akses API tanpa token -> lonjakan 401
  local end=$((SECONDS + $1)) n=0
  while [ $SECONDS -lt $end ]; do
    ip=$(pick "${ATTACK_IPS[@]}")
    req "$ip" "python-requests/2.31" "$HTTP/api/admin" >/dev/null
    req "$ip" "python-requests/2.31" -H "Authorization: Bearer guess$RANDOM" "$HTTP/api/protected" >/dev/null
    n=$((n + 2)); sleep 0.15
  done
  echo "[unauth] $n request 401"
}

errors() {   # memicu bug endpoint /api/report -> HTTP 5xx
  local end=$((SECONDS + $1)) n=0
  while [ $SECONDS -lt $end ]; do
    req "$(pick "${LEGIT_IPS[@]}")" "$UA_LEGIT" "$HTTP/api/report" >/dev/null
    n=$((n + 1)); sleep 0.1
  done
  echo "[errors] $n request ke /api/report"
}

weblogin() { # brute force form login web
  local words=(123456 password admin123 qwerty letmein P@ssw0rd welcome1 root toor admin)
  local ip; ip=$(pick "${ATTACK_IPS[@]}")
  for i in $(seq 1 "${1:-60}"); do
    req "$ip" "Hydra v9.5" -X POST -d "username=admin&password=$(pick "${words[@]}")$i" "$HTTP/login" >/dev/null
    sleep 0.2
  done
  echo "[weblogin] brute force dari $ip selesai"
}

ssh_brute() { # brute force SSH (sumber log auth.log)
  local users=(root admin test oracle ubuntu "${SSH_LAB_USER:-labuser}" postgres guest)
  local words=(123456 password admin qwerty toor changeme raspberry 1q2w3e)
  for i in $(seq 1 "${1:-40}"); do
    sshpass -p "$(pick "${words[@]}")$i" ssh -n -p 22 \
      -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o PreferredAuthentications=password -o PubkeyAuthentication=no \
      -o NumberOfPasswordPrompts=1 -o ConnectTimeout=5 -o LogLevel=ERROR \
      "$(pick "${users[@]}")@$SSH_HOST" true 2>/dev/null
    sleep 0.3
  done
  echo "[ssh] $1 percobaan login SSH gagal"
}

burst() {    # 60 request sekaligus -> kena rate limit nginx (429)
  local ip; ip=$(pick "${ATTACK_IPS[@]}")
  for i in $(seq 1 60); do req "$ip" "ab/2.3" "$HTTP/api/products" & done | sort | uniq -c
  wait
}

case "$MODE" in
  normal)   normal "$DURATION" ;;
  scan)     scan 150 ;;
  unauth)   unauth "$DURATION" ;;
  errors)   errors "$DURATION" ;;
  weblogin) weblogin 60 ;;
  ssh)      ssh_brute 40 ;;
  burst)    burst ;;
  all)
    echo "== traffic normal (background) + rangkaian serangan, durasi ~${DURATION}s"
    normal "$DURATION" &
    scan 150
    ssh_brute 40 &
    weblogin 60 &
    unauth "$DURATION" &
    errors "$DURATION" &
    burst
    wait
    echo "== simulasi selesai" ;;
  *) echo "mode tidak dikenal: $MODE"; exit 1 ;;
esac
