#!/usr/bin/env bash
# =============================================================
# Konfigurasi Kibana SIEM via API (idempotent):
#  - data view security-logs-*
#  - securitySolution:defaultIndex + security-logs-*
#  - index alert detection engine
#  - 3 detection rules (SSH brute force, HTTP 5xx spike, web scanner)
# Pakai: set -a; . ./.env; set +a; ./scripts/kibana-setup.sh
# =============================================================
set -euo pipefail
KB=${KIBANA_URL:-http://localhost:5601}
AUTH="elastic:${ELASTIC_PASSWORD:?set ELASTIC_PASSWORD}"
k() { # cetak 200 karakter pertama respons
  local out; out=$(curl -s -u "$AUTH" -H 'kbn-xsrf: true' -H 'Content-Type: application/json' "$@")
  echo "${out:0:200}"
}

echo "== data view"
k -X POST "$KB/api/data_views/data_view" -d '{
  "data_view": {"id": "security-logs", "title": "security-logs-*", "name": "Security Logs", "timeFieldName": "@timestamp"},
  "override": true}'

echo "== default index Security app"
k -X POST "$KB/api/kibana/settings" -d '{"changes": {"securitySolution:defaultIndex":
  ["security-logs-*", "apm-*-transaction*", "auditbeat-*", "endgame-*", "filebeat-*", "logs-*", "packetbeat-*", "traces-apm*", "winlogbeat-*", "-*elastic-cloud-logs-*"]}}'

echo "== detection engine index"
k -X POST "$KB/api/detection_engine/index"

rule() { # rule RULE_ID JSON
  local id=$1 body=$2
  if curl -s -o /dev/null -w '%{http_code}' -u "$AUTH" "$KB/api/detection_engine/rules?rule_id=$id" | grep -q 200; then
    k -X PUT "$KB/api/detection_engine/rules" -d "$body"
  else
    k -X POST "$KB/api/detection_engine/rules" -d "$body"
  fi
  echo
}

echo "== rule: SSH brute force (threshold)"
rule p13-ssh-brute-force '{
  "rule_id": "p13-ssh-brute-force",
  "name": "P13 - SSH Brute Force (>5 failed login / 5 menit per IP)",
  "description": "Lebih dari 5 login SSH gagal dari satu IP sumber dalam 5 menit (tag ssh_brute_force_candidate dari pipeline Logstash).",
  "type": "threshold",
  "language": "kuery",
  "index": ["security-logs-*"],
  "query": "tags:ssh_brute_force_candidate",
  "threshold": {"field": ["src_ip"], "value": 5},
  "severity": "high", "risk_score": 73,
  "interval": "1m", "from": "now-5m",
  "enabled": true,
  "tags": ["P13", "SSH", "Brute Force"],
  "threat": [{"framework": "MITRE ATT&CK",
    "tactic": {"id": "TA0006", "name": "Credential Access", "reference": "https://attack.mitre.org/tactics/TA0006/"},
    "technique": [{"id": "T1110", "name": "Brute Force", "reference": "https://attack.mitre.org/techniques/T1110/"}]}]
}'

echo "== rule: HTTP 5xx spike (threshold)"
rule p13-http-5xx-spike '{
  "rule_id": "p13-http-5xx-spike",
  "name": "P13 - HTTP 5xx Error Spike (>20 / 5 menit)",
  "description": "Lonjakan respons HTTP 5xx dari Nginx; bisa menandakan aplikasi error karena input berbahaya atau resource exhaustion.",
  "type": "threshold",
  "language": "kuery",
  "index": ["security-logs-*"],
  "query": "response >= 500",
  "threshold": {"field": [], "value": 20},
  "severity": "medium", "risk_score": 47,
  "interval": "1m", "from": "now-5m",
  "enabled": true,
  "tags": ["P13", "HTTP", "Availability"]
}'

echo "== rule: Web scanner / suspicious path (query)"
rule p13-web-scanner '{
  "rule_id": "p13-web-scanner",
  "name": "P13 - Web Vulnerability Scanner Detected",
  "description": "User-Agent tool scanner (sqlmap, Nikto, zgrab, ...) atau akses path sensitif (.env, .git, wp-login, /etc/passwd).",
  "type": "query",
  "language": "kuery",
  "index": ["security-logs-*"],
  "query": "tags:scanner_detected or tags:suspicious_path",
  "severity": "medium", "risk_score": 50,
  "interval": "1m", "from": "now-5m",
  "max_signals": 100,
  "enabled": true,
  "tags": ["P13", "Web", "Reconnaissance"],
  "threat": [{"framework": "MITRE ATT&CK",
    "tactic": {"id": "TA0043", "name": "Reconnaissance", "reference": "https://attack.mitre.org/tactics/TA0043/"},
    "technique": [{"id": "T1595", "name": "Active Scanning", "reference": "https://attack.mitre.org/techniques/T1595/"}]}]
}'
echo "== selesai"
