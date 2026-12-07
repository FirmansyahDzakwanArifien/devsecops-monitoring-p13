#!/usr/bin/env bash
# =============================================================
# One-shot setup Elasticsearch (dijalankan container `setup`)
#  1. Set password user bawaan kibana_system
#  2. Role + user least-privilege: logstash_internal (write), grafana_reader (read)
#  3. Index template security-logs-* (tipe field yang benar)
# Idempotent: aman dijalankan ulang.
# =============================================================
set -euo pipefail

ES=http://elasticsearch:9200
AUTH="elastic:${ELASTIC_PASSWORD}"

req() { # req METHOD PATH [JSON]
  local method=$1 path=$2 body=${3:-}
  local out code
  if [ -n "$body" ]; then
    out=$(curl -s -w '\n%{http_code}' -u "$AUTH" -X "$method" "$ES$path" -H 'Content-Type: application/json' -d "$body")
  else
    out=$(curl -s -w '\n%{http_code}' -u "$AUTH" -X "$method" "$ES$path")
  fi
  code=$(echo "$out" | tail -n1)
  echo "[$code] $method $path"
  if [ "$code" -ge 300 ]; then echo "$out" | head -n -1; exit 1; fi
}

echo "== menunggu Elasticsearch"
until curl -s -u "$AUTH" "$ES/_cluster/health" | grep -qE '"status":"(green|yellow)"'; do sleep 3; done

echo "== password kibana_system"
req POST /_security/user/kibana_system/_password "{\"password\":\"${KIBANA_SYSTEM_PASSWORD}\"}"

echo "== role & user Logstash (hanya tulis security-logs-*)"
req PUT /_security/role/logstash_writer '{
  "cluster": ["monitor", "manage_index_templates"],
  "indices": [{
    "names": ["security-logs-*"],
    "privileges": ["create_index", "create_doc", "write", "auto_configure"]
  }]
}'
req PUT /_security/user/logstash_internal "{
  \"password\": \"${LOGSTASH_WRITER_PASSWORD}\",
  \"roles\": [\"logstash_writer\"],
  \"full_name\": \"Logstash writer (security-logs)\"
}"

echo "== role & user Grafana (read-only security-logs-*)"
req PUT /_security/role/security_logs_reader '{
  "cluster": ["monitor"],
  "indices": [{
    "names": ["security-logs-*"],
    "privileges": ["read", "view_index_metadata"]
  }]
}'
req PUT /_security/user/grafana_reader "{
  \"password\": \"${GRAFANA_READER_PASSWORD}\",
  \"roles\": [\"security_logs_reader\"],
  \"full_name\": \"Grafana datasource (read-only)\"
}"

echo "== index template security-logs"
req PUT /_index_template/security-logs '{
  "index_patterns": ["security-logs-*"],
  "priority": 200,
  "template": {
    "settings": { "number_of_shards": 1, "number_of_replicas": 0 },
    "mappings": {
      "dynamic_templates": [
        { "strings_as_keyword": {
            "match_mapping_type": "string",
            "mapping": { "type": "keyword", "ignore_above": 1024 } } }
      ],
      "properties": {
        "@timestamp":      { "type": "date" },
        "message":         { "type": "text" },
        "ssh_message":     { "type": "text", "fields": { "keyword": { "type": "keyword", "ignore_above": 1024 } } },
        "request":         { "type": "keyword" },
        "clientip":        { "type": "ip", "fields": { "keyword": { "type": "keyword" } } },
        "src_ip":          { "type": "ip", "fields": { "keyword": { "type": "keyword" } } },
        "response":        { "type": "integer" },
        "bytes":           { "type": "long" },
        "src_port":        { "type": "integer" },
        "request_time":    { "type": "float" },
        "geoip":     { "properties": { "location": { "type": "geo_point" } } },
        "src_geoip": { "properties": { "location": { "type": "geo_point" } } }
      }
    }
  }
}'

echo "== setup selesai"
