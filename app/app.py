"""
Demo app — aplikasi target simulasi untuk Pertemuan 13.

Metrik Prometheus yang diekspos di /metrics (dipakai panel Grafana & alert rules):
  http_requests_total{method,handler,status}   counter
  http_req_duration_seconds{handler}           histogram  (-> http_req_duration_seconds_bucket)
  auth_failed_total{service}                   counter    service=webapp | ssh
  alert_notifications_received_total{source}   counter    webhook dari Alertmanager/Grafana

auth_failed_total{service="ssh"} dihitung dengan mem-tail auth.log sshd
(volume bersama) — jadi metrik berasal dari event login SSH yang nyata.
"""
import json
import os
import random
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest

HTTP_REQUESTS = Counter(
    "http_requests_total", "Total HTTP request", ["method", "handler", "status"]
)
HTTP_DURATION = Histogram(
    "http_req_duration_seconds",
    "Durasi request HTTP (detik)",
    ["handler"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0),
)
AUTH_FAILED = Counter("auth_failed_total", "Total login gagal", ["service"])
ALERTS_RECEIVED = Counter(
    "alert_notifications_received_total", "Notifikasi alert diterima webhook", ["source"]
)
for svc in ("webapp", "ssh"):
    AUTH_FAILED.labels(svc)

USERS = {"admin": os.environ["APP_ADMIN_PASSWORD"]}
API_TOKEN = os.environ["APP_API_TOKEN"]
RECEIVED_ALERTS = deque(maxlen=200)


def log(event, **kw):
    print(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "event": event, **kw}), flush=True)


class Handler(BaseHTTPRequestHandler):
    server_version = "demo-app"
    sys_version = ""

    def log_message(self, *args):  # akses log sudah dicatat nginx
        pass

    # ------------------------------------------------------------------
    def _send(self, status, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        return status

    def _json(self, status, obj):
        return self._send(status, json.dumps(obj))

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def _client(self):
        return self.headers.get("X-Real-IP") or self.client_address[0]

    # ------------------------------------------------------------------
    def _route(self, method):
        path = urlparse(self.path).path

        if path == "/metrics":
            return "/metrics", self._send(200, generate_latest(), CONTENT_TYPE_LATEST)
        if path == "/health":
            return "/health", self._json(200, {"status": "ok"})

        if method == "GET" and path == "/":
            return "/", self._send(
                200,
                "<h1>DevSecOps Lab P13</h1><p>Demo app di belakang Nginx.</p>",
                "text/html",
            )

        if method == "GET" and path == "/api/products":
            time.sleep(random.uniform(0.01, 0.12))
            return path, self._json(200, {"products": ["laptop", "router", "switch"]})

        if method == "GET" and path.startswith("/api/users/"):
            time.sleep(random.uniform(0.02, 0.2))
            return "/api/users/:id", self._json(200, {"id": path.rsplit("/", 1)[-1]})

        if method == "GET" and path == "/api/search":
            # endpoint lambat: kadang > 1 detik (terlihat di P95 latency)
            time.sleep(random.choice([0.05, 0.1, 0.3, 0.8, 1.4]))
            return path, self._json(200, {"results": []})

        if method == "GET" and path == "/api/report":
            # simulasi bug: ~40% request gagal 500
            time.sleep(random.uniform(0.05, 0.3))
            if random.random() < 0.4:
                return path, self._json(500, {"error": "Internal Server Error"})
            return path, self._json(200, {"report": "ok"})

        if method == "GET" and path in ("/api/admin", "/api/protected"):
            if self.headers.get("Authorization") == f"Bearer {API_TOKEN}":
                return path, self._json(200, {"secret": "admin-area"})
            return path, self._json(401, {"error": "Unauthorized"})

        if method == "POST" and path == "/login":
            form = parse_qs(self._body().decode(errors="ignore"))
            user = form.get("username", [""])[0]
            pw = form.get("password", [""])[0]
            time.sleep(random.uniform(0.05, 0.15))
            if USERS.get(user) == pw:
                log("login_success", user=user, src_ip=self._client())
                return path, self._json(200, {"login": "ok"})
            AUTH_FAILED.labels("webapp").inc()
            log("login_failed", user=user, src_ip=self._client())
            return path, self._json(401, {"login": "failed"})

        if method == "POST" and path.startswith("/webhook/"):
            source = path.split("/", 2)[2] or "unknown"
            try:
                payload = json.loads(self._body() or b"{}")
            except ValueError:
                payload = {}
            alerts = payload.get("alerts", [])
            ALERTS_RECEIVED.labels(source).inc()
            for a in alerts:
                item = {
                    "received": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "source": source,
                    "status": a.get("status"),
                    "alertname": a.get("labels", {}).get("alertname"),
                    "severity": a.get("labels", {}).get("severity"),
                    "summary": a.get("annotations", {}).get("summary"),
                }
                RECEIVED_ALERTS.appendleft(item)
                log("alert_notification", **item)
            return "/webhook", self._json(200, {"received": len(alerts)})

        if method == "GET" and path == "/alerts":
            return "/alerts", self._json(200, list(RECEIVED_ALERTS))

        return "unmatched", self._json(404, {"error": "Not Found"})

    def _handle(self, method):
        start = time.perf_counter()
        handler, status = "unmatched", 500
        try:
            handler, status = self._route(method)
        finally:
            if handler not in ("/metrics", "/health"):
                HTTP_REQUESTS.labels(method, handler, str(status)).inc()
                HTTP_DURATION.labels(handler).observe(time.perf_counter() - start)

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")


def tail_ssh_log(path):
    """Hitung 'Failed password' dari auth.log sshd -> auth_failed_total{service=ssh}."""
    pos = None
    while True:
        try:
            size = os.path.getsize(path)
            if pos is None:
                pos = size  # mulai dari akhir file saat app start
            if size < pos:
                pos = 0  # file dirotasi
            if size > pos:
                with open(path, "r", errors="ignore") as f:
                    f.seek(pos)
                    for line in f:
                        if "Failed password" in line:
                            AUTH_FAILED.labels("ssh").inc()
                    pos = f.tell()
        except FileNotFoundError:
            pos = 0
        time.sleep(1)


if __name__ == "__main__":
    ssh_log = os.environ.get("SSH_AUTH_LOG")
    if ssh_log:
        threading.Thread(target=tail_ssh_log, args=(ssh_log,), daemon=True).start()
    log("startup", port=8000)
    ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
