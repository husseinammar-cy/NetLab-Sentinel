"""NLS Sentinel Core: health, status, and event ingestion."""
from __future__ import annotations

import json
import logging
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from datetime import datetime, timezone

DATA_DIR = Path(os.environ.get("NLS_DATA_DIR", "/data"))
PORT = int(os.environ.get("NLS_PORT", "8088"))
STARTED = time.time()
EVENTS = DATA_DIR / "events.jsonl"
MAX_BODY = 64 * 1024

logging.basicConfig(stream=sys.stdout, level=logging.INFO, format="%(message)s")
log = logging.getLogger("sentinel-core")


def emit(event: str, **fields: object) -> None:
    rec = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "event": event,
        **fields,
    }
    line = json.dumps(rec, ensure_ascii=False)

    with EVENTS.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")

    log.info(line)


def count_events() -> int:
    try:
        with EVENTS.open(encoding="utf-8") as fh:
            return sum(1 for _ in fh)
    except FileNotFoundError:
        return 0


class Handler(BaseHTTPRequestHandler):
    def _send(self, code: int, body: dict) -> None:
        data = json.dumps(body).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if self.path == "/healthz":
            ok = os.access(DATA_DIR, os.W_OK)
            self._send(
                200 if ok else 503,
                {"status": "ok" if ok else "data-dir-not-writable"},
            )
        elif self.path == "/status":
            self._send(
                200,
                {
                    "service": "sentinel-core",
                    "uptime_sec": int(time.time() - STARTED),
                    "persisted_events": count_events(),
                },
            )
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self) -> None:
        if self.path != "/events":
            self._send(404, {"error": "not found"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send(400, {"error": "invalid content length"})
            return

        if length <= 0 or length > MAX_BODY:
            self._send(413 if length > MAX_BODY else 400,
                       {"error": "invalid event size"})
            return

        try:
            payload = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._send(400, {"error": "invalid JSON"})
            return

        if not isinstance(payload, dict):
            self._send(400, {"error": "event must be a JSON object"})
            return

        event_type = payload.get("event_type")
        if not isinstance(event_type, str) or not event_type.strip():
            self._send(400, {"error": "event_type is required"})
            return

        emit("honeypot_event", source="honeypot", payload=payload)
        self._send(202, {"status": "accepted"})

    def log_message(self, *args: object) -> None:
        pass


def main() -> int:
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        emit("service_start", port=PORT, pid=os.getpid())
    except OSError as exc:
        log.error(json.dumps({"event": "fatal", "error": str(exc)}))
        return 1

    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

