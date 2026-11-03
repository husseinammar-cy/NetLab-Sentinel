#!/usr/bin/env python3
"""Cowrie JSONL to NetLab Sentinel Core event forwarder."""

import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.request
from pathlib import Path

COWRIE_LOG = Path(
    os.environ.get(
        "COWRIE_LOG",
        "/opt/cowrie/var/log/cowrie/cowrie.json"
    )
)

STATE_FILE = Path(
    os.environ.get(
        "COWRIE_STATE",
        "/var/lib/netlab-sentinel/cowrie-forwarder.json"
    )
)

CORE_URL = os.environ.get(
    "CORE_URL",
    "http://127.0.0.1:8088/events"
)

POLL_INTERVAL = 1.0

SENSITIVE_KEYS = {
    "password",
    "passwd",
    "secret",
    "token",
    "authorization",
    "credential",
    "credentials",
}



def sanitize_text(value):
    """Redact common credentials embedded in log messages and commands."""

    patterns = [
        # Cowrie authentication messages
        (
            r"(\blogin attempt\s+\[[^/\]\s]+/)[^\]]*(\])",
            r"\1[REDACTED]\2"
        ),

        # Password, token, secret and API-key assignments
        (
            r"(\b(?:password|passwd|pwd|token|secret|api[_-]?key)"
            r"\b\s*[:=]\s*)"
            r"(['\"]?)[^\s,;'\"]+",
            r"\1[REDACTED]"
        ),

        # Authorization bearer tokens
        (
            r"(\bBearer\s+)[A-Za-z0-9._~+/=-]+",
            r"\1[REDACTED]"
        ),

        # Basic authorization values
        (
            r"(\bBasic\s+)[A-Za-z0-9+/=]+",
            r"\1[REDACTED]"
        ),

        # Credentials embedded in URLs
        (
            r"(://[^:/\s]+:)[^@/\s]+(@)",
            r"\1[REDACTED]\2"
        ),
    ]

    for pattern, replacement in patterns:
        value = re.sub(
            pattern,
            replacement,
            value,
            flags=re.IGNORECASE
        )

    return value


def sanitize(value):
    """Remove sensitive fields and redact embedded credentials."""
    if isinstance(value, dict):
        clean = {}

        for key, item in value.items():
            if str(key).lower() in SENSITIVE_KEYS:
                clean[key] = "[REDACTED]"
            else:
                clean[key] = sanitize(item)

        return clean

    if isinstance(value, list):
        return [sanitize(item) for item in value]

    if isinstance(value, str):
        return sanitize_text(value)

    return value


def load_state():
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return {"inode": None, "offset": 0}


def save_state(inode, offset):
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)

    temporary = STATE_FILE.with_suffix(".tmp")
    temporary.write_text(
        json.dumps({
            "inode": inode,
            "offset": offset
        }),
        encoding="utf-8"
    )
    temporary.replace(STATE_FILE)


def make_event(record):
    event_id = record.get("eventid")

    if not isinstance(event_id, str) or not event_id.startswith("cowrie."):
        return None

    clean = sanitize(record)

    event = {
        "event_type": event_id,
        "sensor": "cowrie",
        "source_ip": clean.get("src_ip", ""),
        "destination_ip": clean.get("dst_ip", ""),
        "source_port": clean.get("src_port"),
        "destination_port": clean.get("dst_port"),
        "protocol": clean.get("protocol", "ssh"),
        "session": clean.get("session", ""),
        "timestamp": clean.get("timestamp", ""),
        "username": clean.get("username", ""),
        "command": clean.get("input", ""),
        "message": clean.get("message", ""),
        "ttylog": clean.get("ttylog", ""),
        "duration_ms": clean.get("duration_ms"),
        "original_event": clean,
    }

    # Do not forward raw authentication data.
    event.pop("password", None)

    return event


def send_event(event):
    body = json.dumps(event).encode("utf-8")

    request = urllib.request.Request(
        CORE_URL,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    with urllib.request.urlopen(request, timeout=5) as response:
        return response.status in (200, 202)


def process_log():
    state = load_state()

    try:
        with COWRIE_LOG.open("rb") as log_file:
            stat = COWRIE_LOG.stat()
            inode = stat.st_ino

            # Handle log rotation or replacement.
            if state.get("inode") != inode:
                offset = 0
            else:
                offset = int(state.get("offset", 0))

            log_file.seek(offset)

            while True:
                start = log_file.tell()
                line = log_file.readline()

                if not line:
                    break

                # Ignore incomplete final lines until next poll.
                if not line.endswith(b"\n"):
                    break

                try:
                    record = json.loads(line.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    save_state(inode, log_file.tell())
                    continue

                if not isinstance(record, dict):
                    save_state(inode, log_file.tell())
                    continue

                event = make_event(record)

                if event is None:
                    save_state(inode, log_file.tell())
                    continue

                try:
                    send_event(event)
                except (
                    urllib.error.URLError,
                    TimeoutError,
                    OSError
                ) as exc:
                    print(
                        f"[WARN] Delivery failed; retrying: {exc}",
                        flush=True
                    )

                    # Do not advance offset: retry this event.
                    return

                save_state(inode, log_file.tell())

                print(
                    f"[SENT] {event['event_type']} "
                    f"from {event['source_ip']} "
                    f"session={event['session']}",
                    flush=True
                )

    except FileNotFoundError:
        print(f"[WAIT] Cowrie log not found: {COWRIE_LOG}", flush=True)


def main():
    print("[START] Cowrie Forwarder", flush=True)
    print(f"[SOURCE] {COWRIE_LOG}", flush=True)
    print(f"[CORE] {CORE_URL}", flush=True)

    while True:
        process_log()
        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()
