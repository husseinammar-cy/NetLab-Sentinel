import argparse
import json
from collections import defaultdict
from datetime import datetime, timezone


WINDOW_SECONDS = 300


def parse_timestamp(value):
    if not value:
        return None

    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))

        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)

        return timestamp.timestamp()
    except (ValueError, TypeError):
        return None


def load_events(path):
    events = []

    with open(path, "r", encoding="utf-8") as file:
        for line in file:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            if event.get("event") != "honeypot_event":
                continue

            payload = event.get("payload", {})

            if not isinstance(payload, dict):
                continue

            event_type = payload.get("event_type")

            if event_type not in {
                "http_request",
                "login_attempt",
                "sensitive_path_probe",
            }:
                continue

            timestamp = parse_timestamp(
                payload.get("timestamp") or event.get("ts")
            )

            source_ip = payload.get("source_ip")

            if timestamp is None or not source_ip:
                continue

            events.append({
                "timestamp": timestamp,
                "source_ip": str(source_ip),
                "event_type": event_type,
                "path": payload.get("path"),
                "method": payload.get("method"),
            })

    return events


def extract_features(events):
    windows = defaultdict(list)

    for event in events:
        window_start = (
            int(event["timestamp"] // WINDOW_SECONDS) * WINDOW_SECONDS
        )

        key = (event["source_ip"], window_start)
        windows[key].append(event)

    results = []

    for (source_ip, window_start), items in sorted(windows.items()):
        requests = [
            item for item in items
            if item["event_type"] == "http_request"
        ]

        login_attempts = sum(
            item["event_type"] == "login_attempt"
            for item in items
        )

        sensitive_probes = sum(
            item["event_type"] == "sensitive_path_probe"
            for item in items
        )

        paths = {
            item["path"] for item in items
            if item["path"]
        }

        methods = {
            item["method"] for item in items
            if item["method"]
        }

        results.append({
            "source_ip": source_ip,
            "window_start": datetime.fromtimestamp(
                window_start, tz=timezone.utc
            ).isoformat(),
            "request_count": len(requests),
            "login_attempts": login_attempts,
            "sensitive_probes": sensitive_probes,
            "unique_paths": len(paths),
            "unique_methods": len(methods),
            "requests_per_minute": round(
                len(requests) / (WINDOW_SECONDS / 60), 2
            ),
        })

    return results


def main():
    parser = argparse.ArgumentParser(
        description="NetLab Sentinel behavioral feature extractor"
    )

    parser.add_argument(
        "--input",
        default="data/core/events.jsonl",
        help="Path to central events JSONL file",
    )

    parser.add_argument(
        "--output",
        help="Optional JSON output file",
    )

    args = parser.parse_args()

    events = load_events(args.input)
    features = extract_features(events)

    output = json.dumps(features, indent=2, ensure_ascii=False)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as file:
            file.write(output + "\n")
        print(f"Features saved to: {args.output}")

    print(f"Valid honeypot events: {len(events)}")
    print(f"Behavior windows: {len(features)}")
    print(output)


if __name__ == "__main__":
    main()
