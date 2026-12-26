import json
import os
from collections import defaultdict
from datetime import datetime, timezone, timedelta

EVENT_FILE = "logs/events.jsonl"
ALERT_FILE = "logs/alerts.jsonl"

AUTH_THRESHOLD = 5
CONNECTION_THRESHOLD = 10
WINDOW_SECONDS = 60

SUSPICIOUS_COMMANDS = {
    "wget",
    "curl",
    "chmod",
    "sudo",
    "nc",
    "netcat",
}


def load_events():
    events = []

    if not os.path.exists(EVENT_FILE):
        return events

    with open(EVENT_FILE, "r", encoding="utf-8") as file:
        for line in file:
            try:
                event = json.loads(line)

                if isinstance(event, dict):
                    events.append(event)

            except json.JSONDecodeError:
                continue

    return events


def parse_timestamp(value):
    try:
        timestamp = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)

        return timestamp.astimezone(timezone.utc)

    except (ValueError, AttributeError):
        return None


def create_alert(alert_type, severity, source_ip, details):
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "alert_type": alert_type,
        "severity": severity,
        "source_ip": source_ip,
        "details": details,
    }


def detect_repeated_events(events, event_type, threshold, alert_type):
    alerts = []
    grouped = defaultdict(list)

    for event in events:
        if event.get("event") != event_type:
            continue

        timestamp = parse_timestamp(event.get("timestamp"))

        if timestamp is None:
            continue

        ip = event.get("source_ip", "unknown")
        grouped[ip].append(timestamp)

    for ip, timestamps in grouped.items():
        timestamps.sort()
        left = 0

        for right, timestamp in enumerate(timestamps):
            while (
                timestamp - timestamps[left]
                > timedelta(seconds=WINDOW_SECONDS)
            ):
                left += 1

            count = right - left + 1

            if count == threshold:
                alerts.append(
                    create_alert(
                        alert_type,
                        "medium",
                        ip,
                        f"{count} events within {WINDOW_SECONDS} seconds"
                    )
                )

    return alerts


def detect_suspicious_commands(events):
    alerts = []

    for event in events:
        if event.get("event") != "command":
            continue

        command = event.get("command", "")

        if not isinstance(command, str):
            continue

        words = command.lower().split()

        if any(word in SUSPICIOUS_COMMANDS for word in words):
            alerts.append(
                create_alert(
                    "suspicious_command",
                    "medium",
                    event.get("source_ip", "unknown"),
                    f"Command observed: {command}"
                )
            )

    return alerts


def process_event(record):
    events = load_events()
    alerts = []

    alerts.extend(
        detect_repeated_events(
            events,
            "login_attempt",
            AUTH_THRESHOLD,
            "repeated_authentication_attempts"
        )
    )

    alerts.extend(
        detect_repeated_events(
            events,
            "connection",
            CONNECTION_THRESHOLD,
            "high_connection_frequency"
        )
    )

    alerts.extend(detect_suspicious_commands(events))

    os.makedirs("logs", exist_ok=True)

    # Rebuild the current alert snapshot instead of duplicating
    # alerts every time detection.py runs.
    with open(ALERT_FILE, "w", encoding="utf-8") as file:
        for alert in alerts:
            file.write(json.dumps(alert) + "\n")

    print("=" * 45)
    print("TinySSHTrap Threat Detection")
    print("=" * 45)

    print(f"Events analyzed: {len(events)}")
    print(f"Alerts generated: {len(alerts)}")

    for alert in alerts:
        print(
            f"[{alert['severity'].upper()}] "
            f"{alert['alert_type']} | "
            f"{alert['source_ip']}"
        )

from collections import deque
import threading

recent_auth = defaultdict(deque)
recent_connections = defaultdict(deque)

detection_lock = threading.Lock()


def process_event(record):
    """Analyze one new honeypot event."""

    event_type = record.get("event")
    source_ip = record.get("source_ip", "unknown")

    timestamp = parse_timestamp(record.get("timestamp"))

    if timestamp is None:
        return

    new_alerts = []

    with detection_lock:

        if event_type == "login_attempt":

            attempts = recent_auth[source_ip]
            attempts.append(timestamp)

            cutoff = timestamp - timedelta(seconds=WINDOW_SECONDS)

            while attempts and attempts[0] < cutoff:
                attempts.popleft()

            if len(attempts) == AUTH_THRESHOLD:
                new_alerts.append(
                    create_alert(
                        "repeated_authentication_attempts",
                        "medium",
                        source_ip,
                        f"{len(attempts)} login attempts within "
                        f"{WINDOW_SECONDS} seconds"
                    )
                )

        elif event_type == "connection":

            connections = recent_connections[source_ip]
            connections.append(timestamp)

            cutoff = timestamp - timedelta(seconds=WINDOW_SECONDS)

            while connections and connections[0] < cutoff:
                connections.popleft()

            if len(connections) == CONNECTION_THRESHOLD:
                new_alerts.append(
                    create_alert(
                        "high_connection_frequency",
                        "medium",
                        source_ip,
                        f"{len(connections)} connections within "
                        f"{WINDOW_SECONDS} seconds"
                    )
                )

        elif event_type == "command":

            new_alerts.extend(
                detect_suspicious_commands([record])
            )

        if new_alerts:
            os.makedirs("logs", exist_ok=True)

            with open(ALERT_FILE, "a", encoding="utf-8") as file:
                for alert in new_alerts:
                    file.write(json.dumps(alert) + "\n")

    return new_alerts
if __name__ == "__main__":
    run_detection()
