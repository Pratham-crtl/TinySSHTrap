from flask import Flask, render_template
from collections import Counter
from datetime import datetime
from pathlib import Path
import json

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent

LOG_FILE = BASE_DIR / "logs" / "events.jsonl"
ALERT_FILE = BASE_DIR / "logs" / "alerts.jsonl"


def read_jsonl(file_path):
    """Read valid JSON objects from a JSONL file."""
    records = []

    if not file_path.exists():
        return records

    try:
        with file_path.open("r", encoding="utf-8") as file:
            for line in file:
                try:
                    record = json.loads(line.strip())

                    if isinstance(record, dict):
                        records.append(record)

                except json.JSONDecodeError:
                    continue

    except OSError:
        return []

    return records


def load_events():
    """Load SSH honeypot events."""
    return read_jsonl(LOG_FILE)


def load_alerts():
    """Load Phase 4 security alerts."""
    return read_jsonl(ALERT_FILE)


def analyze_events(events):
    """Calculate dashboard statistics."""

    connections = [
        event for event in events
        if event.get("event") == "connection"
    ]

    usernames = Counter(
        event.get("username")
        for event in events
        if event.get("username")
    )

    commands = Counter(
        event.get("command")
        for event in events
        if event.get("command")
    )

    visitor_ips = {
        event.get("source_ip")
        for event in events
        if event.get("source_ip")
    }

    timeline = Counter()

    for event in events:
        timestamp = event.get("timestamp")

        if timestamp:
            try:
                dt = datetime.fromisoformat(
                    timestamp.replace("Z", "+00:00")
                )

                timeline[dt.strftime("%Y-%m-%d %H:00")] += 1

            except (ValueError, TypeError, AttributeError):
                continue

    recent_activity = sorted(
        events,
        key=lambda event: str(event.get("timestamp", "")),
        reverse=True
    )[:20]

    return {
        "total_connections": len(connections),
        "unique_ips": len(visitor_ips),
        "top_usernames": usernames.most_common(5),
        "top_commands": commands.most_common(5),
        "timeline": sorted(timeline.items()),
        "recent_activity": recent_activity,
    }


def analyze_alerts(alerts):
    """Calculate Phase 4 security alert statistics."""

    severity_counts = Counter(
        alert.get("severity", "unknown")
        for alert in alerts
    )

    alert_types = Counter(
        alert.get("alert_type", "unknown")
        for alert in alerts
    )

    recent_alerts = sorted(
        alerts,
        key=lambda alert: str(alert.get("timestamp", "")),
        reverse=True
    )[:20]

    return {
        "total_alerts": len(alerts),
        "severity_counts": severity_counts,
        "alert_types": alert_types,
        "recent_alerts": recent_alerts,
    }


@app.route("/")
def dashboard():
    events = load_events()
    alerts = load_alerts()

    stats = analyze_events(events)
    alert_stats = analyze_alerts(alerts)

    return render_template(
        "index.html",
        stats=stats,
        alert_stats=alert_stats
    )


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
