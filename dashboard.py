
from flask import Flask, render_template
from collections import Counter
from datetime import datetime
import json
import os

app = Flask(__name__)

LOG_FILE = "logs/events.jsonl"


def load_events():
    """Read honeypot events from the JSON Lines log file."""
    events = []

    if not os.path.exists(LOG_FILE):
        return events

    try:
        with open(LOG_FILE, "r", encoding="utf-8") as file:
            for line in file:
                try:
                    event = json.loads(line.strip())
                    if isinstance(event, dict):
                        events.append(event)
                except json.JSONDecodeError:
                    continue
    except OSError:
        return []

    return events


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
            except (ValueError, TypeError):
                continue

    recent_activity = sorted(
        events,
        key=lambda event: event.get("timestamp", ""),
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


@app.route("/")
def dashboard():
    events = load_events()
    stats = analyze_events(events)

    return render_template(
        "index.html",
        stats=stats
    )


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
