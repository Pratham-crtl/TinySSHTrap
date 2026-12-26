import unittest
from datetime import datetime, timezone, timedelta

from detection import (
    detect_repeated_events,
    detect_suspicious_commands,
)


class TestTinySSHTrapDetection(unittest.TestCase):

    def test_repeated_authentication(self):
        base_time = datetime.now(timezone.utc)

        events = []

        for i in range(5):
            events.append({
                "timestamp": (
                    base_time + timedelta(seconds=i * 5)
                ).isoformat(),
                "event": "login_attempt",
                "source_ip": "127.0.0.1",
                "username": "guest",
            })

        alerts = detect_repeated_events(
            events,
            "login_attempt",
            5,
            "repeated_authentication_attempts"
        )

        self.assertEqual(len(alerts), 1)

    def test_suspicious_command(self):
        events = [{
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "command",
            "source_ip": "127.0.0.1",
            "username": "guest",
            "command": "sudo whoami",
        }]

        alerts = detect_suspicious_commands(events)

        self.assertEqual(len(alerts), 1)

    def test_normal_command(self):
        events = [{
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "command",
            "source_ip": "127.0.0.1",
            "username": "guest",
            "command": "pwd",
        }]

        alerts = detect_suspicious_commands(events)

        self.assertEqual(len(alerts), 0)

    def test_connection_frequency(self):
        base_time = datetime.now(timezone.utc)

        events = []

        for i in range(10):
            events.append({
                "timestamp": (
                    base_time + timedelta(seconds=i * 3)
                ).isoformat(),
                "event": "connection",
                "source_ip": "127.0.0.1",
            })

        alerts = detect_repeated_events(
            events,
            "connection",
            10,
            "high_connection_frequency"
        )

        self.assertEqual(len(alerts), 1)


if __name__ == "__main__":
    unittest.main()
