"""Detection rules for MiniSIEM.

Each detector takes normalized events (see core/parser.py) in time order and
returns alert dictionaries:
    {rule, severity, ip, user, first_seen, last_seen, count, description}
"""
from collections import defaultdict, deque
from datetime import timedelta


class BruteForceDetector:
    """Flags an IP that fails to log in `threshold` times within `window_seconds`.

    Also raises a critical alert if that same IP then logs in successfully,
    because it may mean the attacker guessed a password.
    """

    def __init__(self, threshold=5, window_seconds=120):
        self.threshold = threshold
        self.window = timedelta(seconds=window_seconds)
        self._failures = defaultdict(deque)   # ip -> recent failed-login events
        self._alerted_until = {}              # ip -> time when we may alert again

    def process(self, event):
        """Feed one event. Returns a list of 0 or more alerts."""
        ip, etype, now = event["ip"], event["event_type"], event["timestamp"]
        alerts = []

        if etype == "login_failed":
            recent = self._failures[ip]
            recent.append(event)
            while recent and now - recent[0]["timestamp"] > self.window:
                recent.popleft()

            quiet = now >= self._alerted_until.get(ip, now)
            if len(recent) >= self.threshold and quiet:
                users = sorted({e["user"] for e in recent if e["user"]})
                alerts.append({
                    "rule": "ssh_brute_force",
                    "severity": "high",
                    "ip": ip,
                    "user": ", ".join(users),
                    "first_seen": recent[0]["timestamp"],
                    "last_seen": now,
                    "count": len(recent),
                    "description": (f"{len(recent)} failed SSH logins from {ip} "
                                    f"within {int(self.window.total_seconds())}s "
                                    f"(users tried: {', '.join(users)})"),
                })
                # Don't spam: stay quiet for this IP until the window passes
                self._alerted_until[ip] = now + self.window

        elif etype == "login_success":
            recent = self._failures.get(ip)
            if recent:
                while recent and now - recent[0]["timestamp"] > self.window:
                    recent.popleft()
            if recent and len(recent) >= self.threshold:
                alerts.append({
                    "rule": "ssh_success_after_brute_force",
                    "severity": "critical",
                    "ip": ip,
                    "user": event["user"],
                    "first_seen": recent[0]["timestamp"],
                    "last_seen": now,
                    "count": len(recent),
                    "description": (f"Successful login for '{event['user']}' from {ip} "
                                    f"right after {len(recent)} failed attempts - "
                                    f"possible compromised account"),
                })
        return alerts


def run_detectors(events, detectors=None):
    """Run all detectors over a list of events (sorted by time) and return alerts."""
    detectors = detectors or [BruteForceDetector()]
    alerts = []
    for event in sorted(events, key=lambda e: e["timestamp"]):
        for d in detectors:
            alerts.extend(d.process(event))
    return alerts
