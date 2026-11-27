"""SSH auth log parser for MiniSIEM.

Turns raw sshd log lines into normalized event dictionaries:
    {timestamp, host, source, event_type, user, ip, port, raw}

event_type is one of:
    login_failed, login_success, invalid_user, disconnect
"""
import re
from datetime import datetime
from typing import Optional

# Classic syslog:  "Nov 17 02:14:09 kali sshd[1234]: message"
SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd(?:\[\d+\])?:\s+(?P<msg>.*)$"
)

# Modern journald / rsyslog ISO format: "2026-11-17T02:14:09.123456+03:00 kali sshd[1234]: message"
ISO_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:\d{2}|Z)?)\s+"
    r"(?P<host>\S+)\s+sshd(?:\[\d+\])?:\s+(?P<msg>.*)$"
)

# Message patterns (the part after "sshd[pid]:")
FAILED_RE = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[\da-fA-F\.:]+) port (?P<port>\d+)"
)
ACCEPTED_RE = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) "
    r"from (?P<ip>[\da-fA-F\.:]+) port (?P<port>\d+)"
)
INVALID_RE = re.compile(
    r"Invalid user (?P<user>\S*) from (?P<ip>[\da-fA-F\.:]+)(?: port (?P<port>\d+))?"
)
DISCONNECT_RE = re.compile(
    r"(?:Disconnected from|Connection closed by)"
    r"(?: invalid user (?P<user>\S+)| authenticating user (?P<user2>\S+)| user (?P<user3>\S+))? ?"
    r"(?P<ip>[\da-fA-F\.:]+) port (?P<port>\d+)"
)


def _parse_timestamp(ts: str, default_year: Optional[int] = None) -> datetime:
    """Handle both syslog ('Nov 17 02:14:09') and ISO timestamps."""
    if ts[0].isdigit():  # ISO format
        # Drop the timezone so every event uses the same kind of datetime
        # (naive local time); mixing aware and naive values breaks sorting.
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).replace(tzinfo=None)
    year = default_year or datetime.now().year
    return datetime.strptime(f"{year} {ts}", "%Y %b %d %H:%M:%S")


def parse_line(line: str, default_year: Optional[int] = None) -> Optional[dict]:
    """Parse one log line. Returns an event dict, or None if the line isn't
    an sshd event we care about."""
    line = line.rstrip("\n")
    m = ISO_RE.match(line) or SYSLOG_RE.match(line)
    if not m:
        return None

    msg = m.group("msg")
    event = None

    if (r := FAILED_RE.search(msg)):
        event = ("login_failed", r.group("user"), r.group("ip"), r.group("port"))
    elif (r := ACCEPTED_RE.search(msg)):
        event = ("login_success", r.group("user"), r.group("ip"), r.group("port"))
    elif (r := INVALID_RE.search(msg)):
        event = ("invalid_user", r.group("user"), r.group("ip"), r.group("port"))
    elif (r := DISCONNECT_RE.search(msg)):
        user = r.group("user") or r.group("user2") or r.group("user3")
        event = ("disconnect", user, r.group("ip"), r.group("port"))

    if event is None:
        return None

    event_type, user, ip, port = event
    return {
        "timestamp": _parse_timestamp(m.group("ts"), default_year),
        "host": m.group("host"),
        "source": "ssh",
        "event_type": event_type,
        "user": user,
        "ip": ip,
        "port": int(port) if port else None,
        "raw": line,
    }


def parse_file(path: str, default_year: Optional[int] = None):
    """Yield parsed events from a log file, skipping lines we don't understand."""
    with open(path, "r", errors="replace") as f:
        for line in f:
            event = parse_line(line, default_year)
            if event:
                yield event
