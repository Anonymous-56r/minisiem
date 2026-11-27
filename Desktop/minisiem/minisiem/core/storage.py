"""SQLite storage for events and alerts.

Re-running on the same log file is safe: duplicate events and alerts are ignored.
"""
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp   TEXT NOT NULL,
    host        TEXT,
    source      TEXT,
    event_type  TEXT,
    user        TEXT,
    ip          TEXT,
    port        INTEGER,
    raw         TEXT UNIQUE
);
CREATE INDEX IF NOT EXISTS idx_events_ip ON events(ip);
CREATE INDEX IF NOT EXISTS idx_events_time ON events(timestamp);

CREATE TABLE IF NOT EXISTS alerts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    rule         TEXT NOT NULL,
    severity     TEXT NOT NULL,
    ip           TEXT,
    user         TEXT,
    first_seen   TEXT,
    last_seen    TEXT,
    count        INTEGER,
    description  TEXT,
    acknowledged INTEGER DEFAULT 0,
    UNIQUE(rule, ip, first_seen)
);
"""


class Storage:
    def __init__(self, path="minisiem.db"):
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)

    def save_events(self, events):
        """Insert events, skipping duplicates. Returns how many were new."""
        before = self.conn.total_changes
        self.conn.executemany(
            """INSERT OR IGNORE INTO events
               (timestamp, host, source, event_type, user, ip, port, raw)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            [(e["timestamp"].isoformat(), e["host"], e["source"], e["event_type"],
              e["user"], e["ip"], e["port"], e["raw"]) for e in events],
        )
        self.conn.commit()
        return self.conn.total_changes - before

    def save_alerts(self, alerts):
        """Insert alerts, skipping duplicates. Returns how many were new."""
        before = self.conn.total_changes
        self.conn.executemany(
            """INSERT OR IGNORE INTO alerts
               (rule, severity, ip, user, first_seen, last_seen, count, description)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            [(a["rule"], a["severity"], a["ip"], a["user"],
              a["first_seen"].isoformat(), a["last_seen"].isoformat(),
              a["count"], a["description"]) for a in alerts],
        )
        self.conn.commit()
        return self.conn.total_changes - before

    def get_alerts(self, limit=50):
        rows = self.conn.execute(
            "SELECT * FROM alerts ORDER BY last_seen DESC LIMIT ?", (limit,))
        return [dict(r) for r in rows]

    def top_ips(self, limit=5):
        rows = self.conn.execute(
            """SELECT ip, COUNT(*) AS failures FROM events
               WHERE event_type = 'login_failed'
               GROUP BY ip ORDER BY failures DESC LIMIT ?""", (limit,))
        return [dict(r) for r in rows]

    def close(self):
        self.conn.close()
