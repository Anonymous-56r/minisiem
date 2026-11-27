"""Day 2 demo: parse -> store -> detect -> alert.

Usage:
    python run_pipeline.py sample_logs/auth_sample.log
    python run_pipeline.py ssh.log --db minisiem.db --threshold 5 --window 120
"""
import argparse

from core.detector import BruteForceDetector, run_detectors
from core.parser import parse_file
from core.storage import Storage


def main():
    ap = argparse.ArgumentParser(description="MiniSIEM pipeline")
    ap.add_argument("logfile")
    ap.add_argument("--db", default="minisiem.db")
    ap.add_argument("--threshold", type=int, default=5, help="failed logins that trigger an alert")
    ap.add_argument("--window", type=int, default=120, help="time window in seconds")
    args = ap.parse_args()

    events = list(parse_file(args.logfile))
    db = Storage(args.db)
    new_events = db.save_events(events)

    detector = BruteForceDetector(args.threshold, args.window)
    alerts = run_detectors(events, [detector])
    new_alerts = db.save_alerts(alerts)

    print(f"Parsed {len(events)} events ({new_events} new), raised {len(alerts)} alerts ({new_alerts} new)\n")
    for a in alerts:
        print(f"[{a['severity'].upper():<8}] {a['rule']}")
        print(f"           {a['description']}\n")

    print("Top IPs by failed logins:")
    for row in db.top_ips():
        print(f"  {row['ip']:<16} {row['failures']}")
    db.close()


if __name__ == "__main__":
    main()
