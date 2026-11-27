"""Day 1 demo: parse an SSH log file and print the events.

Usage:
    python run_parser.py sample_logs/auth_sample.log
    python run_parser.py /var/log/auth.log
    journalctl -u ssh --no-pager -o short-iso > ssh.log && python run_parser.py ssh.log
"""
import sys
from collections import Counter

from core.parser import parse_file


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(1)

    events = list(parse_file(sys.argv[1]))
    for e in events:
        print(f"{e['timestamp']:%Y-%m-%d %H:%M:%S}  {e['event_type']:<13} "
              f"user={e['user']!s:<10} ip={e['ip']}")

    print(f"\nParsed {len(events)} events")
    for event_type, count in Counter(e["event_type"] for e in events).items():
        print(f"  {event_type}: {count}")


if __name__ == "__main__":
    main()
