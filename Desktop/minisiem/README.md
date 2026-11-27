# MiniSIEM

A lightweight log-monitoring and alerting tool for small businesses.
Collects logs, detects suspicious activity (brute-force logins, web scanning, SQL injection attempts), and shows alerts on a simple dashboard.

> Status: in development. Day 1: SSH log parser.

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python run_parser.py sample_logs/auth_sample.log
pytest
```

## Roadmap
- [x] SSH log parser
- [ ] Brute-force detection rule
- [ ] SQLite storage
- [ ] Web server log parser and rules
- [ ] Dashboard
- [ ] Email alerts
