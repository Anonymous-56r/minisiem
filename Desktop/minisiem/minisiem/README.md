# MiniSIEM

A lightweight log-monitoring and alerting tool for small businesses.
Collects logs, detects suspicious activity (brute-force logins, web scanning, SQL injection attempts), and shows alerts on a simple dashboard.

> Status: in development. Done so far: SSH log parser, brute-force detection, SQLite storage.

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python run_parser.py sample_logs/auth_sample.log   # parse only
python run_pipeline.py sample_logs/auth_sample.log # parse, store, detect, alert
pytest
```

## Roadmap
- [x] SSH log parser
- [x] Brute-force detection rule
- [x] SQLite storage
- [ ] Web server log parser and rules
- [ ] Dashboard
- [ ] Email alerts
