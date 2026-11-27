from core.parser import parse_line


def test_failed_password_syslog():
    e = parse_line("Nov 17 02:14:05 kali sshd[1203]: Failed password for root from 203.0.113.45 port 52114 ssh2", 2026)
    assert e["event_type"] == "login_failed"
    assert e["user"] == "root"
    assert e["ip"] == "203.0.113.45"
    assert e["port"] == 52114
    assert e["timestamp"].hour == 2


def test_failed_password_invalid_user():
    e = parse_line("Nov 17 02:14:03 kali sshd[1201]: Failed password for invalid user admin from 203.0.113.45 port 52110 ssh2", 2026)
    assert e["event_type"] == "login_failed"
    assert e["user"] == "admin"


def test_accepted_login():
    e = parse_line("Nov 17 08:30:44 kali sshd[1300]: Accepted password for rio from 192.168.1.15 port 50321 ssh2", 2026)
    assert e["event_type"] == "login_success"
    assert e["user"] == "rio"


def test_invalid_user():
    e = parse_line("Nov 17 02:14:01 kali sshd[1201]: Invalid user admin from 203.0.113.45 port 52110", 2026)
    assert e["event_type"] == "invalid_user"


def test_disconnect():
    e = parse_line("Nov 17 08:31:02 kali sshd[1300]: Disconnected from user rio 192.168.1.15 port 50321", 2026)
    assert e["event_type"] == "disconnect"
    assert e["user"] == "rio"


def test_iso_timestamp():
    e = parse_line("2026-11-17T21:05:12.123456+03:00 kali sshd[1500]: Failed password for rio from 198.51.100.7 port 40100 ssh2")
    assert e["event_type"] == "login_failed"
    assert e["timestamp"].year == 2026 and e["timestamp"].hour == 21


def test_ignores_non_ssh_lines():
    assert parse_line("Nov 17 08:31:10 kali CRON[1400]: pam_unix(cron:session): session opened") is None
    assert parse_line("garbage line") is None
