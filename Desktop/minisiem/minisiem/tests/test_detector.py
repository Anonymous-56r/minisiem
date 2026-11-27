from datetime import datetime, timedelta

from core.detector import BruteForceDetector, run_detectors
from core.storage import Storage


def make_event(seconds, etype="login_failed", ip="203.0.113.45", user="root"):
    return {
        "timestamp": datetime(2026, 11, 17, 2, 0, 0) + timedelta(seconds=seconds),
        "host": "kali", "source": "ssh", "event_type": etype,
        "user": user, "ip": ip, "port": 22, "raw": f"{etype}-{ip}-{seconds}",
    }


def test_brute_force_triggers_at_threshold():
    events = [make_event(i * 2) for i in range(5)]
    alerts = run_detectors(events, [BruteForceDetector(5, 120)])
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "ssh_brute_force"
    assert alerts[0]["count"] == 5


def test_below_threshold_no_alert():
    events = [make_event(i * 2) for i in range(4)]
    assert run_detectors(events, [BruteForceDetector(5, 120)]) == []


def test_slow_attempts_outside_window_no_alert():
    events = [make_event(i * 100) for i in range(5)]   # 100s apart, window is 120s
    assert run_detectors(events, [BruteForceDetector(5, 120)]) == []


def test_different_ips_are_counted_separately():
    events = [make_event(i, ip=f"10.0.0.{i}") for i in range(5)]
    assert run_detectors(events, [BruteForceDetector(5, 120)]) == []


def test_no_alert_spam_for_continued_attack():
    events = [make_event(i * 2) for i in range(15)]
    alerts = run_detectors(events, [BruteForceDetector(5, 120)])
    assert len(alerts) == 1


def test_success_after_brute_force_is_critical():
    events = [make_event(i * 2) for i in range(5)]
    events.append(make_event(12, etype="login_success", user="admin"))
    alerts = run_detectors(events, [BruteForceDetector(5, 120)])
    assert [a["severity"] for a in alerts] == ["high", "critical"]


def test_storage_ignores_duplicates(tmp_path):
    db = Storage(str(tmp_path / "t.db"))
    events = [make_event(i) for i in range(3)]
    assert db.save_events(events) == 3
    assert db.save_events(events) == 0
    alerts = run_detectors([make_event(i) for i in range(5)], [BruteForceDetector(5, 120)])
    assert db.save_alerts(alerts) == 1
    assert db.save_alerts(alerts) == 0
    assert len(db.get_alerts()) == 1
    db.close()
