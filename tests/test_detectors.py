import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from logsentry import cli
from logsentry.detectors import (
    detect_brute_force,
    detect_login_after_failures,
    detect_offhours_logins,
    detect_sensitive_paths,
    detect_web_scanning,
)
from logsentry.parser import SSHEvent, WebEvent

SAMPLES = Path(__file__).parent / "sample_logs"
START = datetime(2026, 3, 15, 12, 0)


def ssh(minute, kind="failed", ip="203.0.113.1", start=START):
    return SSHEvent(start + timedelta(minutes=minute), ip, kind, "bob")


def web(second, path="/x", status=404, ip="203.0.113.1"):
    when = START.replace(tzinfo=timezone.utc) + timedelta(seconds=second)
    return WebEvent(when, ip, "GET", path, status)


def test_brute_force_needs_the_full_threshold():
    assert detect_brute_force([ssh(m) for m in range(4)]) == []
    [finding] = detect_brute_force([ssh(m) for m in range(5)])
    assert (finding.count, finding.window_start, finding.window_end) == (5, START, START + timedelta(minutes=4))


def test_brute_force_across_an_old_bucket_edge():
    # The fixed buckets in 0.1 split this into 3 and 3 and missed it.
    [finding] = detect_brute_force([ssh(m) for m in (7, 8, 9, 10, 11, 12)])
    assert finding.count == 6


def test_brute_force_window_includes_its_edge():
    assert len(detect_brute_force([ssh(m) for m in (0, 1, 2, 3, 10)])) == 1
    assert detect_brute_force([ssh(m) for m in (0, 1, 2, 3, 10.1)]) == []


def test_separate_bursts_are_separate_findings():
    events = [ssh(m) for m in range(5)] + [ssh(m) for m in range(60, 66)]
    assert [f.count for f in detect_brute_force(events)] == [5, 6]


def test_one_long_burst_is_one_finding():
    [finding] = detect_brute_force([ssh(m) for m in range(40)])
    assert finding.count == 40


def test_ips_are_counted_separately():
    assert detect_brute_force([ssh(m, ip=f"203.0.113.{m}") for m in range(9)]) == []


def test_brute_force_custom_threshold_and_window():
    events = [ssh(0), ssh(20)]
    assert len(detect_brute_force(events, threshold=2, window_minutes=20)) == 1
    assert detect_brute_force(events, threshold=2, window_minutes=19) == []


def test_login_after_failures():
    [finding] = detect_login_after_failures([ssh(0), ssh(1), ssh(2), ssh(3, "accepted")])
    assert (finding.failure_count, finding.username) == (3, "bob")


def test_a_login_resets_the_failure_count():
    kinds = ["failed", "failed", "accepted", "failed", "accepted"]
    assert detect_login_after_failures([ssh(i, kind) for i, kind in enumerate(kinds)]) == []


def test_web_scanning_only_counts_403_and_404():
    assert len(detect_web_scanning([web(s, status=403 + s % 2) for s in range(20)])) == 1
    assert detect_web_scanning([web(s, status=200) for s in range(50)]) == []


def test_sensitive_paths_match_exactly():
    events = [web(0, "/.env"), web(1, "/.env?x=1", status=200), web(2, "/admin"), web(3, "/.git/HEAD"), web(4, "/adminx")]
    [finding] = detect_sensitive_paths(events)
    assert finding.paths == ["/.env", "/admin"]
    assert finding.count == 3


def test_offhours_boundaries():
    midnight = START.replace(hour=0)
    events = [ssh(hour * 60, "accepted", start=midnight) for hour in (4, 5, 21, 22)]
    assert [f.login_time.hour for f in detect_offhours_logins(events)] == [4, 22]


def test_cli_writes_json(tmp_path, capsys):
    out = tmp_path / "report.json"
    args = ["--auth-log", str(SAMPLES / "auth.log"), "--access-log", str(SAMPLES / "access.log"), "--json-out", str(out)]
    assert cli.main(args) == 0
    assert "203.0.113.55: 8 failed logins" in capsys.readouterr().out
    data = json.loads(out.read_text(encoding="utf-8"))
    assert [f["ip"] for f in data["web_scanning"]] == ["203.0.113.90"]
    assert [f["ip"] for f in data["offhours_logins"]] == ["192.0.2.10"]
