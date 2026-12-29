from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from logsentry import parser
from logsentry.parser import parse_access_lines, parse_access_log, parse_auth_lines, parse_auth_log

SAMPLES = Path(__file__).parent / "sample_logs"


def write_log(tmp_path, *lines):
    path = tmp_path / "test.log"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(path)


def test_failed_login(tmp_path):
    path = write_log(tmp_path, "Mar 15 14:05:00 web01 sshd[1]: Failed password for deploy from 198.51.100.23 port 5 ssh2")
    [event] = parse_auth_log(path)
    assert (event.ip, event.event_type, event.username) == ("198.51.100.23", "failed", "deploy")
    assert (event.timestamp.month, event.timestamp.day, event.timestamp.hour) == (3, 15, 14)


def test_accepted_login(tmp_path):
    path = write_log(tmp_path, "Mar  5 08:02:11 web01 sshd[1]: Accepted password for harshil from 10.0.0.5 port 5 ssh2")
    [event] = parse_auth_log(path)
    assert (event.event_type, event.username, event.timestamp.day) == ("accepted", "harshil", 5)


def test_invalid_user_attempt_is_counted_once(tmp_path):
    path = write_log(
        tmp_path,
        "Mar 15 03:41:02 web01 sshd[1]: Invalid user admin from 203.0.113.55",
        "Mar 15 03:41:02 web01 sshd[1]: Failed password for invalid user admin from 203.0.113.55 port 5 ssh2",
    )
    [event] = parse_auth_log(path)
    assert event.username == "admin"


def test_auth_log_skips_lines_it_does_not_know(tmp_path):
    path = write_log(
        tmp_path,
        "",
        "not a log line",
        "Mar 15 03:41:02 web01 cron[1]: session opened",
        "Foo 15 03:41:02 web01 sshd[1]: Accepted password for a from 10.0.0.5 port 5 ssh2",
        "Mar 32 03:41:02 web01 sshd[1]: Accepted password for a from 10.0.0.5 port 5 ssh2",
    )
    assert parse_auth_log(path) == []


@pytest.mark.parametrize("month, year", [(1, 2026), (2, 2026), (12, 2025)])
def test_year_is_guessed_from_todays_date(monkeypatch, month, year):
    class FakeDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 2, 10)

    monkeypatch.setattr(parser, "datetime", FakeDatetime)
    assert parser._guess_year(month) == year


def test_access_log_line(tmp_path):
    path = write_log(tmp_path, '10.0.0.5 - - [15/Mar/2026:09:00:12 +0200] "GET /a?b=1 HTTP/1.1" 200 4210 "-" "x"')
    [event] = parse_access_log(path)
    assert (event.ip, event.method, event.path, event.status, event.size) == ("10.0.0.5", "GET", "/a?b=1", 200, 4210)
    assert event.timestamp == datetime(2026, 3, 15, 9, 0, 12, tzinfo=timezone(timedelta(hours=2)))


def test_access_log_size_can_be_a_dash(tmp_path):
    path = write_log(tmp_path, '10.0.0.5 - - [15/Mar/2026:09:00:12 +0000] "GET / HTTP/1.1" 304 - "-" "x"')
    assert parse_access_log(path)[0].size is None


def test_access_log_skips_bad_lines(tmp_path):
    path = write_log(
        tmp_path,
        "hello",
        '10.0.0.5 - - [yesterday] "GET / HTTP/1.1" 200 1 "-" "x"',
        '10.0.0.5 - - [15/Mar/2026:09:00:12 +0000] "GET / HTTP/1.1" 200 huge "-" "x"',
    )
    assert parse_access_log(path) == []


def test_sample_logs_parse():
    assert len(parse_auth_log(str(SAMPLES / "auth.log"))) == 19
    assert len(parse_access_log(str(SAMPLES / "access.log"))) == 28


@pytest.mark.parametrize("name, from_file, from_lines", [
    ("auth.log", parse_auth_log, parse_auth_lines),
    ("access.log", parse_access_log, parse_access_lines),
])
def test_lines_and_file_give_the_same_events(name, from_file, from_lines):
    path = SAMPLES / name
    lines = path.read_text(encoding="utf-8").splitlines()
    events = from_lines(lines)
    assert events
    assert events == from_file(str(path))
