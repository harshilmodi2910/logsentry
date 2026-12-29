"""
Detection logic for LogSentry.

Brute force and web scanning use a real sliding window: timestamps are
sorted per IP and the window moves one event at a time. The first
version counted events in fixed time buckets, which missed attacks that
happened to straddle a bucket edge.

Windows that overlap are merged into one finding, so a long attack shows
up once with its full start and end time instead of once per event. That
also means a finding can cover more time than the window setting.
"""

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import List, Tuple

from .parser import SSHEvent, WebEvent

SSH_BRUTE_FORCE_THRESHOLD = 5
SSH_BRUTE_FORCE_WINDOW_MINUTES = 10
LOGIN_AFTER_FAILURES_THRESHOLD = 3
WEB_SCAN_THRESHOLD = 20
WEB_SCAN_WINDOW_MINUTES = 5
OFFHOURS_START_HOUR = 22
OFFHOURS_END_HOUR = 5

# Matched exactly, after dropping any query string. Prefix matching would
# catch more, but it would also flag every page under a real /admin area.
SENSITIVE_PATHS = frozenset([
    "/.aws/credentials",
    "/.env",
    "/.git/config",
    "/.htaccess",
    "/.htpasswd",
    "/.ssh/id_rsa",
    "/admin",
    "/admin.php",
    "/admin/login",
    "/backup.zip",
    "/config.php",
    "/db.sql",
    "/phpmyadmin",
    "/server-status",
    "/wp-admin",
    "/wp-config.php",
    "/wp-login.php",
    "/xmlrpc.php",
])


@dataclass
class BruteForceFinding:
    ip: str
    count: int
    window_start: datetime
    window_end: datetime


@dataclass
class LoginAfterFailuresFinding:
    ip: str
    username: str
    failure_count: int
    login_time: datetime


@dataclass
class WebScanFinding:
    ip: str
    count: int
    window_start: datetime
    window_end: datetime


@dataclass
class SensitivePathFinding:
    ip: str
    count: int
    paths: List[str]
    first_seen: datetime
    last_seen: datetime


@dataclass
class OffHoursFinding:
    ip: str
    username: str
    login_time: datetime


def _find_bursts(
    timestamps: List[datetime], threshold: int, window_minutes: int
) -> List[Tuple[int, datetime, datetime]]:
    """
    Returns (count, start, end) for each stretch of time where at least
    `threshold` events fall within `window_minutes` of each other.
    """
    ordered = sorted(timestamps)
    window = timedelta(minutes=window_minutes)
    bursts = []  # [first index, last index] pairs
    left = 0
    for right in range(len(ordered)):
        while ordered[right] - ordered[left] > window:
            left += 1
        if right - left + 1 < threshold:
            continue
        if bursts and left <= bursts[-1][1]:
            bursts[-1][1] = right
        else:
            bursts.append([left, right])
    return [(last - first + 1, ordered[first], ordered[last]) for first, last in bursts]


def detect_brute_force(
    events: List[SSHEvent],
    threshold: int = SSH_BRUTE_FORCE_THRESHOLD,
    window_minutes: int = SSH_BRUTE_FORCE_WINDOW_MINUTES,
) -> List[BruteForceFinding]:
    timestamps_by_ip = defaultdict(list)
    for event in events:
        if event.event_type != "failed":
            continue
        timestamps_by_ip[event.ip].append(event.timestamp)

    findings = []
    for ip, timestamps in timestamps_by_ip.items():
        for count, start, end in _find_bursts(timestamps, threshold, window_minutes):
            findings.append(BruteForceFinding(
                ip=ip,
                count=count,
                window_start=start,
                window_end=end,
            ))
    return findings


def detect_login_after_failures(
    events: List[SSHEvent],
    min_consecutive_failures: int = LOGIN_AFTER_FAILURES_THRESHOLD,
) -> List[LoginAfterFailuresFinding]:
    sorted_events = sorted(events, key=lambda e: e.timestamp)
    consecutive_failures = defaultdict(int)
    findings = []

    for event in sorted_events:
        if event.event_type == "failed":
            consecutive_failures[event.ip] += 1
        elif event.event_type == "accepted":
            count = consecutive_failures[event.ip]
            if count >= min_consecutive_failures:
                findings.append(LoginAfterFailuresFinding(
                    ip=event.ip,
                    username=event.username or "unknown",
                    failure_count=count,
                    login_time=event.timestamp,
                ))
            consecutive_failures[event.ip] = 0

    return findings


def detect_web_scanning(
    events: List[WebEvent],
    threshold: int = WEB_SCAN_THRESHOLD,
    window_minutes: int = WEB_SCAN_WINDOW_MINUTES,
) -> List[WebScanFinding]:
    timestamps_by_ip = defaultdict(list)
    for event in events:
        if event.status not in (403, 404):
            continue
        timestamps_by_ip[event.ip].append(event.timestamp)

    findings = []
    for ip, timestamps in timestamps_by_ip.items():
        for count, start, end in _find_bursts(timestamps, threshold, window_minutes):
            findings.append(WebScanFinding(
                ip=ip,
                count=count,
                window_start=start,
                window_end=end,
            ))
    return findings


def detect_sensitive_paths(events: List[WebEvent]) -> List[SensitivePathFinding]:
    """
    One finding per IP. The response status is ignored on purpose, since
    a 200 on one of these paths is worse news than a 404.
    """
    hits_by_ip = defaultdict(list)
    for event in events:
        path = event.path.split("?", 1)[0]
        if path in SENSITIVE_PATHS:
            hits_by_ip[event.ip].append((event.timestamp, path))

    findings = []
    for ip, hits in hits_by_ip.items():
        hits.sort(key=lambda hit: hit[0])
        findings.append(SensitivePathFinding(
            ip=ip,
            count=len(hits),
            paths=list(dict.fromkeys(path for _, path in hits)),
            first_seen=hits[0][0],
            last_seen=hits[-1][0],
        ))
    return findings


def detect_offhours_logins(
    events: List[SSHEvent],
    start_hour: int = OFFHOURS_START_HOUR,
    end_hour: int = OFFHOURS_END_HOUR,
) -> List[OffHoursFinding]:
    findings = []
    for event in events:
        if event.event_type != "accepted":
            continue
        hour = event.timestamp.hour
        is_offhours = hour >= start_hour or hour < end_hour
        if is_offhours:
            findings.append(OffHoursFinding(
                ip=event.ip,
                username=event.username or "unknown",
                login_time=event.timestamp,
            ))
    return findings
