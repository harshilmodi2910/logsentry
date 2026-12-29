"""
Runs every detector over a set of parsed events. The command line and
the web server both go through here, so they can't drift apart.
"""

from typing import List, NamedTuple

from .detectors import (
    BruteForceFinding,
    LoginAfterFailuresFinding,
    OffHoursFinding,
    SensitivePathFinding,
    WebScanFinding,
    detect_brute_force,
    detect_login_after_failures,
    detect_offhours_logins,
    detect_sensitive_paths,
    detect_web_scanning,
    SSH_BRUTE_FORCE_THRESHOLD,
    SSH_BRUTE_FORCE_WINDOW_MINUTES,
    WEB_SCAN_THRESHOLD,
    WEB_SCAN_WINDOW_MINUTES,
)
from .parser import SSHEvent, WebEvent


class Findings(NamedTuple):
    """Same order as the arguments of the report functions, so it can be unpacked into them."""

    brute_force: List[BruteForceFinding]
    login_after_failures: List[LoginAfterFailuresFinding]
    web_scanning: List[WebScanFinding]
    sensitive_paths: List[SensitivePathFinding]
    offhours_logins: List[OffHoursFinding]


def analyze_events(
    ssh_events: List[SSHEvent],
    web_events: List[WebEvent],
    ssh_threshold: int = SSH_BRUTE_FORCE_THRESHOLD,
    ssh_window: int = SSH_BRUTE_FORCE_WINDOW_MINUTES,
    web_threshold: int = WEB_SCAN_THRESHOLD,
    web_window: int = WEB_SCAN_WINDOW_MINUTES,
) -> Findings:
    return Findings(
        brute_force=detect_brute_force(ssh_events, ssh_threshold, ssh_window),
        login_after_failures=detect_login_after_failures(ssh_events),
        web_scanning=detect_web_scanning(web_events, web_threshold, web_window),
        sensitive_paths=detect_sensitive_paths(web_events),
        offhours_logins=detect_offhours_logins(ssh_events),
    )
