"""
Formats detector findings as a plain text report for the terminal, or
as JSON for anything that wants to read the results from a script.
"""

import json
from dataclasses import asdict
from datetime import datetime
from typing import List

from .detectors import (
    BruteForceFinding,
    LoginAfterFailuresFinding,
    WebScanFinding,
    SensitivePathFinding,
    OffHoursFinding,
)


def _format_window(finding) -> str:
    start, end = finding.window_start, finding.window_end
    # Merged windows can run past midnight, and then the end needs a date too.
    end_format = "%H:%M" if start.date() == end.date() else "%Y-%m-%d %H:%M"
    return f"{start.strftime('%Y-%m-%d %H:%M')} and {end.strftime(end_format)}"


def _format_brute_force(findings: List[BruteForceFinding]) -> str:
    if not findings:
        return "  none found\n"
    lines = []
    for f in findings:
        lines.append(f"  {f.ip}: {f.count} failed logins between {_format_window(f)}")
    return "\n".join(lines) + "\n"


def _format_login_after_failures(findings: List[LoginAfterFailuresFinding]) -> str:
    if not findings:
        return "  none found\n"
    lines = []
    for f in findings:
        when = f.login_time.strftime("%Y-%m-%d %H:%M:%S")
        lines.append(
            f"  {f.ip}: logged in as {f.username} at {when}, "
            f"after {f.failure_count} failed attempts right before it"
        )
    return "\n".join(lines) + "\n"


def _format_web_scanning(findings: List[WebScanFinding]) -> str:
    if not findings:
        return "  none found\n"
    lines = []
    for f in findings:
        lines.append(f"  {f.ip}: {f.count} responses with status 403 or 404 between {_format_window(f)}")
    return "\n".join(lines) + "\n"


def _format_sensitive_paths(findings: List[SensitivePathFinding]) -> str:
    if not findings:
        return "  none found\n"
    lines = []
    for f in findings:
        lines.append(f"  {f.ip}: {f.count} requests for sensitive paths: {', '.join(f.paths)}")
    return "\n".join(lines) + "\n"


def _format_offhours(findings: List[OffHoursFinding]) -> str:
    if not findings:
        return "  none found\n"
    lines = []
    for f in findings:
        when = f.login_time.strftime("%Y-%m-%d %H:%M:%S")
        lines.append(f"  {f.ip}: {f.username} logged in at {when}")
    return "\n".join(lines) + "\n"


def build_report(
    brute_force_findings,
    login_after_failures_findings,
    web_scan_findings,
    sensitive_path_findings,
    offhours_findings,
) -> str:
    sections = []

    sections.append("LogSentry Report")
    sections.append("=" * 40)
    sections.append("")

    sections.append("SSH Brute Force Attempts")
    sections.append("-" * 40)
    sections.append(_format_brute_force(brute_force_findings))

    sections.append("Successful Logins After Repeated Failures")
    sections.append("-" * 40)
    sections.append(_format_login_after_failures(login_after_failures_findings))

    sections.append("Web Scanning Activity")
    sections.append("-" * 40)
    sections.append(_format_web_scanning(web_scan_findings))

    sections.append("Sensitive Path Requests")
    sections.append("-" * 40)
    sections.append(_format_sensitive_paths(sensitive_path_findings))

    sections.append("Off-Hours Logins (context only, not automatically treated as malicious)")
    sections.append("-" * 40)
    sections.append(_format_offhours(offhours_findings))

    return "\n".join(sections)


def _to_dict(finding) -> dict:
    data = asdict(finding)
    for key, value in data.items():
        if isinstance(value, datetime):
            data[key] = value.isoformat()
    return data


def build_report_data(
    brute_force_findings,
    login_after_failures_findings,
    web_scan_findings,
    sensitive_path_findings,
    offhours_findings,
) -> dict:
    return {
        "brute_force": [_to_dict(f) for f in brute_force_findings],
        "login_after_failures": [_to_dict(f) for f in login_after_failures_findings],
        "web_scanning": [_to_dict(f) for f in web_scan_findings],
        "sensitive_paths": [_to_dict(f) for f in sensitive_path_findings],
        "offhours_logins": [_to_dict(f) for f in offhours_findings],
    }


def build_json_report(
    brute_force_findings,
    login_after_failures_findings,
    web_scan_findings,
    sensitive_path_findings,
    offhours_findings,
) -> str:
    return json.dumps(build_report_data(
        brute_force_findings,
        login_after_failures_findings,
        web_scan_findings,
        sensitive_path_findings,
        offhours_findings,
    ), indent=2)
