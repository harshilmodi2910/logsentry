"""
Command line entry point for LogSentry.

Takes an auth log and/or an access log, runs the detectors, and prints
a plain text report. The same findings can also be written to a JSON
file with --json-out.
"""

import argparse
import sys
from pathlib import Path

from .analysis import analyze_events
from .parser import parse_auth_log, parse_access_log
from .detectors import (
    SSH_BRUTE_FORCE_THRESHOLD,
    SSH_BRUTE_FORCE_WINDOW_MINUTES,
    WEB_SCAN_THRESHOLD,
    WEB_SCAN_WINDOW_MINUTES,
)
from .report import build_json_report, build_report


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be 1 or higher")
    return number


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="logsentry",
        description="Parses SSH auth logs and web access logs and flags suspicious activity.",
    )
    parser.add_argument("--auth-log", help="Path to an SSH auth.log style file")
    parser.add_argument("--access-log", help="Path to an Apache or Nginx combined format access log")
    parser.add_argument("--ssh-threshold", type=_positive_int, default=SSH_BRUTE_FORCE_THRESHOLD,
                        help="Failed SSH logins from one IP that count as brute force (default: %(default)s)")
    parser.add_argument("--ssh-window", type=_positive_int, default=SSH_BRUTE_FORCE_WINDOW_MINUTES,
                        help="Sliding window for SSH brute force, in minutes (default: %(default)s)")
    parser.add_argument("--web-threshold", type=_positive_int, default=WEB_SCAN_THRESHOLD,
                        help="403/404 responses to one IP that count as scanning (default: %(default)s)")
    parser.add_argument("--web-window", type=_positive_int, default=WEB_SCAN_WINDOW_MINUTES,
                        help="Sliding window for web scanning, in minutes (default: %(default)s)")
    parser.add_argument("--json-out", help="Also write the findings to this file as JSON")
    return parser


def main(argv=None) -> int:
    arg_parser = build_arg_parser()
    args = arg_parser.parse_args(argv)

    if not args.auth_log and not args.access_log:
        arg_parser.error("provide at least one of --auth-log or --access-log")

    findings = analyze_events(
        parse_auth_log(args.auth_log) if args.auth_log else [],
        parse_access_log(args.access_log) if args.access_log else [],
        ssh_threshold=args.ssh_threshold,
        ssh_window=args.ssh_window,
        web_threshold=args.web_threshold,
        web_window=args.web_window,
    )
    # Piped output on Windows often uses a legacy code page, and one odd
    # byte in a username should not crash the whole report.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    print(build_report(*findings))
    if args.json_out:
        Path(args.json_out).write_text(build_json_report(*findings) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
