"""
Local web page for LogSentry, built on http.server so there is nothing
extra to install.

It only listens on 127.0.0.1. Logs come in as request bodies, stay in
memory for the length of one request, and are never written to disk or
printed to the console.
"""

import argparse
import errno
import io
import json
import os
import re
import socket
import socketserver
import sys
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import __version__
from .analysis import analyze_events
from .detectors import (
    SSH_BRUTE_FORCE_THRESHOLD,
    SSH_BRUTE_FORCE_WINDOW_MINUTES,
    WEB_SCAN_THRESHOLD,
    WEB_SCAN_WINDOW_MINUTES,
)
from .parser import parse_access_lines, parse_auth_lines
from .report import build_report, build_report_data

HOST = "127.0.0.1"
DEFAULT_PORT = 8765
MAX_BODY_BYTES = 25 * 1024 * 1024
MAX_THRESHOLD = 10000
MAX_WINDOW_MINUTES = 1440

STATIC_DIR = Path(__file__).resolve().parent / "static"
SAMPLE_DIR = Path(__file__).resolve().parent.parent / "tests" / "sample_logs"

CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
}

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; "
        "script-src 'self'; base-uri 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
}

DEFAULT_THRESHOLDS = {
    "ssh_threshold": SSH_BRUTE_FORCE_THRESHOLD,
    "ssh_window": SSH_BRUTE_FORCE_WINDOW_MINUTES,
    "web_threshold": WEB_SCAN_THRESHOLD,
    "web_window": WEB_SCAN_WINDOW_MINUTES,
}

RULES = [
    {
        "key": "brute_force",
        "title": "SSH brute force",
        "description": "Many failed SSH logins from one IP inside a sliding time window.",
        "severity": "high",
        "context_only": False,
    },
    {
        "key": "login_after_failures",
        "title": "Login after repeated failures",
        "description": "A successful SSH login right after several failed attempts from the same IP.",
        "severity": "high",
        "context_only": False,
    },
    {
        "key": "web_scanning",
        "title": "Web scanning",
        "description": "One IP collecting a lot of 403 or 404 responses in a short window.",
        "severity": "medium",
        "context_only": False,
    },
    {
        "key": "sensitive_paths",
        "title": "Sensitive path requests",
        "description": "Requests for paths that should not be public, like /admin, /.env or /wp-login.php.",
        "severity": "medium",
        "context_only": False,
    },
    {
        "key": "offhours_logins",
        "title": "Off-hours logins",
        "description": "Successful SSH logins between 10pm and 5am. Context only, not an alert.",
        "severity": "low",
        "context_only": True,
    },
]


class RequestError(Exception):
    """A problem with the request that is safe to explain to the client."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def _sample_paths():
    return SAMPLE_DIR / "auth.log", SAMPLE_DIR / "access.log"


def _samples_exist() -> bool:
    return all(path.is_file() for path in _sample_paths())


def build_meta() -> dict:
    return {
        "version": __version__,
        "thresholds": dict(DEFAULT_THRESHOLDS),
        "sample_available": _samples_exist(),
        "rules": RULES,
    }


def _read_samples() -> dict:
    if not _samples_exist():
        raise RequestError(404, "The sample logs are not available in this copy of LogSentry.")
    auth, access = (path.read_text(encoding="utf-8", errors="replace") for path in _sample_paths())
    return {"auth_log": auth, "access_log": access}


def _check_log(payload: dict, key: str):
    value = payload.get(key)
    if value is not None and not isinstance(value, str):
        raise RequestError(400, f"{key} must be text or null.")
    return value


def _check_thresholds(given) -> dict:
    if given is None:
        given = {}
    if not isinstance(given, dict):
        raise RequestError(400, "thresholds must be an object.")
    if set(given) - set(DEFAULT_THRESHOLDS):
        raise RequestError(400, "thresholds can only contain " + ", ".join(DEFAULT_THRESHOLDS) + ".")
    thresholds = {**DEFAULT_THRESHOLDS, **given}
    for name, value in thresholds.items():
        highest = MAX_WINDOW_MINUTES if name.endswith("_window") else MAX_THRESHOLD
        # bool is a subclass of int, so True would otherwise pass as 1.
        if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= highest:
            raise RequestError(400, f"{name} must be a whole number from 1 to {highest}.")
    return thresholds


def _split_lines(text: str) -> list:
    # StringIO ends lines where a file opened in text mode would. splitlines()
    # also breaks on form feeds and a few Unicode characters, which would make
    # the results differ from the command line.
    return list(io.StringIO(text, newline=None))


def analyze_payload(payload) -> dict:
    if not isinstance(payload, dict):
        raise RequestError(400, "The request body must be a JSON object.")
    auth_log = _check_log(payload, "auth_log")
    access_log = _check_log(payload, "access_log")
    if auth_log is None and access_log is None:
        raise RequestError(400, "Provide at least one of auth_log or access_log.")
    thresholds = _check_thresholds(payload.get("thresholds"))

    started = time.perf_counter()
    auth_lines = _split_lines(auth_log or "")
    access_lines = _split_lines(access_log or "")
    ssh_events = parse_auth_lines(auth_lines)
    web_events = parse_access_lines(access_lines)
    findings = analyze_events(ssh_events, web_events, **thresholds)
    elapsed_ms = round((time.perf_counter() - started) * 1000, 1)

    return {
        "meta": {
            "version": __version__,
            "thresholds_used": thresholds,
            "lines_read": {"auth": len(auth_lines), "access": len(access_lines)},
            "events_parsed": {"ssh": len(ssh_events), "web": len(web_events)},
            "elapsed_ms": elapsed_ms,
        },
        "findings": build_report_data(*findings),
        "report_text": build_report(*findings),
    }


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "LogSentry"
    sys_version = ""
    timeout = 30

    def do_GET(self):
        self._handle(self._route_get)

    def do_POST(self):
        self._handle(self._route_post)

    def _handle(self, route):
        try:
            self._check_host()
            route(self.path.split("?", 1)[0])
        except RequestError as error:
            # Whatever is left of the body would be read as the next request.
            self.close_connection = True
            self._send_json(error.status, {"error": error.message})
        except (ConnectionError, socket.timeout):
            self.close_connection = True
        except Exception as error:
            # Only the type is reported. The message could quote log content.
            self.close_connection = True
            name = type(error).__name__
            self._send_json(500, {"error": f"Something broke on the server ({name})."})

    def _check_host(self):
        # Without this, a website could point its own domain at 127.0.0.1
        # and talk to this server from the visitor's browser.
        port = self.server.server_address[1]
        allowed = {f"127.0.0.1:{port}", f"localhost:{port}"}
        if port == 80:
            # Browsers leave the default port out of the header.
            allowed |= {"127.0.0.1", "localhost"}
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1 or hosts[0].strip().lower() not in allowed:
            raise RequestError(403, "This server only answers requests for 127.0.0.1 or localhost.")

    def _route_get(self, path):
        if path == "/":
            self._send_static("index.html")
        elif path.startswith("/static/"):
            self._send_static(path[len("/static/"):])
        elif path == "/api/meta":
            self._send_json(200, build_meta())
        elif path == "/api/sample":
            self._send_json(200, _read_samples())
        elif path == "/api/analyze":
            raise RequestError(405, "Use POST for this address.")
        else:
            raise RequestError(404, "Not found.")

    def _route_post(self, path):
        if path != "/api/analyze":
            raise RequestError(404, "Not found.")
        self._send_json(200, analyze_payload(self._read_json()))

    def _read_json(self):
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            raise RequestError(415, "Content-Type must be application/json.")
        length_header = self.headers.get("Content-Length")
        if length_header is None:
            raise RequestError(411, "Content-Length is required.")
        if not re.fullmatch(r"[0-9]{1,18}", length_header.strip()):
            raise RequestError(400, "Content-Length is not valid.")
        length = int(length_header)
        if length > MAX_BODY_BYTES:
            self._discard(length)
            raise RequestError(413, f"The request is over the {MAX_BODY_BYTES // (1024 * 1024)} MB limit.")
        body = self.rfile.read(length)
        if len(body) != length:
            raise RequestError(400, "The request body was cut short.")
        try:
            return json.loads(body)
        except (ValueError, RecursionError):
            raise RequestError(400, "The request body is not valid JSON.") from None

    def _discard(self, length):
        # Closing a socket with unread data can reset the connection before
        # the client sees the 413, so read a bit past the limit first.
        remaining = min(length, MAX_BODY_BYTES * 2)
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 64 * 1024))
            if not chunk:
                break
            remaining -= len(chunk)

    def _send_static(self, name):
        # Comparing against a directory listing means no path from the
        # request ever reaches the filesystem.
        files = {path.name: path for path in STATIC_DIR.iterdir() if path.is_file()}
        path = files.get(name)
        if path is None or path.suffix not in CONTENT_TYPES:
            raise RequestError(404, "Not found.")
        self._send(200, path.read_bytes(), CONTENT_TYPES[path.suffix], "no-cache")

    def _send_json(self, status, data):
        self._send(status, json.dumps(data).encode("utf-8"), "application/json; charset=utf-8", "no-store")

    def _send(self, status, body, content_type, cache_control):
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", cache_control)
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        except (ConnectionError, socket.timeout):
            self.close_connection = True

    def end_headers(self):
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        super().end_headers()

    def log_request(self, code="-", size="-"):
        method = getattr(self, "command", None) or "-"
        path = getattr(self, "path", "-").split("?", 1)[0][:80]
        # ascii() keeps control characters in a path away from the terminal.
        print(f"{ascii(method)[1:-1]} {ascii(path)[1:-1]} {int(code) if code != '-' else code}", file=sys.stderr)

    def log_error(self, format, *args):
        # The base class logs errors on top of the request line. One is enough.
        pass


class LogSentryServer(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows SO_REUSEADDR lets two programs share a port, so the busy
    # check in main() would never fire.
    allow_reuse_address = os.name != "nt"

    def __init__(self, port: int):
        super().__init__((HOST, port), Handler)

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        # HTTPServer.server_bind does a reverse DNS lookup that can hang for
        # seconds, and nothing here needs the name it finds.
        socketserver.TCPServer.server_bind(self)
        self.server_name = HOST
        self.server_port = self.server_address[1]

    def handle_error(self, request, client_address):
        error = sys.exc_info()[1]
        if not isinstance(error, (ConnectionError, socket.timeout)):
            print(f"Request failed: {type(error).__name__}", file=sys.stderr)


def _port_number(value: str) -> int:
    port = int(value)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("must be from 1 to 65535")
    return port


def main(argv=None) -> int:
    arg_parser = argparse.ArgumentParser(
        prog="python -m logsentry.web",
        description="Starts the LogSentry web page on 127.0.0.1.",
    )
    arg_parser.add_argument("--port", type=_port_number, default=DEFAULT_PORT,
                            help="Port to listen on (default: %(default)s)")
    arg_parser.add_argument("--no-browser", action="store_true", help="Don't open a browser window")
    args = arg_parser.parse_args(argv)

    try:
        server = LogSentryServer(args.port)
    except OSError as error:
        if error.errno not in (errno.EADDRINUSE, errno.EACCES):
            raise
        print(f"Port {args.port} is busy or not allowed. Pick another one with --port.", file=sys.stderr)
        return 1

    url = f"http://{HOST}:{args.port}"
    print(f"LogSentry is running at {url} (Ctrl+C to stop)", flush=True)
    if not args.no_browser:
        # The socket is already listening, so the page loads as soon as
        # serve_forever starts.
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
