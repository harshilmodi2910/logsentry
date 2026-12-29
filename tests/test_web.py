import http.client
import json
import threading
from pathlib import Path

import pytest

from logsentry import __version__, cli, web

SAMPLES = Path(__file__).parent / "sample_logs"
AUTH = (SAMPLES / "auth.log").read_text(encoding="utf-8")
ACCESS = (SAMPLES / "access.log").read_text(encoding="utf-8")
RULE_KEYS = ["brute_force", "login_after_failures", "web_scanning", "sensitive_paths", "offhours_logins"]


@pytest.fixture(scope="module")
def port():
    server = web.LogSentryServer(0)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
    thread.start()
    yield server.server_address[1]
    server.shutdown()
    thread.join()
    server.server_close()


def request(port, method, path, body=None, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        return response, response.read()
    finally:
        connection.close()


def get_json(port, path):
    response, body = request(port, "GET", path)
    return response, json.loads(body)


def analyze(port, **payload):
    response, body = request(
        port, "POST", "/api/analyze", json.dumps(payload), {"Content-Type": "application/json"}
    )
    return response.status, json.loads(body)


def test_meta(port):
    response, meta = get_json(port, "/api/meta")
    assert response.status == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert meta["version"] == __version__
    assert meta["thresholds"] == {"ssh_threshold": 5, "ssh_window": 10, "web_threshold": 20, "web_window": 5}
    assert meta["sample_available"] is True
    assert [rule["key"] for rule in meta["rules"]] == RULE_KEYS
    assert [rule["severity"] for rule in meta["rules"]] == ["high", "high", "medium", "medium", "low"]
    assert [rule["context_only"] for rule in meta["rules"]] == [False, False, False, False, True]
    assert all(rule["title"] and rule["description"] for rule in meta["rules"])


def test_page_and_security_headers(port):
    response, body = request(port, "GET", "/")
    assert response.status == 200
    assert response.headers["Content-Type"].startswith("text/html")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Content-Security-Policy"] == (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; "
        "script-src 'self'; base-uri 'none'; frame-ancestors 'none'"
    )
    assert b"LogSentry" in body


def test_page_works_with_the_csp(port):
    _, body = request(port, "GET", "/")
    page = body.decode("utf-8")
    assert " style=" not in page
    assert "<style" not in page
    assert " onclick=" not in page
    assert page.count("<script") == page.count("<script src=")
    for name in ("app.css", "app.js"):
        assert f"/static/{name}" in page
        assert request(port, "GET", f"/static/{name}")[0].status == 200


def test_analyze_samples(port):
    status, result = analyze(port, auth_log=AUTH, access_log=ACCESS, thresholds=web.DEFAULT_THRESHOLDS)
    assert status == 200
    assert result["meta"]["thresholds_used"] == web.DEFAULT_THRESHOLDS
    assert result["meta"]["lines_read"] == {"auth": 28, "access": 28}
    assert result["meta"]["events_parsed"] == {"ssh": 19, "web": 28}
    assert result["meta"]["elapsed_ms"] >= 0

    findings = result["findings"]
    assert list(findings) == RULE_KEYS
    assert [(f["ip"], f["count"]) for f in findings["brute_force"]] == [("203.0.113.55", 8)]
    assert [f["ip"] for f in findings["login_after_failures"]] == ["198.51.100.23"]
    assert [(f["ip"], f["count"]) for f in findings["web_scanning"]] == [("203.0.113.90", 20)]
    assert [f["ip"] for f in findings["sensitive_paths"]] == ["203.0.113.90"]
    assert [f["ip"] for f in findings["offhours_logins"]] == ["192.0.2.10"]


def test_web_and_cli_agree(port, tmp_path, capsys):
    out = tmp_path / "report.json"
    cli.main([
        "--auth-log", str(SAMPLES / "auth.log"),
        "--access-log", str(SAMPLES / "access.log"),
        "--json-out", str(out),
    ])
    _, result = analyze(port, auth_log=AUTH, access_log=ACCESS)
    assert result["findings"] == json.loads(out.read_text(encoding="utf-8"))
    assert result["report_text"] + "\n" == capsys.readouterr().out


def test_auth_log_only(port):
    status, result = analyze(port, auth_log=AUTH, access_log=None)
    assert status == 200
    assert result["findings"]["brute_force"]
    assert result["findings"]["web_scanning"] == []
    assert result["meta"]["lines_read"]["access"] == 0


def test_access_log_only(port):
    status, result = analyze(port, access_log=ACCESS)
    assert status == 200
    assert result["findings"]["web_scanning"]
    assert result["findings"]["brute_force"] == []


def test_thresholds_are_used(port):
    _, result = analyze(port, auth_log=AUTH, thresholds={"ssh_threshold": 9})
    assert result["findings"]["brute_force"] == []


def test_unrecognized_lines_are_not_an_error(port):
    status, result = analyze(port, auth_log="hello\nworld\n", access_log="nope")
    assert status == 200
    assert result["meta"]["events_parsed"] == {"ssh": 0, "web": 0}
    assert result["meta"]["lines_read"] == {"auth": 2, "access": 1}


@pytest.mark.parametrize("name, value", [
    ("ssh_threshold", 0),
    ("ssh_threshold", 10001),
    ("ssh_window", 1441),
    ("web_threshold", -1),
    ("web_window", 0),
    ("web_window", 5.5),
    ("web_window", "5"),
    ("web_window", True),
    ("web_window", None),
    ("surprise", 5),
])
def test_bad_thresholds(port, name, value):
    status, result = analyze(port, auth_log=AUTH, thresholds={name: value})
    assert status == 400
    assert result["error"]


@pytest.mark.parametrize("payload", [{}, {"auth_log": None}, {"auth_log": 5}, {"auth_log": "", "thresholds": []}])
def test_bad_payloads(port, payload):
    assert analyze(port, **payload)[0] == 400


@pytest.mark.parametrize("body, content_type, expected", [
    ("not json", "application/json", 400),
    ("[1]", "application/json", 400),
    (b"\xff\xfe\xff", "application/json", 400),
    ("[" * 200000, "application/json", 400),
    (json.dumps({"auth_log": "x"}), "text/plain", 415),
])
def test_bad_bodies(port, body, content_type, expected):
    response, _ = request(port, "POST", "/api/analyze", body, {"Content-Type": content_type})
    assert response.status == expected


def test_body_limit(port, monkeypatch):
    monkeypatch.setattr(web, "MAX_BODY_BYTES", 1000)
    assert analyze(port, auth_log="x" * 500)[0] == 200
    assert analyze(port, auth_log="x" * 1500)[0] == 413


def test_missing_content_length(port):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        connection.putrequest("POST", "/api/analyze")
        connection.putheader("Content-Type", "application/json")
        connection.endheaders()
        assert connection.getresponse().status == 411
    finally:
        connection.close()


@pytest.mark.parametrize("path", ["/", "/api/meta", "/static/app.js"])
def test_wrong_host_is_rejected(port, path):
    for host in ("evil.example", f"evil.example:{port}", "127.0.0.1", f"127.0.0.1:{port + 1}"):
        assert request(port, "GET", path, headers={"Host": host})[0].status == 403


def test_localhost_is_accepted(port):
    assert request(port, "GET", "/api/meta", headers={"Host": f"localhost:{port}"})[0].status == 200


@pytest.mark.parametrize("path", [
    "/static/../web.py",
    "/static/..%2fweb.py",
    "/static/%2e%2e/web.py",
    "/static/..\\web.py",
    "/static/..%5cweb.py",
    "/static//etc/passwd",
    "/static/C:/Windows/win.ini",
    "/static/",
    "/static",
    "/web.py",
])
def test_static_only_serves_the_static_folder(port, path):
    response, body = request(port, "GET", path)
    assert response.status == 404
    assert b"import" not in body


def test_sample(port):
    response, sample = get_json(port, "/api/sample")
    assert response.status == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert sample == {"auth_log": AUTH, "access_log": ACCESS}


def test_missing_samples(port, monkeypatch, tmp_path):
    monkeypatch.setattr(web, "SAMPLE_DIR", tmp_path)
    assert get_json(port, "/api/sample")[0].status == 404
    assert get_json(port, "/api/meta")[1]["sample_available"] is False


def test_log_content_stays_out_of_the_console(port, capfd):
    analyze(port, auth_log="top secret line")
    request(port, "GET", "/api/meta?token=hidden")
    output = "".join(capfd.readouterr())
    assert "secret" not in output
    assert "hidden" not in output


def test_busy_port(port, capsys):
    assert web.main(["--port", str(port), "--no-browser"]) == 1
    assert "--port" in capsys.readouterr().err
