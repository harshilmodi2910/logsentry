import json
from pathlib import Path

from logsentry.analysis import analyze_events
from logsentry.parser import parse_access_log, parse_auth_log
from logsentry.report import build_json_report, build_report_data

SAMPLES = Path(__file__).parent / "sample_logs"


def test_json_report_is_the_report_data_dumped():
    findings = analyze_events(
        parse_auth_log(str(SAMPLES / "auth.log")),
        parse_access_log(str(SAMPLES / "access.log")),
    )
    data = build_report_data(*findings)
    assert all(data.values())
    assert build_json_report(*findings) == json.dumps(data, indent=2)
