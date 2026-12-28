from datetime import datetime, timezone
from pathlib import Path

from artex_detect.engine import SECRET_PATH
from artex_detect.log_analyze import analyze_uploads
from artex_detect.log_parse import parse_upload


ROOT = Path(__file__).resolve().parent.parent
VERIFIER = ROOT / "samples" / "logs" / "verifier"


def _upload(path: Path) -> dict:
    return {"filename": path.name, "text": path.read_text(encoding="utf-8", errors="replace")}


def _uploads_in(directory: Path) -> list[dict]:
    return [_upload(path) for path in sorted(directory.iterdir()) if path.is_file()]


def test_empty_garbage_and_evtx_are_inconclusive_and_reported():
    for name in ("empty.log", "garbage.txt", "evtx_like.evtx"):
        result = analyze_uploads(ROOT, [_upload(VERIFIER / name)])
        assert result["event_count"] == 0
        assert result["artex_likely"] == "inconclusive"
        assert result["unparsed_files"]
        assert result["unparsed_files"][0]["filename"] == name
        assert result["files"][0]["errors"]


def test_windows_security_csv_parses_4624_and_4625():
    parsed = parse_upload("windows_4624.csv", (VERIFIER / "windows_4624.csv").read_text(encoding="utf-8"))
    assert parsed["event_count"] == 2
    assert parsed["unparsed"] is False
    actions = {event.get("action") for event in parsed["events"]}
    assert actions == {"auth_success", "auth_failure"}
    assert parsed["events"][0]["user"] == "deploy"
    assert parsed["events"][0]["source_ip"] == "203.0.113.50"
    result = analyze_uploads(ROOT, [_upload(VERIFIER / "windows_4624.csv")])
    assert result["event_count"] == 2
    assert result["artex_likely"] == "inconclusive"


def test_partial_http_without_full_coverage_is_not_called_unlikely_when_no_alert():
    result = analyze_uploads(ROOT, [_upload(ROOT / "samples/logs/SAMPLE_http_benign.access.log")])
    assert result["alerts"] == []
    assert result["artex_likely"] == "inconclusive"


def test_git_config_probe_triggers_b01():
    assert SECRET_PATH.search("/.git/config")
    assert SECRET_PATH.search("/.git/HEAD")
    result = analyze_uploads(ROOT, [_upload(VERIFIER / "git_config_probe.access.log")])
    assert "ARTEX-B01" in {alert["rule_id"] for alert in result["alerts"]}


def test_ordinary_404_then_env_does_not_trigger_b01():
    denied = analyze_uploads(ROOT, [_upload(VERIFIER / "benign_admin_env.access.log")])
    assert "ARTEX-B01" not in {alert["rule_id"] for alert in denied["alerts"]}
    guide = analyze_uploads(ROOT, [_upload(VERIFIER / "benign_404_then_env.access.log")])
    assert guide["alerts"] == []


def test_benign_admin_sequence_is_not_b02():
    result = analyze_uploads(ROOT, _uploads_in(VERIFIER / "benign_admin_seq"))
    assert "ARTEX-B02" not in {alert["rule_id"] for alert in result["alerts"]}
    assert result["artex_likely"] != "likely"


def test_cross_source_sequence_correlates_and_alerts_b02():
    result = analyze_uploads(ROOT, _uploads_in(VERIFIER / "cross_source"))
    assert "ARTEX-B02" in {alert["rule_id"] for alert in result["alerts"]}
    assert result["artex_likely"] == "likely"
    assert result["correlation"]["correlated"] is True


def test_renamed_and_browser_sequences_still_alert():
    renamed = analyze_uploads(ROOT, [_upload(VERIFIER / "renamed_ua_sequence.access.log")])
    assert "ARTEX-B01" in {alert["rule_id"] for alert in renamed["alerts"]}
    browser = analyze_uploads(ROOT, [_upload(VERIFIER / "browser_ua_newer.access.log")])
    rule_ids = {alert["rule_id"] for alert in browser["alerts"]}
    assert "ARTEX-B01" in rule_ids or "ARTEX-B06" in rule_ids


def test_decoy_and_ssh_banner_samples():
    decoy = analyze_uploads(ROOT, [_upload(VERIFIER / "decoy_auth.log")])
    assert "ARTEX-D01" in {alert["rule_id"] for alert in decoy["alerts"]}
    banner = analyze_uploads(ROOT, [_upload(VERIFIER / "ssh_banner_auth.log")])
    assert "ARTEX-M02" in {alert["rule_id"] for alert in banner["alerts"]}


def test_authlog_year_rolls_back_when_month_is_ahead_of_now():
    parsed = parse_upload(
        "auth.log",
        "Dec 23 01:02:00 app01 sshd[1001]: Accepted password for deploy from 203.0.113.50 port 53322 ssh2\n",
        now=datetime(2027, 1, 5, tzinfo=timezone.utc),
    )
    assert parsed["events"][0]["ts"].startswith("2026-12-23")
    assert parsed["events"][0]["host"] == "app01"
