from pathlib import Path

from artex_detect.log_analyze import analyze_uploads
from artex_detect.log_intake import classify_and_parse
from artex_detect.log_parse import parse_authlog


ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples" / "logs" / "regression"
ACCESS = ROOT / "samples" / "logs" / "SAMPLE_http_benign.access.log"


def _raw(path: Path, name: str | None = None) -> dict:
    return {"filename": name or path.name, "raw": path.read_bytes()}


def _analyze(uploads: list[dict], **kwargs) -> dict:
    return analyze_uploads(ROOT, uploads, restrict_user_uploads=True, **kwargs)


def test_batch_over_limit_names_every_excluded_file():
    uploads = [_raw(ACCESS, f"copy-{index}.access.log") for index in range(22)]
    result = _analyze(uploads)
    rejected_names = {item["filename"] for item in result["rejected_files"]}
    assert "copy-20.access.log" in rejected_names
    assert "copy-21.access.log" in rejected_names
    assert result["partial"] is True
    assert len(result["files"]) == 20
    assert "copy-20.access.log" in " ".join(item["reason"] for item in result["rejected_files"])


def test_single_env_request_is_not_b01():
    result = _analyze([_raw(SAMPLES / "SYNTHETIC_single_env.access.log")])
    assert "ARTEX-B01" not in {alert["rule_id"] for alert in result["alerts"]}


def test_probe_then_later_secret_is_b01():
    result = _analyze([_raw(SAMPLES / "SYNTHETIC_probe_then_env.access.log")])
    assert "ARTEX-B01" in {alert["rule_id"] for alert in result["alerts"]}
    evidence = " ".join(item for alert in result["alerts"] if alert["rule_id"] == "ARTEX-B01" for item in alert["evidence"])
    assert "/.env" in evidence and "/.git/config" in evidence


def test_combined_loopback_files_do_not_invent_b03():
    benign = _analyze([_raw(SAMPLES / "SYNTHETIC_loopback_benign.access.log")])
    attack = _analyze([_raw(SAMPLES / "SYNTHETIC_loopback_attack.access.log")])
    combined = _analyze(
        [
            _raw(SAMPLES / "SYNTHETIC_loopback_benign.access.log"),
            _raw(SAMPLES / "SYNTHETIC_loopback_attack.access.log"),
        ]
    )
    assert "ARTEX-B03" not in {alert["rule_id"] for alert in benign["alerts"]}
    assert "ARTEX-B03" not in {alert["rule_id"] for alert in attack["alerts"]}
    assert "ARTEX-B03" not in {alert["rule_id"] for alert in combined["alerts"]}
    assert combined["artex_likely"] != "likely"


def test_duplicate_upload_does_not_double_events():
    path = SAMPLES / "SYNTHETIC_seq_scan.access.log"
    once = _analyze([_raw(path)])
    twice = _analyze([_raw(path), _raw(path)])
    assert twice["event_count"] == once["event_count"]
    assert any(item["filename"] == path.name for item in twice["rejected_files"])
    assert twice["partial"] is True


def test_missed_web_and_process_cases_now_alert_and_benign_stays_quiet():
    seq = _analyze([_raw(SAMPLES / "SYNTHETIC_seq_scan.access.log")])
    slow = _analyze([_raw(SAMPLES / "SYNTHETIC_slow_scan.access.log")])
    shell = _analyze([_raw(SAMPLES / "SYNTHETIC_webshell.access.log")])
    agent = _analyze([_raw(SAMPLES / "SYNTHETIC_artex_agent.access.log")])
    versioned = _analyze([_raw(SAMPLES / "SYNTHETIC_artex_version_ua.access.log")])
    process = _analyze([_raw(SAMPLES / "SYNTHETIC_sysmon_artex.csv")])
    benign = _analyze([_raw(SAMPLES / "SYNTHETIC_benign_browse.access.log")])
    benign_process = _analyze([_raw(SAMPLES / "SYNTHETIC_sysmon_benign.csv")])
    assert "ARTEX-B09" in {alert["rule_id"] for alert in seq["alerts"]}
    assert "ARTEX-B09" in {alert["rule_id"] for alert in slow["alerts"]}
    assert "ARTEX-B04" in {alert["rule_id"] for alert in shell["alerts"]}
    assert "ARTEX-M01" in {alert["rule_id"] for alert in agent["alerts"]}
    assert "ARTEX-B04" in {alert["rule_id"] for alert in agent["alerts"]}
    assert "ARTEX-M01" in {alert["rule_id"] for alert in versioned["alerts"]}
    assert "ARTEX-M02" in {alert["rule_id"] for alert in process["alerts"]}
    assert benign["alerts"] == []
    assert benign_process["alerts"] == []


def test_auth_formats_and_line_counts():
    invalid = _analyze([_raw(SAMPLES / "SYNTHETIC_auth_invalid_user.log")])
    pam = _analyze([_raw(SAMPLES / "SYNTHETIC_auth_pam_unix.log")])
    assert invalid["event_count"] >= 2
    assert invalid["files"][0]["parsed_lines"] >= 2
    assert invalid["files"][0]["skipped_irrelevant"] >= 1
    assert pam["event_count"] >= 2
    assert pam["files"][0]["skipped_irrelevant"] >= 1
    assert pam["files"][0]["skipped_unrecognized"] >= 1
    parsed = parse_authlog((SAMPLES / "SYNTHETIC_auth_invalid_user.log").read_text(encoding="utf-8"))
    assert any(event.get("user") == "webmaster" and event.get("action") == "auth_failure" for event in parsed)


def test_apache_error_log_rejection_reason_is_accurate():
    parsed, reason = classify_and_parse(
        "SYNTHETIC_apache_error.log",
        (SAMPLES / "SYNTHETIC_apache_error.log").read_bytes(),
    )
    assert parsed is None
    assert reason is not None
    assert "Apache error log" in reason
    assert "JSON" not in reason


def test_forwarded_client_is_trusted_only_when_configured():
    path = SAMPLES / "SYNTHETIC_tunnel.access.log"
    default = _analyze([_raw(path)])
    trusted = _analyze([_raw(path)], trust_forwarded_client=True)
    assert default["trust_forwarded_client"] is False
    assert trusted["trust_forwarded_client"] is True
    default_sources = {row.get("summary") for row in default["timeline"]}
    assert default["event_count"] == 3
    assert trusted["event_count"] == 3
    # Default keeps the proxy address, so the later secret request still follows the probe from the same recorded client.
    assert "ARTEX-B01" in {alert["rule_id"] for alert in default["alerts"]}
    assert "ARTEX-B01" in {alert["rule_id"] for alert in trusted["alerts"]}
    assert default_sources
