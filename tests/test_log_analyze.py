from pathlib import Path

from artex_detect.log_analyze import analyze_uploads
from artex_detect.log_parse import parse_upload
from artex_detect.log_sources import LOG_SOURCES, instructions_payload


ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples" / "logs"


def _upload(path: Path, log_type: str | None = None) -> dict:
    return {"filename": path.name, "text": path.read_text(encoding="utf-8"), "log_type": log_type}


def test_instructions_only_list_supported_sources():
    payload = instructions_payload()
    ids = {item["id"] for item in payload["sources"]}
    assert ids == {item["id"] for item in LOG_SOURCES}
    assert ids == {"http_access", "auth", "process"}
    assert "EVTX" in " ".join(payload["unsupported"])
    assert "JSON" in " ".join(payload["unsupported"])
    assert payload["unavailable_without_removed_logs"]
    for source in payload["sources"]:
        assert source["formats"]
        assert source["enables"]
        assert source["where"]
        assert source["time_range"]


def test_parse_combined_and_auth_and_w3c():
    http = parse_upload("SAMPLE_http_artex_positive.access.log", (SAMPLES / "SAMPLE_http_artex_positive.access.log").read_text())
    assert http["event_count"] >= 2
    assert "http" in http["event_types"]
    auth = parse_upload("SAMPLE_auth.log", (SAMPLES / "SAMPLE_auth.log").read_text())
    assert any(event.get("action") == "auth_success" for event in auth["events"])
    w3c = parse_upload("SAMPLE_iis_w3c.log", (SAMPLES / "SAMPLE_iis_w3c.log").read_text())
    assert w3c["events"][0]["user_agent"].startswith("ARTEX-Assessment/1.0")


def test_positive_http_sample_alerts_and_partial_upload_lists_gaps():
    positive = analyze_uploads(ROOT, [_upload(SAMPLES / "SAMPLE_http_artex_positive.access.log")])
    rule_ids = {alert["rule_id"] for alert in positive["alerts"]}
    assert "ARTEX-M01" in rule_ids
    assert "ARTEX-B01" in rule_ids
    assert positive["artex_likely"] in {"likely", "possible"}
    assert positive["contain_first"]
    partial = analyze_uploads(ROOT, [_upload(SAMPLES / "SAMPLE_http_partial_only.access.log")])
    skipped = {item["rule_id"] for item in partial["checks_not_run"]}
    assert "ARTEX-B02" in skipped
    assert "ARTEX-B07" in skipped
    assert partial["additional_logs_that_would_help"]


def test_mixed_sequence_and_benign_http():
    mixed_dir = SAMPLES / "SAMPLE_mixed_positive"
    uploads = [_upload(path) for path in sorted(mixed_dir.iterdir())]
    mixed = analyze_uploads(ROOT, uploads)
    assert "ARTEX-B02" in {alert["rule_id"] for alert in mixed["alerts"]}
    assert mixed["artex_likely"] == "likely"
    benign = analyze_uploads(ROOT, [_upload(SAMPLES / "SAMPLE_http_benign.access.log")])
    assert benign["alerts"] == []
    assert benign["artex_likely"] == "inconclusive"
    assert benign["unparsed_files"] == []


def test_process_docker_cloud_and_ssh_samples():
    process = analyze_uploads(ROOT, [_upload(SAMPLES / "SAMPLE_process.jsonl")])
    assert "ARTEX-B04" in {alert["rule_id"] for alert in process["alerts"]}
    docker = analyze_uploads(ROOT, [_upload(SAMPLES / "SAMPLE_docker.jsonl")])
    assert "ARTEX-B05" in {alert["rule_id"] for alert in docker["alerts"]}
    cloud = analyze_uploads(ROOT, [_upload(SAMPLES / "SAMPLE_cloudtrail.json")])
    assert "ARTEX-B07" in {alert["rule_id"] for alert in cloud["alerts"]}
    ssh = analyze_uploads(ROOT, [_upload(SAMPLES / "SAMPLE_ssh.jsonl")])
    assert "ARTEX-M02" in {alert["rule_id"] for alert in ssh["alerts"]}


def test_positive_http_reports_version_family_with_limitations():
    positive = analyze_uploads(ROOT, [_upload(SAMPLES / "SAMPLE_http_artex_positive.access.log")])
    matches = positive["version_matches"]
    assert matches
    assert any(item.get("repository") == "BaaRai/ARTEX" for item in matches)
    assert all(item.get("limitations") for item in matches)
    pack_repos = [
        item.get("repository")
        for item in matches
        if item.get("repository") and not item.get("community_collection")
    ]
    assert len(pack_repos) == len(set(pack_repos))


def test_cli_analyze_logs_accepts_sample_directory(tmp_path):
    from artex_detect.cli import main

    out = tmp_path / "mixed.json"
    assert main(["analyze-logs", str(SAMPLES / "SAMPLE_mixed_positive"), "--out", str(out)]) == 0
    result = __import__("json").loads(out.read_text(encoding="utf-8"))
    assert result["artex_likely"] == "likely"
    assert "ARTEX-B02" in {alert["rule_id"] for alert in result["alerts"]}
