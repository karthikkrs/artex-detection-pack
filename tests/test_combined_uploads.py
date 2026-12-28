import base64
import io
import json
import threading
import zipfile
from pathlib import Path
from urllib.request import Request, urlopen

from artex_detect.cli import main
from artex_detect.log_analyze import analyze_uploads
from artex_detect.log_server import serve
from artex_detect.log_ui import render_analyze_page


ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples" / "logs"


def _raw(path: Path) -> dict:
    return {"filename": path.name, "raw": path.read_bytes()}


def _analyze(uploads: list[dict]) -> dict:
    return analyze_uploads(ROOT, uploads, restrict_user_uploads=True)


def _zip_bytes(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def test_combined_files_merge_into_one_timeline_and_keep_source_names():
    result = _analyze(
        [
            _raw(SAMPLES / "SAMPLE_mixed_positive" / "SAMPLE_http.access.log"),
            _raw(SAMPLES / "SAMPLE_mixed_positive" / "SAMPLE_auth.log"),
            _raw(SAMPLES / "SAMPLE_mixed_positive" / "SAMPLE_process.auditd.log"),
        ]
    )
    assert result["combined"] is True
    assert result["partial"] is False
    assert result["rejected_files"] == []
    assert result["event_count"] >= 4
    times = [row["ts"] for row in result["timeline"] if row.get("ts")]
    assert times == sorted(times)
    sources = {row["source_file"] for row in result["timeline"]}
    assert sources == {
        "SAMPLE_http.access.log",
        "SAMPLE_auth.log",
        "SAMPLE_process.auditd.log",
    }
    assert result["correlation"]["correlated"] is True
    assert "ARTEX-B02" in {alert["rule_id"] for alert in result["alerts"]}
    assert result["artex_likely"] == "likely"


def test_supported_windows_and_process_csv_and_common_access_are_accepted():
    common = _analyze([_raw(SAMPLES / "SAMPLE_http_apache_common.access.log")])
    assert common["event_count"] == 2
    assert common["files"][0]["detected_format"] == "http_access"
    windows = _analyze([_raw(SAMPLES / "SAMPLE_windows_4624.csv")])
    assert windows["event_count"] == 2
    assert {event_type for event_type in windows["event_types_present"]} == {"auth"}
    sysmon = _analyze([_raw(SAMPLES / "SAMPLE_sysmon_1.csv")])
    assert "ARTEX-B04" in {alert["rule_id"] for alert in sysmon["alerts"]}
    security = _analyze([_raw(SAMPLES / "SAMPLE_windows_4688.csv")])
    assert "ARTEX-B04" in {alert["rule_id"] for alert in security["alerts"]}
    auditd = _analyze([_raw(SAMPLES / "SAMPLE_auditd_execve.log")])
    assert auditd["event_count"] == 1
    assert auditd["files"][0]["detected_format"] == "process_auditd"


def test_zip_upload_extracts_supported_logs():
    payload = _zip_bytes(
        {
            "http.access.log": (SAMPLES / "SAMPLE_http_artex_positive.access.log").read_bytes(),
            "auth.log": (SAMPLES / "SAMPLE_auth.log").read_bytes(),
        }
    )
    result = _analyze([{"filename": "logs.zip", "raw": payload}])
    assert result["partial"] is False
    assert result["event_count"] >= 4
    assert {row["source_file"] for row in result["timeline"]} == {"http.access.log", "auth.log"}
    assert "ARTEX-M01" in {alert["rule_id"] for alert in result["alerts"]}


def test_unsafe_zip_path_is_rejected():
    payload = _zip_bytes({"../escape.access.log": (SAMPLES / "SAMPLE_http_benign.access.log").read_bytes()})
    result = _analyze([{"filename": "unsafe.zip", "raw": payload}])
    assert result["event_count"] == 0
    assert result["partial"] is True
    assert result["rejected_files"]
    assert "unsafe" in result["rejected_files"][0]["reason"].lower()
    assert "escape.access.log" in result["rejected_files"][0]["filename"]


def test_rejected_files_are_named_and_mixed_batch_is_partial():
    result = _analyze(
        [
            _raw(SAMPLES / "SAMPLE_http_artex_positive.access.log"),
            _raw(SAMPLES / "SAMPLE_process.jsonl"),
            {"filename": "empty.log", "raw": b""},
            {"filename": "binary.bin", "raw": b"\x00\x01\x02not a log"},
            {"filename": "notes.txt", "raw": b"this is not a supported log\n"},
        ]
    )
    rejected = {item["filename"]: item["reason"] for item in result["rejected_files"]}
    assert "SAMPLE_process.jsonl" in rejected
    assert "JSON" in rejected["SAMPLE_process.jsonl"]
    assert "empty.log" in rejected
    assert "empty" in rejected["empty.log"]
    assert "binary.bin" in rejected
    assert "binary" in rejected["binary.bin"]
    assert "notes.txt" in rejected
    assert "SAMPLE_process.jsonl" in rejected["SAMPLE_process.jsonl"]
    assert result["partial"] is True
    assert result["event_count"] >= 2
    assert "ARTEX-M01" in {alert["rule_id"] for alert in result["alerts"]}
    assert all(item.get("upload_instead") for item in result["rejected_files"])


def test_cli_and_server_enforce_the_same_restriction(tmp_path):
    out = tmp_path / "rejected.json"
    assert main(["analyze-logs", str(SAMPLES / "SAMPLE_docker.jsonl"), "--out", str(out)]) == 0
    cli_result = json.loads(out.read_text(encoding="utf-8"))
    assert cli_result["partial"] is True
    assert cli_result["rejected_files"][0]["filename"] == "SAMPLE_docker.jsonl"
    assert cli_result["event_count"] == 0

    httpd = serve(ROOT, host="127.0.0.1", port=0)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = httpd.server_address[:2]
        base = f"http://{host}:{port}"
        html = urlopen(base + "/", timeout=5).read().decode("utf-8")
        marker = 'name="csrf-token" content="'
        start = html.index(marker) + len(marker)
        csrf = html[start : html.index('"', start)]
        sample = (SAMPLES / "SAMPLE_cloudtrail.json").read_bytes()
        payload = json.dumps(
            {
                "uploads": [
                    {
                        "filename": "SAMPLE_cloudtrail.json",
                        "content_base64": base64.b64encode(sample).decode("ascii"),
                    }
                ]
            }
        ).encode("utf-8")
        req = Request(
            base + "/api/analyze",
            data=payload,
            headers={"Content-Type": "application/json", "Origin": base, "X-ARTEX-CSRF": csrf},
            method="POST",
        )
        result = json.loads(urlopen(req, timeout=5).read().decode("utf-8"))
        assert result["partial"] is True
        assert result["rejected_files"][0]["filename"] == "SAMPLE_cloudtrail.json"
        assert result["event_count"] == 0
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_upload_page_lists_only_the_three_supported_types():
    html = render_analyze_page()
    assert "Web access logs" in html
    assert "Authentication logs" in html
    assert "Process creation logs" in html
    assert 'value="docker"' not in html
    assert 'value="cloud"' not in html
    assert 'value="normalized_jsonl"' not in html
    assert "Cloud identity and admin logs" not in html
    assert "Normalized JSONL from this pack" not in html
    assert "TimeCreated" in html
    assert "type=EXECVE" in html
