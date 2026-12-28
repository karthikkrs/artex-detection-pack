import json
import zipfile
from pathlib import Path

from artex_detect.cli import main
from artex_detect.engine import ARTEX_UA, DetectionEngine
from artex_detect.evaluate import load_decoys
from artex_detect.log_analyze import analyze_investigation, analyze_uploads
from artex_detect.log_store import (
    create_investigation,
    ingest_paths,
    open_store,
    repair_stored_files,
)


ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples" / "logs"
POSITIVE = SAMPLES / "SAMPLE_http_artex_positive.access.log"
AUTH = SAMPLES / "SAMPLE_auth.log"


def _alerts(result: dict) -> set[str]:
    return {alert["rule_id"] for alert in result["alerts"]}


def _accepted(result: dict) -> set[str]:
    return {item["filename"] for item in result["files"]}


def test_duplicate_reupload_keeps_stored_file_and_alerts(tmp_path, monkeypatch):
    monkeypatch.setenv("ARTEX_LOG_STORE", str(tmp_path / "store.sqlite"))
    out = tmp_path / "first.json"
    assert main(["analyze-logs", "--investigation", "dup-a", str(POSITIVE), "--out", str(out)]) == 0
    first = json.loads(out.read_text(encoding="utf-8"))
    assert first["event_count"] == 3
    assert {"ARTEX-B01", "ARTEX-M01", "ARTEX-M02"} <= _alerts(first)

    again = tmp_path / "again.json"
    assert main(["analyze-logs", "--investigation", "dup-a", str(POSITIVE), str(AUTH), "--out", str(again)]) == 0
    second = json.loads(again.read_text(encoding="utf-8"))
    assert second["event_count"] > first["event_count"]
    assert POSITIVE.name in _accepted(second)
    assert AUTH.name in _accepted(second)
    assert {"ARTEX-B01", "ARTEX-M01", "ARTEX-M02"} <= _alerts(second)
    assert any(item["filename"] == POSITIVE.name and "more than once" in item["reason"] for item in second["rejected_files"])
    assert second["investigation"]["analyzed_at"]

    rerun = analyze_investigation(ROOT, "dup-a")
    assert rerun["event_count"] == second["event_count"]
    assert {"ARTEX-B01", "ARTEX-M01", "ARTEX-M02"} <= _alerts(rerun)
    assert POSITIVE.name in _accepted(rerun)


def test_same_file_twice_in_one_upload_keeps_the_stored_copy(tmp_path, monkeypatch):
    monkeypatch.setenv("ARTEX_LOG_STORE", str(tmp_path / "store.sqlite"))
    conn = open_store()
    try:
        create_investigation(conn, "dup-b", "dup-b")
        rejected = ingest_paths(conn, "dup-b", [POSITIVE, POSITIVE])
    finally:
        conn.close()
    assert any("more than once" in item["reason"] for item in rejected)
    result = analyze_investigation(ROOT, "dup-b")
    assert result["event_count"] == 3
    assert POSITIVE.name in _accepted(result)
    assert {"ARTEX-B01", "ARTEX-M01"} <= _alerts(result)


def test_same_zip_twice_keeps_stored_members(tmp_path, monkeypatch):
    monkeypatch.setenv("ARTEX_LOG_STORE", str(tmp_path / "store.sqlite"))
    archive = tmp_path / "logs.zip"
    with zipfile.ZipFile(archive, "w") as zipped:
        zipped.write(POSITIVE, POSITIVE.name)
        zipped.write(AUTH, AUTH.name)
    conn = open_store()
    try:
        create_investigation(conn, "dup-z", "dup-z")
        assert ingest_paths(conn, "dup-z", [archive]) == []
    finally:
        conn.close()
    first = analyze_investigation(ROOT, "dup-z")
    assert first["event_count"] >= 4
    conn = open_store()
    try:
        rejected = ingest_paths(conn, "dup-z", [archive])
    finally:
        conn.close()
    assert rejected
    second = analyze_investigation(ROOT, "dup-z")
    assert second["event_count"] == first["event_count"]
    assert POSITIVE.name in _accepted(second)
    assert AUTH.name in _accepted(second)
    assert _alerts(first) <= _alerts(second)


def test_size_limit_rejection_keeps_the_stored_file(tmp_path, monkeypatch):
    monkeypatch.setenv("ARTEX_LOG_STORE", str(tmp_path / "store.sqlite"))
    monkeypatch.setattr("artex_detect.log_store.MAX_TOTAL_BYTES", 800)
    conn = open_store()
    try:
        create_investigation(conn, "cap", "cap")
        assert ingest_paths(conn, "cap", [POSITIVE]) == []
        extra = tmp_path / "extra.access.log"
        extra.write_text(POSITIVE.read_text(encoding="utf-8") + POSITIVE.read_text(encoding="utf-8"), encoding="utf-8")
        rejected = ingest_paths(conn, "cap", [extra])
    finally:
        conn.close()
    assert any("128 MB" in item["reason"] or "exceed" in item["reason"] for item in rejected)
    result = analyze_investigation(ROOT, "cap")
    assert result["event_count"] == 3
    assert POSITIVE.name in _accepted(result)
    assert extra.name not in _accepted(result)
    assert {"ARTEX-B01", "ARTEX-M01"} <= _alerts(result)


def test_identical_reupload_is_kept_when_it_would_otherwise_exceed_the_limit(tmp_path, monkeypatch):
    monkeypatch.setenv("ARTEX_LOG_STORE", str(tmp_path / "store.sqlite"))
    size = POSITIVE.stat().st_size
    monkeypatch.setattr("artex_detect.log_store.MAX_TOTAL_BYTES", size + 10)
    conn = open_store()
    try:
        create_investigation(conn, "cap-dup", "cap-dup")
        assert ingest_paths(conn, "cap-dup", [POSITIVE]) == []
        rejected = ingest_paths(conn, "cap-dup", [POSITIVE])
    finally:
        conn.close()
    assert any("more than once" in item["reason"] for item in rejected)
    result = analyze_investigation(ROOT, "cap-dup")
    assert result["event_count"] == 3
    assert POSITIVE.name in _accepted(result)


def test_repair_restores_a_file_marked_rejected_by_the_old_bug(tmp_path, monkeypatch):
    monkeypatch.setenv("ARTEX_LOG_STORE", str(tmp_path / "store.sqlite"))
    conn = open_store()
    try:
        create_investigation(conn, "repair", "repair")
        assert ingest_paths(conn, "repair", [POSITIVE]) == []
        conn.execute(
            "UPDATE files SET status = 'rejected', reason = 'duplicate' WHERE investigation_id = 'repair'"
        )
        conn.execute("DELETE FROM events WHERE investigation_id = 'repair'")
        conn.commit()
    finally:
        conn.close()
    conn = open_store()
    try:
        status = conn.execute("SELECT status, reason FROM files WHERE investigation_id = 'repair'").fetchone()
        leftover = repair_stored_files(conn)
    finally:
        conn.close()
    assert status["status"] == "accepted"
    assert status["reason"] == ""
    assert leftover == 0
    result = analyze_investigation(ROOT, "repair")
    assert result["event_count"] == 3
    assert {"ARTEX-B01", "ARTEX-M01"} <= _alerts(result)


def test_same_content_under_another_filename_is_not_stored_twice(tmp_path, monkeypatch):
    monkeypatch.setenv("ARTEX_LOG_STORE", str(tmp_path / "store.sqlite"))
    copy = tmp_path / "copy.access.log"
    copy.write_bytes(POSITIVE.read_bytes())
    conn = open_store()
    try:
        create_investigation(conn, "alias", "alias")
        rejected = ingest_paths(conn, "alias", [POSITIVE, copy])
    finally:
        conn.close()
    assert any(item["filename"] == "copy.access.log" and "same content" in item["reason"] for item in rejected)
    result = analyze_investigation(ROOT, "alias")
    assert result["event_count"] == 3
    assert _accepted(result) == {POSITIVE.name}


def test_rejected_zip_member_is_listed_in_investigation_result(tmp_path, monkeypatch):
    monkeypatch.setenv("ARTEX_LOG_STORE", str(tmp_path / "store.sqlite"))
    archive = tmp_path / "unsafe.zip"
    with zipfile.ZipFile(archive, "w") as zipped:
        zipped.writestr("../escape.access.log", POSITIVE.read_bytes())
        zipped.write(AUTH, AUTH.name)
    conn = open_store()
    try:
        create_investigation(conn, "zip-reject", "zip-reject")
        rejected = ingest_paths(conn, "zip-reject", [archive])
    finally:
        conn.close()
    assert any("unsafe" in item["reason"].lower() for item in rejected)
    result = analyze_investigation(ROOT, "zip-reject")
    assert any("escape.access.log" in item["filename"] and "unsafe" in item["reason"].lower() for item in result["rejected_files"])
    assert AUTH.name in _accepted(result)
    assert result["event_count"] >= 1


def test_ui_duplicate_upload_keeps_the_stored_detection(tmp_path, monkeypatch):
    monkeypatch.setenv("ARTEX_LOG_STORE", str(tmp_path / "store.sqlite"))
    import threading
    from urllib.request import Request, urlopen

    from artex_detect.log_server import serve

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

        def post(investigation: str, files: list[tuple[str, bytes]]) -> dict:
            boundary = "----artexboundary"
            parts = [
                f"--{boundary}\r\nContent-Disposition: form-data; name=\"investigation\"\r\n\r\n{investigation}\r\n".encode("utf-8")
            ]
            for filename, payload in files:
                parts.append(
                    (
                        f"--{boundary}\r\n"
                        f'Content-Disposition: form-data; name="files"; filename="{filename}"\r\n'
                        "Content-Type: text/plain\r\n\r\n"
                    ).encode("utf-8")
                    + payload
                    + b"\r\n"
                )
            parts.append(f"--{boundary}--\r\n".encode("utf-8"))
            req = Request(
                base + "/api/investigations",
                data=b"".join(parts),
                headers={
                    "Content-Type": f"multipart/form-data; boundary={boundary}",
                    "Origin": base,
                    "X-ARTEX-CSRF": csrf,
                },
                method="POST",
            )
            return json.loads(urlopen(req, timeout=15).read().decode("utf-8"))

        first = post("dup-ui", [(POSITIVE.name, POSITIVE.read_bytes())])
        assert first["event_count"] == 3
        assert {"ARTEX-B01", "ARTEX-M01"} <= _alerts(first)
        second = post("dup-ui", [(POSITIVE.name, POSITIVE.read_bytes()), (AUTH.name, AUTH.read_bytes())])
        assert second["event_count"] > first["event_count"]
        assert POSITIVE.name in _accepted(second)
        assert {"ARTEX-B01", "ARTEX-M01"} <= _alerts(second)
        assert second["investigation"]["analyzed_at"]
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_m01_matches_norma_version_and_not_xnorma():
    engine = DetectionEngine(ROOT, load_decoys(ROOT))
    assert ARTEX_UA.search("norma/1.0")
    assert ARTEX_UA.search("norma/0.4")
    assert ARTEX_UA.search("scanner norma/1.0")
    assert ARTEX_UA.search("xnorma/1.0") is None
    positive = engine.evaluate_sample(
        {
            "id": "norma",
            "events": [
                {
                    "ts": "2026-12-23T11:11:09Z",
                    "event_type": "http",
                    "source_ip": "192.168.3.9",
                    "path": "/",
                    "status": 200,
                    "user_agent": "norma/1.0",
                }
            ],
        }
    )
    assert "ARTEX-M01" in {alert.rule_id for alert in positive}
    negative = engine.evaluate_sample(
        {
            "id": "xnorma",
            "events": [
                {
                    "ts": "2026-12-23T11:11:09Z",
                    "event_type": "http",
                    "source_ip": "192.168.3.9",
                    "path": "/",
                    "status": 200,
                    "user_agent": "xnorma/1.0",
                }
            ],
        }
    )
    assert "ARTEX-M01" not in {alert.rule_id for alert in negative}


def test_unparseable_access_timestamp_does_not_crash_analysis():
    from artex_detect.engine import parse_ts

    assert parse_ts("22/Dec/2026:24:00:00 +0000").year == 1970
    text = '203.0.113.10 - - [22/Dec/2026:24:00:00 +0000] "GET /health HTTP/1.1" 200 12 "-" "Mozilla/5.0"\n'
    result = analyze_uploads(ROOT, [{"filename": "bad-time.access.log", "text": text}])
    assert result["event_count"] == 1
    assert result["alerts"] == []


def test_duplicate_events_are_dropped_while_reading_stored_batches(tmp_path, monkeypatch):
    monkeypatch.setenv("ARTEX_LOG_STORE", str(tmp_path / "store.sqlite"))
    line = '203.0.113.10 - - [22/Dec/2026:10:00:00 +0000] "GET /health HTTP/1.1" 200 12 "-" "Mozilla/5.0"\n'
    path = tmp_path / "dupes.access.log"
    path.write_text(line * 50, encoding="utf-8")
    conn = open_store()
    try:
        create_investigation(conn, "dup-events", "dup-events")
        assert ingest_paths(conn, "dup-events", [path]) == []
    finally:
        conn.close()
    result = analyze_investigation(ROOT, "dup-events")
    assert result["event_count"] == 1
    assert result["duplicate_events_dropped"] == 49


def test_chunked_parse_does_not_need_the_whole_file_in_one_read(tmp_path, monkeypatch):
    monkeypatch.setenv("ARTEX_CHUNK_BYTES", "256")
    monkeypatch.setenv("ARTEX_LOG_STORE", str(tmp_path / "store.sqlite"))
    lines = [
        f'203.0.113.10 - - [22/Dec/2026:10:00:{index:02d} +0000] "GET /page{index} HTTP/1.1" 200 12 "-" "curl/7.88.1"\n'
        for index in range(20)
    ]
    path = tmp_path / "many.access.log"
    path.write_text("".join(lines), encoding="utf-8")
    conn = open_store()
    try:
        create_investigation(conn, "batch", "batch")
        assert ingest_paths(conn, "batch", [path]) == []
        chunks = conn.execute("SELECT chunk_count FROM files WHERE investigation_id = 'batch'").fetchone()["chunk_count"]
        events = conn.execute("SELECT COUNT(*) AS n FROM events WHERE investigation_id = 'batch'").fetchone()["n"]
    finally:
        conn.close()
    assert chunks >= 2
    assert events == 20
    result = analyze_investigation(ROOT, "batch")
    assert result["event_count"] == 20
