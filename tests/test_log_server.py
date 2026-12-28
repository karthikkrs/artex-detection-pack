import json
import threading
from pathlib import Path
from urllib.request import Request, urlopen

from artex_detect.log_server import serve


ROOT = Path(__file__).resolve().parent.parent


def _csrf(base: str) -> str:
    html = urlopen(base + "/", timeout=5).read().decode("utf-8")
    marker = 'name="csrf-token" content="'
    start = html.index(marker) + len(marker)
    return html[start : html.index('"', start)]


def test_localhost_server_analyzes_upload_and_serves_instructions():
    httpd = serve(ROOT, host="127.0.0.1", port=0)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = httpd.server_address[:2]
        base = f"http://{host}:{port}"
        html = urlopen(base + "/", timeout=5).read().decode("utf-8")
        assert "What to upload" in html
        assert "Community collection findings" in html
        assert "Choose several log files, or one ZIP" in html
        assert 'value="docker"' not in html
        assert "Normalized JSONL from this pack" not in html
        assert "localhost" in html.lower() or "this computer" in html.lower()
        instructions = json.loads(urlopen(base + "/api/instructions", timeout=5).read().decode("utf-8"))
        assert instructions["sources"]
        sample = (ROOT / "samples/logs/SAMPLE_http_artex_positive.access.log").read_text(encoding="utf-8")
        payload = json.dumps({"uploads": [{"filename": "SAMPLE_http_artex_positive.access.log", "text": sample}]}).encode("utf-8")
        req = Request(
            base + "/api/analyze",
            data=payload,
            headers={"Content-Type": "application/json", "Origin": base, "X-ARTEX-CSRF": _csrf(base)},
            method="POST",
        )
        result = json.loads(urlopen(req, timeout=5).read().decode("utf-8"))
        assert result["event_count"] >= 2
        assert result["privacy"].startswith("Analyzed locally")
        assert any(alert["rule_id"] == "ARTEX-M01" for alert in result["alerts"])
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_multipart_upload_keeps_filename_and_investigation_name():
    httpd = serve(ROOT, host="127.0.0.1", port=0)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = httpd.server_address[:2]
        base = f"http://{host}:{port}"
        sample = (ROOT / "samples/logs/SAMPLE_http_benign.access.log").read_bytes()
        boundary = "----artexboundary"
        body = (
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="investigation"\r\n\r\n'
            "ui-multi\r\n"
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="files"; filename="SAMPLE_http_benign.access.log"\r\n'
            "Content-Type: text/plain\r\n\r\n"
        ).encode("utf-8") + sample + f"\r\n--{boundary}--\r\n".encode("utf-8")
        req = Request(
            base + "/api/investigations",
            data=body,
            headers={
                "Content-Type": f"multipart/form-data; boundary={boundary}",
                "Origin": base,
                "X-ARTEX-CSRF": _csrf(base),
            },
            method="POST",
        )
        result = json.loads(urlopen(req, timeout=10).read().decode("utf-8"))
        assert result["investigation"]["id"] == "ui-multi"
        assert result["files"][0]["filename"] == "SAMPLE_http_benign.access.log"
        assert result["timeline"][0]["source_file"] == "SAMPLE_http_benign.access.log"
        assert result["alerts"] == []
    finally:
        httpd.shutdown()
        httpd.server_close()
