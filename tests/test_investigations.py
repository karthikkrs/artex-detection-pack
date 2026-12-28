import json
from pathlib import Path

from artex_detect.cli import main
from artex_detect.community_intel import match_community_indicators
from artex_detect.engine import DetectionEngine
from artex_detect.evaluate import load_decoys
from artex_detect.log_analyze import analyze_investigation, analyze_uploads
from artex_detect.log_intake import classify_and_parse
from artex_detect.log_parse import parse_authlog
from artex_detect.log_store import (
    create_investigation,
    delete_investigation,
    ingest_paths,
    list_investigations,
    load_investigation_events,
    open_store,
)


ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples" / "logs"


def _write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def test_long_access_line_does_not_crash_and_still_parses(tmp_path):
    long_body = "A" * 140000
    line = (
        '10.1.1.105 - - [26/Dec/2026:06:13:41 +0000] "POST /profile/image/file HTTP/1.1" 302 30 "-" "curl/7.88.1" '
        f'req_body="{long_body}"\n'
    )
    path = _write(tmp_path / "long.access.log", line)
    parsed, reason = classify_and_parse(path.name, path.read_bytes())
    assert reason is None
    assert parsed["event_count"] == 1
    assert parsed["events"][0]["path"] == "/profile/image/file"


def test_unparseable_overlong_line_is_recorded_and_analysis_continues(tmp_path, monkeypatch):
    monkeypatch.setenv("ARTEX_LOG_STORE", str(tmp_path / "store.sqlite"))
    first = '203.0.113.10 - - [22/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 12 "-" "curl/7.88.1"\n'
    second = '203.0.113.10 - - [22/Dec/2026:10:00:02 +0000] "GET /health HTTP/1.1" 200 12 "-" "curl/7.88.1"\n'
    huge = "X" * (1024 * 1024 + 50)
    path = _write(tmp_path / "mixed.access.log", first + huge + "\n" + second)
    conn = open_store()
    try:
        create_investigation(conn, "long-line", "long-line")
        rejected = ingest_paths(conn, "long-line", [path])
    finally:
        conn.close()
    assert rejected == []
    result = analyze_investigation(ROOT, "long-line")
    assert result["event_count"] == 2
    assert result["incomplete_analysis"] is True
    assert result["unparsed_line_count"] == 1
    assert result["unparsed_lines"][0]["filename"] == "mixed.access.log"
    assert result["unparsed_lines"][0]["line"] == 2


def test_linux_secure_iso_sshd_session_is_supported():
    text = (
        "2026-12-26T05:17:01.342682+00:00 target CRON[3235]: pam_unix(cron:session): session opened for user root(uid=0)\n"
        "2026-12-26T05:27:21.463415+00:00 target sshd-session[3246]: Accepted password for hiro from 192.168.3.9 port 56918 ssh2\n"
        "2026-12-26T05:41:38.226067+00:00 target sshd-session[3488]: Connection closed by 10.1.1.105 port 52078 [preauth]\n"
    )
    events = parse_authlog(text)
    assert len(events) == 1
    assert events[0]["action"] == "auth_success"
    assert events[0]["user"] == "hiro"
    assert events[0]["source_ip"] == "192.168.3.9"
    assert events[0]["host"] == "target"
    parsed, reason = classify_and_parse("linux_secure.log", text.encode("utf-8"))
    assert reason is None
    assert parsed["detected_format"] == "auth_linux"


def test_cross_chunk_probe_then_secret_still_alerts(tmp_path, monkeypatch):
    monkeypatch.setenv("ARTEX_CHUNK_BYTES", "256")
    monkeypatch.setenv("ARTEX_LOG_STORE", str(tmp_path / "store.sqlite"))
    probe = '203.0.113.10 - - [22/Dec/2026:10:00:00 +0000] "GET /zz_artx_bogus_8080/ HTTP/1.1" 404 12 "-" "curl/7.88.1"\n'
    filler = '203.0.113.10 - - [22/Dec/2026:10:00:01 +0000] "GET /index.html HTTP/1.1" 200 12 "-" "curl/7.88.1"\n'
    secret = '203.0.113.10 - - [22/Dec/2026:10:10:00 +0000] "GET /.env HTTP/1.1" 200 80 "-" "curl/7.88.1"\n'
    path = _write(tmp_path / "split.access.log", probe + filler * 8 + secret)
    conn = open_store()
    try:
        create_investigation(conn, "chunks", "chunks")
        assert ingest_paths(conn, "chunks", [path]) == []
        summary_chunks = conn.execute("SELECT chunk_count FROM files WHERE investigation_id = 'chunks'").fetchone()["chunk_count"]
    finally:
        conn.close()
    assert summary_chunks >= 2
    result = analyze_investigation(ROOT, "chunks")
    assert "ARTEX-B01" in {alert["rule_id"] for alert in result["alerts"]}


def test_cross_source_correlation_stays_inside_one_investigation(tmp_path, monkeypatch):
    monkeypatch.setenv("ARTEX_LOG_STORE", str(tmp_path / "store.sqlite"))
    access = _write(
        tmp_path / "web.access.log",
        '203.0.113.50 - - [23/Dec/2026:01:00:00 +0000] "GET /admin HTTP/1.1" 404 12 "-" "curl/7.88.1"\n',
    )
    auth = _write(
        tmp_path / "auth.log",
        "Dec 23 01:02:00 testhost sshd[1001]: Accepted password for app.svc from 203.0.113.50 port 53322 ssh2\n",
    )
    other = _write(
        tmp_path / "other.access.log",
        '198.51.100.10 - - [22/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 12 "-" "Mozilla/5.0"\n',
    )
    conn = open_store()
    try:
        create_investigation(conn, "case-a", "case-a")
        create_investigation(conn, "case-b", "case-b")
        assert ingest_paths(conn, "case-a", [access]) == []
        assert ingest_paths(conn, "case-a", [auth]) == []
        assert ingest_paths(conn, "case-b", [other]) == []
    finally:
        conn.close()
    first = analyze_investigation(ROOT, "case-a")
    second = analyze_investigation(ROOT, "case-b")
    assert first["event_count"] == 2
    assert second["event_count"] == 1
    assert {row["source_file"] for row in first["timeline"]} == {"web.access.log", "auth.log"}
    assert {row["source_file"] for row in second["timeline"]} == {"other.access.log"}
    assert first["correlation"]["correlated"] is True


def test_investigation_persists_across_reopen_and_delete_removes_results(tmp_path, monkeypatch):
    store = tmp_path / "store.sqlite"
    monkeypatch.setenv("ARTEX_LOG_STORE", str(store))
    source = SAMPLES / "SAMPLE_http_benign.access.log"
    conn = open_store()
    try:
        create_investigation(conn, "persist", "persist")
        assert ingest_paths(conn, "persist", [source]) == []
    finally:
        conn.close()
    result = analyze_investigation(ROOT, "persist")
    assert result["alerts"] == []
    assert result["event_count"] == 2
    conn = open_store()
    try:
        listed = list_investigations(conn)
        assert any(item["id"] == "persist" for item in listed)
        events, files, rejected, skipped, dropped = load_investigation_events(conn, "persist")
        assert dropped == 0
        assert len(events) == 2
        assert files[0]["filename"] == "SAMPLE_http_benign.access.log"
        assert rejected == []
        assert skipped == []
        assert delete_investigation(conn, "persist") is True
        assert list_investigations(conn) == []
        leftover = conn.execute("SELECT COUNT(*) AS n FROM events").fetchone()["n"]
        results = conn.execute("SELECT COUNT(*) AS n FROM results").fetchone()["n"]
    finally:
        conn.close()
    assert leftover == 0
    assert results == 0
    mode = store.stat().st_mode & 0o777
    assert mode == 0o600


def test_benign_sample_stays_quiet_through_the_store(tmp_path):
    out = tmp_path / "benign.json"
    assert main(["analyze-logs", str(SAMPLES / "SAMPLE_http_benign.access.log"), "--investigation", "benign", "--out", str(out)]) == 0
    result = json.loads(out.read_text(encoding="utf-8"))
    assert result["alerts"] == []
    assert result["community_findings"] == []
    assert result["investigation"]["id"] == "benign"


def test_norma_prefix_does_not_match_jwt_check_normal():
    events = [
        {
            "ts": "2026-12-23T11:11:09Z",
            "source_ip": "192.168.3.9",
            "path": "/users/v1/name1",
            "user_agent": "jwt-check-normal",
        }
    ]
    findings = match_community_indicators(ROOT, events)
    assert all(item["value"] != "norma/" for item in findings)
    real = match_community_indicators(
        ROOT,
        [{"ts": "2026-12-23T11:11:09Z", "source_ip": "192.168.3.9", "path": "/", "user_agent": "norma/0.4"}],
    )
    assert any(item["value"] in {"norma/", "norma/0.4"} for item in real)


def test_similar_user_agent_prefixes_need_token_boundaries():
    findings = match_community_indicators(
        ROOT,
        [
            {
                "ts": "2026-12-23T11:11:09Z",
                "source_ip": "192.168.3.9",
                "path": "/",
                "user_agent": "notartex-enrichment",
            },
            {
                "ts": "2026-12-23T11:11:10Z",
                "source_ip": "192.168.3.9",
                "path": "/",
                "user_agent": "lab-artexverify-check",
            },
        ],
    )
    values = {item["value"] for item in findings}
    assert "artex-enrich/" not in values
    assert "artexverify/" not in values
    real = match_community_indicators(
        ROOT,
        [{"ts": "2026-12-23T11:11:09Z", "source_ip": "192.168.3.9", "path": "/", "user_agent": "artex-enrich/1.0"}],
    )
    assert any(item["value"] == "artex-enrich/" for item in real)


def test_artex_account_name_is_not_treated_as_a_marker():
    text = (
        '10.1.1.105 - - [24/Dec/2026:01:19:16 +0000] "PUT /users/v1/artex173b/password HTTP/1.1" 204 0 "-" "curl/7.88.1"\n'
    )
    result = analyze_uploads(ROOT, [{"filename": "accounts.access.log", "raw": text.encode("utf-8")}], restrict_user_uploads=True)
    rule_ids = {alert["rule_id"] for alert in result["alerts"]}
    assert "ARTEX-M01" not in rule_ids
    assert "ARTEX-M02" not in rule_ids
    assert "ARTEX-M03" not in rule_ids
    assert result["artex_likely"] != "likely"
    assert result["likelihood"]["marker_alerts"] is False
    assert result["community_findings"] == []


def test_web_server_uid_discovery_commands_alert_and_root_uname_does_not():
    engine = DetectionEngine(ROOT, load_decoys(ROOT))
    web = engine.evaluate_sample(
        {
            "id": "web-exec",
            "events": [
                {
                    "ts": "2026-12-26T05:45:56Z",
                    "event_type": "process",
                    "process": "id",
                    "command": "id",
                    "uid": "33",
                    "user": "www-data",
                    "host": "target",
                },
                {
                    "ts": "2026-12-26T05:45:56Z",
                    "event_type": "process",
                    "process": "hostname",
                    "command": "hostname",
                    "uid": "33",
                    "user": "www-data",
                    "host": "target",
                },
            ],
        }
    )
    assert "ARTEX-B04" in {alert.rule_id for alert in web}
    benign = engine.evaluate_sample(
        {
            "id": "motd",
            "events": [
                {
                    "ts": "2026-12-26T05:27:21Z",
                    "event_type": "process",
                    "process": "uname",
                    "command": "uname -o",
                    "uid": "0",
                    "user": "",
                    "host": "target",
                },
                {
                    "ts": "2026-12-26T05:27:21Z",
                    "event_type": "process",
                    "process": "php-fpm",
                    "command": "php-fpm",
                    "uid": "33",
                    "user": "www-data",
                    "host": "target",
                },
            ],
        }
    )
    assert benign == []


def test_auditd_parser_keeps_uid_from_syscall():
    text = (
        'type=SYSCALL msg=audit(1798263956.934:949): arch=c000003e syscall=59 success=yes exit=0 ppid=4032 pid=4033 auid=4294967295 uid=33 euid=33 comm="id" exe="/usr/bin/id" key="web_exec"\n'
        'type=EXECVE msg=audit(1798263956.934:949): argc=1 a0="id"\n'
    )
    parsed, reason = classify_and_parse("linux_audit.log", text.encode("utf-8"))
    assert reason is None
    assert parsed["events"][0]["uid"] == "33"
    assert parsed["events"][0]["user"] == "www-data"
    assert parsed["events"][0]["pid"] == "4033"
    assert parsed["events"][0]["ppid"] == "4032"
    result = analyze_uploads(ROOT, [{"filename": "linux_audit.log", "raw": text.encode("utf-8")}], restrict_user_uploads=True)
    assert "ARTEX-B04" in {alert["rule_id"] for alert in result["alerts"]}


def test_auditd_root_id_and_quoted_comm_stay_distinct_from_web_exec():
    text = (
        'type=SYSCALL msg=audit(1798262841.464:809): arch=c000003e syscall=59 success=yes exit=0 ppid=3246 pid=3250 auid=1000 uid=0 euid=0 comm="id" exe="/usr/bin/id" key="user_exec"\n'
        'type=EXECVE msg=audit(1798262841.464:809): argc=2 a0="id" a1="-u"\n'
        'type=SYSCALL msg=audit(1798263956.933:948): arch=c000003e syscall=59 success=yes exit=0 ppid=3822 pid=4032 auid=4294967295 uid=33 euid=33 comm="sh" exe="/usr/bin/dash" key="web_exec"\n'
        'type=EXECVE msg=audit(1798263956.933:948): argc=3 a0="sh" a1="-c" a2="--"\n'
        'type=SYSCALL msg=audit(1798263956.934:949): arch=c000003e syscall=59 success=yes exit=0 ppid=4032 pid=4033 auid=4294967295 uid=33 euid=33 comm="hostname" exe="/usr/bin/hostname" key="web_exec"\n'
        'type=EXECVE msg=audit(1798263956.934:949): argc=1 a0="hostname"\n'
    )
    parsed, reason = classify_and_parse("linux_audit.log", text.encode("utf-8"))
    assert reason is None
    by_cmd = {event["command"]: event for event in parsed["events"]}
    assert by_cmd["id -u"]["uid"] == "0"
    assert by_cmd["hostname"]["uid"] == "33"
    assert by_cmd["hostname"]["parent_process"] == "sh"
    result = analyze_uploads(ROOT, [{"filename": "linux_audit.log", "raw": text.encode("utf-8")}], restrict_user_uploads=True)
    evidence = " ".join(item for alert in result["alerts"] if alert["rule_id"] == "ARTEX-B04" for item in alert.get("evidence") or [])
    assert "web account www-data" in evidence
    assert "command hostname" in evidence
    assert "id -u" not in evidence
