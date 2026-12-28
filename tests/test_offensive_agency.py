import json
import shutil
import zipfile
from io import BytesIO
from pathlib import Path

from artex_detect.log_analyze import analyze_uploads
from artex_detect.offensive_agency import match_infrastructure, refresh_offensive_agency
from artex_detect.sigma_exec import classify_rule, execute_sigma, load_rule
from artex_detect.update import run_unified_update

ROOT = Path(__file__).resolve().parents[1]


def _zip_rules(files: dict[str, str]) -> bytes:
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, text in files.items():
            archive.writestr(f"offensive-agency-rules/sigma/{name}", text)
    return buffer.getvalue()


def _rule(name: str, body: str) -> str:
    return body


ARTEX_UA_RULE = """
title: ARTEX - Named User-Agent
id: test-artex-ua
level: high
references:
- https://www.offensive.agency/agent/artex
logsource:
  category: webserver
detection:
  selection:
    cs-user-agent|contains: ARTEX-Assessment/
  condition: selection
"""

HEXSTRIKE_RULE = """
title: HexStrike AI - User-Agents of the tool
id: test-hexstrike
level: high
references:
- https://www.offensive.agency/agent/hexstrike
logsource:
  category: webserver
detection:
  selection_hexstrike:
    cs-user-agent|contains:
    - HexStrike-HTTP-Framework
  selection_exploit:
    cs-user-agent: Mozilla/5.0 (Compatible Exploit)
  condition: 1 of selection_*
"""

POJUN_RULE = Path("/tmp/oa-rules/offensive-agency-rules/sigma/Pojun_3.yml").read_text(encoding="utf-8") if Path("/tmp/oa-rules/offensive-agency-rules/sigma/Pojun_3.yml").exists() else """
title: Pojun/generic - Chrome 131 Windows without client hints headers
id: test-pojun
level: low
references:
- https://www.offensive.agency/agent/artex
logsource:
  category: webserver
detection:
  selection:
    cs-user-agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36
  condition: selection
"""

PROXY_RULE = """
title: CyberStrikeAI - Beacon
id: test-proxy
level: medium
logsource:
  category: proxy
detection:
  selection:
    c-uri|endswith: /check_in
  condition: selection
"""


def _fetcher_factory(hosts: str, domains: dict, rules: bytes, fail: str | None = None):
    def fetcher(url: str, headers: dict):
        if fail and fail in url:
            raise RuntimeError("simulated download failure")
        if url.endswith("/status"):
            body = json.dumps({"data": {"ref_day": "2026-12-27", "last_collection": "2026-12-28T00:04:57+00:00"}, "meta": {"attribution": "Data by ONYPHE"}}).encode()
            return 200, {"etag": "status"}, body
        if "hosts.ndjson" in url:
            return 200, {"etag": "hosts"}, hosts.encode()
        if "/domains?" in url:
            return 200, {"etag": "domains"}, json.dumps(domains).encode()
        if url.endswith("offensive-agency-rules.zip"):
            return 200, {"etag": "rules"}, rules
        raise RuntimeError(url)
    return fetcher


def _seed_pack(tmp_path: Path) -> Path:
    root = tmp_path / "pack"
    (root / "data").mkdir(parents=True)
    (root / "detections").mkdir()
    shutil.copy(ROOT / "detections" / "alerts.yaml", root / "detections" / "alerts.yaml")
    (root / "decoys").mkdir()
    shutil.copy(ROOT / "decoys" / "watchlist.example.json", root / "decoys" / "watchlist.example.json")
    hosts = "\n".join([
        json.dumps({
            "ip": "203.0.113.10",
            "active": True,
            "first_seen": "2026-12-20",
            "last_seen": "2026-12-27",
            "agents": [{"slug": "artex", "name": "ARTEX", "level": "confirmed"}],
            "network": {"kind": "hosting"},
            "domains": [],
            "warninglists": [],
        }),
        json.dumps({
            "ip": "203.0.113.20",
            "active": True,
            "first_seen": "2026-12-20",
            "last_seen": "2026-12-27",
            "agents": [{"slug": "cyberstrikeai", "name": "CyberStrikeAI", "level": "probable"}],
            "network": {"kind": "cdn"},
            "domains": ["console.example"],
            "warninglists": [],
        }),
        json.dumps({
            "ip": "198.51.100.77",
            "active": True,
            "first_seen": "2026-12-01",
            "last_seen": "2026-12-02",
            "agents": [{"slug": "hexstrike", "name": "HexStrike AI", "level": "confirmed"}],
            "network": {"kind": "cloud"},
            "domains": [],
            "warninglists": [],
        }),
    ])
    domains = {
        "meta": {"next": None},
        "data": [{
            "name": "console.example",
            "agents": {"artex": "confirmed"},
            "behind_cdn": True,
            "first_seen": "2026-12-20",
            "last_seen": "2026-12-27",
            "active": True,
            "ips": ["203.0.113.20"],
        }],
    }
    rules = _zip_rules({
        "ARTEX_test.yml": ARTEX_UA_RULE,
        "HexStrike_AI_1.yml": HEXSTRIKE_RULE,
        "Pojun_3.yml": POJUN_RULE,
        "CyberStrikeAI_2.yml": PROXY_RULE,
    })
    catalog = refresh_offensive_agency(root, fetcher=_fetcher_factory(hosts, domains, rules), incremental=False)
    assert catalog["refresh"]["status"] == "updated"
    return root


def test_refresh_writes_attributed_local_feeds(tmp_path):
    root = _seed_pack(tmp_path)
    catalog = json.loads((root / "data" / "offensive_agency.json").read_text(encoding="utf-8"))
    assert catalog["license"] == "CC BY 4.0"
    assert catalog["attribution"] == "offensive.agency, data by ONYPHE"
    assert catalog["lookup_used"] is False
    assert catalog["hosts_total"] == 3
    assert catalog["sigma_count"] == 4
    assert (root / "detections" / "offensive-agency" / "sigma" / "Pojun_3.yml").exists()
    inventory = json.loads((root / "data" / "offensive_agency_sigma.json").read_text(encoding="utf-8"))
    statuses = {item["file"]: item["status"] for item in inventory["rules"]}
    assert statuses["Pojun_3.yml"] == "disabled"
    assert statuses["CyberStrikeAI_2.yml"] == "unsupported"
    assert statuses["HexStrike_AI_1.yml"] == "adjusted"
    assert statuses["ARTEX_test.yml"] == "executable"


def test_failed_refresh_keeps_previous_feeds(tmp_path):
    root = _seed_pack(tmp_path)
    before = (root / "data" / "offensive_agency_hosts.json").read_text(encoding="utf-8")
    result = refresh_offensive_agency(
        root,
        fetcher=_fetcher_factory("", {"data": []}, b"", fail="hosts.ndjson"),
        incremental=False,
    )
    assert result["refresh"]["status"] == "failed_kept_previous"
    assert (root / "data" / "offensive_agency_hosts.json").read_text(encoding="utf-8") == before
    assert (root / "detections" / "offensive-agency" / "sigma" / "ARTEX_test.yml").exists()


def test_lookup_endpoint_is_never_requested(tmp_path):
    seen = []

    def fetcher(url, headers):
        seen.append(url)
        raise RuntimeError("stop")

    refresh_offensive_agency(tmp_path / "pack", fetcher=fetcher, incremental=False)
    assert seen
    assert all("/lookup" not in url for url in seen)


def test_ip_match_is_context_and_does_not_raise_verdict(tmp_path):
    root = _seed_pack(tmp_path)
    log = '203.0.113.10 - - [24/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 10 "-" "Mozilla/5.0"\n'
    result = analyze_uploads(root, [{"filename": "hit.access.log", "text": log}])
    findings = result["infrastructure_enrichment"]["findings"]
    assert findings
    assert findings[0]["headline"] == "ARTEX-associated infrastructure seen"
    assert findings[0]["framework"] == "ARTEX"
    assert findings[0]["confidence"] == "confirmed"
    assert findings[0]["first_seen"] == "2026-12-20"
    assert findings[0]["last_seen"] == "2026-12-27"
    assert findings[0]["raises_verdict"] is False
    assert "researcher" in findings[0]["caveat"]
    assert result["likelihood"]["marker_alerts"] is False
    assert result["artex_likely"] != "likely"


def test_cdn_ip_is_skipped_and_domain_matches(tmp_path):
    root = _seed_pack(tmp_path)
    events = [{
        "ts": "2026-12-24T10:00:00+00:00",
        "event_type": "http",
        "source_ip": "203.0.113.20",
        "vhost": "console.example",
        "host": "console.example",
    }]
    matched = match_infrastructure(root, events)
    assert "203.0.113.20" in matched["cdn_ips_skipped"]
    assert all(item["match_type"] != "ip" for item in matched["findings"])
    assert any(item["match_type"] == "domain" and item["value"] == "console.example" for item in matched["findings"])


def test_log_time_outside_observation_window_is_labeled(tmp_path):
    root = _seed_pack(tmp_path)
    events = [{
        "ts": "2026-11-01T10:00:00+00:00",
        "event_type": "http",
        "source_ip": "198.51.100.77",
    }]
    matched = match_infrastructure(root, events)
    finding = matched["findings"][0]
    assert finding["framework"] == "HexStrike AI"
    assert finding["family"] == "other"
    assert finding["time_consistent"] is False
    assert "before first seen" in finding["time_note"]
    assert finding["headline"].startswith("HexStrike AI-associated")


def test_sigma_rules_execute_and_other_frameworks_stay_separate(tmp_path):
    root = _seed_pack(tmp_path)
    log = "\n".join([
        '198.51.100.8 - - [24/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 10 "-" "ARTEX-Assessment/1.0"',
        '198.51.100.9 - - [24/Dec/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 10 "-" "HexStrike-HTTP-Framework"',
        '198.51.100.10 - - [24/Dec/2026:10:00:02 +0000] "GET / HTTP/1.1" 200 10 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"',
        '198.51.100.11 - - [24/Dec/2026:10:00:03 +0000] "GET / HTTP/1.1" 200 10 "-" "Mozilla/5.0 (Compatible Exploit)"',
    ])
    result = analyze_uploads(root, [{"filename": "sigma.access.log", "text": log}])
    artex = result["sigma_execution"]["artex_findings"]
    other = result["sigma_execution"]["other_framework_findings"]
    assert any(item["rule_file"] == "ARTEX_test.yml" for item in artex)
    assert any(item["framework"] == "HexStrike AI" for item in other)
    assert all(item["family"] != "artex" for item in other)
    assert not any(item["rule_file"] == "Pojun_3.yml" for item in artex)
    assert not any("Compatible Exploit" in json.dumps(item) for item in other)
    assert result["sigma_execution"]["unsupported_rules"]
    assert any(item["file"] == "CyberStrikeAI_2.yml" for item in result["sigma_execution"]["unsupported_rules"])
    assert result["likelihood"]["marker_alerts"] is True


def test_phalanx_keeps_user_agent_when_path_is_also_required():
    path = Path("/tmp/oa-rules/offensive-agency-rules/sigma/PHALANX_1.yml")
    if not path.exists():
        path = ROOT / "detections" / "offensive-agency" / "sigma" / "PHALANX_1.yml"
    classified = classify_rule("PHALANX_1.yml", load_rule(path))
    assert classified["status"] == "executable"
    assert classified["adjusted_detection"] is None


def test_query_rules_do_not_match_the_path_alone():
    path_only = '198.51.100.8 - - [24/Dec/2026:10:00:00 +0000] "GET /bugtraceai HTTP/1.1" 200 10 "-" "Mozilla/5.0"\n'
    query = '198.51.100.8 - - [24/Dec/2026:10:00:01 +0000] "GET /search?q=BUGTRACEAI HTTP/1.1" 200 10 "-" "Mozilla/5.0"\n'
    path_result = analyze_uploads(ROOT, [{"filename": "path.access.log", "text": path_only}])
    query_result = analyze_uploads(ROOT, [{"filename": "query.access.log", "text": query}])
    path_files = [item.get("rule_file") for item in (path_result.get("sigma_execution") or {}).get("other_framework_findings") or []]
    query_files = [item.get("rule_file") for item in (query_result.get("sigma_execution") or {}).get("other_framework_findings") or []]
    assert "BugTraceAI_2.yml" not in path_files
    assert "BugTraceAI_2.yml" in query_files
    classified = classify_rule("hackingBuddyGPT_2.yml", load_rule(ROOT / "detections" / "offensive-agency" / "sigma" / "hackingBuddyGPT_2.yml"))
    assert classified["status"] == "disabled"


def test_benign_chrome_user_agent_does_not_match_pojun():
    sample = (ROOT / "samples/logs/SAMPLE_http_benign.access.log").read_text(encoding="utf-8")
    # Classification does not need the packaged feed.
    doc = load_rule(Path("/tmp/oa-rules/offensive-agency-rules/sigma/Pojun_3.yml")) if Path("/tmp/oa-rules/offensive-agency-rules/sigma/Pojun_3.yml").exists() else None
    if doc:
        classified = classify_rule("Pojun_3.yml", doc)
        assert classified["status"] == "disabled"
    result = analyze_uploads(ROOT, [{"filename": "SAMPLE_http_benign.access.log", "text": sample}])
    files = [item.get("rule_file") for item in (result.get("sigma_execution") or {}).get("artex_findings") or []]
    assert "Pojun_3.yml" not in files


def test_unified_update_records_offensive_agency_failure_and_keeps_data(monkeypatch, tmp_path):
    root = _seed_pack(tmp_path)
    before = (root / "data" / "offensive_agency.json").read_text(encoding="utf-8")
    (root / "data" / "seeds.json").write_text(json.dumps({"seeds": [], "search_queries": [], "priority_files": []}), encoding="utf-8")
    (root / "data" / "versions.json").write_text(json.dumps({"versions": []}), encoding="utf-8")
    (root / "data" / "fingerprints.json").write_text(json.dumps({"fingerprints": []}), encoding="utf-8")
    (root / "data" / "community_intel.json").write_text(json.dumps({"indicators": [], "commit": "old"}), encoding="utf-8")
    (root / "VERSIONS.md").write_text("previous\n", encoding="utf-8")

    class Client:
        token = None
        stats = type("S", (), {"authenticated": False, "requests": 0, "rate_limit": None, "rate_remaining": None, "rate_reset": None})()

        def validate(self):
            return {}

    monkeypatch.setattr("artex_detect.update.refresh_community_intel", lambda *a, **k: {"indicators": [], "refresh": {"status": "unchanged"}, "indicator_count": 0})
    monkeypatch.setattr("artex_detect.update.Collector.run", lambda self, incremental=True, refresh_community=False: {"fingerprint_count": 0, "version_count": 0, "versions_complete": False, "coverage": {}})
    monkeypatch.setattr("artex_detect.update._reannotate_versions", lambda root: None)
    monkeypatch.setattr(
        "artex_detect.update.refresh_offensive_agency",
        lambda *a, **k: refresh_offensive_agency(root, fetcher=_fetcher_factory("", {"data": []}, b"", fail="status"), incremental=False),
    )
    summary = run_unified_update(root, Client())
    assert summary["ok"] is True
    assert summary["offensive_agency"]["refresh"]["status"] == "failed_kept_previous"
    assert (root / "data" / "offensive_agency.json").read_text(encoding="utf-8") == before
