import json
from pathlib import Path

from artex_detect.community_intel import (
    COMMUNITY_REPO,
    dedupe_indicators,
    link_indicators_to_versions,
    match_community_indicators,
    parse_iocs,
    refresh_community_intel,
)
from artex_detect.github_client import GitHubClient
from artex_detect.log_analyze import analyze_uploads
from artex_detect.log_ui import render_analyze_page


ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples" / "logs"

IOC_CSV = """indicator,type,actor,context,confidence,sources,first_seen
artex-update-check,user-agent,ARTEX (tool),ARTEX console update check,high,ARTEX-SRC,2026-11-25
ARTEX_EXEC_TASK,string,ARTEX (tool),Environment variable the v0.7.2 planner sets,high,ARTEX-SRC-v072,
scopeweaver-enrich/1.0,user-agent,ScopeWeaver,UA of ScopeWeaver HTTP probe,high,SCOPEWEAVER-SRC,
HeadlessChrome/159.0.8154.6,user-agent,ARTEX (tool),Chromium pin since v0.7.2,low,ARTEX-SRC-v072,2026-12-22
curl/7.88.1,user-agent,generic,generic client,low,LAB,2026-01-01
203.0.113.10,ipv4,lab,hunt only address,low,LAB,2026-12-01
8787/tcp,port,ARTEX (tool),Console default port,medium,ARTEX-SRC,2026-12-15
"""

ARTIFACTS = """# ARTEX tool artifacts

## Network fingerprints

| Artifact | Where it appears |
|---|---|
| UA `artex-update-check` → `api.github.com/repos/BaaRai/ARTEX/releases/latest` | Outbound from any running console |
| UA `HeadlessChrome/159.0.8154.6` | Dockerfile pins Chromium 159.0.8154.6 since commit `19adbb1e` (released in v0.7.2) |

## v0.7.2 additions (release of 14 Dec 2026, tag commit `1418228f`)

- `ARTEX_EXEC_TASK`: environment variable the planner and worker set on every Bash they start.

## ScopeWeaver (fork)

Read from [cskwork/scopeweaver](https://github.com/cskwork/scopeweaver) at commit `798e39f6` (24 Dec 2026, latest tag v0.9.6).

| Artifact | Where it appears |
|---|---|
| UA `scopeweaver-enrich/1.0` | HTTP probe sent to target hosts |
| Ports 8787/tcp and 8788/tcp | Same console and recording-proxy defaults as ARTEX |
"""

COMMUNITY_README = """
| [noodlemctwoodle/artex-beta-detections](https://github.com/noodlemctwoodle/artex-beta-detections) | KQL rules | Apache-2.0 |
"""


class FakeClient(GitHubClient):
    def __init__(self, mapping, downloads):
        super().__init__(token="test", max_requests=50)
        self.mapping = mapping
        self.downloads = downloads
        self.download_count = 0

    def get(self, path, params=None):
        self.stats.requests += 1
        key = path
        if params:
            key = path + "?" + "&".join(f"{k}={params[k]}" for k in sorted(params))
        if key in self.mapping:
            return self.mapping[key]
        if path in self.mapping:
            return self.mapping[path]
        return None

    def _download_text(self, url):
        self.stats.requests += 1
        self.download_count += 1
        for suffix, text in self.downloads.items():
            if url.endswith(suffix):
                return text
        return None


def _tree():
    paths = [
        "LICENSE",
        "iocs/iocs.csv",
        "iocs/sources.csv",
        "intel/tool-artifacts.md",
        "community/README.md",
        "detections/sigma/artex_user_agent.yml",
        "detections/sigma/bloodalchemy_gamehook_sideload.yml",
        "detections/yara/artex.yar",
        "hunting/kql/artex-hunts.kql",
        "hunting/splunk/artex-hunts.spl",
    ]
    return {"truncated": False, "tree": [{"path": path, "type": "blob"} for path in paths]}


def _client(commit="abc123"):
    mapping = {
        f"/repos/{COMMUNITY_REPO}": {"default_branch": "main"},
        f"/repos/{COMMUNITY_REPO}/commits/main": {
            "sha": commit,
            "commit": {"committer": {"date": "2026-12-25T05:21:39Z"}},
        },
        f"/repos/{COMMUNITY_REPO}/git/trees/{commit}?recursive=true": _tree(),
    }
    downloads = {
        "/LICENSE": "Creative Commons Attribution 4.0 International (CC BY 4.0)\n",
        "/iocs/iocs.csv": IOC_CSV,
        "/iocs/sources.csv": "source_id,tier,publisher,title,date,url\nARTEX-SRC,1,source,ARTEX source,2026-12-12,https://github.com/BaaRai/ARTEX\n",
        "/intel/tool-artifacts.md": ARTIFACTS,
        "/community/README.md": COMMUNITY_README,
        "/detections/sigma/artex_user_agent.yml": "title: ARTEX user agent\nid: 11111111-1111-1111-1111-111111111111\n",
        "/detections/sigma/bloodalchemy_gamehook_sideload.yml": "title: unrelated\n",
        "/detections/yara/artex.yar": "rule ARTEX_Go_Binary { condition: true }\n",
        "/hunting/kql/artex-hunts.kql": "StormEvents | take 1\n",
        "/hunting/splunk/artex-hunts.spl": "index=proxy\n",
    }
    return FakeClient(mapping, downloads)


def test_parse_and_exact_dedupe_keeps_community_rows():
    indicators = parse_iocs(IOC_CSV, "abc123")
    fingerprints = [
        {"kind": "user_agent", "value": "artex-update-check", "repo": "BaaRai/ARTEX", "file": "server/update_check.go", "commit": "deadbeef"},
        {"kind": "user_agent", "value": "artex", "repo": "BaaRai/ARTEX", "file": "go.mod", "commit": "deadbeef"},
    ]
    deduped = dedupe_indicators(indicators, fingerprints)
    update = next(item for item in deduped if item["value"] == "artex-update-check")
    other = next(item for item in deduped if item["value"] == "ARTEX_EXEC_TASK")
    assert update["duplicate_of_pack"] is True
    assert update["source_link"].endswith("/iocs/iocs.csv")
    assert update["license"] == "CC BY 4.0"
    assert other["duplicate_of_pack"] is False
    assert len(deduped) == len(indicators)


def test_version_links_require_source_evidence():
    indicators = parse_iocs(IOC_CSV, "abc123")
    versions = [
        {"repository": "BaaRai/ARTEX", "version": "v0.7.2"},
        {"repository": "cskwork/scopeweaver", "version": "v0.9.6"},
    ]
    links = link_indicators_to_versions(indicators, ARTIFACTS, versions, "abc123")
    by_indicator = {}
    for link in links:
        by_indicator.setdefault(link["indicator"], []).append(link)
    assert "artex-update-check" not in by_indicator
    exec_link = by_indicator["ARTEX_EXEC_TASK"][0]
    assert exec_link["repository"] == "BaaRai/ARTEX"
    assert exec_link["version"] == "v0.7.2"
    assert exec_link["catalogued_in_pack"] is True
    chrome = by_indicator["HeadlessChrome/159.0.8154.6"][0]
    assert chrome["version"] == "v0.7.2"
    assert chrome["confidence"] == "low"
    scope = by_indicator["scopeweaver-enrich/1.0"][0]
    assert scope["repository"] == "cskwork/scopeweaver"
    assert scope["version"] == "v0.9.6"
    assert "8787/tcp" not in by_indicator


def test_refresh_imports_rules_and_skips_unchanged_commit(tmp_path: Path):
    root = tmp_path
    (root / "data").mkdir()
    (root / "data" / "fingerprints.json").write_text(
        json.dumps({"fingerprints": [{"kind": "user_agent", "value": "artex-update-check", "repo": "BaaRai/ARTEX"}]}),
        encoding="utf-8",
    )
    (root / "data" / "versions.json").write_text(
        json.dumps({"versions": [{"repository": "BaaRai/ARTEX", "version": "v0.7.2"}]}),
        encoding="utf-8",
    )
    client = _client()
    catalog = refresh_community_intel(client, root, incremental=True)
    assert catalog["complete"] is True
    assert catalog["commit"] == "abc123"
    assert catalog["license"] == "CC BY 4.0"
    assert catalog["duplicate_indicator_count"] == 1
    assert any(rule["path"] == "detections/sigma/artex_user_agent.yml" for rule in catalog["rules"])
    assert not any("bloodalchemy" in rule["path"] for rule in catalog["rules"])
    sigma = (root / "detections/community/detections/sigma/artex_user_agent.yml").read_text(encoding="utf-8")
    assert "Imported from dale-sapalonah/artex-threat-intel" in sigma
    assert "CC BY 4.0" in sigma
    yara = (root / "detections/community/detections/yara/artex.yar").read_text(encoding="utf-8")
    assert yara.startswith("/*")
    license_text = (root / "detections/community/LICENSE").read_text(encoding="utf-8")
    assert license_text.startswith("Creative Commons")
    assert "Imported from" not in license_text
    versions = json.loads((root / "data/versions.json").read_text(encoding="utf-8"))
    cited = versions["versions"][0]["community_citations"]
    assert any(item["indicator"] == "ARTEX_EXEC_TASK" for item in cited)

    first_downloads = client.download_count
    again = refresh_community_intel(client, root, incremental=True)
    assert again["refresh"]["status"] == "unchanged"
    assert client.download_count == first_downloads


def test_analyzer_labels_community_findings(tmp_path: Path):
    root = tmp_path
    (root / "data").mkdir()
    (root / "detections").mkdir()
    (root / "decoys").mkdir()
    (root / "detections" / "alerts.yaml").write_text((ROOT / "detections" / "alerts.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    (root / "decoys" / "watchlist.example.json").write_text(
        (ROOT / "decoys" / "watchlist.example.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (root / "data" / "versions.json").write_text((ROOT / "data" / "versions.json").read_text(encoding="utf-8"), encoding="utf-8")
    (root / "data" / "fingerprints.json").write_text((ROOT / "data" / "fingerprints.json").read_text(encoding="utf-8"), encoding="utf-8")
    indicators = dedupe_indicators(parse_iocs(IOC_CSV, "abc123"), [{"value": "artex-update-check", "kind": "user_agent"}])
    links = link_indicators_to_versions(indicators, ARTIFACTS, [{"repository": "BaaRai/ARTEX", "version": "v0.7.2"}], "abc123")
    (root / "data" / "community_intel.json").write_text(
        json.dumps({"indicators": indicators, "version_links": links, "repositories": [], "rules": []}),
        encoding="utf-8",
    )
    sample = (SAMPLES / "SAMPLE_http_artex_positive.access.log").read_text(encoding="utf-8")
    result = analyze_uploads(root, [{"filename": "SAMPLE_http_artex_positive.access.log", "text": sample}])
    values = [item["value"] for item in result["community_findings"]]
    assert values.count("artex-update-check") == 1
    assert "artex-update-check" in values
    finding = next(item for item in result["community_findings"] if item["value"] == "artex-update-check")
    assert finding["community_collection"] == COMMUNITY_REPO
    assert finding["duplicate_of_pack"] is True
    assert finding["source_link"]
    assert result["community_collection"]["license"] == "CC BY 4.0"
    assert "curl/7.88.1" not in values
    html = render_analyze_page()
    assert "Community collection findings" in html

    events = [{"user_agent": "artex-update-check", "source_ip": "203.0.113.10", "path": "/", "ts": "2026-12-22T10:00:00Z"}]
    matched = match_community_indicators(root, events)
    assert any(item["value"] == "203.0.113.10" and item["hunt_only"] for item in matched)


def test_imported_pack_catalog_matches_positive_sample_when_present():
    catalog_path = ROOT / "data" / "community_intel.json"
    if not catalog_path.exists():
        return
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    if not catalog.get("indicators"):
        return
    sample = (SAMPLES / "SAMPLE_http_artex_positive.access.log").read_text(encoding="utf-8")
    result = analyze_uploads(ROOT, [{"filename": "SAMPLE_http_artex_positive.access.log", "text": sample}])
    assert any(item["value"] == "artex-update-check" for item in result["community_findings"])
    assert result["community_collection"]["source_url"] == "https://github.com/dale-sapalonah/artex-threat-intel"
    benign = (SAMPLES / "SAMPLE_http_benign.access.log").read_text(encoding="utf-8")
    benign_result = analyze_uploads(ROOT, [{"filename": "SAMPLE_http_benign.access.log", "text": benign}])
    assert benign_result["community_findings"] == []
