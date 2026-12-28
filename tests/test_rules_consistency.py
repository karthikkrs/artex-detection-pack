from pathlib import Path

import yaml

from artex_detect.rulespec import (
    B03_MIN_ERROR_RATIO,
    B03_MIN_PATHS,
    B03_MIN_REQUESTS,
    M01_TOKENS,
    PROBE_PATH_RE,
    SECRET_PATH_RE,
)


ROOT = Path(__file__).resolve().parent.parent
SIGMA = ROOT / "detections" / "sigma"
SENTINEL = ROOT / "detections" / "sentinel"
SPLUNK = ROOT / "detections" / "splunk"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_sigma_sequence_rules_use_correlation_documents():
    for name in (
        "artex_b01_baseline_then_secret.yml",
        "artex_b02_recon_cred_persist.yml",
        "artex_b05_docker_privileged.yml",
        "artex_b07_cred_then_privilege.yml",
    ):
        text = _read(SIGMA / name)
        assert "| near" not in text
        docs = list(yaml.safe_load_all(text))
        correlations = [doc for doc in docs if doc.get("correlation")]
        assert correlations, name
        assert correlations[0]["correlation"]["type"] in {"temporal_ordered", "temporal", "event_count"}
        assert correlations[0]["correlation"]["rules"]


def test_sigma_b03_uses_engine_request_threshold():
    docs = list(yaml.safe_load_all(_read(SIGMA / "artex_b03_http_burst.yml")))
    correlation = next(doc["correlation"] for doc in docs if doc.get("correlation"))
    assert correlation["type"] == "event_count"
    assert correlation["condition"]["gte"] == B03_MIN_REQUESTS
    text = _read(SIGMA / "artex_b03_http_burst.yml")
    assert "40 percent" in text or "40%" in text
    assert "10" in text and "paths" in text


def test_kql_and_spl_share_engine_thresholds_and_tokens():
    kql_b03 = _read(SENTINEL / "ARTEX-B03-http-burst.kql")
    spl_b03 = _read(SPLUNK / "ARTEX-B03-http-burst.spl")
    assert str(B03_MIN_REQUESTS) in kql_b03 and str(B03_MIN_REQUESTS) in spl_b03
    assert "0.4" in kql_b03 and "0.4" in spl_b03
    assert str(B03_MIN_PATHS) in kql_b03 and str(B03_MIN_PATHS) in spl_b03
    assert B03_MIN_ERROR_RATIO == 0.4

    kql_m01 = _read(SENTINEL / "ARTEX-markers-and-decoys.kql")
    spl_m01 = _read(SPLUNK / "ARTEX-markers-and-decoys.spl")
    sigma_m01 = _read(SIGMA / "artex_m01_user_agent.yml")
    for token in M01_TOKENS:
        needle = token.replace("/", "")
        escaped = token.replace(".", r"\.").replace("/", r"\/")
        assert token in sigma_m01 or token.replace(".", r"\.") in sigma_m01 or escaped in sigma_m01
        assert token in kql_m01 or token.replace(".", r"\.") in kql_m01
        assert token in spl_m01 or token.replace(".", r"\\.") in spl_m01 or needle in spl_m01


def test_b01_and_b02_queries_require_suspicious_recon_and_git_paths():
    for path in (
        SIGMA / "artex_b01_baseline_then_secret.yml",
        SENTINEL / "ARTEX-B01-baseline-then-secret.kql",
        SPLUNK / "ARTEX-B01-baseline-then-secret.spl",
        SIGMA / "artex_b02_recon_cred_persist.yml",
        SENTINEL / "ARTEX-B02-recon-cred-persist.kql",
        SPLUNK / "ARTEX-B02-recon-cred-persist.spl",
    ):
        text = _read(path)
        assert "zz_artx_bogus_" in text
        assert ".git" in text
        assert "status=404" not in text or "admin" in text
    b02_spl = _read(SPLUNK / "ARTEX-B02-recon-cred-persist.spl")
    assert 'like(uri_path, "/%")' not in b02_spl
    assert "cred_time>=recon_time" in b02_spl
    b02_kql = _read(SENTINEL / "ARTEX-B02-recon-cred-persist.kql")
    assert "Host" in b02_kql and "User" in b02_kql
    assert "scStatus == 404" in b02_kql
    b01_kql = _read(SENTINEL / "ARTEX-B01-baseline-then-secret.kql")
    b01_spl = _read(SPLUNK / "ARTEX-B01-baseline-then-secret.spl")
    assert "SecretUrl != ProbeUrl" in b01_kql
    assert "first_secret>first_probe" in b01_spl
    assert "artex-agent/" in _read(SIGMA / "artex_m01_user_agent.yml")
    assert "ARTEX/" in _read(SENTINEL / "ARTEX-markers-and-decoys.kql")
    assert (SIGMA / "artex_b09_sequential_scan.yml").exists()
    assert (SENTINEL / "ARTEX-B09-sequential-scan.kql").exists()
    assert (SPLUNK / "ARTEX-B09-sequential-scan.spl").exists()


def test_sentinel_marker_file_is_not_commented_out():
    text = _read(SENTINEL / "ARTEX-markers-and-decoys.kql")
    for rule in ("ARTEX-M02", "ARTEX-D01", "ARTEX-D02", "ARTEX-B07"):
        assert rule in text
    assert "// DeviceProcessEvents" not in text
    assert "// SigninLogs" not in text
    b06 = _read(SENTINEL / "ARTEX-B06-B08.kql")
    assert r"\.git(/|$)" in b06 or ".git(/|$)" in b06
    assert r"\.git\\" not in b06


def test_rulespec_patterns_are_the_shared_source():
    assert "zz_artx_bogus_" in PROBE_PATH_RE
    assert r"\.git" in SECRET_PATH_RE
