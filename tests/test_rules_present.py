from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parent.parent


def test_sigma_rules_parse_and_have_ids():
    files = list((ROOT / "detections/sigma").glob("*.yml"))
    assert len(files) >= 10
    for path in files:
        docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
        assert docs
        for data in docs:
            assert data["id"]
            assert data["title"]
            assert data.get("detection") or data.get("correlation")


def test_kql_and_spl_exist_for_priority_sequences():
    kql = {p.name for p in (ROOT / "detections/sentinel").glob("*.kql")}
    spl = {p.name for p in (ROOT / "detections/splunk").glob("*.spl")}
    assert "ARTEX-B02-recon-cred-persist.kql" in kql
    assert "ARTEX-B02-recon-cred-persist.spl" in spl
    assert "ARTEX-B01-baseline-then-secret.kql" in kql
    assert "ARTEX-B01-baseline-then-secret.spl" in spl


def test_alert_catalog_covers_engine_rules():
    catalog = yaml.safe_load((ROOT / "detections/alerts.yaml").read_text(encoding="utf-8"))["alerts"]
    for rule_id in [
        "ARTEX-B01",
        "ARTEX-B02",
        "ARTEX-B03",
        "ARTEX-B04",
        "ARTEX-B05",
        "ARTEX-B06",
        "ARTEX-B07",
        "ARTEX-B08",
        "ARTEX-B09",
        "ARTEX-M01",
        "ARTEX-M02",
        "ARTEX-M03",
        "ARTEX-D01",
        "ARTEX-D02",
    ]:
        assert rule_id in catalog
        assert catalog[rule_id]["containment"]
        assert catalog[rule_id]["false_positives"]
        assert catalog[rule_id]["authorized_testing"]
