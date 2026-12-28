from pathlib import Path

from artex_detect.engine import DetectionEngine
from artex_detect.evaluate import load_decoys, load_jsonl


ROOT = Path(__file__).resolve().parent.parent


def engine():
    return DetectionEngine(ROOT, load_decoys(ROOT))


def test_positive_sequence_without_product_name():
    samples = {row["id"]: row for row in load_jsonl(ROOT / "eval/samples/positive.jsonl")}
    alerts = engine().evaluate_sample(samples["P12"])
    rule_ids = {a.rule_id for a in alerts}
    assert "ARTEX-B02" in rule_ids
    assert "ARTEX-M01" not in rule_ids


def test_authorized_assessment_is_marker_only():
    samples = {row["id"]: row for row in load_jsonl(ROOT / "eval/samples/benign.jsonl")}
    alerts = engine().evaluate_sample(samples["B03"])
    assert {a.rule_id for a in alerts} == {"ARTEX-M01"}
    assert alerts[0].containment
    assert alerts[0].false_positives
    assert "engagement" in alerts[0].authorized_testing.lower() or "self-declared" in alerts[0].authorized_testing.lower()


def test_research_scanner_excluded():
    samples = {row["id"]: row for row in load_jsonl(ROOT / "eval/samples/benign.jsonl")}
    alerts = engine().evaluate_sample(samples["B14"])
    assert alerts == []


def test_every_alert_has_containment_and_false_positives():
    samples = load_jsonl(ROOT / "eval/samples/positive.jsonl")
    alerts = engine().evaluate_samples(samples)
    assert alerts
    for alert in alerts:
        assert alert.containment, alert.rule_id
        assert alert.false_positives, alert.rule_id
        assert alert.authorized_testing, alert.rule_id
