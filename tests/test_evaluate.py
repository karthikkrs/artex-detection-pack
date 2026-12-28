from pathlib import Path

from artex_detect.evaluate import evaluate


ROOT = Path(__file__).resolve().parent.parent


def test_evaluation_reports_denominators():
    report = evaluate(ROOT)
    assert report["positive_samples"] == 17
    assert report["benign_samples"] == 20
    assert report["detection_rate"].endswith("/17")
    assert report["false_positive_rate"].endswith("/20")
    assert report["sentinel_executed"] is False
    assert report["splunk_executed"] is False
    assert report["positive_detected"] >= 15
    assert "B16" not in report["benign_sample_ids_alerted"]
    assert "B17" not in report["benign_sample_ids_alerted"]
    assert "B18" not in report["benign_sample_ids_alerted"]
