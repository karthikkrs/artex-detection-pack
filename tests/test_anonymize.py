from artex_detect.anonymize import anonymize_alert


def test_anonymize_strips_raw_source_and_does_not_include_evidence_text():
    alert = {
        "rule_id": "ARTEX-B02",
        "title": "seq",
        "severity": "critical",
        "sample_id": "P02",
        "source": "203.0.113.11",
        "first_seen": "2026-12-23T01:00:00Z",
        "last_seen": "2026-12-23T01:10:00Z",
        "evidence": ["user_agent=secret", "recon"],
    }
    out = anonymize_alert(alert, "salt")
    blob = str(out)
    assert "203.0.113.11" not in blob
    assert "P02" not in blob
    assert out["source_hash"]
    assert out["sharing"].startswith("local-only")
