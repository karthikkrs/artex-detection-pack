"""Evaluate the local engine against labeled positive and benign samples."""

from __future__ import annotations

import json
from pathlib import Path

from artex_detect.engine import DetectionEngine


def load_jsonl(path: Path) -> list[dict]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def load_decoys(root: Path) -> dict:
    path = root / "decoys" / "watchlist.example.json"
    return json.loads(path.read_text(encoding="utf-8"))


def evaluate(root: Path) -> dict:
    engine = DetectionEngine(root, load_decoys(root))
    positives = load_jsonl(root / "eval" / "samples" / "positive.jsonl")
    benign = load_jsonl(root / "eval" / "samples" / "benign.jsonl")

    pos_alerts = engine.evaluate_samples(positives)
    ben_alerts = engine.evaluate_samples(benign)

    pos_hit_ids = {a.sample_id for a in pos_alerts}
    ben_hit_ids = {a.sample_id for a in ben_alerts}

    per_rule = {}
    for alert in pos_alerts + ben_alerts:
        bucket = per_rule.setdefault(alert.rule_id, {"positive_samples": set(), "benign_samples": set()})
        if alert.sample_id in {s["id"] for s in positives}:
            bucket["positive_samples"].add(alert.sample_id)
        else:
            bucket["benign_samples"].add(alert.sample_id)

    report = {
        "engine": "local Python engine mirroring pack logic",
        "sentinel_executed": False,
        "splunk_executed": False,
        "positive_samples": len(positives),
        "benign_samples": len(benign),
        "positive_detected": len(pos_hit_ids),
        "positive_missed": len(positives) - len(pos_hit_ids),
        "benign_false_positives": len(ben_hit_ids),
        "benign_true_negatives": len(benign) - len(ben_hit_ids),
        "detection_rate": f"{len(pos_hit_ids)}/{len(positives)}",
        "false_positive_rate": f"{len(ben_hit_ids)}/{len(benign)}",
        "positive_sample_ids_detected": sorted(pos_hit_ids),
        "positive_sample_ids_missed": sorted({s['id'] for s in positives} - pos_hit_ids),
        "benign_sample_ids_alerted": sorted(ben_hit_ids),
        "alert_count_positive": len(pos_alerts),
        "alert_count_benign": len(ben_alerts),
        "per_rule": {
            rule: {
                "positive_samples": sorted(vals["positive_samples"]),
                "benign_samples": sorted(vals["benign_samples"]),
                "positive_count": len(vals["positive_samples"]),
                "benign_count": len(vals["benign_samples"]),
            }
            for rule, vals in sorted(per_rule.items())
        },
        "sample_labels": {
            "positive": [{k: s.get(k) for k in ("id", "label", "basis")} for s in positives],
            "benign": [{k: s.get(k) for k in ("id", "label", "basis")} for s in benign],
        },
        "alerts": [a.to_dict() for a in pos_alerts + ben_alerts],
    }
    return report


def write_report(root: Path, report: dict) -> Path:
    json_path = root / "eval" / "results.json"
    md_path = root / "eval" / "REPORT.md"
    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    lines = [
        "# Evaluation report",
        "",
        "This report was produced by the local Python engine. Queries were **not** executed in Microsoft Sentinel or Splunk.",
        "",
        f"- Positive samples detected: **{report['detection_rate']}**",
        f"- Benign samples that alerted (false positives): **{report['false_positive_rate']}**",
        f"- Positive alerts emitted: {report['alert_count_positive']}",
        f"- Benign alerts emitted: {report['alert_count_benign']}",
        "",
        "## Missed positive samples",
        "",
    ]
    missed = report["positive_sample_ids_missed"]
    lines.append(", ".join(missed) if missed else "None.")
    lines.extend(["", "## Benign samples that alerted", ""])
    fps = report["benign_sample_ids_alerted"]
    lines.append(", ".join(fps) if fps else "None.")
    lines.extend(["", "## Per-rule sample counts", "", "| Rule | Positive samples | Benign samples |", "| --- | --- | --- |"])
    for rule, vals in report["per_rule"].items():
        lines.append(f"| {rule} | {vals['positive_count']} | {vals['benign_count']} |")
    lines.extend(
        [
            "",
            "## Sample provenance",
            "",
            "Positive samples are synthetic reconstructions of publicly documented defensive observations, or marker fixtures. They are labeled in `eval/samples/positive.jsonl`.",
            "Benign samples are synthetic ordinary administration, browsing, scanning, and authorized-assessment traffic.",
            "",
        ]
    )
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return md_path
