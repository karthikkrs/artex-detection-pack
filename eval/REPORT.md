# Evaluation report

This report was produced by the local Python engine. Queries were **not** executed in Microsoft Sentinel or Splunk.

- Positive samples detected: **17/17**
- Benign samples that alerted (false positives): **1/20**
- Positive alerts emitted: 20
- Benign alerts emitted: 1

## Missed positive samples

None.

## Benign samples that alerted

B03

## Per-rule sample counts

| Rule | Positive samples | Benign samples |
| --- | --- | --- |
| ARTEX-B01 | 2 | 0 |
| ARTEX-B02 | 3 | 0 |
| ARTEX-B03 | 1 | 0 |
| ARTEX-B04 | 1 | 0 |
| ARTEX-B05 | 1 | 0 |
| ARTEX-B06 | 1 | 0 |
| ARTEX-B07 | 2 | 0 |
| ARTEX-B08 | 1 | 0 |
| ARTEX-D01 | 1 | 0 |
| ARTEX-D02 | 1 | 0 |
| ARTEX-M01 | 1 | 1 |
| ARTEX-M02 | 4 | 0 |
| ARTEX-M03 | 1 | 0 |

## Sample provenance

Positive samples are synthetic reconstructions of publicly documented defensive observations, or marker fixtures. They are labeled in `eval/samples/positive.jsonl`.
Benign samples are synthetic ordinary administration, browsing, scanning, and authorized-assessment traffic.

