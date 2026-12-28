# Project structure

Keep this layout. Do not duplicate collectors, rule sets, or evaluation samples.

```
artex_detect/          Python package: collector, engine, correlation, anonymizer, log analyzer, upload intake, local investigation store, community import, offensive.agency import, local Sigma execution, token setup, unified update, optional daily schedule, CLI
data/                  Seeds, historical deleted versions, generated catalogs, safe collector resume state, reports, and offensive.agency host, domain, and Sigma inventories
detections/sigma/      Sigma rules
detections/sentinel/   Microsoft Sentinel KQL
detections/splunk/     Splunk SPL
detections/community/  Imported community collection rules, with attribution and original licenses
detections/offensive-agency/  Original offensive.agency Sigma rules, with attribution. Execution policy lives in data/offensive_agency_sigma.json
detections/alerts.yaml Alert catalog: containment and false positives
eval/samples/          Positive and benign evaluation events
eval/REPORT.md         Evaluation report written by the evaluator
samples/logs/          Labeled synthetic logs for the local analyzer, including verifier fixtures in samples/logs/verifier/ and regression fixtures in samples/logs/regression/
tests/                 Unit and evaluation tests
docs/                  Install, usage, safety, coverage, log analysis, and README screenshots
decoys/                Optional decoy credential and file guidance
sharing/               Local anonymized alert export (no network send)
scripts/               Packaging helpers
VERSIONS.md            Human-readable ARTEX version catalog written by the collector. Search it from the localhost analyzer.
REPORT.md              Run report for evaluation, catalog coverage, and log analysis
```

Generated collector output belongs in `data/` and `VERSIONS.md`. The community import catalog is `data/community_intel.json`. The offensive.agency import is `data/offensive_agency.json`, `data/offensive_agency_hosts.json`, `data/offensive_agency_domains.json`, and `data/offensive_agency_sigma.json`. Do not copy ARTEX source trees into this repository. Do not copy the offensive.agency tracker code.
