# Verifier fixtures

These files are **SYNTHETIC**. They were supplied by an independent verifier and are kept here as regression tests. They are not captures from a real intrusion.

Supported user uploads in this folder include the combined access logs, Linux auth.log files, and `windows_4624.csv`.

```bash
python -m artex_detect analyze-logs samples/logs/verifier/empty.log
python -m artex_detect analyze-logs samples/logs/verifier/windows_4624.csv
python -m artex_detect analyze-logs samples/logs/verifier/git_config_probe.access.log
```

`empty.log`, `garbage.txt`, and `evtx_like.evtx` are rejected by the user upload path. The JSONL process files in `cross_source/` and `benign_admin_seq/` are internal test fixtures. The CLI rejects those JSONL files. Tests that still need them call the internal parser directly.
