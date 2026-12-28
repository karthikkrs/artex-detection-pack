# Sample logs

These files are **SYNTHETIC**. They are labeled fixtures for trying the local analyzer. They are not captures from a real intrusion.

Use the supported samples with:

```bash
python -m artex_detect analyze-logs samples/logs/SAMPLE_http_artex_positive.access.log
python -m artex_detect analyze-logs samples/logs/SAMPLE_mixed_positive
python -m artex_detect serve
```

Then upload several supported files together, or one ZIP of those files, in the local page.

## Supported user uploads

| File | Label | What it is for |
| --- | --- | --- |
| SAMPLE_http_artex_positive.access.log | SYNTHETIC | nginx or Apache combined access log with an ARTEX marker, a bogus-path probe, and a secret-file request |
| SAMPLE_http_benign.access.log | SYNTHETIC | Ordinary browser traffic in combined format |
| SAMPLE_http_partial_only.access.log | SYNTHETIC | HTTP only, so the tool should say which checks could not run |
| SAMPLE_http_apache_common.access.log | SYNTHETIC | Apache common access log |
| SAMPLE_auth.log | SYNTHETIC | Linux auth.log lines, including a successful login |
| SAMPLE_windows_4624.csv | SYNTHETIC | Windows Security 4624/4625 CSV with TimeCreated, EventID, TargetUserName, and IpAddress |
| SAMPLE_auditd_execve.log | SYNTHETIC | Linux auditd EXECVE text for a scheduled-task create |
| SAMPLE_sysmon_1.csv | SYNTHETIC | Sysmon Event ID 1 CSV with Image, CommandLine, ParentImage, and UtcTime |
| SAMPLE_windows_4688.csv | SYNTHETIC | Security 4688 CSV with TimeCreated, EventID, NewProcessName, CommandLine, and ParentProcessName |
| SAMPLE_mixed_positive/ | SYNTHETIC | Combined HTTP, auth.log, and auditd EXECVE files for one analysis |
| verifier/windows_4624.csv | SYNTHETIC | Verifier Windows Security CSV |
| verifier/*.access.log | SYNTHETIC | Verifier combined access logs |
| verifier/*auth.log | SYNTHETIC | Verifier Linux auth.log lines |
| regression/* | SYNTHETIC | Equivalents of the independent GitHub-log findings. These are not copies of the public logs. |

## Internal test fixtures

These files stay in the repository for engine and parser tests. The upload page, CLI, and server reject them as user uploads.

| File | Label | What it is for |
| --- | --- | --- |
| SAMPLE_process.jsonl | SYNTHETIC | Internal process JSONL |
| SAMPLE_docker.jsonl | SYNTHETIC | Internal Docker JSONL |
| SAMPLE_file.csv | SYNTHETIC | Internal file-access CSV |
| SAMPLE_ssh.jsonl | SYNTHETIC | Internal SSH JSONL |
| SAMPLE_cloudtrail.json | SYNTHETIC | Internal CloudTrail JSON |
| SAMPLE_iis_w3c.log | SYNTHETIC | Internal IIS W3C export |
| SAMPLE_normalized.jsonl | SYNTHETIC | Internal pack JSONL |
| verifier/**/*.jsonl | SYNTHETIC | Internal verifier process JSONL |
