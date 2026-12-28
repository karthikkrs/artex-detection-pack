# Local anonymized alerts

Organizations may choose to share anonymized alerts later. This pack only prepares a local file.

```bash
python -m artex_detect detect path/to/samples.jsonl --out /tmp/alerts.json
python -m artex_detect anonymize /tmp/alerts.json --out /tmp/alerts.anon.json --salt "org-local-salt"
```

The export hashes source and sample identifiers, rounds times to the hour, and keeps rule IDs and evidence classes. It does not open a network connection.

Do not share raw logs, credentials, hostnames, or customer names.
