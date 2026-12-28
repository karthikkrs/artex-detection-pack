# Usage

## Detect from normalized JSONL

Each line is one sample with an `id` and an `events` array. Event fields used by the local engine include `ts`, `event_type`, `source_ip`, `host`, `user`, `action`, `path`, `status`, `user_agent`, `accept_encoding`, `parent_process`, `process`, `command`, `privileged`, and `host_mount`.

```bash
python -m artex_detect detect eval/samples/positive.jsonl
```

Each alert includes containment steps, false positives, and authorized-testing notes from `detections/alerts.yaml`.

## Analyze uploaded logs locally

Smaller teams can skip Splunk and Sentinel:

```bash
python -m artex_detect serve
python -m artex_detect analyze-logs --investigation case-1 samples/logs/SAMPLE_mixed_positive
python -m artex_detect investigations list
```

Upload several supported log files together, or one ZIP that contains them. The analyzer stores the files in a local investigation, splits large files into complete-line chunks, merges the events into one timeline, and returns one combined report. See `docs/LOG_ANALYSIS.md` for the three supported log types, exact formats, upload limits, investigations, and the detections that are unavailable without the removed log types.

## Incremental fingerprint and version updates

Run `python -m artex_detect update` to refresh the community collection, the offensive.agency feeds, and the public GitHub catalog in one step. Supply your own token as described in `docs/TOKEN.md`. The offensive.agency download uses the free documented API and does not need a key. If the GitHub update fails, the last good data is kept. If the offensive.agency download fails or is partial, the previous offensive.agency files are kept.

Re-run `collect` for the GitHub scan alone. Repositories whose default-branch commit is unchanged are skipped for fingerprinting. Version enumeration paginates GitHub releases and tags and reads version files in source. The report lists added, removed, and changed observable fingerprints that can affect what defenders see. `VERSIONS.md` is rewritten on every run.

A full refresh, including `collect --no-incremental` and `update --no-incremental`, rescans repositories and still merges the result with the existing version catalog and fingerprint catalog. It does not replace the packaged catalog with only the rows found in that run. Incremental updates also keep fingerprints and version links for repositories that were not rescanned, including when collector state is empty. If a repository lookup fails, the update records the gap and does not add a placeholder version.

Search the catalog in the localhost analyzer. The page calls `/api/versions?q=&page=&page_size=` and returns one page at a time.

`collect` also refreshes the community collection at https://github.com/dale-sapalonah/artex-threat-intel. If that repository's commit is unchanged, the previous import is kept. To refresh only the community import:

```bash
python -m artex_detect refresh-community
```

Imported indicators are in `data/community_intel.json`. Imported rules are in `detections/community/`. Those rule files are packaged for defenders to load in Sigma, Sentinel, Splunk, or another tool. The local analyzer does not execute them. It matches the imported indicators.

To refresh only the offensive.agency source:

```bash
python -m artex_detect refresh-offensive-agency
```

That command downloads `/api/v1/status`, `/api/v1/feeds/hosts.ndjson?scope=all`, `/api/v1/domains?scope=all&limit=10000`, and `/rules/offensive-agency-rules.zip`. It does not call `/api/v1/lookup`. Host and domain matches stay on this computer. Original Sigma files are stored in `detections/offensive-agency/sigma/`. The execution index in `data/offensive_agency_sigma.json` records which rules run, which are unsupported, and which were disabled or adjusted.

Each incremental update rechecks fork listings for new forks, renamed forks, and nested forks. It also rechecks releases and tags, so a new version is found even when the default branch has not changed. Unchanged default-branch fingerprints are not rescanned.

## Optional daily update

Daily updates are off until you enable them. Save your own token first with `python -m artex_detect token setup --persist`.

```bash
python -m artex_detect schedule enable
python -m artex_detect schedule status
python -m artex_detect schedule disable
```

`schedule status` shows the last successful update time and warns when that update is older than 36 hours. A successful update reports newly added versions, newly added forks, and changed fingerprints.

The enable command installs a user-level job for this computer only:

- macOS: a LaunchAgent at `~/Library/LaunchAgents/com.artex.detectionpack.update.plist`
- Linux: a systemd user timer when `systemctl --user` is available, otherwise a crontab line marked `artex-detection-pack-daily-update`
- Windows: a Task Scheduler task named `ARTEXDetectionPackDailyUpdate`

Disable removes that job. The localhost analyzer can also enable or disable the daily update after you click the matching button.

Safe resume state is written to `data/collector_state.json` and included in the package. It stores commit SHAs, fork page cursors, and completeness flags. It does not store tokens or file contents.

To merge a later catalog collected on another machine, without dropping rows from either file:

```bash
python -m artex_detect merge-versions /path/to/imported-versions.json
```

## Decoys

1. Create unique decoy users, keys, and files that no production system needs.
2. Put those values in a local watchlist based on `decoys/watchlist.example.json`.
3. Alert on any use. Pre-register decoys that an authorized test is allowed to touch.

Do not reuse the example identities in production.

## Anonymized sharing

```bash
python -m artex_detect detect eval/samples/positive.jsonl --out /tmp/alerts.json
python -m artex_detect anonymize /tmp/alerts.json --out /tmp/alerts.anon.json --salt "your-local-salt"
```

The anonymizer hashes sources and sample IDs, rounds timestamps to the hour, and drops raw evidence. It writes a local file only. This pack never uploads alerts.

## Triage order

1. Decoy use.
2. Recon → credential → persistence.
3. Web-to-shell or privileged Docker sequences.
4. Other behavioral alerts.
5. Markers, including `ARTEX-Assessment/1.0`, which authorized testers can opt in to.

Confirm authorized testing against a written scope, source list, and time window. A User-Agent is self-declared.
