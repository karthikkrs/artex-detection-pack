# ARTEX detection pack

**This project is under development.** Commands, screens, and detection coverage can change between builds.

This is a local defensive tool for security teams. It looks for activity associated with ARTEX, an open-source agentic AI penetration testing framework, and with related AI attack frameworks. Use it to review web, authentication, and process logs, keep a version catalog of public ARTEX copies, and load Sigma, Microsoft Sentinel, and Splunk rules in your own SIEM.

The GitHub repository is private. Clone it with an account that can read `karthikkrs/artex-detection-pack`. Original pack code is under the MIT License. Third-party indicators and rules keep their own licenses.

## What it is useful for

- Analyze nginx or Apache access logs, Linux or Windows authentication logs, and process-creation logs on your own computer.
- Store those logs in a local investigation, add more files later, rerun the analysis, or delete the stored case.
- See whether ARTEX involvement looks likely, which alerts fired, and which checks could not run.
- Match imported community indicators and offensive.agency console lists locally. A console IP or domain match is context only. It does not raise the ARTEX verdict by itself.
- Refresh public catalogs with your own GitHub token, or leave updates off and analyze logs offline.
- Load the packaged Sigma, KQL, and SPL rules into a SIEM. The local analyzer does not run Sentinel or Splunk queries.

Logs stay on the computer. The analyzer listens on localhost only. It does not send uploaded logs, alerts, or tokens to an external lookup service.

## Prerequisites

- Python 3.11 or newer
- [uv](https://docs.astral.sh/uv/)
- Git
- Access to this private GitHub repository
- Optional: your own short-lived GitHub token, used only when you ask for a catalog update

The Linux commands below were run while packaging this repository. macOS uses the same shell commands. Windows uses the PowerShell or Command Prompt activation commands in the install section. Daily updates can install a LaunchAgent on macOS, a systemd user timer or crontab line on Linux, and a Task Scheduler task on Windows.

## Clone and install

```bash
git clone https://github.com/karthikkrs/artex-detection-pack.git
cd artex-detection-pack
```

macOS and Linux:

```bash
uv venv
source .venv/bin/activate
uv pip install -e ".[dev]"
python -m artex_detect --help
```

Windows PowerShell:

```powershell
uv venv
.\.venv\Scripts\Activate.ps1
uv pip install -e ".[dev]"
python -m artex_detect --help
```

Windows Command Prompt:

```bat
uv venv
.venv\Scripts\activate.bat
uv pip install -e ".[dev]"
python -m artex_detect --help
```

`python -m artex_detect --help` should list `serve`, `analyze-logs`, `investigations`, `update`, `token`, and `schedule`.

## Start the local web UI

```bash
python -m artex_detect serve
```

The command prints `Local log analyzer: http://127.0.0.1:8765/`. Open that address. If port 8765 is already in use, run `python -m artex_detect serve --port 8767` and open the URL printed by that command.

Leave the terminal open while you use the page. Stop the server with Ctrl+C.

## Which logs to upload

Upload only these three kinds of logs:

1. Web access logs: nginx or Apache combined or common text.
2. Authentication logs: Linux `auth.log` or `secure` text, or Windows Security events 4624 and 4625 exported to CSV.
3. Process-creation logs: Linux auditd EXECVE text, Sysmon Event ID 1 CSV, or Windows Security 4688 CSV.

Collect at least 24 hours around the suspected activity. Seven days is better when credential use may follow reconnaissance. Upload every supported type you have. If a type is missing, the result lists the checks that could not run.

The upload page rejects JSON, JSONL, IIS W3C, Docker, file-access, cloud identity, EVTX, empty, and binary files. You can send several log files together, or one ZIP of those files. Do not mix a ZIP with loose files in the same request.

Limits: 20 files per upload, 64 MB per file, 128 MB per investigation, 20 ZIP entries.

Labeled synthetic samples are in `samples/logs/`. Start with the three files in `samples/logs/SAMPLE_mixed_positive/`. Details and exact formats are in `docs/LOG_ANALYSIS.md` and `samples/logs/README.md`.

## Trigger an analysis in the UI

1. Open http://127.0.0.1:8765/.
2. In **Upload**, enter an investigation name such as `sample-case-1`.
3. Choose the log files.
4. Leave **Trust a trailing or forwarded client address** off unless your proxy is configured to record the real client IP.
5. Click **Store and analyze locally**.

The page stores the files, parses them, and shows one combined result.

## Trigger an analysis from the CLI

```bash
python -m artex_detect analyze-logs --investigation sample-cli samples/logs/SAMPLE_mixed_positive
```

The command stores the files and prints one JSON result. `Investigation sample-cli stored locally.` means the logs were saved on this computer.

## Read the results and alerts

Read the result in this order:

1. **ARTEX involvement** and the confidence. `likely` means the checks that ran found supporting alerts. Absence of an alert does not prove ARTEX was unused.
2. Rejected files, parse counts, and the combined timeline.
3. **Alerts and evidence**. Each alert has a rule ID, severity, title, and evidence.
4. Community collection findings, listed separately.
5. offensive.agency infrastructure context. Credit: offensive.agency, data by ONYPHE.
6. ARTEX-family Sigma findings, then other AI attack framework findings. Other frameworks are not attributed to ARTEX.
7. Checks that could not run, and the logs that would enable them.

Authorized testing can match the same rules. Confirm scope before containment.

## Manage stored investigations

The store defaults to `~/.local/share/artex-detect/investigations.sqlite`, or `ARTEX_LOG_STORE` when that variable is set.

In the UI, **Investigations** lists saved cases. **Refresh investigations** reloads the list. **Rerun** analyzes the stored logs again. **Delete** removes the stored logs and the derived result.

CLI:

```bash
python -m artex_detect investigations list
python -m artex_detect investigations show sample-cli
python -m artex_detect investigations analyze sample-cli
python -m artex_detect investigations delete sample-cli
```

A later upload with the same investigation name adds files to that case. If a later upload is rejected and uses a filename that is already stored, the stored file stays in later analyses.

## Update threat intelligence

Offline log analysis does not need a token. Updates use each person's own GitHub token. The pack does not include a shared token.

Create a short-lived fine-grained token limited to public repositories, with no extra permissions. The steps are in `docs/TOKEN.md` and on the analyzer page.

CLI:

```bash
python -m artex_detect token setup
python -m artex_detect token status
python -m artex_detect update
python -m artex_detect token remove
```

`token setup` reads the token from a hidden prompt. `token status` reports whether a token is configured and never prints the token. `update` refreshes the community collection, the offensive.agency feeds and Sigma rules, and the public GitHub catalog. If an update fails, the last good data stays in place.

In the UI, paste the token into **GitHub token**, optionally save it, then click **Run unified update**. The progress box lists each stage. You can also click **Use my existing GitHub CLI login instead**.

Daily updates stay off until you enable them. Save a token first:

```bash
python -m artex_detect token setup --persist
python -m artex_detect schedule enable
python -m artex_detect schedule status
python -m artex_detect schedule disable
```

The UI has the same **Enable daily update** and **Disable daily update** buttons.

offensive.agency downloads use the free documented API and do not need a key. The analyzer matches those feeds locally. It does not send log addresses to `/api/v1/lookup`.

## Use the SIEM rules

1. Import `detections/sigma/*.yml` into a Sigma-capable pipeline.
2. Paste the matching files from `detections/sentinel/` into Microsoft Sentinel. Map table and field names to your workspace.
3. Paste the matching files from `detections/splunk/` into Splunk. Map indexes, sourcetypes, and CIM fields.
4. Community rules are in `detections/community/`. Load those in your own tools. The local analyzer matches the imported indicators and does not execute those rule files.
5. offensive.agency Sigma rules are in `detections/offensive-agency/sigma/`. The local analyzer runs the rules that fit the supported log types.
6. Read `detections/alerts.yaml` for containment steps and false positives before you enable blocking.

These queries were not executed in Microsoft Sentinel or Splunk as part of this pack. Treat thresholds as starting points and start in alert-only mode.

## Run tests

```bash
pytest -q
python -m artex_detect evaluate
```

`evaluate` runs the labeled positive and benign samples in `eval/samples/` and writes `eval/REPORT.md`.

On this packaging run, `pytest -q` reported `130 passed`. `python -m artex_detect evaluate` reported 17/17 positive samples detected and 1/20 benign samples alerting. The benign alert is the authorized-assessment sample that uses `ARTEX-Assessment/1.0`.

## Screenshot walkthrough

These images come from a real Linux run of this pack with the synthetic sample logs in `samples/logs/SAMPLE_mixed_positive/`. Terminal images are captured terminal output, rendered as pictures so the commands stay readable. No token value appears in them.

### 1. Install the pack

What you do: clone `https://github.com/karthikkrs/artex-detection-pack.git`, enter the directory, create the virtual environment, install the package, and run `python -m artex_detect --help`.

What you should see: Python 3.11 or newer, uv creating `.venv`, the package installing, and the command list that includes `serve` and `analyze-logs`.

![Captured terminal output of the private repository clone, Linux install commands, and the artex_detect help text](docs/screenshots/01-install-terminal.png)

### 2. Start the local analyzer

What you do: run `python -m artex_detect serve` and leave that terminal open.

What you should see: a line with the local URL, and a note that logs stay on this computer. The default URL is http://127.0.0.1:8765/. This packaging run used port 8767 because 8765 was already serving another copy.

![Captured terminal output showing the local analyzer start message and URL](docs/screenshots/02-start-server-terminal.png)

### 3. Open the web UI

What you do: open the printed URL in a browser.

What you should see: the heading **ARTEX local log analyzer**, a note that analysis stays on localhost, and the catalog-update section at the top of the page.

![Local analyzer home page with the catalog update section and token instructions](docs/screenshots/03-ui-home.png)

### 4. Check which logs to upload

What you do: scroll to **What to upload**.

What you should see: the 24-hour collection note, the three supported log types, the upload limits, and a pointer to the sample logs in `samples/logs/`.

![What to upload section describing supported log types, time range, and size limits](docs/screenshots/04-what-to-upload.png)

### 5. Upload the sample logs

What you do: enter investigation name `sample-case-1`, choose `SAMPLE_http.access.log`, `SAMPLE_auth.log`, and `SAMPLE_process.auditd.log`, and leave the forwarded-client checkbox off.

What you should see: the investigation name, **3 files** next to the file picker, and the **Store and analyze locally** button.

![Upload form with investigation sample-case-1 and three selected sample log files](docs/screenshots/05-upload-logs.png)

### 6. Trigger the analysis and read the combined result

What you do: click **Store and analyze locally** and wait for the result card.

What you should see: **Combined result**, investigation `sample-case-1`, **ARTEX involvement: likely (confidence high)**, four parsed events, and a timeline with the HTTP, auth, and process rows from the sample files.

![Combined analysis result showing likely ARTEX involvement, parse counts, and the event timeline](docs/screenshots/06-analysis-result.png)

### 7. Read the alerts

What you do: scroll to **Alerts and evidence**.

What you should see: `ARTEX-B02` as critical, reconnaissance followed by credential use and persistence, and `ARTEX-B01` as high, a baseline probe followed by secret-file access. The evidence column names the matching events.

![Alerts and evidence table listing ARTEX-B02 and ARTEX-B01 from the sample logs](docs/screenshots/07-alerts.png)

### 8. Manage the saved investigation

What you do: scroll to **Investigations** and click **Refresh investigations**. Use **Rerun** to analyze the stored logs again, or **Delete** to remove the case.

What you should see: `sample-case-1` with 3 files and 714 bytes, plus **Rerun** and **Delete**.

![Investigations list showing sample-case-1 with Rerun and Delete buttons](docs/screenshots/08-investigations.png)

### 9. Prepare an intelligence update

What you do: scroll back to **Update public catalogs with your GitHub token**. Check token status before you paste a token.

What you should see: the update description, daily-update buttons, the token steps, an empty password field, and **Run unified update**. On a computer with no token, the status line says offline analysis still works and an update will use the unauthenticated GitHub quota.

![Catalog update section with token instructions, an empty token field, and the Run unified update button](docs/screenshots/09-update-section.png)

### 10. Trigger the intelligence update

What you do: paste your own token if you have one, then click **Run unified update**. This packaging run clicked the button with no token, so the page used the unauthenticated GitHub quota.

What you should see: a progress log. It reports the GitHub quota, the community collection check, the catalog scan, the merge, and the offensive.agency download. A finished run ends with `Update finished` and the community indicator count.

![Update progress log ending with offensive.agency import finished and Update finished](docs/screenshots/10-update-triggered.png)

### 11. Run the same analysis from the CLI

What you do: run `python -m artex_detect analyze-logs --investigation sample-cli samples/logs/SAMPLE_mixed_positive`.

What you should see: `Investigation sample-cli stored locally.` and a JSON result. The first lines show local analysis, no rejected files, and the sample timeline.

![Captured terminal output of the CLI analysis command and the start of the JSON result](docs/screenshots/11-cli-analyze-terminal.png)

### 12. Read the CLI alerts

What you do: look in the same JSON for the `alerts` array.

What you should see: `ARTEX-B02` and `ARTEX-B01`, with the same evidence shown in the UI.

![Captured terminal output of the ARTEX-B02 and ARTEX-B01 alert records from the CLI JSON](docs/screenshots/12-cli-alerts-terminal.png)

### 13. List stored investigations from the CLI

What you do: run `python -m artex_detect investigations list`.

What you should see: `sample-cli` with 3 files and 714 stored bytes.

![Captured terminal output of investigations list showing sample-cli](docs/screenshots/13-cli-investigations-terminal.png)

### 14. Check token and daily-update status

What you do: run `python -m artex_detect token status` and `python -m artex_detect schedule status`.

What you should see: whether a token is configured, a note that the token value is never returned, and whether the daily update is enabled. On a fresh computer, `daily_update_enabled` is false.

![Captured terminal output of token status and schedule status with no token configured](docs/screenshots/14-cli-token-schedule-terminal.png)

## Limitations

- The project is under development. Recheck this README after you pull a later build.
- The local analyzer accepts only the three log types listed above.
- A marker or console match is a lead. It is not proof of one ARTEX build, and it is not proof that the host attacked anyone.
- Community rule files are packaged for you to load yourself. The local analyzer does not execute them.
- Some imported Sigma rules are unsupported, disabled, or adjusted for the log types this analyzer accepts. The result lists those rules and the reason.
- The version catalog is incomplete. GitHub search caps, deleted repositories, and forks with no tags or releases leave gaps. Read `VERSIONS.md` and `docs/COVERAGE.md`.
- Evaluation uses the local Python engine. Sentinel and Splunk queries were not executed in those products.
- This packaging run verified the Linux install, UI, CLI, tests, and update commands. Windows and macOS commands are documented from the supported activation and scheduler paths.

## License and attribution

Original pack code and documentation are under the MIT License. Copyright (c) 2026 Karthik Sundar. See `LICENSE`.

Public indicators remain under the terms of their sources. See `ATTRIBUTION.md`.

- Community collection: [dale-sapalonah/artex-threat-intel](https://github.com/dale-sapalonah/artex-threat-intel), CC BY 4.0. Imported rule licenses are recorded beside those files.
- offensive.agency feeds and Sigma rules: CC BY 4.0. Credit: offensive.agency, data by ONYPHE. The tracker source code is not copied.
- ARTEX source remains under its own AGPL-3.0 license and is not vendored here.

## More detail

- `docs/INSTALL.md`
- `docs/USAGE.md`
- `docs/LOG_ANALYSIS.md`
- `docs/TOKEN.md`
- `docs/SAFETY.md`
- `docs/COVERAGE.md`
- `ATTRIBUTION.md`
- `REPORT.md`
