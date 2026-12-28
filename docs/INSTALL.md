# Install

## Requirements

- Python 3.11 or newer
- [uv](https://docs.astral.sh/uv/)
- Git, and access to this private repository
- Optional: your own short-lived GitHub token for catalog updates. See `docs/TOKEN.md`. Offline log analysis does not need a token.

## Clone

```bash
git clone https://github.com/karthikkrs/artex-detection-pack.git
cd artex-detection-pack
```

The repository is private. Sign in to GitHub with an account that can read it before you clone.

## Create the environment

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

## Check the install

```bash
pytest -q
python -m artex_detect evaluate
```

## Local log analyzer

```bash
python -m artex_detect serve
```

Open http://127.0.0.1:8765/. If that port is already in use, run `python -m artex_detect serve --port 8767` and open the URL the command prints. Read `docs/LOG_ANALYSIS.md` for which logs to upload.

## Load rules

1. Import `detections/sigma/*.yml` into a Sigma-capable pipeline, or keep them as the source of truth.
2. Paste the matching `.kql` files into Microsoft Sentinel analytics rules. Map table and field names to your workspace.
3. Paste the matching `.spl` files into Splunk. Map indexes, sourcetypes, and CIM fields.
4. Read `detections/alerts.yaml` for containment and false positives before enabling blocking actions.
5. The local analyzer executes `detections/offensive-agency/sigma/*.yml` for supported log types. Unsupported, disabled, and adjusted rules are listed in the analysis result and in `data/offensive_agency_sigma.json`.

Start in alert-only mode. Behavioral thresholds are starting points.

## Collector

```bash
python -m artex_detect token setup
python -m artex_detect update
```

`update` refreshes the community threat-intel import, the offensive.agency feeds, and the public GitHub catalog. Each person supplies their own token. See `docs/TOKEN.md`.

The collector only talks to GitHub and to the documented offensive.agency download URLs. It does not scan ARTEX consoles or victim networks. If coverage is incomplete, `VERSIONS.md` and `data/versions.json` record exactly what is missing.
