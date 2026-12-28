"""Command-line interface for the detection pack."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from artex_detect.anonymize import export_anonymized
from artex_detect.collector import Collector
from artex_detect.community_intel import refresh_community_intel
from artex_detect.offensive_agency import refresh_offensive_agency
from artex_detect.engine import DetectionEngine
from artex_detect.evaluate import evaluate, load_decoys, load_jsonl, write_report
from artex_detect.github_client import GitHubAuthError, GitHubClient, RateLimitExceeded
from artex_detect.log_analyze import analyze_investigation, analyze_uploads
from artex_detect.log_store import (
    create_investigation,
    delete_investigation,
    ingest_paths,
    investigation_summary,
    list_investigations,
    open_store,
)
from artex_detect.log_server import serve
from artex_detect.log_sources import instructions_payload
from artex_detect.token_store import (
    remove_token,
    resolve_token,
    scrub,
    set_session_token,
    status,
    store_persistent,
    token_instructions,
)
from artex_detect.schedule import disable_daily_update, enable_daily_update, freshness, record_success
from artex_detect.update import run_unified_update
from artex_detect.versions import merge_catalog_documents, render_versions_markdown


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _client_from_args(args: argparse.Namespace, *, prompt: bool) -> tuple[GitHubClient, str]:
    resolved = resolve_token(
        explicit=getattr(args, "token", None),
        allow_gh=not getattr(args, "no_gh", False),
        allow_prompt=prompt and sys.stdin.isatty(),
    )
    client = GitHubClient(
        token=resolved.token,
        max_requests=None if getattr(args, "max_requests", 0) <= 0 else getattr(args, "max_requests", None),
        read_environment=False,
    )
    return client, resolved.source


def _print_progress(event: dict) -> None:
    remaining = event.get("rate_remaining")
    limit = event.get("rate_limit")
    quota = ""
    if remaining is not None and limit is not None:
        quota = f" rate {remaining}/{limit}"
    print(f"[{event.get('stage')}] {event.get('message')}{quota}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ARTEX defensive detection pack")
    sub = parser.add_subparsers(dest="cmd", required=True)

    collect = sub.add_parser("collect", help="Discover public ARTEX repos and extract fingerprints and versions")
    collect.add_argument("--max-repos", type=int, default=12, help="Repositories to fingerprint. Version enumeration still walks discovered repos.")
    collect.add_argument("--max-forks-per-seed", type=int, default=0, help="0 means paginate every fork page until the API ends or a recorded stop.")
    collect.add_argument("--max-version-repos", type=int, default=0, help="0 means enumerate versions for every discovered repository.")
    collect.add_argument("--max-requests", type=int, default=0, help="0 means no local request cap; GitHub rate limits still apply.")
    collect.add_argument("--no-incremental", action="store_true")
    collect.add_argument("--token", default=None, help="Prefer token setup, a hidden prompt, or GITHUB_TOKEN. This flag can appear in process lists.")
    collect.add_argument("--no-gh", action="store_true", help="Do not use an existing GitHub CLI login.")

    update = sub.add_parser("update", help="Refresh community intel, offensive.agency feeds, and the public GitHub catalog in one run")
    update.add_argument("--max-repos", type=int, default=12)
    update.add_argument("--max-forks-per-seed", type=int, default=0)
    update.add_argument("--max-version-repos", type=int, default=0)
    update.add_argument("--max-requests", type=int, default=0)
    update.add_argument("--no-incremental", action="store_true")
    update.add_argument("--token", default=None, help="Prefer token setup, a hidden prompt, or GITHUB_TOKEN. This flag can appear in process lists.")
    update.add_argument("--no-gh", action="store_true")
    update.add_argument("--no-prompt", action="store_true", help="Do not ask for a token if none is configured.")
    update.add_argument("--scheduled", action="store_true", help="Record this run as the scheduled daily update.")
    update.add_argument("--root", default=None, help=argparse.SUPPRESS)

    schedule = sub.add_parser("schedule", help="Enable or disable the optional daily local update")
    schedule_sub = schedule.add_subparsers(dest="schedule_cmd", required=True)
    schedule_sub.add_parser("status", help="Show whether the daily update is enabled and whether catalog data is stale")
    schedule_sub.add_parser("enable", help="Enable a daily local update. This is off until you run this command.")
    schedule_sub.add_parser("disable", help="Disable the daily local update")

    token_cmd = sub.add_parser("token", help="Set up, inspect, or remove your GitHub token")
    token_sub = token_cmd.add_subparsers(dest="token_cmd", required=True)
    token_setup = token_sub.add_parser("setup", help="Read a token from a hidden prompt, the environment, or GitHub CLI")
    token_setup.add_argument("--persist", action="store_true", help="Save the token in the OS keychain or a user-only file outside the project.")
    token_setup.add_argument("--from-env", action="store_true", help="Use GITHUB_TOKEN or GH_TOKEN.")
    token_setup.add_argument("--from-gh", action="store_true", help="Use the existing GitHub CLI login.")
    token_sub.add_parser("status", help="Show whether a token is configured. Never prints the token.")
    token_sub.add_parser("remove", help="Remove the session token and any saved token.")
    token_sub.add_parser("instructions", help="Print steps for a short-lived read-only public token.")

    detect = sub.add_parser("detect", help="Run the local engine on a JSONL sample file")
    detect.add_argument("samples")
    detect.add_argument("--out", default="-")

    ev = sub.add_parser("evaluate", help="Run positive and benign evaluation")
    ev.add_argument("--out", default=None)

    anon = sub.add_parser("anonymize", help="Write anonymized alerts locally; never sends them")
    anon.add_argument("alerts_json")
    anon.add_argument("--out", required=True)
    anon.add_argument("--salt", default="local-org-salt")

    analyze = sub.add_parser("analyze-logs", help="Analyze uploaded logs locally")
    analyze.add_argument("logs", nargs="+")
    analyze.add_argument("--log-type", default=None, help="Ignored. The analyzer detects the supported type from file content.")
    analyze.add_argument("--trust-forwarded-client", action="store_true", help="Use a trailing or forwarded client address only when the proxy is configured to record the real client IP.")
    analyze.add_argument("--investigation", default=None, help="Store the logs in this investigation and analyze the stored files.")
    analyze.add_argument("--out", default="-")

    investigations = sub.add_parser("investigations", help="List, rerun, or delete stored log investigations")
    investigations_sub = investigations.add_subparsers(dest="investigations_cmd", required=True)
    investigations_sub.add_parser("list", help="List stored investigations")
    inv_show = investigations_sub.add_parser("show", help="Show one stored investigation")
    inv_show.add_argument("investigation")
    inv_analyze = investigations_sub.add_parser("analyze", help="Rerun analysis on stored logs")
    inv_analyze.add_argument("investigation")
    inv_analyze.add_argument("--trust-forwarded-client", action="store_true")
    inv_analyze.add_argument("--out", default="-")
    inv_delete = investigations_sub.add_parser("delete", help="Delete stored logs and derived results")
    inv_delete.add_argument("investigation")

    community = sub.add_parser("refresh-community", help="Refresh the community threat-intel import")
    community.add_argument("--token", default=None, help="Prefer token setup, a hidden prompt, or GITHUB_TOKEN.")
    community.add_argument("--no-gh", action="store_true")
    community.add_argument("--no-incremental", action="store_true")

    offensive = sub.add_parser("refresh-offensive-agency", help="Download offensive.agency feeds and Sigma rules for local matching")
    offensive.add_argument("--no-incremental", action="store_true")

    merge_versions = sub.add_parser("merge-versions", help="Merge another version catalog into data/versions.json without dropping rows")
    merge_versions.add_argument("incoming")
    merge_versions.add_argument("--out", default=None)

    sub.add_parser("log-instructions", help="Print which logs to upload and why")

    serve_cmd = sub.add_parser("serve", help="Start the localhost log analyzer")
    serve_cmd.add_argument("--host", default="127.0.0.1")
    serve_cmd.add_argument("--port", type=int, default=8765)

    args = parser.parse_args(argv)
    root = Path(args.root).resolve() if getattr(args, "root", None) else repo_root()

    if args.cmd == "token":
        return _token_command(args, root)

    if args.cmd == "schedule":
        if args.schedule_cmd == "status":
            print(json.dumps(freshness(), indent=2))
            return 0
        if args.schedule_cmd == "enable":
            print(json.dumps(enable_daily_update(root), indent=2))
            return 0
        if args.schedule_cmd == "disable":
            print(json.dumps(disable_daily_update(), indent=2))
            return 0
        return 1

    if args.cmd == "update":
        client, source = _client_from_args(args, prompt=not args.no_prompt)
        print(f"Token source: {source}. The token value is not printed.", file=sys.stderr)
        try:
            summary = run_unified_update(
                root,
                client,
                incremental=not args.no_incremental,
                max_repos=args.max_repos,
                max_forks_per_seed=args.max_forks_per_seed,
                max_version_repos=args.max_version_repos,
                progress=_print_progress,
            )
        except GitHubAuthError as exc:
            print(json.dumps({"ok": False, "error": str(exc), "kept_previous": True}, indent=2))
            return 2
        except RateLimitExceeded as exc:
            print(json.dumps({
                "ok": False,
                "error": "GitHub rate limit stopped the update. The last good data was kept.",
                "rate_remaining": exc.remaining,
                "rate_reset": exc.reset_epoch,
                "kept_previous": True,
            }, indent=2))
            return 3
        if (summary.get("freshness") or {}).get("warning"):
            print(summary["freshness"]["warning"], file=sys.stderr)
        print(json.dumps(scrub(summary, [client.token] if client.token else None), indent=2))
        return 0

    if args.cmd == "collect":
        client, source = _client_from_args(args, prompt=False)
        print(f"Token source: {source}. The token value is not printed.", file=sys.stderr)
        collector = Collector(
            client,
            root,
            max_repos=args.max_repos,
            max_forks_per_seed=args.max_forks_per_seed,
            max_version_repos=args.max_version_repos,
        )
        try:
            report = collector.run(incremental=not args.no_incremental)
        except GitHubAuthError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            return 2
        print(json.dumps(scrub(report, [client.token] if client.token else None), indent=2))
        return 0

    if args.cmd == "refresh-community":
        client, source = _client_from_args(args, prompt=False)
        print(f"Token source: {source}. The token value is not printed.", file=sys.stderr)
        try:
            catalog = refresh_community_intel(client, root, incremental=not args.no_incremental)
        except GitHubAuthError as exc:
            print(json.dumps({"ok": False, "error": str(exc), "kept_previous": True}, indent=2))
            return 2
        summary = {
            "repository": catalog.get("repository"),
            "commit": catalog.get("commit"),
            "complete": catalog.get("complete"),
            "indicator_count": catalog.get("indicator_count") or len(catalog.get("indicators") or []),
            "duplicate_indicator_count": catalog.get("duplicate_indicator_count"),
            "version_link_count": len(catalog.get("version_links") or []),
            "rule_count": len(catalog.get("rules") or []),
            "refresh": catalog.get("refresh"),
            "missing": catalog.get("missing") or [],
            "files_failed": catalog.get("files_failed") or [],
        }
        print(json.dumps(scrub(summary, [client.token] if client.token else None), indent=2))
        return 0

    if args.cmd == "refresh-offensive-agency":
        catalog = refresh_offensive_agency(root, incremental=not args.no_incremental)
        print(json.dumps({
            "source": catalog.get("source"),
            "license": catalog.get("license"),
            "attribution": catalog.get("attribution"),
            "ref_day": catalog.get("ref_day"),
            "hosts_total": catalog.get("hosts_total"),
            "domains_total": catalog.get("domains_total"),
            "sigma_count": catalog.get("sigma_count"),
            "sigma_counts": catalog.get("sigma_counts"),
            "refresh": catalog.get("refresh"),
            "lookup_used": False,
        }, indent=2))
        return 0 if (catalog.get("refresh") or {}).get("status") != "failed_kept_previous" else 2

    if args.cmd == "detect":
        engine = DetectionEngine(root, load_decoys(root))
        alerts = [a.to_dict() for a in engine.evaluate_samples(load_jsonl(Path(args.samples)))]
        text = json.dumps(scrub({"alerts": alerts, "count": len(alerts)}), indent=2)
        if args.out == "-":
            print(text)
        else:
            Path(args.out).write_text(text + "\n", encoding="utf-8")
        return 0

    if args.cmd == "evaluate":
        report = evaluate(root)
        write_report(root, report)
        summary = {k: report[k] for k in (
            "detection_rate",
            "false_positive_rate",
            "positive_detected",
            "positive_samples",
            "benign_false_positives",
            "benign_samples",
            "sentinel_executed",
            "splunk_executed",
        )}
        print(json.dumps(summary, indent=2))
        return 0

    if args.cmd == "anonymize":
        payload = json.loads(Path(args.alerts_json).read_text(encoding="utf-8"))
        alerts = payload.get("alerts") or payload
        export_anonymized(alerts, Path(args.out), args.salt)
        print(f"wrote {args.out} (local only, nothing was sent)")
        return 0

    if args.cmd == "analyze-logs":
        paths: list[Path] = []
        for item in args.logs:
            path = Path(item)
            if path.is_dir():
                paths.extend(sorted(child for child in path.iterdir() if child.is_file()))
            else:
                paths.append(path)
        missing = [str(path) for path in paths if not path.is_file()]
        if missing:
            print(json.dumps({"error": "These log paths were not found.", "missing": missing}, indent=2))
            return 2
        conn = open_store()
        try:
            investigation_id = create_investigation(conn, args.investigation, args.investigation)
            rejected = ingest_paths(
                conn,
                investigation_id,
                paths,
                trust_forwarded_client=bool(args.trust_forwarded_client),
            )
        finally:
            conn.close()
        result = analyze_investigation(
            root,
            investigation_id,
            trust_forwarded_client=bool(args.trust_forwarded_client),
        )
        for item in rejected or result.get("rejected_files") or []:
            print(f"Rejected {item.get('filename')}: {item.get('reason')}", file=sys.stderr)
        if result.get("partial"):
            print("Combined result is partial because one or more files were rejected or some lines could not be parsed.", file=sys.stderr)
        print(f"Investigation {investigation_id} stored locally.", file=sys.stderr)
        text = json.dumps(scrub(result), indent=2)
        if args.out == "-":
            print(text)
        else:
            Path(args.out).write_text(text + "\n", encoding="utf-8")
        return 0

    if args.cmd == "investigations":
        conn = open_store()
        try:
            if args.investigations_cmd == "list":
                print(json.dumps(scrub({"investigations": list_investigations(conn)}), indent=2))
                return 0
            if args.investigations_cmd == "show":
                summary = investigation_summary(conn, args.investigation)
                if summary is None:
                    print(json.dumps({"error": "Investigation not found."}, indent=2))
                    return 2
                print(json.dumps(scrub(summary), indent=2))
                return 0
            if args.investigations_cmd == "delete":
                deleted = delete_investigation(conn, args.investigation)
                print(json.dumps({"deleted": deleted, "investigation": args.investigation}, indent=2))
                return 0 if deleted else 2
        finally:
            conn.close()
        if args.investigations_cmd == "analyze":
            try:
                result = analyze_investigation(
                    root,
                    args.investigation,
                    trust_forwarded_client=bool(args.trust_forwarded_client),
                )
            except KeyError:
                print(json.dumps({"error": "Investigation not found."}, indent=2))
                return 2
            text = json.dumps(scrub(result), indent=2)
            if args.out == "-":
                print(text)
            else:
                Path(args.out).write_text(text + "\n", encoding="utf-8")
            return 0
        return 1

    if args.cmd == "merge-versions":
        existing_path = root / "data" / "versions.json"
        existing = json.loads(existing_path.read_text(encoding="utf-8")) if existing_path.exists() else {"versions": []}
        incoming = json.loads(Path(args.incoming).read_text(encoding="utf-8"))
        if isinstance(incoming, list):
            incoming = {"versions": incoming}
        merged = merge_catalog_documents(existing, incoming)
        out = Path(args.out) if args.out else existing_path
        out.write_text(json.dumps(merged, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if out == existing_path:
            (root / "VERSIONS.md").write_text(render_versions_markdown(merged), encoding="utf-8")
        print(json.dumps({"wrote": str(out), "counts": merged.get("counts"), "complete": merged.get("complete")}, indent=2))
        return 0

    if args.cmd == "log-instructions":
        print(json.dumps(instructions_payload(), indent=2))
        return 0

    if args.cmd == "serve":
        httpd = serve(root, host=args.host, port=args.port)
        print(f"Local log analyzer: http://{args.host}:{args.port}/")
        print("Logs stay on this computer. A GitHub token is optional and is used only for catalog updates.")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("stopped")
        return 0

    return 1


def _token_command(args: argparse.Namespace, root: Path) -> int:
    if args.token_cmd == "instructions":
        print(json.dumps(token_instructions(), indent=2))
        return 0
    if args.token_cmd == "status":
        print(json.dumps(status(), indent=2))
        return 0
    if args.token_cmd == "remove":
        print(json.dumps(remove_token(), indent=2))
        return 0
    if args.token_cmd == "setup":
        token = None
        source = "none"
        if args.from_env:
            resolved = resolve_token(allow_stored=False, allow_gh=False, allow_prompt=False)
            token, source = resolved.token, resolved.source
        elif args.from_gh:
            resolved = resolve_token(allow_env=False, allow_stored=False, allow_gh=True, allow_prompt=False)
            token, source = resolved.token, resolved.source
        else:
            resolved = resolve_token(allow_env=False, allow_stored=False, allow_gh=False, allow_prompt=True)
            token, source = resolved.token, resolved.source
        if not token:
            print(json.dumps({"ok": False, "error": "No token was provided.", "source": source}, indent=2))
            return 2
        set_session_token(token)
        storage = "memory"
        if args.persist:
            storage = store_persistent(token, project_root=root)
        print(json.dumps({
            "ok": True,
            "source": source,
            "persistent": bool(args.persist),
            "storage": storage,
            "note": "The token value was not printed. Session use lasts only for this process unless you persist it.",
        }, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
