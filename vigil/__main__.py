"""Command-line interface for running Vigil, ingesting log files, validating rules, and simulating attacks."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import uvicorn

from vigil.config import Settings
from vigil.engine import DetectionEngine
from vigil.parsers import SUPPORTED_SOURCES
from vigil.rules import parse_rule_yaml
from vigil.simulator import SCENARIOS, run_scenario


def _cmd_serve(args: argparse.Namespace) -> int:
    settings = Settings.from_env()
    if args.host:
        settings.host = args.host
    if args.port:
        settings.port = args.port
    if args.db:
        settings.db_path = Path(args.db)
    if args.no_seed:
        settings.auto_seed = False
    if args.simulate_live:
        settings.simulator_enabled = True

    from vigil.api import create_app

    app = create_app(settings)
    print(f"Starting Vigil Threat Detection Engine at http://{settings.host}:{settings.port}")
    uvicorn.run(app, host=settings.host, port=settings.port, log_level="info")
    return 0


def _cmd_ingest(args: argparse.Namespace) -> int:
    settings = Settings.from_env()
    if args.db:
        settings.db_path = Path(args.db)
    engine = DetectionEngine(settings)
    try:
        total_ingested = 0
        total_errors = 0
        total_alerts = 0
        for file_path in args.files:
            path = Path(file_path)
            if not path.exists():
                print(f"[error] File not found: {path}", file=sys.stderr)
                return 1
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            res = engine.ingest_raw_lines(lines, source_type=args.source_type, default_host=args.host)
            total_ingested += res["ingested"]
            total_errors += res["parse_errors"]
            total_alerts += res["alerts_triggered"]
            print(
                f"[ok] {path.name}: ingested={res['ingested']} parse_errors={res['parse_errors']} alerts={res['alerts_triggered']}"
            )
        print(json.dumps({"ingested": total_ingested, "parse_errors": total_errors, "alerts": total_alerts}))
        return 0
    finally:
        engine.close()


def _cmd_simulate(args: argparse.Namespace) -> int:
    settings = Settings.from_env()
    if args.db:
        settings.db_path = Path(args.db)
    engine = DetectionEngine(settings)
    try:
        result = run_scenario(engine, args.scenario)
        print(json.dumps(result, indent=2))
        return 0
    finally:
        engine.close()


def _cmd_validate_rules(args: argparse.Namespace) -> int:
    rules_dir = Path(args.rules_dir)
    if not rules_dir.exists():
        print(f"[error] Rules directory not found: {rules_dir}", file=sys.stderr)
        return 1
    files = sorted(rules_dir.glob("*.y*ml"))
    if not files:
        print(f"[error] No YAML rule files found in {rules_dir}", file=sys.stderr)
        return 1

    ok = 0
    failed = 0
    seen_ids: set[str] = set()
    for path in files:
        try:
            rule = parse_rule_yaml(path.read_text(encoding="utf-8"), file_path=path)
            if rule.id in seen_ids:
                raise ValueError(f"Duplicate rule id '{rule.id}'")
            seen_ids.add(rule.id)
            print(f"[valid] {path.name} -> {rule.id} ({rule.rule_type.value}, {rule.severity.value})")
            ok += 1
        except Exception as exc:
            print(f"[invalid] {path.name}: {exc}", file=sys.stderr)
            failed += 1

    print(f"Summary: {ok} valid, {failed} invalid")
    return 1 if failed else 0


def _cmd_tail(args: argparse.Namespace) -> int:
    import time

    path = Path(args.file)
    if not path.exists():
        print(f"[error] File not found: {path}", file=sys.stderr)
        return 1
    settings = Settings.from_env()
    if args.db:
        settings.db_path = Path(args.db)
    engine = DetectionEngine(settings)
    print(f"Tailing {path} (source_type={args.source_type})... Press Ctrl+C to stop.")
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            if not args.from_start:
                handle.seek(0, 2)
            while True:
                line = handle.readline()
                if not line:
                    time.sleep(0.25)
                    continue
                res = engine.ingest_raw_lines(
                    [line], source_type=args.source_type, default_host=args.host
                )
                if res["alerts_triggered"]:
                    print(
                        f"[alert] triggered={res['alerts_triggered']} ids={','.join(res['alert_ids'])}"
                    )
    except KeyboardInterrupt:
        print("\nStopped tailing.")
        return 0
    finally:
        engine.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vigil", description="Vigil Threat Detection Engine CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Start the Vigil API and real-time web dashboard.")
    p_serve.add_argument("--host", default=None)
    p_serve.add_argument("--port", type=int, default=None)
    p_serve.add_argument("--db", default=None)
    p_serve.add_argument("--no-seed", action="store_true", help="Do not seed demo incidents on empty DB.")
    p_serve.add_argument("--simulate-live", action="store_true", help="Stream background benign telemetry.")
    p_serve.set_defaults(func=_cmd_serve)

    p_ingest = sub.add_parser("ingest", help="Ingest raw log files into the detection engine.")
    p_ingest.add_argument("files", nargs="+", help="One or more log file paths.")
    p_ingest.add_argument("--source-type", choices=SUPPORTED_SOURCES, default="auto")
    p_ingest.add_argument("--host", default=None, help="Override host field for ingested records.")
    p_ingest.add_argument("--db", default=None)
    p_ingest.set_defaults(func=_cmd_ingest)

    p_tail = sub.add_parser("tail", help="Continuously tail a live log file and evaluate events.")
    p_tail.add_argument("file", help="Path to log file (e.g., /var/log/auth.log).")
    p_tail.add_argument("--source-type", choices=SUPPORTED_SOURCES, default="auto")
    p_tail.add_argument("--host", default=None, help="Override host field for tailed records.")
    p_tail.add_argument("--from-start", action="store_true", help="Read existing lines before tailing.")
    p_tail.add_argument("--db", default=None)
    p_tail.set_defaults(func=_cmd_tail)

    p_sim = sub.add_parser("simulate", help="Run a synthetic attack scenario against Vigil.")
    p_sim.add_argument("scenario", choices=list(SCENARIOS.keys()), default="all", nargs="?")
    p_sim.add_argument("--db", default=None)
    p_sim.set_defaults(func=_cmd_simulate)

    p_val = sub.add_parser("validate-rules", help="Validate all YAML detection rules in a directory.")
    p_val.add_argument("--rules-dir", default="rules")
    p_val.set_defaults(func=_cmd_validate_rules)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
