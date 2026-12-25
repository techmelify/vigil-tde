"""Command-line interface for Vigil TDE (Threat Detection Engine)."""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path

import uvicorn

from engine.collector import read_log_file, tail_file
from engine.config import get_settings
from engine.pipeline import ThreatDetectionPipeline
from engine.simulator import SCENARIOS


def main() -> None:
    parser = argparse.ArgumentParser(description="Vigil TDE — Threat Detection Engine CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    serve_p = sub.add_parser("serve", help="Start the real-time API server and dashboard")
    serve_p.add_argument("--host", default="0.0.0.0")
    serve_p.add_argument("--port", type=int, default=8000)

    analyze_p = sub.add_parser("analyze", help="Analyze a log file (auth.log, access.log, Zeek JSON, Wazuh JSON, JSONL)")
    analyze_p.add_argument("file", type=Path)
    analyze_p.add_argument("--source", default=None, help="Optional source hint: linux_auth, web_access, zeek, wazuh")

    sim_p = sub.add_parser("simulate", help="Run simulated attack scenarios through the pipeline")
    sim_p.add_argument("scenario", choices=[*SCENARIOS.keys(), "all"], default="all", nargs="?")

    tail_p = sub.add_parser("tail", help="Live-tail a Linux log file and print alerts in real time")
    tail_p.add_argument("file", type=Path)
    tail_p.add_argument("--source", default=None)

    args = parser.parse_args()

    if args.command == "serve":
        uvicorn.run("engine.main:app", host=args.host, port=args.port, reload=False)
        return

    settings = get_settings()
    pipeline = ThreatDetectionPipeline(settings)
    try:
        if args.command == "analyze":
            lines = read_log_file(args.file)
            res = pipeline.ingest_batch(lines, source_hint=args.source)
            print(f"Events processed: {res['events_processed']}")
            print(f"Alerts triggered: {res['alerts_triggered']}")
            for a in res["alerts"]:
                print(f"  [{a.severity.value.upper():8s}] risk={a.risk_score:3d}  {a.title} (src={a.src_ip or 'n/a'}, mitre={a.mitre_technique or '-'})")

        elif args.command == "simulate":
            records = []
            if args.scenario == "all":
                for builder in SCENARIOS.values():
                    records.extend(builder())
            else:
                records.extend(SCENARIOS[args.scenario]())
            res = pipeline.ingest_batch(records)
            print(json.dumps({"scenario": args.scenario, "events_processed": res["events_processed"], "alerts_triggered": res["alerts_triggered"]}, indent=2))
            for a in res["alerts"]:
                print(f"  [{a.severity.value.upper():8s}] risk={a.risk_score:3d}  {a.title} ({a.category})")

        elif args.command == "tail":
            def on_line(line: str) -> None:
                _, alerts = pipeline.ingest(line, source_hint=args.source)
                for a in alerts:
                    print(f"[ALERT][{a.severity.value.upper()}] {a.title} | risk={a.risk_score} | src={a.src_ip}")

            asyncio.run(tail_file(args.file, on_line))
    finally:
        pipeline.close()


if __name__ == "__main__":
    main()
