"""Command line: triage a log file and print the strict JSON incident report.

    triage --logs samples/db-pool-exhaustion.log
    triage --logs app.log --env staging --service orders-api --since 2026-12-05T02:00:00Z
    kubectl logs deploy/orders-api | triage --logs - --offline --out report.json
    triage --logs app.log --webhook        # also POST the signed report to WEBHOOK_URL

Gemini is used when GEMINI_API_KEY is set (environment or `.env`), unless `--offline` is given.
The report goes to stdout (or `--out`); a one-line summary goes to stderr.
Exit codes: 0 report written, 1 webhook not delivered, 2 bad input.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from triage.config import load_settings
from triage.engine import triage
from triage.llm import gemini_reasoner
from triage.schema import IncidentReport, UserContext
from triage.webhook import deliver


def build_parser() -> argparse.ArgumentParser:
    """The `triage` argument parser; every option maps to a `UserContext` field or an output choice."""
    parser = argparse.ArgumentParser(prog="triage", description="Correlate noisy logs to a cited runbook fix.")
    parser.add_argument("--logs", required=True, help="log file to analyse, or - to read stdin")
    parser.add_argument("--runbooks", type=Path, help="runbook directory (default: RUNBOOK_DIR or ./runbooks)")
    parser.add_argument("--env", choices=["prod", "staging", "dev"], default="prod", help="environment (default: prod)")
    parser.add_argument("--service", help="the service you believe is affected")
    parser.add_argument("--change-note", help="a recent deploy or change, in a few words")
    parser.add_argument("--since", help="ISO-8601 time; earlier log lines are ignored")
    parser.add_argument("--until", help="ISO-8601 time; later log lines are ignored")
    parser.add_argument("--offline", action="store_true", help="never call Gemini; use the offline engine")
    parser.add_argument("--out", type=Path, help="write the JSON report to this file instead of stdout")
    parser.add_argument("--webhook", action="store_true", help="POST the signed report to WEBHOOK_URL")
    return parser


def summary_line(report: IncidentReport) -> str:
    """A one-line verdict for the terminal."""
    incident = report.incident
    steps = f"{len(report.remediation_checklist)} cited steps, {report.mode}"
    return f"{report.report_id} {incident.severity} {incident.status}: {incident.title} ({steps})"


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return the exit code."""
    args = build_parser().parse_args(argv)
    settings = load_settings()
    try:
        context = UserContext(
            environment=args.env,
            affected_service=args.service,
            change_note=args.change_note,
            window_start=args.since,
            window_end=args.until,
        )
        text = sys.stdin.read() if args.logs == "-" else Path(args.logs).read_text(encoding="utf-8")
        reasoner = None if args.offline else gemini_reasoner(settings)
        report = triage(text, args.runbooks or settings.runbook_dir, context, reasoner)
    except (OSError, ValueError) as error:  # unreadable file, bad UTF-8, oversized log, bad context
        print(f"triage: error: {error}", file=sys.stderr)
        return 2

    payload = report.model_dump_json(indent=2) + "\n"
    if args.out:
        args.out.write_text(payload, encoding="utf-8")
    else:
        sys.stdout.write(payload)
    print(summary_line(report), file=sys.stderr)
    if report.fallback_reason:
        print(f"triage: Gemini fallback: {report.fallback_reason}", file=sys.stderr)
    if args.webhook:
        delivery = deliver(report, settings)
        print(f"triage: webhook {delivery.detail}", file=sys.stderr)
        if not delivery.delivered:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
