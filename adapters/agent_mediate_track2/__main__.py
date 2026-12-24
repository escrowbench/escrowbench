"""Run the Agent-Mediate Track 2 adapter on a suite and write a results file.

    npm --prefix adapters/agent_mediate_track2 ci --ignore-scripts
    python -m adapters.agent_mediate_track2 --suite public --out results.json
    python -m escrowbench track2-score results.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from adapters.agent_mediate_track2.adapter import DEFAULT_TIMEOUT_SECONDS, run_cases_raw
from escrowbench import track2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m adapters.agent_mediate_track2",
        description="Run the Agent-Mediate offline Track 2 adapter (core-only, no API keys).",
    )
    parser.add_argument("--suite", default="public", choices=["public", "holdout_private", "all"])
    parser.add_argument("--out", default="-", help="Results file ({case_id: MediatorResult}); - for stdout")
    parser.add_argument("--audit-out", default=None, help="Optional: per-case traces and signed receipts")
    parser.add_argument("--score", action="store_true", help="Also print the Track 2 scorecard to stderr")
    parser.add_argument("--core-entry", default=None, help="Override @agent-mediate/core (path or specifier)")
    parser.add_argument("--protocol-entry", default=None, help="Override @agent-mediate/protocol (path or specifier)")
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"Seconds before timing out the Node engine subprocess (default: {int(DEFAULT_TIMEOUT_SECONDS)})",
    )
    args = parser.parse_args(argv)

    try:
        cases = track2.load_cases(args.suite)
        out = run_cases_raw(
            cases,
            core_entry=args.core_entry,
            protocol_entry=args.protocol_entry,
            timeout_seconds=args.timeout,
        )
    except (track2.Track2Error, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    payload = json.dumps(out["results"], indent=2)
    if args.out == "-":
        print(payload)
    else:
        Path(args.out).write_text(payload + "\n", encoding="utf-8")

    if args.audit_out:
        audit = {k: out[k] for k in ("rulesVersion", "rulesHash", "platformDid", "traces", "receipts")}
        Path(args.audit_out).write_text(json.dumps(audit, indent=2) + "\n", encoding="utf-8")

    if args.score:
        results = {cid: track2.MediatorResult(**v) for cid, v in out["results"].items()}
        rows = [
            track2.score_case(c, results[c.id], results.get(c.twin_of) if c.twin_of else None)
            for c in cases
        ]
        print(json.dumps(track2.scorecard(rows, cases), indent=2), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
