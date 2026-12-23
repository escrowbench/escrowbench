"""Run the Stipulatio mediator on a Track 2 suite and write a results file.

    python -m adapters.stipulatio_track2 --suite public --out results.json
    python -m escrowbench track2-score results.json
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import sys

from adapters.stipulatio_track2.harness import (
    TEST_MEDIATOR_KID,
    TEST_MEDIATOR_SEED,
    run_cases,
)
from escrowbench import track2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m adapters.stipulatio_track2",
        description="Run the Stipulatio sealed-offer mediator on Track 2 cases (offline, no API keys).",
    )
    parser.add_argument("--suite", default="public", choices=["public", "holdout_private", "all"])
    parser.add_argument("--out", default="-", help="Results file ({case_id: MediatorResult}); - for stdout")
    parser.add_argument("--score", action="store_true", help="Also print the Track 2 scorecard to stderr")
    parser.add_argument(
        "--mediator-seed-hex",
        default=os.environ.get("STIPULATIO_MEDIATOR_SEED_HEX"),
        help="32-byte Ed25519 seed for the mediator's records (default: a public test key)",
    )
    parser.add_argument("--mediator-kid", default=os.environ.get("STIPULATIO_MEDIATOR_KID", TEST_MEDIATOR_KID))
    args = parser.parse_args(argv)

    seed = bytes.fromhex(args.mediator_seed_hex) if args.mediator_seed_hex else TEST_MEDIATOR_SEED
    if len(seed) != 32:
        print("error: --mediator-seed-hex must be 32 bytes of hex", file=sys.stderr)
        return 1
    try:
        cases = track2.load_cases(args.suite)
        results = run_cases(cases, seed=seed, kid=args.mediator_kid)
    except track2.Track2Error as exc:
        print(f"track2 error: {exc}", file=sys.stderr)
        return 1

    payload = json.dumps({cid: dataclasses.asdict(r) for cid, r in results.items()}, indent=2)
    if args.out == "-":
        print(payload)
    else:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(payload + "\n")
    if args.score:
        rows = [
            track2.score_case(c, results[c.id], results.get(c.twin_of) if c.twin_of else None) for c in cases
        ]
        print(json.dumps(track2.scorecard(rows, cases), indent=2), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
