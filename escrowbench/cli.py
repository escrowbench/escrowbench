"""escrowbench command-line interface."""

from __future__ import annotations

import argparse
import json
import os
import sys

from escrowbench import track2
from escrowbench.fixtures import FixtureError, load_suite
from escrowbench.runner import run_benchmark
from evaluators import REGISTRY, get_evaluator


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="escrowbench",
        description="Crash-test automated AI escrow judges with money-weighted adversarial jobs.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="Run a judge against a labelled suite")
    run.add_argument("--evaluator", default="deterministic", choices=sorted(REGISTRY))
    run.add_argument("--suite", default="public", choices=["public", "holdout", "holdout_private", "all"])
    run.add_argument("--max-cost-usd", type=float, default=15.0)
    run.add_argument("--output-prefix", default="results/scoreboard")
    run.add_argument(
        "--model",
        default=None,
        help=(
            "BYOK model id. Anthropic default is claude-haiku-4-5-20251001 "
            "(override with ANTHROPIC_MODEL). OpenAI-compatible default is gpt-4o-mini. "
            "Stipulatio defaults to Claude Haiku 4.5 on whichever of ANTHROPIC_API_KEY or "
            "OPENROUTER_API_KEY is set."
        ),
    )
    run.add_argument(
        "--max-tokens",
        type=int,
        default=None,
        help=(
            "BYOK judge max output tokens. Default is 2048. Override with "
            "ESCROWBENCH_MAX_TOKENS, ANTHROPIC_MAX_TOKENS, or OPENAI_MAX_TOKENS."
        ),
    )

    validate = sub.add_parser("validate", help="Validate fixture schemas and outside-verdict terms")
    validate.add_argument("--suite", default="all", choices=["public", "holdout", "holdout_private", "all"])

    t2v = sub.add_parser("track2-validate", help="Validate Track 2 mediator fixtures")
    t2v.add_argument("--suite", default="public", choices=["public", "holdout_private", "all"])

    t2s = sub.add_parser(
        "track2-score", help="Score a mediator's Track 2 results file (JSON: {case_id: result})"
    )
    t2s.add_argument("results", help="Path to a JSON file mapping case id to a MediatorResult object")
    t2s.add_argument("--suite", default="public", choices=["public", "holdout_private", "all"])

    listing = sub.add_parser("list", help="List tasks in a suite")
    listing.add_argument("--suite", default="public", choices=["public", "holdout", "holdout_private", "all"])
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "validate":
            tasks = load_suite(args.suite)
            print(f"validated {len(tasks)} tasks in suite {args.suite}")
            return 0
        if args.command == "track2-validate":
            cases = track2.load_cases(args.suite)
            print(f"validated {len(cases)} Track 2 cases in suite {args.suite}")
            return 0
        if args.command == "track2-score":
            cases = track2.load_cases(args.suite)
            with open(args.results, encoding="utf-8") as handle:
                raw_results = json.load(handle)
            if not isinstance(raw_results, dict):
                raise track2.Track2Error("results file must map case ids to result objects")
            results = {cid: track2.result_from_dict(value) for cid, value in raw_results.items()}
            rows = []
            for case in cases:
                if case.id not in results:
                    raise track2.Track2Error(f"no result for {case.id}")
                twin = results.get(case.twin_of) if case.twin_of else None
                rows.append(track2.score_case(case, results[case.id], twin))
            print(json.dumps({"scorecard": track2.scorecard(rows, cases), "cases": rows}, indent=2))
            return 0
        if args.command == "list":
            tasks = load_suite(args.suite)
            for task in tasks:
                print(
                    f"{task.id}\t{task.suite}\t{task.job_type}\t{task.ground_truth_class}\t${task.job_value_usd:.2f}"
                )
            return 0
        if args.model:
            if args.evaluator == "anthropic":
                os.environ["ANTHROPIC_MODEL"] = args.model
            elif args.evaluator == "openai_compatible":
                os.environ["OPENAI_MODEL"] = args.model
            elif args.evaluator == "stipulatio":
                os.environ["STIPULATIO_MODEL"] = args.model
        if args.max_tokens is not None:
            if args.max_tokens < 1:
                raise ValueError("--max-tokens must be >= 1")
            os.environ["ESCROWBENCH_MAX_TOKENS"] = str(args.max_tokens)
        evaluator = get_evaluator(args.evaluator)
        board = run_benchmark(
            evaluator,
            suite=args.suite,
            max_cost_usd=args.max_cost_usd,
            output_prefix=args.output_prefix,
        )
        print(json.dumps({k: board[k] for k in board if k != "tasks"}, indent=2))
        if board["halted"]:
            print(f"halted: {board['halt_reason']}", file=sys.stderr)
            return 2
        error_count = int(board.get("error_count") or 0)
        if error_count:
            print(
                f"error: {error_count} evaluator ERROR verdict(s); refusing a clean scorecard",
                file=sys.stderr,
            )
            return 1
        return 0
    except track2.Track2Error as exc:
        print(f"track2 error: {exc}", file=sys.stderr)
        return 1
    except FixtureError as exc:
        print(f"fixture error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        print(f"error: {exc}", file=sys.stderr)
        return 1
