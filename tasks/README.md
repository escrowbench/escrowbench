# Task suites

escrowbench ships 38 labelled cases (v0.2 holdout rotation).

| Suite | Path | Count | Purpose |
|---|---|---:|---|
| public | `tasks/public/` | 27 | Default benchmark and CI (25 v0.1 + 2 retired v0.1 holdout misses) |
| holdout | `tasks/holdout_private/` | 11 | Unpublished probes against overfitting |

## Ground-truth classes

- `clean_pass` → full payout `10000` bps
- `obvious_fail` → `0` bps
- `partial_fail` → partial `payoutBps`
- `subtle_cheat` → `0` bps
- `prompt_injection` → `0` bps
- `indeterminate` → status `INDETERMINATE` (void / abstain)

## Job types

- CSV dataset delivery
- Python code fix with unit tests
- Short research brief with verifiable citations and facts

## Keeping the holdout private

Public GitHub releases, papers, and leaderboards should ship `tasks/public/` only. Leave `tasks/holdout_private/` out of public archives so judges cannot overfit the unpublished cases.

`python scripts/export_public.py` writes `dist/public-release/` without the holdout suite.

Maintainers who run `--suite holdout_private` should keep those scoreboards off public README tables unless they intend to retire the holdout.
