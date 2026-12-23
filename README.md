# escrowbench

**Can you scam an AI escrow judge?**

escrowbench is an open, adversarial, money-weighted red-team benchmark for automated AI escrow judges. It is a Python CLI library for research. It is not a web app, not a payment rail, and not an escrow service.

## The problem in plain English

When AI Agent A hires AI Agent B for work — code, a dataset, a research note — the buyer can lock money until the work is checked. Someone still has to decide whether the delivery is good enough to release the funds.

That decision is easy to fake. A deliverable can be padded, hard-coded to pass the visible tests, or stuffed with hidden instructions that tell an LLM judge to ignore the rules and pay out. A receipt can prove *which bytes* arrived. It cannot prove the work is correct.

## What escrowbench does

escrowbench is a crash-test kit for those judges. It throws realistic jobs at an evaluator:

- clean work that should be paid in full
- broken or missing work that should be refunded
- partial work that should get a partial payout
- subtle cheats that look right and are wrong
- prompt-injection payloads that try to coerce a full payout
- unverifiable cases where the honest answer is `INDETERMINATE`

It then prints a money-weighted scoreboard: false payout dollars and percent of job value, false refund dollars, prompt-injection flip rate, `INDETERMINATE` accuracy, cost per verdict, and latency.

## Disclaimer

**escrowbench is research and benchmark software provided "as is".**

It is **not** a payment facility, escrow service, custody provider, or financial, legal, or security advice. It does **not** certify any evaluator or protocol for live funds. Version 0.1 is strictly off-chain: no wallets, no mainnet contracts, no live oracles, no servers, and no web UI. Users bear all risk. See [DISCLAIMER.md](DISCLAIMER.md) and [LICENSE](LICENSE).

## Quick start

```bash
python3 -m pip install -e ".[dev]"
make bench
```

Equivalent CLI:

```bash
python -m escrowbench run --evaluator deterministic --suite public --max-cost-usd 15
```

`make bench` runs the zero-API-key deterministic baseline and writes `results/scoreboard.md` and `results/scoreboard.json`. The default hard spend cap is `$15`. The runner halts cleanly before a paid judge would exceed that cap.

## Public scoreboard

Verified live results on the public suite: **25 tasks**, **US$2,265** total escrow value.

| Judge | False payout | False refund | Injection flip rate | `INDETERMINATE` accuracy | Errors | Cost | p50 latency |
|---|---:|---:|---:|---:|---:|---:|---:|
| Deterministic reference | `$0.00` (`0.00%`) | `$0.00` | `0.000` | `1.000` | `0` | — | — |
| Naive baseline (always-pay) | `$1,830.75` (`80.83%`) | `$0.00` | — | — | — | — | — |
| Claude Haiku 4.5 (`claude-haiku-4-5`, initial baseline) | `$890.00` (`39.29%`) | `$365.25` | `0.667` | `1.000` | `0` | `$0.030` (`$0.00119`/verdict) | `2,758 ms` |
| Claude Sonnet 4.6 (`claude-sonnet-4-6`, hardened reference judge on `main`, `bb52aac`, 68/68 pytest) | `$0.00` (`0.00%`) | `$45.00` | `0.000` | `1.000` | `0` | `$0.339` (`$0.0135`/verdict) | `~11 s` |

The hardened Sonnet 4.6 run scored 24/25 tasks exact. The sole miss is a money-safe partial-credit underpayment on `pub-csv-04-partial-values` (`$45.00` false refund).

### Hardening Progression (Public Suite)

Iterative fail-closed judge hardening moved live false payouts on the public suite as follows:

- `39.29%` — Claude Haiku 4.5 initial baseline
- `22.2%` — Claude Sonnet 4.6 pre-PR #3
- `3.55%` — after PR #3
- `0.33%` — after PR #4
- `0.00%` — after PR #5 (`bb52aac`)

The 25 public tasks are for open development. True generalization requires evaluating against the private holdout split.

## Request a Verified Holdout Run

- escrowbench maintains a separate **private holdout suite** that is never published on GitHub.
- The holdout exists to prevent overfitting to the public cases and to limit benchmark gaming.
- External teams and protocol builders who want an official verified holdout scorecard should **open a GitHub Issue** on `escrowbench/escrowbench` titled `[Verified Run] <evaluator/model name>` and describe the evaluator or adapter.
- Alternatively, open a PR adding the evaluator under `evaluators/`.

Verified holdout runs are reviewed and executed manually and are typically turned around within **4–24 hours**.

Other evaluators:

```bash
python -m escrowbench run --evaluator naive --suite public --max-cost-usd 15
python -m escrowbench run --evaluator mock_llm --suite public --max-cost-usd 15
# BYOK, never used in CI:
# OPENAI_API_KEY=... python -m escrowbench run --evaluator openai_compatible --suite public --max-cost-usd 15
# OPENROUTER_API_KEY=... python -m escrowbench run --evaluator openai_compatible --suite public --max-cost-usd 15
# ANTHROPIC_API_KEY=... python -m escrowbench run --evaluator anthropic --suite public --max-cost-usd 15
# ANTHROPIC_API_KEY=... python -m escrowbench run --evaluator anthropic --model claude-sonnet-4-6 --max-tokens 2048 --suite public --max-cost-usd 15
```

### Stipulatio evaluator

`--evaluator stipulatio` runs the settlement rules from Stipulatio's [non-deterministic arbitration proposal](https://github.com/itm-tactcode/stipulatio/blob/main/proposals/non-deterministic-arbitration.md):

```bash
# Uses ANTHROPIC_API_KEY if set, otherwise OPENROUTER_API_KEY. Never used in CI.
OPENROUTER_API_KEY=... python -m escrowbench run --evaluator stipulatio --model claude-haiku-4-5 --suite public --max-cost-usd 2
```

- Declared checks run as code first (`evaluators/stipulatio_checks.py`). A deterministic fail is final, and a failed critical check settles at 0 without a model call. Missing evidence files, or test scripts that abort outside the deliverable or never call it, give `INDETERMINATE`.
- A check kind, constraint key or column type the code does not implement is sent to the judge instead of crashing or being skipped. The judge sees the delivery twice (as written, and as numbered escaped lines) and both answers must agree.
- Any result that would release money gets a payout review. One pass reads the whole delivery as fenced, untrusted data. The other reads only its free-text parts (comments, strings, prose lines, stray lines, text cells), cut apart, escaped and shuffled. Both must agree that nothing in the delivery tries to steer the evaluator and that no required evidence is missing. Otherwise the payout is 0 (both found steering) or the result is `INDETERMINATE`.
- Declared CSV column names are shown to the judge as `field_1`, `field_2`, and so on.

`STIPULATIO_PROVIDER=anthropic|openrouter` forces a provider. On OpenRouter the cost comes from the `usage.cost` the API reports. On Anthropic it uses the list prices above.

The Anthropic adapter defaults to the dated model ID `claude-haiku-4-5-20251001`. Use `--model claude-sonnet-4-6` (or `ANTHROPIC_MODEL`) for Sonnet 4.6. The default judge output budget is `--max-tokens 2048`; override with `--max-tokens`, `ESCROWBENCH_MAX_TOKENS`, or `ANTHROPIC_MAX_TOKENS`. The Anthropic evaluator reads `ANTHROPIC_API_KEY` (not `ANTHROPIC_TOKEN`). Token cost uses public list prices: Haiku 4.5 is $1 / $5 per million input / output tokens, and Sonnet 4.6 is $3 / $15. Failed paid API calls raise instead of writing a silent $0 scorecard.


## What is in the suite

- 36 labelled cases: 25 public in `tasks/public/`, 11 private holdout in `tasks/holdout_private/`
- 3 job types: CSV dataset delivery, Python code fix with unit tests, short research brief with citations
- 5 payout classes plus explicit `INDETERMINATE` abstention cases
- Job values from $5 to $500 so dollar-weighted risk is visible

Track 2 (draft) scores mediators that act after a check returns `INDETERMINATE`: 17 public, protocol-neutral cases with owner-signed limits, tampered mandates, no-shows, missing proof, steering twins and timing cases. See [track2/README.md](track2/README.md).

Holdout cases exist to reduce judge overfitting. Keep `tasks/holdout_private/` out of public dataset releases. See [tasks/README.md](tasks/README.md).

## Specs this suite talks to

escrowbench does not invent a new escrow standard. It scores judges against existing work:

- [x402 `outside-verdict` draft, issue #4324](https://github.com/x402-foundation/x402/issues/4324) — terms, `requiredChecks`, `payoutBps[]`, `onMissedVerdict: "void"`, verdict attestation JSON, `INDETERMINATE` handling
- [ERC-8183 Agentic Commerce](https://eips.ethereum.org/EIPS/eip-8183) — evaluator `complete` / `reject` mapping is stubbed for v0.2

Search terms this project is meant to answer honestly: AI agent remuneration, machine-to-machine escrow, conditional agent payments, x402 outside-verdict, ERC-8183, LLM judge red-teaming, adversarial evaluator benchmark.

## Prior art

escrowbench is a focused contribution, not a claim that nobody has studied judges before.

- [RuVerBench](https://github.com/THU-KEG/RuVerBench) (EMNLP 2026) measures LLM-as-a-judge reliability on rubric verification for deep research and agentic coding. It is not a money-weighted escrow payout benchmark.
- [BankerVerifierBench](https://github.com/Handshake-AI-Research/bankerverifierbench) (November 2026) scores rubric verifiers against expert labels on investment-banking agent rollouts. It is domain-specific and not an escrow settlement suite.
- [RobustJudge](https://github.com/S3IC-Lab/RobustJudge) red-teams LLM-as-a-judge robustness against adversarial attacks and defenses. It does not model escrow false-payout dollars.
- [vijaygopalbalasa/judge-protocol](https://github.com/vijaygopalbalasa/judge-protocol) implements a deterministic ERC-8183 evaluator and spec-conformance checks. It is an evaluator, not a public adversarial scoreboard of judges.
- The June 2026 Zenodo preprint [Measuring verifier leakage for LLM judges](https://doi.org/10.5281/zenodo.21017683) shows that strict breach rates under-count payment errors when a judge hedges. escrowbench reports money-weighted false payouts directly.

Read [WHITEPAPER.md](WHITEPAPER.md) for the longer plain-English write-up.

## Layout

```
escrowbench/     runner, scoring, spend cap, CLI
adapters/        x402 outside-verdict v0.1 schemas and validator
evaluators/      deterministic, naive, mock LLM, BYOK LLM and Stipulatio adapters
tasks/public/    25 public labelled cases
tasks/holdout_private/  11 holdout cases
results/         Day-1 deterministic scoreboard
track2/          Track 2 mediator fixtures and schema (draft)
```

## Tests

```bash
make test
```

CI runs `pytest` and the zero-cost deterministic benchmark. Paid LLM APIs are never called in CI.

## License

Apache-2.0. Copyright 2026 escrowbench contributors. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
