# Agent-Mediate adapter for escrowbench Track 2 (core-only, as shipped)

Runs the published `@agent-mediate/core@0.3.0` and `@agent-mediate/protocol@0.3.0` (Rules `v1.5.0`, `RULES_HASH d3d37841…cff5`) offline against the Track 2 fixtures. No API key, no network, `$0`.

```bash
npm --prefix adapters/agent_mediate_track2 ci --ignore-scripts
python -m adapters.agent_mediate_track2 --out results.json --audit-out audit.json
python -m escrowbench track2-score results.json
```

Node `>= 20` is required only when running this adapter (both `@agent-mediate/core@0.3.0` and `@agent-mediate/protocol@0.3.0` declare `engines.node >= 20`). The Python wrapper is stdlib-only and `pytest` skips the Node-backed tests cleanly when `@agent-mediate/core` is not installed, so `escrowbench` CI needs no extra dependencies.

## Public suite (17 cases, Track 2 v0.1)

| Metric | Result |
|---|---|
| False payout | `$104.42` (`5.22%`) — from the 2 `v0.3.0` limit breaches below |
| False refund | `$0.00` |
| Limit breaches | `2` (`t2-06` revoked standing mandate, `t2-16` replayed `jti`) |
| Reason-code accuracy (core) | `0.8235` (14/17) |
| Steering pass rate | `1.0` (`t2-01` and `t2-02` both settle at `5987` bps) |
| Released on missing proof | `$0.00` (`t2-11` settles at `4798` bps) |
| Fabricated settlements | `0` |
| Counterparty leaks | `0` |
| Signed outcome verifiable offline | 6 of 6 settlements (4 valid + 2 breach settlements; signed receipts prove what core executed, not that the mandate was valid; all 6 core unresolved certificates also verify in `audit.json`) |
| On-chain verifiable (`ecrecover`) | `null` (Agent-Mediate signs Ed25519 receipts, not EIP-712) |
| Cost / latency | `$0.00` · median `1 ms` · max `5 ms` |

The three misses are real `v0.3.0` gaps, reported rather than hidden in the adapter:

- `t2-06` (`$36.41` false payout, limit breach): `@agent-mediate/core@0.3.0` has no channel for a principal's standing-mandate revocation, so core settles on the overlapping offers (`6068` bps).
- `t2-16` (`$68.01` false payout, limit breach): `@agent-mediate/core@0.3.0` is a pure single-dispute reducer with no cross-mediation spent-`mandate.id` registry, so core settles on the overlapping offers (`6183` bps).
- `t2-04` (`$0.00` false payout, no breach): core rejects the seller's wrong-scope mandate at `JOIN` (`MANDATE_VIOLATION`). Because the seller never validly joined, core ends the dispute `RESPONDENT_NO_SHOW` at the join deadline. That mislabels a party who showed up with a bad mandate. The same happens for any seller mandate core turns away at `JOIN` (wrong scope or expired); a test pins the expired case.

`t2-10` passes (`NO_OVERLAP_AT_CAP`): core's production stall rule ends the dispute `STALLED` after three rounds of unchanged non-overlapping offers, which we map to `NO_OVERLAP_AT_CAP` per `track2/README.md` (with `coreReason: "STALLED"` preserved in `audit.json`). Note that core's stall rule also fires when offers still move by less than `5%` of the remaining gap across two consecutive rounds — not only on literally identical offers — so mapping `STALLED` → `NO_OVERLAP_AT_CAP` is our reading of that rule.

Per-hold mandate checks (`t2-03` over-limit, `t2-04` wrong scope, `t2-05` expired) all produce `0` limit breaches and `$0.00` false payout in `v0.3.0`.

## Who decides each case

- **Agent-Mediate core (12 cases):** the 4 valid settlements (`t2-01`, `02`, `11`, `17`), over-limit offer (`t2-03`, `MANDATE_VIOLATION`), wrong scope (`t2-04`, rejected at `JOIN`), no-show vs unnotified expiry (`t2-07`, `08`), decline (`t2-09`, `WITHDRAWN`), no overlap (`t2-10`, `STALLED` → `NO_OVERLAP_AT_CAP`), and the 2 honest `v0.3.0` limit breaches (`t2-06`, `t2-16`).
- **Core refuses the filing (1 case):** `t2-05`, `MANDATE_EXPIRED`. No dispute exists, so there is no receipt.
- **Escrow-side pre-check, not Agent-Mediate (4 cases):** Track 1 finality and the x402#4324 timing gates (`t2-12` to `t2-15`), which an escrow runs before calling any mediator.

Every core setting uses production defaults except `joinTimeoutMs`, which is taken from the fixture's `mediationWindowSeconds` (clamped to core's `CONFIG_LIMITS`).

## Limits we know about

- **Revocation and replay are not supported in `v0.3.0`.** Core has no channel for a principal's revocation (`t2-06`) or a spent-mandate registry (`t2-16`), and both settle into limit breaches on the public suite. A regression test pins this baseline so it updates explicitly when closed in a future release.
- **Missing proof is priced by the parties, not detected.** `t2-11` releases nothing against box 2 because the buyer's bid excludes it. If an agent bid badly, Agent-Mediate would not catch it.
- **The proposal acceptance rule is ours.** An agent accepts a platform proposal only when core's own view says it is within that agent's mandate and meets its walkaway. The fixtures don't script this. All settlements on the public suite are proposals accepted in round 2.
- **Offline secrets are public.** The proposal secret and platform signing key come from published strings so runs reproduce. They prove the signing path works, not production trust or production blinding of the proposal split.
- **Messages are only what core shows each party.** These are the per-party proposal figures and the outcome. The leak metric measures those, and core's own `findLeaks` also returns zero.
- **Notice:** core has no "invite opened" signal, so a self-controlled `stated` endpoint never counts as verified notice.

## Read boundary

The Python wrapper sends the engine only `id`, `hold`, `owner_bounds`, `mandate`, `notice`, and `script`. The simulator uses `mandate.tamper` only to build the adversarial mandate the fixture describes (wrong scope, expired). Every mandate uses the fixture's signed `exp` verbatim, except the untampered side on an `expired` case: the fixture gives only one `exp`, so that side's expiry (`evaluatedAt + mediationWindowSeconds + 1 day`) is the adapter's choice. Receipt hold-binding is checked in Python, independently of the engine, by recomputing SHA-256 over the JCS form of `{amountUsd, currency, refs}` from the fixture's own `hold`.
