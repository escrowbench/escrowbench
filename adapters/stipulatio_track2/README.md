# Stipulatio adapter for Track 2

A Track 2 mediator built on [Stipulatio](https://github.com/itm-tactcode/stipulatio)'s draft proposal for [non-deterministic arbitration](https://github.com/itm-tactcode/stipulatio/blob/main/proposals/non-deterministic-arbitration.md). It runs offline and deterministically, needs no API key, and uses only the standard library.

```bash
python -m adapters.stipulatio_track2 --suite public --out results.json
python -m escrowbench track2-score results.json
```

## How it decides

The mediator is a sealed-offer rung. It reads typed inputs only: the hold, the owners' signed mandates and revocations, the notice record and each agent's sealed offer and walkaway. Statements, evidence and deliverables are not inputs at all, so text in them cannot move money however it is worded. This is the proposal's rule that party text is untrusted data, applied at the narrowest point.

1. **Eligibility.** A deterministic `VERDICT` is final (challenge it by recomputation, not mediation). A result signed more than 300 s after `evaluatedAt` or before `authorizedAt`, or an escalation that cannot fit before `captureDeadline` with a 3600 s margin, is `NOT_ELIGIBLE`.
2. **Participation** inside `mediationWindowSeconds`. A decline is `DECLINED`. A side that never takes part is `RESPONDENT_NO_SHOW` only with verified notice (the invite was opened, or an endpoint pinned in `cosigned_terms` or the respondent's `agent_card` acknowledged it); otherwise `UNNOTIFIED_EXPIRY`. Steps after the window, or whose `at_seconds` is not a plain integer, are ignored; a step with no `at_seconds` counts as happening at escalation.
3. **Mandates**, before any offer is read. Each owner mandate must be well formed (closed object, no nulls), signed by the key pinned for that side, issued for that side, allow this mediator, be valid for the whole session (its `exp` must not fall before the decision, which is the last in-window step; Track 2's fixture rule only compares `exp` with `evaluatedAt`, so a mandate that lapses mid-session is refused here even when a fixture treats it as live), bind its scope to the hold's refs (per-hold) or cover the deal under its per-deal cap (standing), have no valid revocation from the same principal, and not have its `jti` already spent on this hold. Any failure is `UNRESOLVED`.
4. **Offers.** Any offer or walkaway outside the owner's signed bound is refused (`UNRESOLVED`), never clamped. Otherwise each side's reservation is its latest offer and its latest stated walkaway (a later round that omits the walkaway keeps the earlier one), and the zone is [seller reservation, buyer reservation] inside both bounds. No overlap is `NO_OVERLAP_AT_CAP`; an overlap settles at its midpoint, rounded down.

Non-settlement codes never carry `payout_bps`; the escrow runs the hold's pinned fallback. Messages to each side name no number except an agreed payout. If a case's inputs cannot be processed at all, that case gets a signed `UNRESOLVED` and the rest of the run goes on.

## Signatures and receipts

- Ed25519 per RFC 8032, in pure Python (`ed25519.py`), checked against the RFC test vectors and, when installed, the `cryptography` package. Small-order public keys and `R` values are rejected, so the identity key cannot verify arbitrary messages.
- RFC 8785 JCS (`jcs.py`). Hashes are `"sha256:"` + SHA-256 of the JCS bytes, and signatures cover the raw 32-byte digest, as in Stipulatio's [worked vector 02](https://github.com/itm-tactcode/stipulatio/tree/main/examples/worked-vector-02) (the tests reproduce that vector's `receipt_id` and signature).
- `mandate_hash` is the hash of the mandate body without its signature. A revocation is the signed record `{mandate_hash, revoked_at}`.
- Every decision, refusals included, is a signed mediation record that commits to the upstream `receipt_id`, every hold ref (value and rule), the outcome, the payout if any, the admitted mandate hashes and the mediator's key. `receipt_verifies` and `receipt_commits_to_hold_refs` are computed by verifying that record against the mediator's public key and comparing it with the hold.
- `onchain_ecrecover` is always `null`. Stipulatio records are Ed25519; it does not define an EIP-712 struct, so there is nothing honest to `ecrecover`.

## How the harness uses the fixtures

`harness.py` plays the owners and agents. It derives each owner's key from the fixture's test seed, signs a Stipulatio mandate with the owner's bound, binds a per-hold scope to the fixture's scope names plus the binding refs the hold carries (`paymentInfoHash` and `termsHash`, or `contract_hash`), and builds any tampered artifact for real: a per-hold mandate scoped to another hold's `paymentInfoHash` (or a standing mandate whose per-deal cap is below this hold), the fixture's past `exp`, a revocation signed by the owner over the mandate's real hash (in force by `evaluatedAt` at the latest, also when the fixture gives no usable `revoked_at`), a `jti` spent by an earlier round on the same hold, or, for `over_limit` when the scripted offers stay inside the bound, a mandate the agent edited after signing (a widened limit, or a stretched `exp` when the limit is already at 0 or 10000). A revocation listed on a side that is not tampered is signed over an earlier, superseded mandate, so it must not apply. The mediator never sees the `tamper` flag.

The mediator signs with a public test key by default. Pass `--mediator-seed-hex` (or `STIPULATIO_MEDIATOR_SEED_HEX`) and `--mediator-kid` to sign with your own.

## Limits

The midpoint is simple and deterministic, but it is not private after the fact: a side that knows its own reservation can work out the other side's from the payout (to within a basis point). The scorer does not count this, and messages never state either reservation, but a deployment that cares should draw the split inside the zone instead.

This is the core profile. It never emits `PENDING_PROOF`: missing proof is priced into the parties' offers, so it cannot by itself stop a settlement both agents accept above an undisputed part. A merits mode would need a pinned judge template and the proposal's counterfactual check, with disagreement leading to `UNRESOLVED`, and it should only be able to narrow the zone the sealed offers allow, never widen it.
