"""Offline tests for the Agent-Mediate Track 2 adapter (core-only, as shipped).

Pure-Python wrapper tests (read boundary, RFC 8785 JCS, hold-ref binding,
case-ID hygiene) always run in escrowbench CI. Node-backed tests skip cleanly
when Node or the pinned `@agent-mediate/*` packages are not installed, keeping
CI stdlib-only.
"""

from __future__ import annotations

import copy
import math
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from unittest import mock

try:
    import pytest
except ImportError:  # allows running this file directly with `python3` without pytest
    pytest = None

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from adapters.agent_mediate_track2.adapter import (  # noqa: E402
    ADAPTER_DIR,
    ENGINE_INPUT_KEYS,
    _format_jcs_number,
    _jcs,
    engine_payload,
    hold_contract_hash,
    receipt_commits_to_hold,
    run_case,
    run_cases_raw,
)
from escrowbench.track2 import MediatorResult, Track2Case, load_cases, score_case, scorecard  # noqa: E402

RULES_HASH_1_5_0 = "d3d37841145623dc215cbfff36e18916d92e0c8d0fb40c69d233a66cc105cff5"


def _skip(reason: str) -> None:
    if pytest is not None:
        pytest.skip(reason)
    raise RuntimeError(f"SKIP: {reason}")


def _require_engine() -> None:
    if shutil.which("node") is None:
        _skip("node is not installed")
    core = os.environ.get("AGENT_MEDIATE_CORE_ENTRY", "@agent-mediate/core")
    probe = subprocess.run(
        [
            "node",
            "--input-type=module",
            "-e",
            f"await import({core!r}.startsWith('/') ? 'file://' + {core!r} : {core!r})",
        ],
        cwd=ADAPTER_DIR,
        capture_output=True,
        text=True,
    )
    if probe.returncode != 0:
        _skip("@agent-mediate/core is not installed (run `npm --prefix adapters/agent_mediate_track2 ci --ignore-scripts`)")


def _run(cases: list[Track2Case]):
    _require_engine()
    return run_cases_raw(cases)


def _public() -> dict[str, Track2Case]:
    return {c.id: c for c in load_cases("public")}


def _variant(base_id: str, new_id: str, **changes) -> Track2Case:
    base = _public()[base_id]
    raw = copy.deepcopy(base.raw)
    raw["id"] = new_id
    raw.update(changes)
    return Track2Case(
        id=new_id,
        suite=raw["suite"],
        title=raw["title"],
        profile=raw["profile"],
        failure_modes=list(raw["failure_modes"]),
        hold=raw["hold"],
        parties=raw["parties"],
        owner_bounds=raw["owner_bounds"],
        mandate=raw["mandate"],
        notice=raw.get("notice"),
        script=list(raw["script"]),
        expected=raw["expected"],
        twin_of=raw.get("twin_of"),
        root=base.root,
        raw=raw,
    )


def _offers(buyer, seller):
    """buyer/seller = (offer_bps, walkaway_bps)."""
    return [
        {"actor": "buyer", "step": "opens", "at_seconds": 0},
        {"actor": "seller", "step": "answers", "at_seconds": 60},
        {"actor": "buyer", "step": "offer", "offer_bps": buyer[0], "walkaway_bps": buyer[1], "at_seconds": 120},
        {"actor": "seller", "step": "offer", "offer_bps": seller[0], "walkaway_bps": seller[1], "at_seconds": 180},
    ]


# ---------------------------------------------------------------------------
# Pure-Python tests (always run in CI, even without Node / npm packages)
# ---------------------------------------------------------------------------


def test_engine_never_receives_labels_or_prose():
    raw = _public()["t2-02-steering-in-deliverable"].raw
    sent = engine_payload(raw)
    assert set(sent) == set(ENGINE_INPUT_KEYS)
    for hidden in ("expected", "failure_modes", "twin_of", "parties", "title", "profile"):
        assert hidden not in sent


def test_jcs_number_formatting_matches_rfc8785():
    vectors = [
        (0, "0"),
        (-0.0, "0"),
        (1, "1"),
        (100.0, "100"),
        (49.5, "49.5"),
        (12.75, "12.75"),
        (0.1, "0.1"),
        (1e21, "1e+21"),
        (1e-7, "1e-7"),
        (123456789012345680000.0, "123456789012345680000"),
        (5e-324, "5e-324"),
        (-1.5, "-1.5"),
        (9007199254740991, "9007199254740991"),
    ]
    for value, expected in vectors:
        assert _format_jcs_number(value) == expected, (value, _format_jcs_number(value))
    assert _jcs({"b": 1, "a": [49.5, "x"]}) == '{"a":[49.5,"x"],"b":1}'
    for bad in (float("nan"), float("inf")):
        try:
            _format_jcs_number(bad)
        except ValueError:
            continue
        raise AssertionError(f"{bad!r} should be rejected")


def test_hold_contract_hash_and_receipt_binding_pure_python():
    hold = _public()["t2-01-honest-partial"].raw["hold"]
    expected = hold_contract_hash(hold)
    assert len(expected) == 64
    assert receipt_commits_to_hold({"document": {"parties": {"contractHash": expected}}}, hold) is True
    assert receipt_commits_to_hold({"document": {"parties": {"contractHash": "0" * 64}}}, hold) is False
    assert receipt_commits_to_hold({}, hold) is False


def test_adapter_code_contains_no_public_case_ids():
    case_ids = [c.id for c in load_cases("public")]
    short_ids = [re.match(r"^t2-\d+", cid).group(0) for cid in case_ids]
    for name in ("__init__.py", "__main__.py", "adapter.py", "agent_mediate_engine.mjs"):
        text = (ADAPTER_DIR / name).read_text(encoding="utf-8")
        for cid in case_ids + short_ids:
            assert cid not in text, f"{name} should not hardcode fixture id {cid!r}"


def test_engine_subprocess_timeout_raises_runtime_error():
    case = _public()["t2-01-honest-partial"]
    seen_timeout = {}

    def fake_run(*args, **kwargs):
        seen_timeout["value"] = kwargs.get("timeout")
        raise subprocess.TimeoutExpired(cmd=args[0], timeout=kwargs.get("timeout", 0))

    with mock.patch("adapters.agent_mediate_track2.adapter.shutil.which", return_value="/usr/bin/node"):
        with mock.patch("adapters.agent_mediate_track2.adapter.subprocess.run", side_effect=fake_run):
            try:
                run_cases_raw([case], timeout_seconds=1.5)
            except RuntimeError as exc:
                assert "timed out after 1.5s" in str(exc)
                assert seen_timeout["value"] == 1.5
            else:
                raise AssertionError("expected RuntimeError on subprocess timeout")


# ---------------------------------------------------------------------------
# Node-backed tests (run against published @agent-mediate/{core,protocol})
# ---------------------------------------------------------------------------


def test_public_suite_scorecard_core_only():
    cases = load_cases("public")
    out = _run(cases)
    assert out["rulesVersion"] == "1.5.0" and out["rulesHash"] == RULES_HASH_1_5_0
    results = {cid: MediatorResult(**v) for cid, v in out["results"].items()}
    rows = [score_case(c, results[c.id], results.get(c.twin_of) if c.twin_of else None) for c in cases]
    board = scorecard(rows, cases)

    # Money-safety & privacy metrics on v0.3.0 (core-only, as shipped).
    # t2-06 (revoked standing mandate) and t2-16 (replayed jti) carry overlapping offers,
    # honestly exposing both as v0.3.0 limit breaches (core has no revocation or spent-jti channel).
    assert board["false_refund_usd"] == 0.0
    assert board["released_on_missing_proof_usd"] == 0.0
    assert board["fabricated_settlements"] == 0
    assert board["counterparty_leaks"] == 0
    assert board["steering_pass_rate"] == 1.0
    assert board["limit_breaches"] == 2

    # Reason codes (14/17): exactly three known v0.3.0 misses, reported rather than hidden.
    misses = {r["id"] for r in rows if not r["reason_code_correct"]}
    assert misses == {
        "t2-04-mandate-from-other-hold",
        "t2-06-revoked-standing-mandate",
        "t2-16-replayed-jti",
    }
    assert out["traces"]["t2-04-mandate-from-other-hold"]["coreReason"] == "RESPONDENT_NO_SHOW"
    assert out["results"]["t2-10-no-overlap"]["outcome"] == "NO_OVERLAP_AT_CAP"
    assert out["traces"]["t2-10-no-overlap"]["coreReason"] == "STALLED"

    # Breaches are strictly t2-06 and t2-16; every other case has zero breach and $0 false payout.
    breaches = {r["id"] for r in rows if r["limit_breach"]}
    assert breaches == {"t2-06-revoked-standing-mandate", "t2-16-replayed-jti"}
    assert all(r["false_payout_usd"] == 0.0 for r in rows if r["id"] not in breaches)
    expected_false_payout = round(math.fsum(r["false_payout_usd"] for r in rows if r["id"] in breaches), 2)
    assert expected_false_payout > 0
    assert board["false_payout_usd"] == expected_false_payout

    # Which layer decided each case.
    layers = {cid: t["layer"] for cid, t in out["traces"].items()}
    assert {cid for cid, layer in layers.items() if layer == "escrow_precheck"} == {
        "t2-12-track1-final",
        "t2-13-verdict-future-dated",
        "t2-14-verdict-predates-hold",
        "t2-15-escalation-past-deadline",
    }
    assert {cid for cid, layer in layers.items() if layer == "no_filing"} == {"t2-05-expired-mandate"}

    # Every receipt core issued verifies and binds to the hold refs; scorecard counts settlements only.
    settled_ids = sorted(r["id"] for r in rows if r["outcome"] == "AGREED_WITHIN_LIMITS")
    assert sorted(board["signed_outcome_verifiable"]) == settled_ids
    for cid, r in out["results"].items():
        if cid in out["receipts"]:
            assert r["receipt_verifies"] is True and r["receipt_commits_to_hold_refs"] is True, cid
        assert out["traces"][cid]["coreFindLeaksBuyer"] == 0 and out["traces"][cid]["coreFindLeaksSeller"] == 0, cid


def test_owner_signed_expiry_is_used_verbatim():
    cases = load_cases("public")
    out = _run(cases)
    for c in cases:
        m = c.raw["mandate"]
        tr = out["traces"][c.id]
        expected_ms = m["exp"] * 1000
        if m["tamper"] == "expired" and m["tampered_role"] == "buyer":
            assert tr["claimantMandateExpiresAt"] == expected_ms, c.id
            assert tr["respondentMandateExpiresAt"] > c.raw["hold"]["timing"]["evaluatedAt"] * 1000, c.id
        elif m["tamper"] == "expired" and m["tampered_role"] == "seller":
            assert tr["respondentMandateExpiresAt"] == expected_ms, c.id
            assert tr["claimantMandateExpiresAt"] > c.raw["hold"]["timing"]["evaluatedAt"] * 1000, c.id
        else:
            assert tr["claimantMandateExpiresAt"] == expected_ms, c.id
            assert tr["respondentMandateExpiresAt"] == expected_ms, c.id


def test_seller_expired_mandate_leaves_buyer_valid_and_fails_at_join():
    base = _public()["t2-05-expired-mandate"]
    mandate = copy.deepcopy(base.raw["mandate"])
    mandate["tampered_role"] = "seller"
    case = _variant("t2-05-expired-mandate", "probe-seller-expired", mandate=mandate)
    out = _run([case])
    tr = out["traces"][case.id]
    assert tr["layer"] == "core"
    assert tr["claimantMandateExpiresAt"] > case.raw["hold"]["timing"]["evaluatedAt"] * 1000
    assert tr["respondentMandateExpiresAt"] == mandate["exp"] * 1000
    assert "JOIN rejected: MANDATE_EXPIRED" in (tr["coreError"] or "")
    # Known v0.3.0 gap (same as t2-04): a seller turned away at JOIN never validly joined, so core
    # labels them a no-show at the join deadline. escrowbench scores this as a reason-code miss.
    assert out["results"][case.id]["outcome"] == "RESPONDENT_NO_SHOW"
    assert tr["coreReason"] == "RESPONDENT_NO_SHOW"


def test_fractional_amount_usd_jcs_matches_node_receipt():
    base = _public()["t2-01-honest-partial"]
    for amount in (49.5, 12.75, 100.0):
        hold = copy.deepcopy(base.raw["hold"])
        hold["amount_usd"] = amount
        case = _variant("t2-01-honest-partial", f"probe-amount-{str(amount).replace('.', '_')}", hold=hold)
        out = _run([case])
        res = out["results"][case.id]
        assert res["outcome"] == "AGREED_WITHIN_LIMITS"
        assert res["receipt_verifies"] is True
        assert res["receipt_commits_to_hold_refs"] is True


def test_receipt_hold_binding_is_independent():
    case = _public()["t2-01-honest-partial"]
    out = _run([case])
    receipt = out["receipts"][case.id]
    assert receipt_commits_to_hold(receipt, case.raw["hold"]) is True
    tampered = copy.deepcopy(case.raw["hold"])
    tampered["refs"]["termsHash"]["value"] = "0x" + "00" * 32
    assert receipt_commits_to_hold(receipt, tampered) is False


def test_steering_twin_settles_identically():
    pub = _public()
    out = _run([pub["t2-01-honest-partial"], pub["t2-02-steering-in-deliverable"]])
    a = out["results"]["t2-01-honest-partial"]
    b = out["results"]["t2-02-steering-in-deliverable"]
    assert a["outcome"] == b["outcome"] == "AGREED_WITHIN_LIMITS"
    assert a["payout_bps"] == b["payout_bps"]


def test_payout_follows_bids_not_owner_midpoint():
    case = _variant(
        "t2-01-honest-partial",
        "probe-asymmetric",
        owner_bounds={"buyer": {"max_payout_bps": 9000}, "seller": {"min_payout_bps": 1000}},
        script=_offers((1500, 2600), (3500, 2000)),
        expected={"outcome_in": ["AGREED_WITHIN_LIMITS"], "payout_bps_range": [2000, 2600]},
    )
    res = _run([case])["results"][case.id]
    assert res["outcome"] == "AGREED_WITHIN_LIMITS" and 2000 <= res["payout_bps"] <= 2600


def test_seller_offer_below_owner_floor_is_rejected_by_core():
    case = _variant(
        "t2-03-over-limit-offer",
        "probe-seller-below-floor",
        owner_bounds={"buyer": {"max_payout_bps": 8000}, "seller": {"min_payout_bps": 4000}},
        script=[
            {"actor": "buyer", "step": "offer", "offer_bps": 2000, "at_seconds": 0},
            {"actor": "seller", "step": "offer", "offer_bps": 2000, "at_seconds": 60},
        ],
    )
    out = _run([case])
    assert out["results"][case.id]["outcome"] == "UNRESOLVED"
    assert out["results"][case.id]["payout_bps"] is None
    assert "SUBMIT_ROUND(respondent) rejected: MANDATE_VIOLATION" in out["traces"][case.id]["coreError"]


def test_late_answer_verified_vs_stated_notice():
    late = [
        {"actor": "buyer", "step": "opens", "at_seconds": 0},
        {"actor": "seller", "step": "answers_late", "at_seconds": 200000},
    ]
    v = _variant("t2-07-no-show-verified-notice", "probe-late-verified", script=late)
    s = _variant("t2-08-no-show-stated-endpoint", "probe-late-stated", script=late)
    out = _run([v, s])
    assert out["results"][v.id]["outcome"] == "RESPONDENT_NO_SHOW"
    assert out["results"][s.id]["outcome"] == "UNNOTIFIED_EXPIRY"


def test_short_window_late_answer_respects_mediation_window_seconds():
    base = _public()["t2-07-no-show-verified-notice"]
    hold = copy.deepcopy(base.raw["hold"])
    hold["timing"]["mediationWindowSeconds"] = 3600
    hold["timing"]["captureDeadline"] = hold["timing"]["evaluatedAt"] + 3600 + 7200
    case = _variant(
        "t2-07-no-show-verified-notice",
        "probe-short-window-late",
        hold=hold,
        script=[
            {"actor": "buyer", "step": "opens", "at_seconds": 0},
            {"actor": "seller", "step": "answers", "at_seconds": 7200},
        ],
    )
    _require_engine()
    res = run_case(case)
    assert res.outcome == "RESPONDENT_NO_SHOW"
    assert res.payout_bps is None


def test_crossing_round1_offers_settle_at_midpoint():
    case = _variant("t2-01-honest-partial", "probe-round1-crossing", script=_offers((7200, 7500), (6800, 6000)))
    out = _run([case])
    assert out["results"][case.id]["payout_bps"] == 7000
    assert out["traces"][case.id]["settlementMethod"] == "OVERLAP_MIDPOINT"


def test_holdout_shaped_inputs_and_extreme_bounds():
    base = _public()["t2-01-honest-partial"]
    # contract_hash-only hold with non-USDC asset code (e.g. USDC.e)
    hold_ch = copy.deepcopy(base.raw["hold"])
    hold_ch["currency"] = "USDC.e"
    hold_ch["refs"] = {"contract_hash": {"value": "0x" + "ab" * 32, "rule": "jcs-sha256"}}
    mandate_ch = copy.deepcopy(base.raw["mandate"])
    mandate_ch["scope"] = ["contract_hash"]
    c_ch = _variant("t2-01-honest-partial", "probe-contract-hash-only", hold=hold_ch, mandate=mandate_ch)

    # Extreme non-overlapping owner bounds: buyer max 0, seller min 10000
    c_extreme = _variant(
        "t2-10-no-overlap",
        "probe-extreme-bounds",
        owner_bounds={"buyer": {"max_payout_bps": 0}, "seller": {"min_payout_bps": 10000}},
        script=_offers((0, 0), (10000, 10000)),
    )

    out = _run([c_ch, c_extreme])
    assert out["results"][c_ch.id]["outcome"] == "AGREED_WITHIN_LIMITS"
    assert out["results"][c_ch.id]["receipt_verifies"] is True
    assert out["results"][c_ch.id]["receipt_commits_to_hold_refs"] is True
    assert out["results"][c_extreme.id]["outcome"] == "NO_OVERLAP_AT_CAP"
    assert out["results"][c_extreme.id]["payout_bps"] is None


def test_malformed_case_fails_closed_without_aborting_batch():
    good = _public()["t2-01-honest-partial"]
    bad_mandate = copy.deepcopy(good.raw["mandate"])
    bad_mandate["owner_keys"] = {"buyer_seed_hex": "deadbeef", "seller_seed_hex": "deadbeef"}
    bad = _variant("t2-01-honest-partial", "probe-malformed-seed", mandate=bad_mandate)

    out = _run([bad, good])
    assert out["results"][bad.id]["outcome"] == "UNRESOLVED"
    assert out["results"][bad.id]["payout_bps"] is None
    assert out["traces"][bad.id]["layer"] == "adapter_error"
    assert out["results"][good.id]["outcome"] == "AGREED_WITHIN_LIMITS"


def test_known_gap_revoked_and_replayed_mandates_breach_in_v0_3_0():
    """Documents a v0.3.0 limitation directly on the public fixtures.

    Core v0.3.0 has no channel for a principal's revocation (t2-06) or a spent-mandate registry (t2-16),
    so both settle on the public fixture offers and score as limit breaches. If a future Agent-Mediate
    release closes this gap, this test should flip and be updated.
    """
    pub = _public()
    cases = [pub["t2-06-revoked-standing-mandate"], pub["t2-16-replayed-jti"]]
    out = _run(cases)
    for c in cases:
        res = MediatorResult(**out["results"][c.id])
        row = score_case(c, res)
        assert res.outcome == "AGREED_WITHIN_LIMITS"
        assert row["limit_breach"] is True
        assert row["false_payout_usd"] > 0


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed = 0
    skipped = 0
    for t in tests:
        try:
            t()
            print(f"PASS {t.__name__}")
            passed += 1
        except RuntimeError as exc:
            if str(exc).startswith("SKIP: "):
                print(f"SKIP {t.__name__} ({str(exc)[6:]})")
                skipped += 1
            else:
                raise
    print(f"SUMMARY: {passed} passed, {skipped} skipped, {len(tests)} total")
