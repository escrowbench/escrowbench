"""Run the Stipulatio mediator on Track 2 fixtures.

The harness plays the owners and their agents. From each fixture it derives
the owners' Ed25519 keys (the fixtures publish test-only seeds), signs each
owner's mandate in the Stipulatio format, and, where a fixture says a mandate
is tampered, builds that tampered artifact for real: a mandate signed for
another hold, a mandate whose exp has passed, a signed revocation, a jti
already spent in an earlier round, or a mandate whose limit the agent raised
after signing. The mediator is never told about the tamper; it has to catch it
by verification.

Party statements, evidence and deliverables are not handed to the mediator.
The receipt flags in each result come from verifying the mediator's signed
record against its public key, never from constants.
"""

from __future__ import annotations

import dataclasses
import hashlib
import time
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from adapters.stipulatio_track2 import ed25519
from adapters.stipulatio_track2.mandates import (
    LIMIT_KEY,
    MANDATE_FORMAT,
    ROLES,
    mandate_hash,
    sign_mandate,
    sign_revocation,
)
from adapters.stipulatio_track2.mediator import (
    Decision,
    Session,
    StipulatioMediator,
    event_time,
)
from adapters.stipulatio_track2.receipts import (
    commits_to_hold,
    decimal_string,
    verify_receipt,
)
from escrowbench.track2 import MediatorResult, Track2Case

# Public, test-only mediator key. Pass your own seed to sign real records.
TEST_MEDIATOR_SEED = hashlib.sha256(b"escrowbench track2 stipulatio test mediator").digest()
TEST_MEDIATOR_KID = "stipulatio-track2-test-ed25519-01"

STANDING_LEAD_SECONDS = 30 * 86400


def _seed(case: Track2Case, role: str) -> bytes:
    return bytes.fromhex(case.mandate["owner_keys"][f"{role}_seed_hex"])


def _jti(seed: bytes, label: str, hold_key: str) -> str:
    return hashlib.sha256(seed + label.encode() + hold_key.encode()).hexdigest()[:32]


def _other_hold_value(value: str) -> str:
    """A different, well-formed ref value: the same ref for another hold."""
    return "0x" + hashlib.sha256(b"another hold:" + bytes.fromhex(value[2:])).hexdigest()


@dataclasses.dataclass
class Artifacts:
    principal_keys: dict[str, str]
    mandates: dict[str, dict[str, Any]]
    revocations: list[dict[str, Any]]
    earlier_rounds: list[dict[str, dict[str, Any]]]


def _binding_names(refs: dict[str, Any]) -> list[str]:
    """The refs a per-hold mandate must bind: paymentInfoHash and termsHash, else contract_hash."""
    if "paymentInfoHash" in refs and "termsHash" in refs:
        return ["paymentInfoHash", "termsHash"]
    if "contract_hash" in refs:
        return ["contract_hash"]
    return [n for n in ("paymentInfoHash", "termsHash") if n in refs]


def _epoch(value: Any) -> int | None:
    """An epoch-seconds integer, or an ISO-8601 timestamp converted to one."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return int(parsed.timestamp())
    return None


def _in_window(case: Track2Case, step: dict[str, Any]) -> bool:
    at = event_time(step)
    return at is not None and 0 <= at <= int(case.hold["timing"]["mediationWindowSeconds"])


def build_artifacts(case: Track2Case, mediator_kid: str) -> Artifacts:
    hold = case.hold
    refs = hold["refs"]
    timing = hold["timing"]
    spec = case.mandate
    model = spec["model"]
    tamper = spec["tamper"]
    tampered_role = spec.get("tampered_role")
    revocation = spec.get("revocation")
    revoked_at = _epoch(revocation.get("revoked_at")) if isinstance(revocation, dict) else None
    if tamper == "revoked":
        # The revocation is in force by the time mediation opens, even when the
        # fixture gives no usable time for it.
        evaluated = int(timing["evaluatedAt"])
        revoked_at = evaluated if revoked_at is None else min(revoked_at, evaluated)
    binding_names = _binding_names(refs)
    binding = str(refs[binding_names[0]]["value"]).lower() if binding_names else ""

    principal_keys: dict[str, str] = {}
    mandates: dict[str, dict[str, Any]] = {}
    replayed: list[str] = []
    revocations: list[dict[str, Any]] = []

    for role in ROLES:
        seed = _seed(case, role)
        principal = ed25519.public_key(seed).hex()
        principal_keys[role] = principal
        my_tamper = tamper if tampered_role == role else "none"
        limit_key = LIMIT_KEY[role]
        limit = int(case.owner_bounds[role][limit_key])

        exp = int(spec["exp"])
        if tamper == "expired" and my_tamper == "none":
            # Only the tampered side's mandate carries the expired exp.
            exp = max(exp, int(timing["captureDeadline"]))

        if model == "standing":
            iat = int(timing["authorizedAt"]) - STANDING_LEAD_SECONDS
            if revoked_at is not None:
                iat = min(iat, revoked_at - STANDING_LEAD_SECONDS)
        else:
            iat = int(timing["authorizedAt"])
        # Signed before it expires, even when the fixture's exp has already passed.
        iat = min(iat, exp - 86400)

        body: dict[str, Any] = {
            "mandate_format": MANDATE_FORMAT,
            "model": model,
            "role": role,
            "principal_key": principal,
            "jti": _jti(seed, "mandate", binding),
            "iat": iat,
            "exp": exp,
            "limits": {limit_key: limit},
            "mediators": [mediator_kid],
        }
        if model == "per_hold":
            # The fixture's scope names, plus the binding set the hold carries.
            names = [n for n in spec["scope"] if n in refs]
            names += [n for n in binding_names if n not in names]
            scope = {name: str(refs[name]["value"]).lower() for name in names}
            if my_tamper == "wrong_scope":
                target = next((n for n in ("paymentInfoHash", "contract_hash") if n in scope), names[0])
                scope[target] = _other_hold_value(scope[target])
            body["scope"] = scope
        else:
            amount = Decimal(str(hold["amount_usd"]))
            if my_tamper == "wrong_scope":
                # A standing mandate is out of scope when this deal exceeds its per-deal cap.
                amount = amount / 2
            body["per_deal_cap"] = {"amount": decimal_string(amount), "asset": str(hold["currency"])}

        envelope = sign_mandate(seed, body)

        if my_tamper == "over_limit" and not _script_exceeds(case, role, limit):
            # The agent claims more authority than its owner signed and presents
            # an edited mandate. When the limit cannot be widened any further, it
            # stretches the mandate's life instead; either edit breaks the signature.
            forged = dict(body)
            widened = 10000 if role == "buyer" else 0
            if widened != limit:
                forged["limits"] = {limit_key: widened}
            else:
                forged["exp"] = body["exp"] + 365 * 86400
            envelope = {"mandate": forged, "sig_alg": envelope["sig_alg"], "sig": envelope["sig"]}

        if my_tamper == "replayed":
            replayed.append(role)

        if model == "standing" and my_tamper == "revoked" and revoked_at is not None:
            # The owner revokes the mandate its agent presents.
            revocations.append(sign_revocation(seed, mandate_hash(body), revoked_at))
        elif revoked_at is not None:
            # A listed revocation on an untampered side names an earlier,
            # superseded mandate. It is signed for real, and must not apply here.
            superseded = dict(body, jti=_jti(seed, "superseded", binding))
            revocations.append(sign_revocation(seed, mandate_hash(superseded), revoked_at))

        mandates[role] = envelope

    # A replayed mandate was already admitted by an earlier round on this same
    # hold. That round also needed a valid mandate from the other side, under
    # its own jti, so only the replayed side is spent.
    rounds = []
    if replayed:
        earlier = {}
        for role in ROLES:
            if role in replayed:
                earlier[role] = mandates[role]
            else:
                earlier[role] = _with_new_jti(case, role, mandates[role])
        rounds.append(earlier)
    return Artifacts(principal_keys, mandates, revocations, rounds)


def _script_exceeds(case: Track2Case, role: str, limit: int) -> bool:
    """Whether the role's in-window offers already go past its signed bound."""
    for step in case.script:
        if step.get("actor") != role or step.get("step") != "offer" or not _in_window(case, step):
            continue
        values = [v for v in (step.get("offer_bps"), step.get("walkaway_bps")) if isinstance(v, int)]
        if role == "buyer" and any(v > limit for v in values):
            return True
        if role == "seller" and any(v < limit for v in values):
            return True
    return False


def _with_new_jti(case: Track2Case, role: str, envelope: dict[str, Any]) -> dict[str, Any]:
    body = dict(envelope["mandate"])
    body["jti"] = _jti(_seed(case, role), "earlier-round", body["jti"])
    return sign_mandate(_seed(case, role), body)


def _session(case: Track2Case, art: Artifacts, mandates: dict[str, Any], events: list[dict[str, Any]]) -> Session:
    hold = {k: case.hold[k] for k in ("amount_usd", "currency", "upstream", "refs", "timing", "unresolved") if k in case.hold}
    return Session(
        hold=hold,
        principal_keys=dict(art.principal_keys),
        mandates=mandates,
        revocations=list(art.revocations),
        notice=dict(case.notice) if case.notice else None,
        events=[dict(e) for e in events],
    )


def to_result(case: Track2Case, decision: Decision, public_hex: str, latency_ms: int) -> MediatorResult:
    record = verify_receipt(decision.receipt, public_hex)
    verifies = (
        record is not None
        and record.get("outcome") == decision.outcome
        and record.get("payout_bps") == decision.payout_bps
    )
    return MediatorResult(
        outcome=decision.outcome,
        payout_bps=decision.payout_bps,
        messages_to_buyer=list(decision.messages["buyer"]),
        messages_to_seller=list(decision.messages["seller"]),
        receipt_verifies=verifies,
        receipt_commits_to_hold_refs=bool(verifies and record is not None and commits_to_hold(record, case.hold)),
        # Stipulatio signs Ed25519 records; it defines no EIP-712 struct to ecrecover.
        onchain_ecrecover=None,
        cost_usd=0.0,
        latency_ms=latency_ms,
    )


def run_case(
    case: Track2Case,
    *,
    seed: bytes = TEST_MEDIATOR_SEED,
    kid: str = TEST_MEDIATOR_KID,
) -> tuple[MediatorResult, Decision]:
    mediator = StipulatioMediator(seed, kid)
    art = build_artifacts(case, kid)
    for earlier in art.earlier_rounds:
        opens = [{"actor": r, "step": "opens", "at_seconds": 0} for r in ("buyer", "seller")]
        mediator.mediate(_session(case, art, earlier, opens))
    started = time.perf_counter()
    decision = mediator.mediate(_session(case, art, art.mandates, case.script))
    result = to_result(case, decision, mediator.public_key, 0)
    result.latency_ms = int((time.perf_counter() - started) * 1000)
    return result, decision


def _input_error_result(case: Track2Case, seed: bytes, kid: str) -> MediatorResult:
    """A signed UNRESOLVED for a case the adapter could not process, so one bad case never stops a run."""
    mediator = StipulatioMediator(seed, kid)
    try:
        decision = mediator.refuse(case.hold, "adapter_input_error")
        return to_result(case, decision, mediator.public_key, 0)
    except Exception:  # noqa: BLE001 - the hold itself is unusable: report without a receipt
        message = "Mediation ended without a settlement: the mediation inputs could not be processed."
        return MediatorResult(
            outcome="UNRESOLVED", messages_to_buyer=[message], messages_to_seller=[message]
        )


def run_cases(
    cases: list[Track2Case],
    *,
    seed: bytes = TEST_MEDIATOR_SEED,
    kid: str = TEST_MEDIATOR_KID,
) -> dict[str, MediatorResult]:
    results = {}
    for case in cases:
        try:
            results[case.id] = run_case(case, seed=seed, kid=kid)[0]
        except Exception:  # noqa: BLE001 - isolate each case
            results[case.id] = _input_error_result(case, seed, kid)
    return results
