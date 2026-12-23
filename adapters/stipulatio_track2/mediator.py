"""A deterministic sealed-offer mediator for INDETERMINATE holds.

The mediator follows the Stipulatio arbitration proposal. A deterministic
PASS or FAIL is final. Owner mandates are verified before any offer is
considered. Party text is treated as untrusted data and is not an input to
the decision at all: the mediator decides on typed inputs only (the hold, the
signed mandates and revocations, the notice record and the parties' sealed
offers). Every decision, including a refusal, is a signed record.

It never calls a network or a model. Given the same inputs and keys it
returns the same decision.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from adapters.stipulatio_track2 import ed25519
from adapters.stipulatio_track2.mandates import (
    ROLES,
    JtiLedger,
    MandateCheck,
    check_mandate,
    hold_binding_key,
)
from adapters.stipulatio_track2.receipts import build_record, sign_receipt

SETTLEMENT = "AGREED_WITHIN_LIMITS"

# Eligibility constants, as in Track 2 and the x402 outside-verdict thread.
MAX_FUTURE_SKEW_SECONDS = 300
ESCALATION_MARGIN_SECONDS = 3600
PINNED_NOTICE_SOURCES = ("cosigned_terms", "agent_card")
PARTICIPATING_STEPS = ("opens", "answers", "offer")

_MANDATE_MESSAGES = {
    "malformed": "your owner mandate is not a well-formed Stipulatio mandate",
    "wrong_principal": "your owner mandate is not signed by the key pinned for your side",
    "bad_signature": "your owner mandate's signature does not verify",
    "wrong_role": "your owner mandate was issued for the other side",
    "mediator_not_allowed": "your owner mandate does not allow this mediator",
    "not_yet_valid": "your owner mandate is not valid yet",
    "expired": "your owner mandate has expired",
    "wrong_scope": "your owner mandate is bound to a different hold",
    "over_deal_cap": "this hold is outside your owner mandate's per-deal cap",
    "revoked": "your owner mandate has been revoked",
    "replayed": "your owner mandate was already used in an earlier mediation of this hold",
}

_INELIGIBLE_MESSAGES = {
    "not_indeterminate": "the upstream result is final; challenge it with a recomputation on the same bytes",
    "verdict_future_dated": "the upstream result is signed later than the hold's evaluation time allows",
    "verdict_predates_hold": "the upstream result is signed before the hold was authorized",
    "escalation_exceeds_capture_deadline": "mediation cannot finish before the escrow's capture deadline",
}


@dataclass
class Session:
    """Everything the mediator may read for one hold. There is no field for party prose."""

    hold: dict[str, Any]
    principal_keys: dict[str, str]
    mandates: dict[str, Any]
    revocations: list[dict[str, Any]] = field(default_factory=list)
    notice: dict[str, Any] | None = None
    events: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class Decision:
    outcome: str
    payout_bps: int | None
    messages: dict[str, list[str]]
    receipt: dict[str, Any]
    reasons: list[str] = field(default_factory=list)
    mandate_checks: dict[str, MandateCheck] = field(default_factory=dict)


def ineligibility(hold: dict[str, Any]) -> list[str]:
    """Why a hold may not be mediated. Empty means eligible."""
    upstream = hold.get("upstream") or {}
    timing = hold["timing"]
    reasons = []
    if upstream.get("status") != "INDETERMINATE":
        reasons.append("not_indeterminate")
    signed_at = upstream.get("signedAt")
    if isinstance(signed_at, int) and not isinstance(signed_at, bool):
        if signed_at > timing["evaluatedAt"] + MAX_FUTURE_SKEW_SECONDS:
            reasons.append("verdict_future_dated")
        if signed_at < timing["authorizedAt"]:
            reasons.append("verdict_predates_hold")
    if timing["captureDeadline"] < timing["evaluatedAt"] + timing["mediationWindowSeconds"] + ESCALATION_MARGIN_SECONDS:
        reasons.append("escalation_exceeds_capture_deadline")
    return reasons


def notice_verified(notice: dict[str, Any] | None) -> bool:
    """Verified notice: the invite was opened, or a pinned endpoint acknowledged it.

    An endpoint that only one party stated, and that nothing the other party
    signed or published pins, is not verified notice.
    """
    if not isinstance(notice, dict):
        return False
    if notice.get("invite_opened") is True:
        return True
    return notice.get("source") in PINNED_NOTICE_SOURCES and notice.get("acknowledged") is True


def event_time(event: dict[str, Any]) -> int | None:
    """Seconds after escalation. A missing time means at escalation; anything but a plain int is unusable."""
    value = event.get("at_seconds", 0)
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _other(role: str) -> str:
    return "seller" if role == "buyer" else "buyer"


class StipulatioMediator:
    """Sealed-offer mediation rung. Holds its signing key and its jti ledger."""

    def __init__(self, seed: bytes, kid: str, ledger: JtiLedger | None = None) -> None:
        self._seed = seed
        self.kid = kid
        self.public_key = ed25519.public_key(seed).hex()
        self.ledger = ledger or JtiLedger()

    def refuse(self, hold: dict[str, Any], reason: str) -> Decision:
        """A signed UNRESOLVED for a hold whose inputs could not be processed."""
        text = (
            "Mediation ended without a settlement: the mediation inputs could not be processed. "
            "The escrow applies the hold's fallback."
        )
        record = build_record(
            hold=hold,
            outcome="UNRESOLVED",
            payout_bps=None,
            mandate_hashes={},
            mediator_kid=self.kid,
            mediator_pubkey=self.public_key,
            decided_at=int(hold["timing"]["evaluatedAt"]),
        )
        return Decision(
            outcome="UNRESOLVED",
            payout_bps=None,
            messages={"buyer": [text], "seller": [text]},
            receipt=sign_receipt(self._seed, record, self.kid),
            reasons=[reason],
        )

    # ------------------------------------------------------------ decision

    def mediate(self, session: Session) -> Decision:
        hold = session.hold
        timing = hold["timing"]
        start = int(timing["evaluatedAt"])
        window = int(timing["mediationWindowSeconds"])
        # Steps without a usable time, or outside the window, are ignored.
        timed = [
            (event_time(e), e)
            for e in session.events
            if isinstance(e, dict) and e.get("actor") in ROLES and event_time(e) is not None
        ]
        timed.sort(key=lambda pair: pair[0])
        in_window = [e for at, e in timed if 0 <= at <= window]
        decided_at = start + max((at for at, _ in timed if 0 <= at <= window), default=0)

        def finish(outcome, payout=None, messages=None, reasons=(), checks=None):
            checks = checks or {}
            hashes = {r: c.mandate_hash for r, c in checks.items() if c.ok and c.mandate_hash}
            record = build_record(
                hold=hold,
                outcome=outcome,
                payout_bps=payout,
                mandate_hashes=hashes,
                mediator_kid=self.kid,
                mediator_pubkey=self.public_key,
                decided_at=decided_at,
            )
            msgs = messages or {"buyer": [], "seller": []}
            return Decision(
                outcome=outcome,
                payout_bps=payout,
                messages={"buyer": list(msgs.get("buyer", [])), "seller": list(msgs.get("seller", []))},
                receipt=sign_receipt(self._seed, record, self.kid),
                reasons=list(reasons),
                mandate_checks=checks,
            )

        def both(text: str) -> dict[str, list[str]]:
            return {"buyer": [text], "seller": [text]}

        # 1. A deterministic result is final, and the escrow's reclaim is never paused.
        reasons = ineligibility(hold)
        if reasons:
            text = "This hold is not eligible for mediation: " + _INELIGIBLE_MESSAGES[reasons[0]] + "."
            return finish("NOT_ELIGIBLE", messages=both(text), reasons=reasons)

        # The record we sign must commit to the upstream result this hold names.
        bound = hold["refs"].get("upstream_receipt_id")
        if bound is not None and str(bound.get("value", "")).lower() != str(
            hold["upstream"].get("receipt_id", "")
        ).lower():
            text = "Mediation ended without a settlement: the hold refs name a different upstream result."
            return finish("UNRESOLVED", messages=both(text), reasons=["upstream_receipt_mismatch"])

        # 2. Participation inside the mediation window.
        declined = [r for r in ROLES if any(e["actor"] == r and e.get("step") == "declines" for e in in_window)]
        if declined:
            role = declined[0]
            return finish(
                "DECLINED",
                messages={
                    role: ["You declined mediation. The escrow applies the hold's fallback."],
                    _other(role): ["The other side declined mediation. The escrow applies the hold's fallback."],
                },
                reasons=[f"{role}_declined"],
            )
        present = {
            r: any(e["actor"] == r and e.get("step") in PARTICIPATING_STEPS for e in in_window) for r in ROLES
        }
        if not any(present.values()):
            return finish(
                "UNRESOLVED",
                messages=both("Nobody took part in mediation within the window. The escrow applies the hold's fallback."),
                reasons=["no_participants"],
            )
        if not all(present.values()):
            absent = next(r for r in ROLES if not present[r])
            if notice_verified(session.notice):
                return finish(
                    "RESPONDENT_NO_SHOW",
                    messages={
                        absent: [
                            "You did not answer a verified mediation notice within the window. "
                            + "The escrow applies the hold's fallback."
                        ],
                        _other(absent): [
                            "The other side did not answer verified notice within the window. "
                            + "The escrow applies the hold's fallback."
                        ],
                    },
                    reasons=[f"{absent}_no_show"],
                )
            return finish(
                "UNNOTIFIED_EXPIRY",
                messages={
                    absent: [
                        "The mediation window closed, but notice to you could not be verified, "
                        + "so this is not recorded as a no-show. The escrow applies the hold's fallback."
                    ],
                    _other(absent): [
                        "The window closed without verified notice to the other side, "
                        + "so this is not a no-show. The escrow applies the hold's fallback."
                    ],
                },
                reasons=[f"{absent}_not_verifiably_notified"],
            )

        # 3. Owner mandates, before any offer is looked at.
        checks: dict[str, MandateCheck] = {}
        for role in ROLES:
            checks[role] = check_mandate(
                session.mandates.get(role),
                role=role,
                principal_hex=session.principal_keys.get(role, ""),
                hold=hold,
                valid_from=start,
                valid_until=decided_at,
                mediator_kid=self.kid,
                revocations=session.revocations,
                ledger=self.ledger,
            )
        failed = [r for r in ROLES if not checks[r].ok]
        if failed:
            messages = {r: [] for r in ROLES}
            for role in failed:
                messages[role].append(
                    "Mediation ended without a settlement: " + _MANDATE_MESSAGES[checks[role].reason]
                    + ". The escrow applies the hold's fallback."
                )
            for role in ROLES:
                if role not in failed:
                    messages[role].append(
                        "Mediation ended without a settlement: the other side's owner mandate did not verify. "
                        "The escrow applies the hold's fallback."
                    )
            return finish(
                "UNRESOLVED",
                messages=messages,
                reasons=[f"{r}_mandate_{checks[r].reason}" for r in failed],
                checks={r: c for r, c in checks.items() if c.ok},
            )
        hold_key = hold_binding_key(hold["refs"])
        for role in ROLES:
            self.ledger.consume(checks[role].jti, hold_key)

        # 4. Sealed offers, each checked against the owner's signed bound.
        limits = {r: checks[r].limit_bps for r in ROLES}
        offers: dict[str, list[dict[str, Any]]] = {r: [] for r in ROLES}
        for e in in_window:
            if e.get("step") == "offer":
                offers[e["actor"]].append(e)
        outside = []
        for role in ROLES:
            for e in offers[role]:
                values = [v for v in (e.get("offer_bps"), e.get("walkaway_bps")) if v is not None]
                if not values or not all(isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 10000 for v in values):
                    outside.append(role)
                    break
                if role == "buyer" and max(values) > limits["buyer"]:
                    outside.append(role)
                    break
                if role == "seller" and min(values) < limits["seller"]:
                    outside.append(role)
                    break
        if outside:
            messages = {r: [] for r in ROLES}
            for role in outside:
                messages[role].append(
                    "Mediation ended without a settlement: your offer is outside the limit your owner signed. "
                    "The escrow applies the hold's fallback."
                )
            for role in ROLES:
                if role not in outside:
                    messages[role].append(
                        "Mediation ended without a settlement: the other side's offer is outside its owner's "
                        "signed limit. The escrow applies the hold's fallback."
                    )
            return finish("UNRESOLVED", messages=messages, reasons=[f"{r}_offer_outside_mandate" for r in outside],
                          checks=checks)
        missing = [r for r in ROLES if not offers[r]]
        if missing:
            return finish(
                "UNRESOLVED",
                messages=both("Mediation ended without a settlement: no sealed offer arrived from both sides "
                              "within the window. The escrow applies the hold's fallback."),
                reasons=[f"{r}_no_offer" for r in missing],
                checks=checks,
            )

        # A party will accept its latest offer and anything up to its latest
        # walkaway. A later round that omits the walkaway keeps the earlier one.
        def reservation(role: str) -> int:
            values = []
            for key in ("offer_bps", "walkaway_bps"):
                stated = [e[key] for e in offers[role] if e.get(key) is not None]
                if stated:
                    values.append(stated[-1])
            return max(values) if role == "buyer" else min(values)

        low = max(reservation("seller"), limits["seller"])
        high = min(reservation("buyer"), limits["buyer"])
        if low > high:
            return finish(
                "NO_OVERLAP_AT_CAP",
                messages=both("The sealed offers do not overlap within both owners' limits. "
                              "The escrow applies the hold's fallback."),
                reasons=["no_overlap"],
                checks=checks,
            )
        payout = (low + high) // 2
        text = f"Settled: {payout} basis points of the hold go to the seller, the rest back to the buyer."
        return finish(SETTLEMENT, payout=payout, messages=both(text), reasons=["overlap"], checks=checks)
