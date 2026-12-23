"""Owner mandates and revocations in the Stipulatio format.

A mandate is a closed JSON object signed once by a principal (the owner) with
its Ed25519 key. It bounds what that principal's agent may agree to in
mediation. Following the arbitration proposal (section 4):

- `mandate_hash` is "sha256:" + SHA-256 of the JCS of the mandate body, without
  its signature, and the signature is Ed25519 over that raw 32-byte digest;
- a revocation is the signed record {"mandate_hash", "revoked_at"}, signed by
  the same principal key, and cannot be undone;
- every mandate has an expiry.

Two models are supported. A per-hold mandate is signed for one hold and binds
its scope to that hold's refs. A standing mandate is signed before the hold
exists and is reused across deals under a per-deal cap.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any

from adapters.stipulatio_track2 import ed25519
from adapters.stipulatio_track2.jcs import b64url, b64url_decode, digest, tagged_hash

MANDATE_FORMAT = "stipulatio-mandate/0"
SIG_ALG = "Ed25519"
ROLES = ("buyer", "seller")
MODELS = ("per_hold", "standing")
LIMIT_KEY = {"buyer": "max_payout_bps", "seller": "min_payout_bps"}
BINDING_SETS = (("paymentInfoHash", "termsHash"), ("contract_hash",))

_HEX32 = re.compile(r"^0x[0-9a-f]{64}$")
_KEY_HEX = re.compile(r"^[0-9a-f]{64}$")
_JTI = re.compile(r"^[0-9a-f]{32}$")
_HASH = re.compile(r"^sha256:[0-9a-f]{64}$")
_DECIMAL = re.compile(r"^(0|[1-9][0-9]*)(\.[0-9]*[1-9])?$")
_ASSET = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
_KID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")

_COMMON = {"mandate_format", "model", "role", "principal_key", "jti", "iat", "exp", "limits", "mediators"}
_FIELDS = {"per_hold": _COMMON | {"scope"}, "standing": _COMMON | {"per_deal_cap"}}


def _int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _bps(value: Any) -> bool:
    return _int(value) and 0 <= value <= 10000


def mandate_shape_error(body: Any) -> str | None:
    """Why body is not a well-formed mandate, or None. Unknown fields and nulls are rejected."""
    if not isinstance(body, dict):
        return "mandate is not an object"
    if body.get("mandate_format") != MANDATE_FORMAT:
        return "unknown mandate_format"
    model = body.get("model")
    if model not in MODELS:
        return "unknown mandate model"
    keys = set(body)
    if keys != _FIELDS[model]:
        return "mandate fields do not match its model"
    if body["role"] not in ROLES:
        return "unknown role"
    if not isinstance(body["principal_key"], str) or not _KEY_HEX.match(body["principal_key"]):
        return "principal_key must be 64 lowercase hex characters"
    if not isinstance(body["jti"], str) or not _JTI.match(body["jti"]):
        return "jti must be 32 lowercase hex characters"
    if not _int(body["iat"]) or not _int(body["exp"]) or body["exp"] <= body["iat"]:
        return "iat and exp must be integers with exp after iat"
    limits = body["limits"]
    if not isinstance(limits, dict) or set(limits) != {LIMIT_KEY[body["role"]]}:
        return "limits must hold exactly the role's bound"
    if not _bps(limits[LIMIT_KEY[body["role"]]]):
        return "limit must be an integer 0..10000"
    mediators = body["mediators"]
    if (
        not isinstance(mediators, list)
        or not mediators
        or not all(isinstance(k, str) and _KID.match(k) for k in mediators)
    ):
        return "mediators must list allowed mediator key ids"
    if model == "per_hold":
        scope = body["scope"]
        if not isinstance(scope, dict) or not scope:
            return "scope must name the hold refs it binds"
        for name, value in scope.items():
            if not isinstance(value, str) or not _HEX32.match(value):
                return f"scope.{name} must be 0x + 64 lowercase hex"
        if not any(all(n in scope for n in group) for group in BINDING_SETS):
            return "scope must bind paymentInfoHash and termsHash, or contract_hash"
    else:
        cap = body["per_deal_cap"]
        if not isinstance(cap, dict) or set(cap) != {"amount", "asset"}:
            return "per_deal_cap must be {amount, asset}"
        if not isinstance(cap["amount"], str) or not _DECIMAL.match(cap["amount"]):
            return "per_deal_cap.amount must be a decimal string"
        if not isinstance(cap["asset"], str) or not _ASSET.match(cap["asset"]):
            return "per_deal_cap.asset is not a valid asset code"
    return None


def mandate_hash(body: dict[str, Any]) -> str:
    return tagged_hash(body)


def sign_record(seed: bytes, body: dict[str, Any], body_key: str) -> dict[str, Any]:
    """Wrap body in a signed envelope: Ed25519 over SHA-256(JCS(body))."""
    return {body_key: body, "sig_alg": SIG_ALG, "sig": b64url(ed25519.sign(seed, digest(body)))}


def signature_valid(envelope: Any, body_key: str, public_hex: str) -> bool:
    if not isinstance(envelope, dict) or set(envelope) != {body_key, "sig_alg", "sig"}:
        return False
    if envelope["sig_alg"] != SIG_ALG or not isinstance(public_hex, str) or not _KEY_HEX.match(public_hex):
        return False
    sig = b64url_decode(envelope["sig"])
    if sig is None:
        return False
    try:
        message = digest(envelope[body_key])
    except (TypeError, ValueError):
        return False
    return ed25519.verify(bytes.fromhex(public_hex), message, sig)


def sign_mandate(seed: bytes, body: dict[str, Any]) -> dict[str, Any]:
    error = mandate_shape_error(body)
    if error:
        raise ValueError(error)
    if body["principal_key"] != ed25519.public_key(seed).hex():
        raise ValueError("principal_key does not match the signing seed")
    return sign_record(seed, body, "mandate")


def sign_revocation(seed: bytes, revoked_hash: str, revoked_at: int) -> dict[str, Any]:
    return sign_record(seed, {"mandate_hash": revoked_hash, "revoked_at": int(revoked_at)}, "revocation")


def revocation_error(envelope: Any, principal_hex: str) -> str | None:
    if not isinstance(envelope, dict) or not isinstance(envelope.get("revocation"), dict):
        return "revocation is not an object"
    body = envelope["revocation"]
    if set(body) != {"mandate_hash", "revoked_at"}:
        return "revocation fields must be exactly mandate_hash and revoked_at"
    if not isinstance(body["mandate_hash"], str) or not _HASH.match(body["mandate_hash"]):
        return "revocation.mandate_hash is malformed"
    if not _int(body["revoked_at"]):
        return "revocation.revoked_at must be an integer"
    if not signature_valid(envelope, "revocation", principal_hex):
        return "revocation signature does not verify"
    return None


class JtiLedger:
    """Mandate ids already used in a mediation of a given hold.

    A per-hold mandate is single use. A standing mandate may cover many holds,
    but each hold only once, so the key is (jti, hold binding).
    """

    def __init__(self) -> None:
        self._spent: set[tuple[str, str]] = set()

    def spent(self, jti: str, hold_key: str) -> bool:
        return (jti, hold_key) in self._spent

    def consume(self, jti: str, hold_key: str) -> None:
        self._spent.add((jti, hold_key))


@dataclass
class MandateCheck:
    role: str
    ok: bool
    reason: str | None = None
    mandate_hash: str | None = None
    limit_bps: int | None = None
    jti: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


def hold_binding_key(refs: dict[str, Any]) -> str:
    """The ref that identifies one hold: paymentInfoHash, or contract_hash off-chain."""
    for name in ("paymentInfoHash", "contract_hash"):
        if name in refs:
            return f"{name}:{str(refs[name]['value']).lower()}"
    raise ValueError("hold refs carry neither paymentInfoHash nor contract_hash")


def _decimal(text: str) -> Decimal | None:
    try:
        return Decimal(text)
    except (InvalidOperation, TypeError, ValueError):
        return None


def check_mandate(
    envelope: Any,
    *,
    role: str,
    principal_hex: str,
    hold: dict[str, Any],
    valid_from: int,
    valid_until: int,
    mediator_kid: str,
    revocations: list[dict[str, Any]],
    ledger: JtiLedger,
) -> MandateCheck:
    """Verify one owner mandate for this hold, without a person.

    Checks, in order: shape, signature under the principal key pinned for the
    role, role, mediator allowed, validity over [valid_from, valid_until],
    scope binding (per-hold) or per-deal cap (standing), revocation, and jti
    replay. Does not consume the jti; the mediator does that on admission.
    """

    def refuse(reason: str, **details: Any) -> MandateCheck:
        return MandateCheck(role=role, ok=False, reason=reason, details=details)

    if not isinstance(envelope, dict) or set(envelope) != {"mandate", "sig_alg", "sig"}:
        return refuse("malformed")
    body = envelope["mandate"]
    error = mandate_shape_error(body)
    if error:
        return refuse("malformed", error=error)
    if body["principal_key"] != principal_hex:
        return refuse("wrong_principal")
    if not signature_valid(envelope, "mandate", principal_hex):
        return refuse("bad_signature")
    m_hash = mandate_hash(body)
    if body["role"] != role:
        return refuse("wrong_role")
    if mediator_kid not in body["mediators"]:
        return refuse("mediator_not_allowed")
    if body["iat"] > valid_from:
        return refuse("not_yet_valid")
    # Valid for the whole session: a mandate that lapses before the decision
    # gives no authority to settle, even if it was live when mediation opened.
    if body["exp"] < valid_until:
        return refuse("expired")

    refs = hold["refs"]
    if body["model"] == "per_hold":
        for name, value in body["scope"].items():
            ref = refs.get(name)
            if ref is None or str(ref.get("value", "")).lower() != value:
                return refuse("wrong_scope", ref=name)
    else:
        cap = body["per_deal_cap"]
        amount = _decimal(str(hold["amount_usd"]))
        limit = _decimal(cap["amount"])
        if cap["asset"] != hold.get("currency") or amount is None or limit is None or amount > limit:
            return refuse("over_deal_cap")

    for record in revocations:
        if not isinstance(record, dict) or not isinstance(record.get("revocation"), dict):
            continue
        if record["revocation"].get("mandate_hash") != m_hash:
            continue
        if revocation_error(record, principal_hex) is not None:
            continue  # only the principal can revoke its own mandate
        if record["revocation"]["revoked_at"] <= valid_until:
            return refuse("revoked")

    if ledger.spent(body["jti"], hold_binding_key(refs)):
        return refuse("replayed")

    return MandateCheck(
        role=role,
        ok=True,
        mandate_hash=m_hash,
        limit_bps=body["limits"][LIMIT_KEY[role]],
        jti=body["jti"],
    )
