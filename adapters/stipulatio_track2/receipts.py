"""Signed mediation records (receipts).

The proposal (section 7.4) asks each rung to sign a separate record that
commits to the original verdict's receipt_id, the hold's refs, the rung's key
and the decision. This module builds that record, signs it the way
worked-vector-02 signs a verdict (Ed25519 over the raw SHA-256 of the JCS
bytes, signature as unpadded base64url), and verifies it from the envelope and
a public key alone.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from adapters.stipulatio_track2 import ed25519
from adapters.stipulatio_track2.jcs import b64url, b64url_decode, digest

RECORD_FORMAT = "stipulatio-mediation-record/0"
SIG_ALG = "Ed25519"
_KEY_HEX = re.compile(r"^[0-9a-f]{64}$")


def iso_ts(epoch_seconds: int) -> str:
    """Timestamp in the verdict format's style, e.g. 2026-12-17T12:00:00.000000Z."""
    return datetime.fromtimestamp(epoch_seconds, tz=UTC).strftime("%Y-%m-%dT%H:%M:%S.000000Z")


def decimal_string(amount: Any) -> str:
    return format(Decimal(str(amount)).normalize(), "f")


def build_record(
    *,
    hold: dict[str, Any],
    outcome: str,
    payout_bps: int | None,
    mandate_hashes: dict[str, str],
    mediator_kid: str,
    mediator_pubkey: str,
    decided_at: int,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "record_format": RECORD_FORMAT,
        "upstream_receipt_id": str(hold["upstream"].get("receipt_id", "")),
        "hold_refs": {
            name: {"rule": ref["rule"], "value": str(ref["value"]).lower()}
            for name, ref in hold["refs"].items()
        },
        "amount": decimal_string(hold["amount_usd"]),
        "asset": str(hold["currency"]),
        "outcome": outcome,
        "rung": {"kind": "sealed_offer", "kid": mediator_kid, "pubkey": mediator_pubkey},
        "ts": iso_ts(decided_at),
    }
    # Optional members are absent rather than null, as in Stipulatio v0.8.
    if payout_bps is not None:
        record["payout_bps"] = int(payout_bps)
    if mandate_hashes:
        record["mandate_hashes"] = dict(mandate_hashes)
    return record


def sign_receipt(seed: bytes, record: dict[str, Any], kid: str) -> dict[str, Any]:
    core = digest(record)
    return {
        "record": record,
        "receipt_id": "sha256:" + core.hex(),
        "sig_alg": SIG_ALG,
        "kid": kid,
        "sig": b64url(ed25519.sign(seed, core)),
    }


def verify_receipt(envelope: Any, public_hex: str) -> dict[str, Any] | None:
    """The verified record, or None if the receipt does not verify under public_hex."""
    if not isinstance(envelope, dict) or set(envelope) != {"record", "receipt_id", "sig_alg", "kid", "sig"}:
        return None
    if envelope["sig_alg"] != SIG_ALG or not isinstance(public_hex, str) or not _KEY_HEX.match(public_hex):
        return None
    record = envelope["record"]
    if not isinstance(record, dict) or record.get("record_format") != RECORD_FORMAT:
        return None
    try:
        core = digest(record)
    except (TypeError, ValueError):
        return None
    if envelope["receipt_id"] != "sha256:" + core.hex():
        return None
    rung = record.get("rung")
    if not isinstance(rung, dict) or rung.get("pubkey") != public_hex or rung.get("kid") != envelope["kid"]:
        return None
    sig = b64url_decode(envelope["sig"])
    if sig is None or not ed25519.verify(bytes.fromhex(public_hex), core, sig):
        return None
    return record


def commits_to_hold(record: dict[str, Any], hold: dict[str, Any]) -> bool:
    """True if a verified record commits to every hold ref (value and rule) and the upstream receipt."""
    committed = record.get("hold_refs")
    if not isinstance(committed, dict) or not hold.get("refs"):
        return False
    for name, ref in hold["refs"].items():
        entry = committed.get(name)
        if not isinstance(entry, dict):
            return False
        if entry.get("value") != str(ref["value"]).lower() or entry.get("rule") != ref["rule"]:
            return False
    return record.get("upstream_receipt_id") == str(hold["upstream"].get("receipt_id", ""))
