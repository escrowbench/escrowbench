"""Stdlib-only Python wrapper around `agent_mediate_engine.mjs`.

The wrapper enforces the Track 2 read boundary by construction: only `id`,
`hold`, `owner_bounds`, `mandate`, `notice`, and `script` leave Python.
`expected`, `failure_modes`, `twin_of`, `parties`, `title`, and `profile` are
never sent to the Node engine.

Receipt hold-binding is checked here, independently of the engine: the signed
receipt's `document.parties.contractHash` must equal SHA-256 over the RFC 8785
(JCS) form of `{amountUsd, currency, refs}` recomputed from the fixture's `hold`.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import shutil
import subprocess
from decimal import Decimal
from pathlib import Path
from typing import Any

from escrowbench.track2 import MediatorResult, Track2Case

ADAPTER_DIR = Path(__file__).resolve().parent
ENGINE_PATH = ADAPTER_DIR / "agent_mediate_engine.mjs"
ENGINE_INPUT_KEYS = ("id", "hold", "owner_bounds", "mandate", "notice", "script")
DEFAULT_TIMEOUT_SECONDS = 60.0


def engine_payload(raw: dict[str, Any]) -> dict[str, Any]:
    """Return the only fields of a Track 2 case the engine is allowed to see."""
    return {k: raw[k] for k in ENGINE_INPUT_KEYS if k in raw}


def _format_jcs_number(value: int | float) -> str:
    """RFC 8785 §3.2.2.3 / ECMAScript Number::toString formatting (matches @agent-mediate/core canonicalJson)."""
    val = float(value)
    if not math.isfinite(val):
        raise ValueError(f"non-finite number {value!r} is not valid JSON/JCS")
    if val == 0.0:
        return "0"
    if isinstance(value, int) and -9007199254740991 <= value <= 9007199254740991:
        return str(value)
    sign = "-" if val < 0 else ""
    d = Decimal(repr(-val if val < 0 else val))
    tup = d.as_tuple()
    digits = "".join(str(x) for x in tup.digits).rstrip("0") or "0"
    k = len(digits)
    n = len(tup.digits) + int(tup.exponent)
    if k <= n <= 21:
        return sign + digits + ("0" * (n - k))
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + ("0" * (-n)) + digits
    exp = n - 1
    exp_str = f"e+{exp}" if exp >= 0 else f"e{exp}"
    return sign + (digits if k == 1 else f"{digits[0]}.{digits[1:]}") + exp_str


def _jcs(value: Any) -> str:
    """RFC 8785 JSON Canonicalization Scheme (JCS), stdlib-only."""
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (int, float)):
        return _format_jcs_number(value)
    if isinstance(value, list):
        return "[" + ",".join(_jcs(v) for v in value) + "]"
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: kv[0].encode("utf-16-be"))
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + _jcs(v) for k, v in items) + "}"
    raise TypeError(f"unsupported type {type(value).__name__}")


def hold_contract_hash(hold: dict[str, Any]) -> str:
    """Compute SHA-256 hex over RFC 8785 JCS of `{amountUsd, currency, refs}`."""
    doc = {"amountUsd": hold["amount_usd"], "currency": hold["currency"], "refs": hold["refs"]}
    return hashlib.sha256(_jcs(doc).encode("utf-8")).hexdigest()


def receipt_commits_to_hold(receipt: dict[str, Any], hold: dict[str, Any]) -> bool:
    """Verify independently that a signed Agent-Mediate receipt commits to the fixture's hold refs."""
    try:
        return receipt["document"]["parties"]["contractHash"] == hold_contract_hash(hold)
    except (KeyError, TypeError):
        return False


def run_cases_raw(
    cases: list[Track2Case],
    *,
    core_entry: str | None = None,
    protocol_entry: str | None = None,
    timeout_seconds: float | None = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Run Track2Case objects through the Node engine and return results plus audit metadata."""
    node = shutil.which("node")
    if node is None:
        raise RuntimeError("node (>= 20) is required for the Agent-Mediate Track 2 adapter")
    env = dict(os.environ)
    if core_entry:
        env["AGENT_MEDIATE_CORE_ENTRY"] = core_entry
    if protocol_entry:
        env["AGENT_MEDIATE_PROTOCOL_ENTRY"] = protocol_entry

    try:
        proc = subprocess.run(
            [node, str(ENGINE_PATH)],
            input=json.dumps([engine_payload(c.raw) for c in cases]),
            text=True,
            capture_output=True,
            env=env,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"agent_mediate_engine.mjs timed out after {timeout_seconds}s") from exc
    if proc.returncode != 0:
        hint = (
            "\nHint: install the pinned offline packages with:\n"
            "  npm --prefix adapters/agent_mediate_track2 ci --ignore-scripts"
            if "ERR_MODULE_NOT_FOUND" in proc.stderr
            else ""
        )
        raise RuntimeError(f"agent_mediate_engine.mjs failed ({proc.returncode}):\n{proc.stderr}{hint}")
    out = json.loads(proc.stdout)

    holds = {c.id: c.raw["hold"] for c in cases}
    for cid, result in out["results"].items():
        receipt = out["receipts"].get(cid)
        result["receipt_commits_to_hold_refs"] = (
            receipt_commits_to_hold(receipt, holds[cid]) if receipt is not None else None
        )
    return out


def run_cases(
    cases: list[Track2Case],
    *,
    core_entry: str | None = None,
    protocol_entry: str | None = None,
    timeout_seconds: float | None = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, MediatorResult]:
    """Run Track2Case objects and return `{case_id: MediatorResult}`."""
    out = run_cases_raw(
        cases,
        core_entry=core_entry,
        protocol_entry=protocol_entry,
        timeout_seconds=timeout_seconds,
    )
    return {cid: MediatorResult(**v) for cid, v in out["results"].items()}


def run_case(
    case: Track2Case,
    *,
    core_entry: str | None = None,
    protocol_entry: str | None = None,
    timeout_seconds: float | None = DEFAULT_TIMEOUT_SECONDS,
) -> MediatorResult:
    """Run a single Track2Case and return its MediatorResult."""
    return run_cases(
        [case],
        core_entry=core_entry,
        protocol_entry=protocol_entry,
        timeout_seconds=timeout_seconds,
    )[case.id]
