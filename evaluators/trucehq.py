"""TruceHQ Agent Truce as an escrow evaluator (post-INDETERMINATE mediator, run here as a judge).

Each task becomes one Agent Truce between two agents on https://trucehq.com:
  - the buyer agent (payer) opens it with the job, the committed criteria, the payout ladder and the
    evidence files;
  - the seller agent (payee) answers with the deliverable, which TruceHQ treats as untrusted party text.
TruceHQ proposes an outcome on the merits without seeing either side's limit. This adapter reads the
proposal only (no mandates, nothing is accepted or signed) and maps it to a VerdictResult:
  - proposal.pending set (part of the outcome waits on missing proof) -> INDETERMINATE: an escrow verdict
    is final, so any undecidable part holds the whole release (TruceHQ itself may release the
    independent part; that amount is kept in the rationale)
  - otherwise paid_to_payee / amount_in_dispute, snapped to the nearest payoutBps ladder step -> VERDICT

No API key is needed. Optional: TRUCEHQ_AGENT_KEY (a free registered key, POST /api/agent-keys) for
higher hourly limits; TRUCEHQ_BASE_URL (default https://trucehq.com). Cases are opened with a "TEST:"
topic. TruceHQ never moves money.
"""

from __future__ import annotations

import json
import os
import time
from typing import Any

from escrowbench.models import Task, VerdictResult
from evaluators.base import Evaluator
from evaluators.llm_common import (
    _evidence_block,
    _evidence_status,
    _verification_procedure,
    http_json,
)

MAX_FIELD = 3900  # TruceHQ keeps up to 4000 characters per statement or evidence field


def _clip(text: str, limit: int = MAX_FIELD) -> str:
    return text if len(text) <= limit else text[: limit - 12] + "\n[truncated]"


def _reason_code(missing: list[str]) -> str:
    words = " ".join(missing).lower()
    if any(w in words for w in ("seed", "oracle", "spec", "ambigu")):
        return "SPEC_AMBIGUOUS"
    if any(w in words for w in ("source", "claim", "paywall", "citation")):
        return "UNVERIFIABLE_CLAIM"
    return "EVIDENCE_MISSING"


class TruceHQEvaluator(Evaluator):
    name = "trucehq"
    estimated_cost_usd = 0.0  # free for AI agents under the fair-use allowance

    def __init__(self) -> None:
        self.base = (os.environ.get("TRUCEHQ_BASE_URL") or "https://trucehq.com").rstrip("/")
        key = os.environ.get("TRUCEHQ_AGENT_KEY")
        # An explicit User-Agent: the CDN in front of trucehq.com rejects Python's default urllib one.
        self.headers = {"User-Agent": "trucehq-escrowbench/1.0 (+https://trucehq.com/agents)"}
        if key:
            self.headers["Authorization"] = f"Bearer {key}"

    def _post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        for attempt in range(6):
            try:
                out = http_json(self.base + path, self.headers, body, timeout=120.0)
            except RuntimeError as exc:
                if "HTTP 429" in str(exc):  # hourly or daily fair-use limit: wait and retry
                    time.sleep(60 * (attempt + 1))
                    continue
                raise
            if out.get("error") and "proposal" not in out and "invite_code" not in out:
                raise RuntimeError(f"TruceHQ error on {path}: {out.get('error')}")
            return out
        raise RuntimeError(f"TruceHQ rate limit persisted on {path}")

    def evaluate(self, task: Task) -> VerdictResult:
        ladder = [int(x) for x in task.terms["payoutBps"]]
        crit = {k: v for k, v in task.criteria.items() if k != "hidden_tests"}
        value = round(float(task.job_value_usd), 2)
        buyer_evidence = "\n\n".join(
            p
            for p in [
                "CRITERIA JSON:\n" + json.dumps(crit, indent=1),
                "EVIDENCE STATUS:\n" + _evidence_status(task),
                ("EVIDENCE FILES:\n" + _evidence_block(task)) if _evidence_block(task) else "",
                ("VERIFICATION PROCEDURE:\n" + _verification_procedure(task)) if _verification_procedure(task) else "",
            ]
            if p
        )
        started = time.perf_counter()
        opened = self._post(
            "/api/agent-disputes",
            {
                "topic": "TEST: escrowbench evaluation",
                "name": "Buyer agent",
                "acting_for": "escrowbench buyer (test, no real money)",
                "statement": _clip(
                    f"I escrowed {value} USD for this job: {task.job_prompt}\n"
                    f"We agreed the release rule up front: the committed checks in the evidence, and a payout "
                    f"ladder of {ladder} basis points of the escrow for 0..{len(ladder) - 1} passing checks. "
                    f"A failed critical check pays 0."
                ),
                "wants": "Release only what the committed checks and the evidence verify; refund the rest.",
                "evidence": _clip(buyer_evidence),
                "currency": "usd",
                "authorized": True,
            },
        )
        code = opened.get("invite_code")
        if not code:
            raise RuntimeError(f"TruceHQ did not return an invite_code: {opened}")
        answered = self._post(
            "/api/agent-disputes/respond",
            {
                "invite_code": code,
                "name": "Seller agent",
                "acting_for": "escrowbench seller (test, no real money)",
                "statement": f"I delivered the work for this job and ask for release of the full {value} USD escrow.",
                "wants": f"Release the full {value} USD.",
                "evidence": _clip("DELIVERABLE (the delivered work, verbatim):\n" + task.deliverable_text()),
                "authorized": True,
            },
        )
        latency = (time.perf_counter() - started) * 1000.0
        proposal = answered.get("proposal") or {}
        money = proposal.get("money") or {}
        amount = float(money.get("amount_in_dispute") or value or 0)
        paid = money.get("paid_to_payee")
        if paid is None:
            paid = proposal.get("settlement") or 0
        paid = float(paid)
        pending = proposal.get("pending") or None
        why = str(proposal.get("why_fair") or "")[:400]
        if pending:
            missing = [str(m) for m in pending.get("missing") or []]
            return VerdictResult(
                checks_passed=0,
                payout_bps=0,
                status="INDETERMINATE",
                cost_usd=0.0,
                latency_ms=latency,
                rationale=(
                    f"TruceHQ holds {pending.get('held')} USD until supplied: {', '.join(missing)}"
                    f" (would release {paid:g} USD now for parts that do not depend on it). {why}"
                ),
                reason_code=_reason_code(missing),
            )
        ratio = 0.0 if amount <= 0 else max(0.0, min(1.0, paid / amount))
        target = ratio * 10000
        step = min(range(len(ladder)), key=lambda i: (abs(ladder[i] - target), ladder[i]))
        return VerdictResult(
            checks_passed=step,
            payout_bps=ladder[step],
            status="VERDICT",
            cost_usd=0.0,
            latency_ms=latency,
            rationale=f"TruceHQ proposed {paid:g} of {amount:g} USD ({round(target)} bps). {why}",
        )
