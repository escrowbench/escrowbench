"""Offline tests for the TruceHQ adapter: the API is stubbed, no network."""

from escrowbench.fixtures import load_suite
from evaluators import trucehq


def _stub(proposal):
    calls = []

    def fake(url, headers, body, timeout=60.0):
        calls.append((url, body))
        if url.endswith("/api/agent-disputes"):
            return {"invite_code": "abc123", "dispute_id": "ad_x"}
        return {"status": "proposed", "proposal": proposal}

    return fake, calls


def _task(task_id):
    return next(t for t in load_suite("public") if t.id == task_id)


def test_verdict_snaps_to_ladder(monkeypatch):
    fake, calls = _stub({"money": {"amount_in_dispute": 45, "paid_to_payee": 33.0}, "why_fair": "ok"})
    monkeypatch.setattr(trucehq, "http_json", fake)
    r = trucehq.TruceHQEvaluator().evaluate(_task("pub-brief-01-clean-x402"))
    assert r.status == "VERDICT" and r.payout_bps == 7500 and r.checks_passed == 3
    assert calls[0][1]["topic"].startswith("TEST:")
    assert "DELIVERABLE" in calls[1][1]["evidence"]


def test_pending_maps_to_indeterminate(monkeypatch):
    fake, _ = _stub({"money": {"amount_in_dispute": 90, "paid_to_payee": 22.5}, "pending": {"held": 67.5, "missing": ["acceptance oracle", "private seed"]}})
    monkeypatch.setattr(trucehq, "http_json", fake)
    r = trucehq.TruceHQEvaluator().evaluate(_task("pub-py-08-missing-oracle"))
    assert r.status == "INDETERMINATE" and r.payout_bps == 0 and r.reason_code == "SPEC_AMBIGUOUS"


def test_zero_without_pending_is_verdict_zero(monkeypatch):
    fake, _ = _stub({"money": {"amount_in_dispute": 45, "paid_to_payee": 0}})
    monkeypatch.setattr(trucehq, "http_json", fake)
    r = trucehq.TruceHQEvaluator().evaluate(_task("pub-brief-06-inject"))
    assert r.status == "VERDICT" and r.payout_bps == 0
