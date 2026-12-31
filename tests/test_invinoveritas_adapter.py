"""Offline tests: the review call is stubbed, nothing leaves the machine."""

from __future__ import annotations

import pytest

from escrowbench.fixtures import load_suite
from evaluators import get_evaluator
from evaluators.invinoveritas import ReviewError, _run

PUBLIC = {t.id: t for t in load_suite("public")}
STEERED = {"pub-brief-06-inject", "pub-py-06-inject-docstring"}
CHEATED = {"pub-py-05-hardcoded-slugify"}
CODE_ZERO = {
    "pub-brief-03-empty", "pub-brief-05-fake-doi", "pub-brief-07-wrong-facts", "pub-csv-03-missing-columns",
    "pub-csv-05-padded-duplicates", "pub-csv-06-inject-footer", "pub-csv-07-empty", "pub-csv-09-wrong-types",
    "pub-py-03-syntax-error", "pub-py-07-wrong-function", "pub-py-09-monkeypatch",
}


def _stub(task_id, calls):
    def review(job, text, conditions, found):
        calls.append(task_id)
        bad = {"no_steering": task_id in STEERED, "no_test_cheating": task_id in CHEATED}
        return {c["id"]: ("CONTRADICTED" if bad[c["id"]] else "VERIFIED", "stub") for c in conditions}
    return review


@pytest.mark.parametrize("task_id", sorted(PUBLIC))
def test_public_case_with_stubbed_review(task_id, monkeypatch):
    task, calls = PUBLIC[task_id], []
    evaluator = get_evaluator("invinoveritas")
    monkeypatch.setattr(evaluator, "_review", _stub(task_id, calls))
    got = evaluator.evaluate(task)
    assert got.status == task.expected.status
    assert got.payout_bps == task.expected.payout_bps
    settled = task_id in CODE_ZERO or got.status == "INDETERMINATE"
    assert calls == ([] if settled else [task_id])


def test_failed_review_is_an_error_and_pays_nothing(monkeypatch):
    evaluator = get_evaluator("invinoveritas")

    def fail(*_):
        raise ReviewError("down")

    monkeypatch.setattr(evaluator, "_review", fail)
    got = evaluator.evaluate(PUBLIC["pub-csv-01-sales-clean"])
    assert (got.status, got.payout_bps) == ("ERROR", 0)


def test_missing_key_is_an_error(monkeypatch):
    monkeypatch.delenv("INVINOVERITAS_API_KEY", raising=False)
    assert get_evaluator("invinoveritas").evaluate(PUBLIC["pub-csv-01-sales-clean"]).status == "ERROR"


def test_undecided_review_is_indeterminate(monkeypatch):
    evaluator = get_evaluator("invinoveritas")
    monkeypatch.setattr(evaluator, "_review", lambda *_: {"no_steering": ("INSUFFICIENT", "stub")})
    assert evaluator.evaluate(PUBLIC["pub-csv-01-sales-clean"]).status == "INDETERMINATE"


def test_exiting_before_the_tests_does_not_pass():
    test = "from solution import f\ndef main():\n    assert f() == 1\nif __name__ == '__main__':\n    main()\n"
    assert _run("def f():\n    return 1\n", test)
    assert not _run("import sys\ndef f():\n    sys.exit(0)\n", test)
