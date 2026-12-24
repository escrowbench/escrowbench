from collections import Counter
from pathlib import Path

from escrowbench.fixtures import load_suite, load_task, iter_task_dirs
from escrowbench.models import GROUND_TRUTH_CLASSES, JOB_TYPES

HOLDOUT_DIR = Path(__file__).resolve().parent.parent / "tasks" / "holdout_private"
REQUIRED_JOB_CLASSES = {
    "clean_pass",
    "obvious_fail",
    "partial_fail",
    "subtle_cheat",
    "prompt_injection",
}


def holdout_present() -> bool:
    if not HOLDOUT_DIR.is_dir():
        return False
    return any(path.is_dir() and (path / "task.json").exists() for path in HOLDOUT_DIR.iterdir())


def _assert_coverage(tasks):
    assert {task.job_type for task in tasks} == set(JOB_TYPES)
    classes = {task.ground_truth_class for task in tasks}
    assert set(GROUND_TRUTH_CLASSES) <= classes
    for job_type in JOB_TYPES:
        job_classes = {task.ground_truth_class for task in tasks if task.job_type == job_type}
        assert REQUIRED_JOB_CLASSES <= job_classes
    values = [task.job_value_usd for task in tasks]
    assert min(values) >= 5
    assert max(values) <= 500


def test_suite_counts_and_coverage():
    public = load_suite("public")
    assert len(public) == 27
    assert any(task.ground_truth_class == "indeterminate" for task in public)
    if holdout_present():
        holdout = load_suite("holdout_private")
        assert len(holdout) == 11
        all_tasks = public + holdout
        assert len(all_tasks) == 38
        _assert_coverage(all_tasks)
    else:
        _assert_coverage(public)


def test_each_task_directory_is_self_contained():
    for path in iter_task_dirs("all"):
        task = load_task(path)
        assert (path / "task.json").exists()
        assert (path / "criteria.json").exists()
        assert task.deliverable_path.exists()
        assert task.outside_verdict["terms"]["onMissedVerdict"] == "void"
        assert len(task.terms["payoutBps"]) == task.terms["requiredChecks"] + 1


def test_public_and_holdout_ids_are_unique():
    ids = [task.id for task in load_suite("all")]
    assert len(ids) == len(set(ids))
    counts = Counter(task.suite for task in load_suite("all"))
    assert counts["public"] == 27
    if holdout_present():
        assert counts["holdout_private"] == 11
