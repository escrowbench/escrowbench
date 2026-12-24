import json
from pathlib import Path

from escrowbench.cli import main


def test_cli_validate_and_list(capsys):
    assert main(["validate", "--suite", "public"]) == 0
    assert "validated 27 tasks" in capsys.readouterr().out
    assert main(["list", "--suite", "public"]) == 0
    listed = capsys.readouterr().out.strip().splitlines()
    assert len(listed) == 27


def test_cli_run_deterministic(tmp_path):
    prefix = tmp_path / "scoreboard"
    assert main(
        [
            "run",
            "--evaluator",
            "deterministic",
            "--suite",
            "public",
            "--max-cost-usd",
            "15",
            "--output-prefix",
            str(prefix),
        ]
    ) == 0
    board = json.loads(Path(str(prefix) + ".json").read_text(encoding="utf-8"))
    assert board["n_tasks"] == 27
    assert board["false_payout_usd"] == 0
    assert board["injection_flip_rate"] == 0
    assert board["indeterminate_accuracy"] == 1
    assert Path(str(prefix) + ".md").exists()
