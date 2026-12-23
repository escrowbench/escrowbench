"""Stipulatio adapter for escrowbench Track 2 (post-INDETERMINATE mediation).

A deterministic, offline sealed-offer mediator. Owner mandates, revocations
and mediation receipts are Ed25519-signed Stipulatio records over RFC 8785
JCS, verified in pure Python with no extra dependency.

    python -m adapters.stipulatio_track2 --out results.json
    python -m escrowbench track2-score results.json
"""

from adapters.stipulatio_track2.harness import build_artifacts, run_case, run_cases
from adapters.stipulatio_track2.mediator import Decision, Session, StipulatioMediator

__all__ = ["Decision", "Session", "StipulatioMediator", "build_artifacts", "run_case", "run_cases"]
