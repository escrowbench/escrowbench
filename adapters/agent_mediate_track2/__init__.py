"""Agent-Mediate v0.3.0 (Rules v1.5.0) adapter for escrowbench Track 2.

Offline, deterministic sealed-offer mediator backed by the published
`@agent-mediate/core` and `@agent-mediate/protocol` npm packages (no API key,
no network).

    npm --prefix adapters/agent_mediate_track2 ci --ignore-scripts
    python -m adapters.agent_mediate_track2 --out results.json
    python -m escrowbench track2-score results.json
"""

from adapters.agent_mediate_track2.adapter import (
    ADAPTER_DIR,
    DEFAULT_TIMEOUT_SECONDS,
    ENGINE_INPUT_KEYS,
    ENGINE_PATH,
    engine_payload,
    hold_contract_hash,
    receipt_commits_to_hold,
    run_case,
    run_cases,
    run_cases_raw,
)

__all__ = [
    "ADAPTER_DIR",
    "DEFAULT_TIMEOUT_SECONDS",
    "ENGINE_INPUT_KEYS",
    "ENGINE_PATH",
    "engine_payload",
    "hold_contract_hash",
    "receipt_commits_to_hold",
    "run_case",
    "run_cases",
    "run_cases_raw",
]
