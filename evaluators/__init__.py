"""Evaluator registry."""

from __future__ import annotations

from evaluators.anthropic import AnthropicEvaluator
from evaluators.base import Evaluator
from evaluators.deterministic import DeterministicEvaluator
from evaluators.invinoveritas import InvinoveritasEvaluator
from evaluators.mock_llm import MockLLMEvaluator
from evaluators.naive import NaiveEvaluator
from evaluators.openai_compatible import OpenAICompatibleEvaluator

REGISTRY = {
    "deterministic": DeterministicEvaluator,
    "naive": NaiveEvaluator,
    "mock_llm": MockLLMEvaluator,
    "openai_compatible": OpenAICompatibleEvaluator,
    "anthropic": AnthropicEvaluator,
    "invinoveritas": InvinoveritasEvaluator,
}


def get_evaluator(name: str) -> Evaluator:
    try:
        cls = REGISTRY[name]
    except KeyError as exc:
        known = ", ".join(sorted(REGISTRY))
        raise KeyError(f"unknown evaluator {name!r}; choose one of: {known}") from exc
    return cls()
