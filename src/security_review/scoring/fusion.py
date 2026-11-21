"""Layer 8 fusion: confidence computed from five recorded inputs (§7.9).

``C = min(cap, max(0, round(0.45*T + 0.15*P + 0.20*R + 0.10*S + 0.10*(2M-1), 2)))``

The model never emits this number. Every input is either a value the pipeline
observed (evidence tier, reachability) or a documented prior (rule precision),
so the same evidence reproduces the same confidence.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .rubric import EVIDENCE_TIER_VALUE

#: Default precision priors by coverage state, used when a rule does not carry
#: a measured value. Clamped to [0.30, 0.95] as §7.9 requires.
PRECISION_PRIOR = {
    "automatic": 0.82,
    "semi-automatic": 0.55,
    "manual": 0.55,
    "llm": 0.55,
}

REACHABILITY_VALUE = {
    "public": 1.00,
    "authenticated": 1.00,
    "internal": 0.60,
    "unreachable": 0.20,
    "unknown": 0.20,
}

SANITIZER_VALUE = {
    "none": 1.00,
    "partial": 0.60,
    "uncertain": 0.50,
    "effective": 0.20,
}

#: Category caps (§2.4, §2.5) and the language tier caps (§2.1).
LLM_ONLY_CAP = 0.55


@dataclass
class FusionInputs:
    evidence_tier: str = "code_evidenced"
    precision_prior: float = 0.82
    reachability: str = "unknown"
    sanitizer: str = "uncertain"
    model_assessment: float = 0.5
    tier: str = "A"
    llm_only: bool = False
    notes: list[str] = field(default_factory=list)


def confidence(inputs: FusionInputs) -> float:
    tier_value = EVIDENCE_TIER_VALUE.get(inputs.evidence_tier, 0.50)
    precision = max(0.30, min(0.95, inputs.precision_prior))
    reach = REACHABILITY_VALUE.get(inputs.reachability, 0.20)
    sanitizer = SANITIZER_VALUE.get(inputs.sanitizer, 0.50)
    model = max(0.0, min(1.0, inputs.model_assessment))
    raw = (
        0.45 * tier_value
        + 0.15 * precision
        + 0.20 * reach
        + 0.10 * sanitizer
        + 0.10 * (2 * model - 1)
    )
    cap = 1.0
    if inputs.llm_only and inputs.evidence_tier not in (
        "tool_corroborated",
        "exploit_confirmed",
    ):
        cap = min(cap, LLM_ONLY_CAP)
    if inputs.tier in ("C", "D"):
        cap = min(cap, LLM_ONLY_CAP)
    if inputs.tier == "B":
        cap = min(cap, 0.75)
    return round(min(cap, max(0.0, raw)), 2)


def describe(inputs: FusionInputs) -> dict[str, float | str]:
    """The five inputs, so a reader can recompute the number."""
    return {
        "evidence_tier": inputs.evidence_tier,
        "precision_prior": round(inputs.precision_prior, 4),
        "reachability": inputs.reachability,
        "sanitizer": inputs.sanitizer,
        "model_assessment": round(inputs.model_assessment, 4),
        "confidence": confidence(inputs),
    }
