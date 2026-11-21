"""Severity rubric and business-context priority (§8.2, §8.3).

Severity starts at what the rule or scanner proposes and moves only when
evidence moves it. The priority score is the CVSS score adjusted by the three
documented multipliers, and the multipliers are recorded on the finding so a
reader can see exactly which number changed the ranking.
"""

from __future__ import annotations

from typing import Iterable

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
SEVERITY_WEIGHT = {"critical": 4.0, "high": 2.5, "medium": 1.5, "low": 1.0, "info": 0.5}

#: Rubric anchors (§8.3). A severity adjustment cites one of these.
RUBRIC_ANCHORS = {
    "critical": "Unauthenticated remote exploitation produces code execution, full data access, or an authentication bypass on a crown-jewel asset",
    "high": "Remote exploitation with a precondition, or authenticated exploitation with severe impact",
    "medium": "Exploitation requires significant conditions, or impact is bounded to one tenant or one endpoint",
    "low": "A weakness that eases a larger attack, or a hardening gap with no direct exploit",
    "info": "An observation, dependency hygiene, or a defence-in-depth suggestion with no known weakness",
}

#: Business multipliers (§8.2). HYPOTHESIS values, calibrated against §12.
ASSET_MULTIPLIERS = {
    "crown_jewel": 1.30,
    "business_critical": 1.15,
    "standard": 1.00,
    "non_critical": 0.90,
}
DATA_MULTIPLIERS = {
    "regulated": 1.25,
    "secret": 1.25,
    "confidential": 1.15,
    "internal": 1.00,
    "public": 0.90,
}
EXPOSURE_MULTIPLIERS = {
    "internet_unauthenticated": 1.25,
    "internet_authenticated": 1.10,
    "internal": 1.00,
    "local": 0.90,
    "unreachable": 0.90,
    "unknown": 1.00,
}

#: Evidence tiers determine what a finding may claim (§4.6).
EVIDENCE_TIER_VALUE = {
    "code_evidenced": 0.50,
    "tool_corroborated": 0.75,
    "exploit_confirmed": 1.00,
}


def rank(severity: str) -> int:
    try:
        return SEVERITY_ORDER.index(severity)
    except ValueError:
        return len(SEVERITY_ORDER)


def at_least(severity: str, floor: str) -> str:
    return severity if rank(severity) <= rank(floor) else floor


def at_most(severity: str, ceiling: str) -> str:
    return severity if rank(severity) >= rank(ceiling) else ceiling


def escalate(severity: str, floors: Iterable[str]) -> tuple[str, str | None]:
    """Return the highest floor that applies, with its rubric anchor."""
    best = severity
    anchor: str | None = None
    for floor in floors:
        if rank(floor) < rank(best):
            best = floor
            anchor = RUBRIC_ANCHORS.get(floor)
    return best, anchor


def data_multiplier(data_classes: Iterable[str]) -> tuple[float, str]:
    """The strongest declared data class wins; nothing is averaged away."""
    best, source = 1.00, "internal"
    for data_class in data_classes:
        value = DATA_MULTIPLIERS.get(str(data_class), 1.00)
        if value > best:
            best, source = value, str(data_class)
    return best, source


def asset_multiplier(asset_class: str | None) -> float:
    return ASSET_MULTIPLIERS.get(asset_class or "standard", 1.00)


def exposure_multiplier(reachable: str, authenticated: bool | None = None) -> float:
    if reachable == "public":
        key = "internet_authenticated" if authenticated else "internet_unauthenticated"
    else:
        key = reachable if reachable in EXPOSURE_MULTIPLIERS else "unknown"
    return EXPOSURE_MULTIPLIERS[key]


def priority_score(
    cvss_score: float,
    *,
    asset: float = 1.00,
    data: float = 1.00,
    exposure: float = 1.00,
) -> float:
    return round(max(0.0, min(cvss_score * asset * data * exposure, 10.0)), 2)
