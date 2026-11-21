"""Triage ranking and the four remediation queues (§8.6).

Ranking is deterministic: score first, then evidence tier, then file position,
then fingerprint. Two runs over the same findings produce the same order, which
is what lets a report be compared with the previous one.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from .rubric import SEVERITY_WEIGHT

EVIDENCE_RANK = {"exploit_confirmed": 0, "tool_corroborated": 1, "code_evidenced": 2}

QUEUES = ("do_now", "do_next", "plan", "backlog")

EFFORT = {
    "do_now": "small",
    "do_next": "medium",
    "plan": "medium",
    "backlog": "large",
}


@dataclass(frozen=True)
class Ranked:
    finding_id: str
    rank_score: float
    severity: str
    confidence: float
    evidence_tier: str
    file: str
    line: int
    fingerprint: str
    reachable: str
    queue: str


def assess_queue(
    *,
    severity: str,
    confidence: float,
    reachable: str,
    report_min: str,
    gate_min_confidence: float,
) -> str:
    """Admission rules of §8.6, in the order the table lists them."""
    if severity in ("critical", "high") and confidence >= gate_min_confidence:
        if reachable in ("public", "authenticated"):
            return "do_now"
        return "do_next"
    if severity in ("high", "medium") and confidence >= gate_min_confidence:
        return "do_next"
    if severity == "low":
        return "plan"
    return "backlog"


def rank_findings(findings: Iterable[dict], config) -> list[Ranked]:
    gate_confidence = float(config.get("severity.gate_min_confidence", 0.7))
    report_min = str(config.get("severity.report_min", "low"))
    ranked: list[Ranked] = []
    for finding in findings:
        priority = finding["priority"]
        reachable = finding["exploitability"]["reachable"]
        queue = assess_queue(
            severity=finding["severity"],
            confidence=finding["confidence"],
            reachable=reachable,
            report_min=report_min,
            gate_min_confidence=gate_confidence,
        )
        finding["priority"]["queue"] = queue
        score = round(
            SEVERITY_WEIGHT.get(finding["severity"], 0.5)
            * finding["confidence"]
            * priority["multipliers"]["asset"]
            * priority["multipliers"]["data"]
            * priority["multipliers"]["exposure"],
            4,
        )
        ranked.append(
            Ranked(
                finding_id=finding["finding_id"],
                rank_score=score,
                severity=finding["severity"],
                confidence=finding["confidence"],
                evidence_tier=finding["evidence"]["tier"],
                file=finding["location"]["file"],
                line=finding["location"]["line_start"],
                fingerprint=finding["fingerprint"],
                reachable=reachable,
                queue=queue,
            )
        )
    ranked.sort(
        key=lambda item: (
            -item.rank_score,
            EVIDENCE_RANK.get(item.evidence_tier, 3),
            item.file,
            item.line,
            item.fingerprint,
        )
    )
    for position, item in enumerate(ranked, start=1):
        item_finding = next(
            (f for f in findings if f["finding_id"] == item.finding_id), None
        )
        if item_finding is not None:
            item_finding["priority"]["rank"] = position
    return ranked


def build_queues(ranked: Iterable[Ranked]) -> list[dict]:
    buckets: dict[str, list[Ranked]] = {queue: [] for queue in QUEUES}
    for item in ranked:
        buckets[item.queue].append(item)
    plan = []
    for queue in QUEUES:
        plan.append(
            {
                "queue": queue,
                "finding_ids": [item.finding_id for item in buckets[queue]],
                "effort": EFFORT[queue],
            }
        )
    return plan
