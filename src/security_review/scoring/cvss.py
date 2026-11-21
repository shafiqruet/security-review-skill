"""CVSS scoring (§8.1).

Two scores are emitted for every finding:

* a CVSS v4.0 vector and score, computed by the official ``cvss`` library when
  it is installed (FIRST specification logic, tested by its maintainers);
* a CVSS v3.1 companion vector and score, computed here from the same metrics
  for consumers that ingest only v3.1.

When the ``cvss`` library is absent the v4.0 score is **not invented**. The
fallback is the exact v3.1 score of the derived vector, and the finding records
``score_source: cvss_v3_1_fallback`` inside ``cvss.metrics`` so no reader can
mistake it for a v4.0 result. The report repeats the limitation. Installing the
``cvss`` extra removes the fallback.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any

#: Weights and level values from CVSS v3.1 specification, section 7.
AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
E = {"X": 1.0, "H": 1.0, "F": 0.97, "P": 0.94, "U": 0.91}
CR = {"X": 1.0, "H": 1.5, "M": 1.0, "L": 0.5}
IR = CR
AR = CR


class CvssError(ValueError):
    """A vector that does not parse under the declared version."""


def parse_vector(vector: str) -> tuple[str, dict[str, str]]:
    parts = vector.split("/")
    if not parts or not parts[0].startswith("CVSS:"):
        raise CvssError(f"not a CVSS vector: {vector}")
    version = parts[0].split(":", 1)[1]
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        if ":" not in part:
            raise CvssError(f"malformed metric {part!r} in {vector}")
        key, value = part.split(":", 1)
        metrics[key] = value
    return version, metrics


def roundup(value: float) -> float:
    """CVSS v3.1 Appendix A Roundup: round up to one decimal, exactly."""
    integer = int(round(value * 100000))
    if integer % 10000 == 0:
        return integer / 100000.0
    return (math.floor(integer / 10000) + 1) / 10.0


def severity_from_score(score: float) -> str:
    """Map a CVSS score to the five-band rubric (§8.3)."""
    if score <= 0.0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


@dataclass(frozen=True)
class Cvss31:
    score: float
    severity: str
    vector: str
    metrics: dict[str, str]


def _require(metrics: dict[str, str], key: str, allowed: set[str]) -> str:
    value = metrics.get(key)
    if value is None:
        value = "X" if key in {"E", "CR", "IR", "AR"} else "N"
    if value not in allowed:
        raise CvssError(f"metric {key}={value} is not one of {sorted(allowed)}")
    return value


def score_v31(vector: str) -> Cvss31:
    """Compute a CVSS v3.1 base (+ threat/environmental modifiers) score."""
    version, metrics = parse_vector(vector)
    if version != "3.1":
        raise CvssError(f"expected CVSS:3.1, got {version}")
    scope = _require(metrics, "S", {"U", "C"})
    c = CIA[_require(metrics, "C", set(CIA))]
    i = CIA[_require(metrics, "I", set(CIA))]
    a = CIA[_require(metrics, "A", set(CIA))]
    pr_table = PR_CHANGED if scope == "C" else PR_UNCHANGED
    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    exploitability = (
        8.22
        * AV[_require(metrics, "AV", set(AV))]
        * AC[_require(metrics, "AC", set(AC))]
        * pr_table[_require(metrics, "PR", set(pr_table))]
        * UI[_require(metrics, "UI", set(UI))]
    )
    threat = E[_require(metrics, "E", set(E))]
    # Environmental CR/IR/AR replace the impact sub-score, per section 7.4, and
    # the score must be recomputed from the modified impact: keeping the base
    # score here would silently discard the environmental requirement.
    cr = CR[_require(metrics, "CR", set(CR))]
    ir = IR[_require(metrics, "IR", set(IR))]
    ar = AR[_require(metrics, "AR", set(AR))]
    if (cr, ir, ar) != (1.0, 1.0, 1.0):
        modified_iss = min(
            1.0 - ((1.0 - c * cr) * (1.0 - i * ir) * (1.0 - a * ar)), 0.915
        )
        if scope == "U":
            impact = 6.42 * modified_iss
        else:
            impact = 7.52 * (modified_iss - 0.029) - 3.25 * ((modified_iss * 0.9731 - 0.02) ** 13)
    if impact <= 0.0:
        score = 0.0
    else:
        score = roundup(min((1.08 if scope == "C" else 1.0) * (impact + exploitability), 10.0))
    if threat != 1.0 and score > 0.0:
        score = roundup(min(score * threat, 10.0))
    return Cvss31(
        score=score,
        severity=severity_from_score(score),
        vector=vector,
        metrics=metrics,
    )


#: v4 metric value -> v3.1 metric value. The derivation is deliberately
#: conservative: an ambiguity resolves to the higher v3.1 value.
def derive_v31_vector(v4_vector: str) -> str:
    _, metrics = parse_vector(v4_vector)
    av = metrics.get("AV", "N")
    ac = "L" if metrics.get("AC") == "L" and metrics.get("AT", "N") == "N" else "H"
    pr = metrics.get("PR", "N")
    ui = "N" if metrics.get("UI", "N") == "N" else "R"
    vc = metrics.get("VC", "N")
    vi = metrics.get("VI", "N")
    va = metrics.get("VA", "N")
    secondary = [metrics.get(key, "N") for key in ("SC", "SI", "SA")]
    scope = "C" if any(value != "N" for value in secondary) else "U"
    threat = {"A": "H", "P": "P", "U": "U", "X": "X"}.get(metrics.get("E", "X"), "X")
    parts = [
        "CVSS:3.1",
        f"AV:{av}",
        f"AC:{ac}",
        f"PR:{pr}",
        f"UI:{ui}",
        f"S:{scope}",
        f"C:{vc}",
        f"I:{vi}",
        f"A:{va}",
        f"E:{threat}",
    ]
    return "/".join(parts)


def _v4_score(vector: str) -> tuple[float, str]:
    """Return (score, source). Uses the official library when available."""
    try:
        from cvss import CVSS4  # type: ignore
    except Exception:
        return 0.0, "cvss_v3_1_fallback"
    parsed = CVSS4(vector)
    score = float(parsed.scores()[0])
    return score, "cvss_library"


def score_finding(v4_vector: str) -> dict[str, Any]:
    """Build the finding's ``cvss`` block (§9.1) from one v4.0 vector."""
    version, metrics = parse_vector(v4_vector)
    if version != "4.0":
        raise CvssError(f"expected CVSS:4.0, got {version}")
    v31_vector = derive_v31_vector(v4_vector)
    v31 = score_v31(v31_vector)
    score, source = _v4_score(v4_vector)
    if source == "cvss_v3_1_fallback":
        score = v31.score
    return {
        "version": "4.0",
        "vector": v4_vector,
        "score": round(score, 1),
        "v3_1": {"vector": v31_vector, "score": v31.score},
        "metrics": {
            **metrics,
            "score_source": source,
        },
    }


def primary_score(cvss_block: dict[str, Any]) -> float:
    return float(cvss_block.get("score", 0.0))
