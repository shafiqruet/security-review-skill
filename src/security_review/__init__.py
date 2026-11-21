"""Deterministic core of the security-review skill.

The package is the part of the skill a model never reads into context (§5.1):
scanner invocation, normalization, scoring, deduplication, rendering, and
validation. Every decision that must be reproducible lives here rather than in
a prompt.
"""

from __future__ import annotations

__version__ = "0.1.0"

#: Version of the finding/report contracts (§9). Travelling in the report, not
#: in the finding, lets a finding move between report versions unchanged.
SCHEMA_VERSION = "1.0"

#: Version of the raw finding envelope (§5.5).
ENVELOPE_VERSION = "1"

__all__ = ["__version__", "SCHEMA_VERSION", "ENVELOPE_VERSION"]
