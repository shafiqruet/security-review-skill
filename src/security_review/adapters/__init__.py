"""Adapter registry.

The order is fixed so a run's output does not depend on dictionary iteration:
code detectors first, then secrets, then software composition. It is also the
order in which a missing scanner is reported, which keeps error output stable.
"""

from __future__ import annotations

from .base import Adapter, AdapterResult
from .gitleaks import GitleaksAdapter
from .grype import GrypeAdapter
from .osv import OsvScannerAdapter
from .semgrep import SemgrepAdapter
from .trufflehog import TruffleHogAdapter

ADAPTERS: tuple[type[Adapter], ...] = (
    SemgrepAdapter,
    GitleaksAdapter,
    TruffleHogAdapter,
    GrypeAdapter,
    OsvScannerAdapter,
)


def all_adapters() -> list[Adapter]:
    return [adapter() for adapter in ADAPTERS]


def by_name(name: str) -> Adapter:
    for adapter in all_adapters():
        if adapter.name == name:
            return adapter
    raise KeyError(name)


__all__ = [
    "ADAPTERS",
    "Adapter",
    "AdapterResult",
    "GitleaksAdapter",
    "GrypeAdapter",
    "OsvScannerAdapter",
    "SemgrepAdapter",
    "TruffleHogAdapter",
    "all_adapters",
    "by_name",
]
