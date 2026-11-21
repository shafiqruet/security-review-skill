"""Domain errors and the exit codes of §5.9.

The exit-code table is part of the CLI contract: a caller branches on the code,
never on the message text.
"""

from __future__ import annotations

from enum import IntEnum


class ExitCode(IntEnum):
    """Exit codes fixed by §5.9 and the degraded-mode table of §5.11."""

    OK = 0
    GATE_FAILED = 1
    CONFIG_ERROR = 2
    MISSING_SCANNER = 3
    STALE_DATABASE = 4
    PIPELINE_ERROR = 5
    UNVERIFIED_MAPPING = 6
    FIXTURE_FAILURE = 7
    REVOKED_DIGEST = 8
    UNKNOWN_ID = 9


class SrError(Exception):
    """Base class for a failure the CLI presents as a closed-catalogue error."""

    exit_code = ExitCode.PIPELINE_ERROR
    stage = "pipeline"

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message

    def as_error(self) -> dict[str, str]:
        return {"stage": self.stage, "code": self.code, "message": self.message}


class ConfigError(SrError):
    exit_code = ExitCode.CONFIG_ERROR
    stage = "recon"


class ContractError(SrError):
    """An artefact does not satisfy its schema (§9)."""

    stage = "report"


class AdapterError(SrError):
    """A scanner's output shape changed; the finding set is incomplete (§5.11)."""

    stage = "analyze"


class ScannerMissingError(SrError):
    exit_code = ExitCode.MISSING_SCANNER
    stage = "bootstrap"


class FixtureFailure(SrError):
    exit_code = ExitCode.FIXTURE_FAILURE
    stage = "analyze"


class MappingError(SrError):
    exit_code = ExitCode.UNVERIFIED_MAPPING
    stage = "verify"


class UnknownIdError(SrError):
    exit_code = ExitCode.UNKNOWN_ID
    stage = "report"
