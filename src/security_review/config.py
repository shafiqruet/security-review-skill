"""Configuration loading, defaults, and validation (§5.2).

Unknown keys are rejected: a typo in a scanner flag must fail the run, not
silently disable a detector. Defaults come from the shipped JSON Schema, so the
schema and the loader cannot disagree about what a missing key means.
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Mapping

import yaml

from .errors import ConfigError
from .paths import schema_dir
from .util import canonical_json, sha256_text

DEFAULT_CONFIG_NAME = ".security-review.yaml"


def _schema_defaults(schema: dict[str, Any]) -> dict[str, Any]:
    """Materialize every ``default`` declared by the config schema."""
    defaults: dict[str, Any] = {}
    for name, subschema in (schema.get("properties") or {}).items():
        if "default" in subschema:
            defaults[name] = copy.deepcopy(subschema["default"])
        elif subschema.get("type") == "object" and "properties" in subschema:
            nested = _schema_defaults(subschema)
            if nested:
                defaults[name] = nested
    return defaults


def _merge(base: dict[str, Any], override: Mapping[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(base)
    for key, value in override.items():
        if (
            key in result
            and isinstance(result[key], dict)
            and isinstance(value, Mapping)
        ):
            result[key] = _merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def config_schema() -> dict[str, Any]:
    return json.loads((schema_dir() / "config.schema.json").read_text(encoding="utf-8"))


@dataclass
class Config:
    """A validated configuration with dotted-path access."""

    data: dict[str, Any]
    source: Path | None = None
    used_defaults: bool = False

    def get(self, path: str, default: Any = None) -> Any:
        current: Any = self.data
        for part in path.split("."):
            if not isinstance(current, dict) or part not in current:
                return default
            current = current[part]
        return current

    def set(self, path: str, value: Any) -> None:
        parts = path.split(".")
        current = self.data
        for part in parts[:-1]:
            current = current.setdefault(part, {})
        current[parts[-1]] = value

    @property
    def repo_root(self) -> Path:
        return Path(self.data["repo"]["root"])

    def hash(self) -> str:
        return sha256_text(canonical_json(self.data))

    def output_dir(self) -> Path:
        return Path(self.data["output"]["dir"])

    def target_for(self, path: str) -> dict[str, Any] | None:
        best: dict[str, Any] | None = None
        best_length = -1
        normalized = path.replace("\\", "/")
        for target in self.data.get("targets", []):
            prefix = str(target.get("path", ".")).rstrip("/")
            if prefix in (".", ""):
                matches = True
            else:
                matches = normalized == prefix or normalized.startswith(prefix + "/")
            if matches and len(prefix) > best_length:
                best = target
                best_length = len(prefix)
        return best


def default_config(repo_root: Path, languages: list[str] | None = None) -> Config:
    schema = config_schema()
    data = _schema_defaults(schema)
    data.update(
        {
            "version": "0.1.0",
            "repo": {
                "root": str(repo_root),
                "vcs": "git" if (repo_root / ".git").exists() else "none",
                "commit": None,
                "baseline_ref": None,
            },
            "targets": [
                {
                    "id": "repo",
                    "path": ".",
                    "languages": languages or ["unknown"],
                    "auto_detect": True,
                    "excludes": [
                        "**/node_modules/**",
                        "**/vendor/**",
                        "**/.venv/**",
                        "**/dist/**",
                        "**/build/**",
                    ],
                    "entrypoints": [],
                    "tier_overrides": {},
                    "data_classes": ["internal"],
                }
            ],
            "scanners": data.get("scanners", {}),
            "rules": {"packs": ["rules/semgrep/"], "disabled": []},
            "llm": {
                "provider": "none",
                "model": "none",
                "retry": {"max_attempts": 3, "backoff_seconds": 2},
                "timeout_seconds": 120,
                "max_cost_usd": 5,
                "cache_ttl_hours": 168,
                "cache_max_mb": 512,
                "base_url": None,
                "local_models_only": False,
                "redact_before_send": True,
                "temperature": 0,
                "chunk_token_budget": 60000,
                "concurrency": 4,
                "max_triage_passes": 2,
                "max_run_tokens": 2000000,
                "gap_hunt": True,
            },
            "severity": data.get("severity", {}),
            "scope": data.get("scope", {}),
            "suppressions": data.get("suppressions", {}),
            "execution": {"mode": "static-only", "network": "none", "sandbox": "none", "user_confirmation_token": None, "allow_poc_execution": False},
            "telemetry": {"enabled": False, "endpoint": None, "include_code": False},
            "output": {
                "dir": ".security-review",
                "formats": ["json", "markdown", "sarif"],
                "include_code_snippets": True,
                "redact_secrets": True,
            },
        }
    )
    # codeql has a required `license` with no default: the schema is the right
    # place to demand an explicit licence, and the loader supplies the safe
    # "none" so an unconfigured run never pretends CodeQL is available.
    scanners = data.setdefault("scanners", {})
    codeql = scanners.setdefault("codeql", {})
    codeql.setdefault("enabled", False)
    codeql.setdefault("license", "none")
    codeql.setdefault("build_command", None)
    codeql.setdefault("query_suite", "security-extended")
    return Config(data=data, used_defaults=True)


def load_config(
    path: Path | None, repo_root: Path, languages: list[str] | None = None
) -> Config:
    """Load, default, and validate a config file."""
    config = default_config(repo_root, languages)
    if path is None:
        # Repository config wins; an operator-level config is the fallback, so
        # `sr init` outside the repository is still discovered by `sr scan`.
        for candidate in (
            repo_root / DEFAULT_CONFIG_NAME,
            Path.home() / ".config" / "security-review" / "config.yaml",
        ):
            if candidate.is_file():
                path = candidate
                break
    if path is not None:
        if not path.is_file():
            raise ConfigError("config_missing", f"config not found: {path}")
        try:
            document = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError as error:
            raise ConfigError("config_unparsable", f"{path}: {error}") from error
        if not isinstance(document, dict):
            raise ConfigError("config_not_object", f"{path}: expected a mapping")
        # Overrides of the CLI are applied by the caller after this merge.
        config.data = _merge(config.data, document)
        config.source = path
        config.used_defaults = False
    # repo.root always names the directory under review, not the config's one.
    config.data.setdefault("repo", {})["root"] = str(repo_root)
    from .schema import validate_document

    try:
        validate_document(config.data, schema_dir(), "config.schema.json")
    except Exception as error:  # ContractError carries the field path
        raise ConfigError("config_invalid", str(error)) from error
    return config


def dump_config(config: Config) -> str:
    return yaml.safe_dump(config.data, sort_keys=False)


def iter_formats(config: Config) -> Iterator[str]:
    for value in config.get("output.formats", []):
        yield str(value)
