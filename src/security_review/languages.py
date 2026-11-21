"""Language registry and detection (§2.1, §2.6).

A language is graded rather than supported or unsupported: every codebase is
reviewable, and what varies is the depth of the analysis and the confidence the
report is allowed to claim. Detection order is extension, shebang, then
manifest, exactly as §2.6 fixes it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

import yaml

from .paths import references_dir

# Extension map. It is deliberately in code as well as in the registry: a
# missing registry must degrade to "Tier C, unknown language", never to "safe".
EXTENSIONS: dict[str, str] = {
    ".py": "python",
    ".pyi": "python",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".go": "go",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".cs": "csharp",
    ".rb": "ruby",
    ".php": "php",
    ".rs": "rust",
    ".swift": "swift",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".scala": "scala",
    ".ex": "elixir",
    ".exs": "elixir",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".hs": "haskell",
    ".sol": "solidity",
    ".r": "r",
    ".lua": "lua",
    ".pl": "perl",
    ".pm": "perl",
    ".dart": "dart",
    ".tf": "terraform",
    ".tfvars": "terraform",
}

FILENAMES: dict[str, str] = {
    "dockerfile": "dockerfile",
    "containerfile": "dockerfile",
    "makefile": "make",
    "gemfile": "ruby",
    "rakefile": "ruby",
}

MANIFESTS: dict[str, str] = {
    "pyproject.toml": "python",
    "requirements.txt": "python",
    "setup.py": "python",
    "poetry.lock": "python",
    "package.json": "javascript",
    "tsconfig.json": "typescript",
    "go.mod": "go",
    "pom.xml": "java",
    "build.gradle": "java",
    "build.gradle.kts": "kotlin",
    "cargo.toml": "rust",
    "composer.json": "php",
    "gemfile": "ruby",
    "mix.exs": "elixir",
    "pubspec.yaml": "dart",
}

SHEBANG = re.compile(r"^#!.*\b(python|bash|sh|zsh|node|ruby|perl|php|lua)\b")

#: Tools that apply to a language tier. The report names the engine, not the
#: tool family (§2.6).
TIER_TOOLS: dict[str, list[str]] = {
    "A": ["semgrep-taint", "secrets", "sca", "iac"],
    "B": ["semgrep-generic", "secrets", "sca", "iac"],
    "C": ["semgrep-generic", "secrets", "sca", "iac"],
    "D": [],
}

#: Analysis limits, disclosed in the report so a reader knows what "covered"
#: means for the language.
TIER_LIMITS: dict[str, str] = {
    "A": "authored taint rules, framework models, native linter, fixture corpus",
    "B": "generic patterns and interprocedural engine if licensed; no authored rules",
    "C": "generic patterns and checklist only; no taint coverage",
    "D": "excluded: no analyzable content",
}

#: Infrastructure formats are reviewed by policy engines and carry no taint.
INFRASTRUCTURE = {"terraform", "dockerfile", "kubernetes", "cloudformation"}

#: Category confidence caps (§2.4, §2.5), applied last by the fusion layer.
TierCap = {"A": 1.0, "B": 0.75, "C": 0.55, "D": 0.0}


@dataclass(frozen=True)
class LanguageRegistry:
    tiers: dict[str, str] = field(default_factory=dict)
    tools: dict[str, list[str]] = field(default_factory=lambda: dict(TIER_TOOLS))

    @classmethod
    def load(cls) -> "LanguageRegistry":
        path = references_dir() / "languages" / "registry.yaml"
        if not path.is_file():
            return cls(tiers={})
        document = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        tiers: dict[str, str] = {}
        tools: dict[str, list[str]] = dict(TIER_TOOLS)
        for tier, entry in (document.get("tiers") or {}).items():
            for language in entry.get("languages", []):
                tiers[str(language).lower()] = str(tier).upper()
            if entry.get("tools"):
                tools[str(tier).upper()] = list(entry["tools"])
        return cls(tiers=tiers, tools=tools)

    def tier(self, language: str) -> str:
        key = language.lower()
        if key in INFRASTRUCTURE:
            return "B"
        return self.tiers.get(key, "C")

    def tools_for(self, language: str) -> list[str]:
        tier = self.tier(language)
        if language.lower() in INFRASTRUCTURE:
            return ["iac"]
        return list(self.tools.get(tier, TIER_TOOLS[tier]))

    def cap(self, language: str) -> float:
        return TierCap.get(self.tier(language), 0.55)


def detect_language(path: Path, head: str | None = None) -> str | None:
    """Detect one file's language: extension, shebang, then manifest name."""
    lowered = path.name.lower()
    if lowered in FILENAMES:
        return FILENAMES[lowered]
    if lowered.startswith("dockerfile"):
        return "dockerfile"
    suffix = path.suffix.lower()
    if suffix in EXTENSIONS:
        return EXTENSIONS[suffix]
    if head is None and path.is_file():
        try:
            with path.open("rb") as handle:
                head = handle.read(160).decode("utf-8", errors="replace")
        except OSError:
            head = ""
    if head:
        match = SHEBANG.search(head.splitlines()[0] if head.splitlines() else "")
        if match:
            interpreter = match.group(1)
            return {
                "python": "python",
                "bash": "shell",
                "sh": "shell",
                "zsh": "shell",
                "node": "javascript",
                "ruby": "ruby",
                "perl": "perl",
                "php": "php",
                "lua": "lua",
            }.get(interpreter, interpreter)
    if lowered in MANIFESTS:
        return MANIFESTS[lowered]
    return None


def count_loc(text: str) -> int:
    return sum(1 for line in text.splitlines() if line.strip())


def languages_for_paths(
    paths: Iterable[Path], root: Path | None = None
) -> dict[str, dict[str, int | list[str]]]:
    """Aggregate language detection over a file inventory."""
    registry = LanguageRegistry.load()
    summary: dict[str, dict[str, int | list[str]]] = {}
    for path in paths:
        language = detect_language(path)
        if language is None:
            language = "unknown"
        entry = summary.setdefault(
            language,
            {"files": 0, "loc": 0, "tier": registry.tier(language), "tools": registry.tools_for(language)},
        )
        entry["files"] = int(entry["files"]) + 1
        if path.is_file() and path.stat().st_size <= 2_000_000:
            try:
                entry["loc"] = int(entry["loc"]) + count_loc(
                    path.read_text(encoding="utf-8", errors="replace")
                )
            except OSError:
                pass
    return summary
