"""Reconnaissance: file inventory, exclusions, languages, entry points (§2.2).

Every exclusion is recorded with a reason. A file that is skipped silently is a
coverage claim the report cannot support, so the inventory is the input to the
coverage table rather than a private detail of the walker.
"""

from __future__ import annotations

import fnmatch
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from ..languages import LanguageRegistry, count_loc, detect_language

DEFAULT_EXCLUDES = (
    "**/.git/**",
    "**/node_modules/**",
    "**/vendor/**",
    "**/.venv/**",
    "**/dist/**",
    "**/build/**",
    "**/__pycache__/**",
    "**/*.min.js",
    "**/*.lock",
)

BINARY_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".pdf", ".zip",
    ".gz", ".tgz", ".bz2", ".xz", ".7z", ".jar", ".war", ".class", ".so",
    ".dylib", ".dll", ".exe", ".bin", ".woff", ".woff2", ".ttf", ".eot",
    ".mp3", ".mp4", ".mov", ".avi", ".sqlite", ".db",
}

ENTRYPOINT_PATTERNS = (
    re.compile(r"@\w+\.(route|get|post|put|delete|patch)\("),
    re.compile(r"\b(app|router)\.(get|post|put|delete|patch)\("),
    re.compile(r"\bhttp\.HandleFunc\("),
    re.compile(r"\bfunc\s+main\("),
    re.compile(r"\bif\s+__name__\s*==\s*[\"']__main__[\"']"),
)


@dataclass
class InventoryEntry:
    path: str
    size: int
    language: str
    loc: int
    entrypoint: bool = False


@dataclass
class ReconResult:
    root: Path
    entries: list[InventoryEntry] = field(default_factory=list)
    excluded: list[dict[str, str]] = field(default_factory=list)
    languages: dict[str, dict] = field(default_factory=dict)
    commit_sha: str | None = None
    dirty: bool = False
    vcs: str = "none"
    baseline_ref: str | None = None
    chunks: list[dict] = field(default_factory=list)

    @property
    def files_total(self) -> int:
        return len(self.entries) + len(self.excluded)

    @property
    def files_analyzed(self) -> int:
        return len(self.entries)

    @property
    def loc_analyzed(self) -> int:
        return sum(entry.loc for entry in self.entries)

    @property
    def entrypoints(self) -> list[str]:
        return [entry.path for entry in self.entries if entry.entrypoint]


def _is_binary(path: Path) -> bool:
    if path.suffix.lower() in BINARY_SUFFIXES:
        return True
    try:
        with path.open("rb") as handle:
            return b"\0" in handle.read(8192)
    except OSError:
        return False


def _read_stable(path: Path) -> tuple[str | None, str | None]:
    """Read a source file, applying the §2.2 mid-scan change rule.

    Returns ``(text, None)`` on success, or ``(None, reason)`` when the file
    cannot be read or keeps changing: such a file is excluded with a reason, so
    it never silently vanishes from the coverage ledger and never crashes the
    inventory walk.
    """
    try:
        stat_before = path.stat()
        text = path.read_text(encoding="utf-8", errors="replace")
        stat_after = path.stat()
        if (stat_before.st_mtime_ns, stat_before.st_size) != (
            stat_after.st_mtime_ns,
            stat_after.st_size,
        ):
            # One re-read, per §2.2; a second change means the finding would
            # cite code that may no longer exist.
            text = path.read_text(encoding="utf-8", errors="replace")
            stat_after = path.stat()
            if (stat_before.st_mtime_ns, stat_before.st_size) != (
                stat_after.st_mtime_ns,
                stat_after.st_size,
            ):
                return None, "file changed during the scan"
    except OSError as error:
        return None, f"unreadable: {error.strerror or error}"
    return text, None


def _matches(path: str, patterns: tuple[str, ...]) -> str | None:
    for pattern in patterns:
        if fnmatch.fnmatch(path, pattern) or fnmatch.fnmatch(path, pattern.replace("**/", "")):
            return pattern
    return None


def git_info(root: Path) -> tuple[str | None, bool, str]:
    if not (root / ".git").exists():
        return None, False, "none"
    try:
        commit = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        status = subprocess.run(
            ["git", "-C", str(root), "status", "--porcelain"],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None, False, "git"
    sha = commit.stdout.strip() if commit.returncode == 0 else None
    dirty = bool(status.stdout.strip()) if status.returncode == 0 else False
    return sha or None, dirty, "git"


def recon(config, root: Path | None = None) -> ReconResult:
    root = root or config.repo_root
    registry = LanguageRegistry.load()
    max_bytes = int(config.get("scope.max_file_bytes", 1_048_576))
    include = tuple(config.get("scope.include_paths", []) or ())
    extra_excludes = tuple(config.get("scope.exclude_paths", []) or ())
    pattern_set = DEFAULT_EXCLUDES + extra_excludes
    result = ReconResult(root=root)
    result.commit_sha, result.dirty, result.vcs = git_info(root)
    result.baseline_ref = config.get("repo.baseline_ref")

    for target in config.get("targets", []):
        target_root = (root / str(target.get("path", "."))).resolve()
        if not target_root.exists():
            result.excluded.append(
                {"path": target_root.as_posix(), "reason": "target path does not exist"}
            )
            continue
        target_excludes = tuple(target.get("excludes", []) or ())
        for path in sorted(target_root.rglob("*")):
            try:
                relative_root = path.relative_to(root).as_posix()
            except ValueError:
                relative_root = path.name
            if path.is_symlink():
                result.excluded.append(
                    {"path": relative_root, "reason": "symbolic link not followed"}
                )
                continue
            if not path.is_file():
                continue
            matched = _matches(relative_root, pattern_set) or _matches(path.as_posix(), pattern_set)
            if matched is None:
                matched = _matches(relative_root, target_excludes)
            if matched:
                result.excluded.append(
                    {"path": relative_root, "reason": f"excluded by {matched}"}
                )
                continue
            if include and not _matches(relative_root, include):
                result.excluded.append(
                    {"path": relative_root, "reason": "outside scope.include_paths"}
                )
                continue
            if (path.parent / ".git").exists() and path.parent != root:
                result.excluded.append(
                    {"path": relative_root, "reason": "nested repository"}
                )
                continue
            try:
                size = path.stat().st_size
            except OSError:
                result.excluded.append(
                    {"path": relative_root, "reason": "unreadable"}
                )
                continue
            if size > max_bytes:
                result.excluded.append(
                    {
                        "path": relative_root,
                        "reason": f"larger than scope.max_file_bytes ({size} bytes)",
                    }
                )
                continue
            if _is_binary(path):
                result.excluded.append(
                    {"path": relative_root, "reason": "binary content"}
                )
                continue
            text, reason = _read_stable(path)
            if text is None:
                result.excluded.append({"path": relative_root, "reason": reason})
                continue
            language = detect_language(path)
            if language is None:
                language = "unknown"
            entrypoint = any(pattern.search(text) for pattern in ENTRYPOINT_PATTERNS)
            loc = count_loc(text)
            result.entries.append(
                InventoryEntry(
                    path=relative_root,
                    size=size,
                    language=language,
                    loc=loc,
                    entrypoint=entrypoint,
                )
            )
            summary = result.languages.setdefault(
                language,
                {
                    "language": language,
                    "tier": registry.tier(language),
                    "overridden": False,
                    "files": 0,
                    "loc": 0,
                    "tools": registry.tools_for(language),
                },
            )
            summary["files"] = int(summary["files"]) + 1
            summary["loc"] = int(summary["loc"]) + loc

    for target in config.get("targets", []):
        for language, tier in (target.get("tier_overrides") or {}).items():
            key = str(language)
            if key in result.languages:
                result.languages[key]["tier"] = str(tier)
                result.languages[key]["overridden"] = True

    result.chunks = build_chunks(result.entries, config)
    return result


def build_chunks(entries: list[InventoryEntry], config, token_budget: int | None = None) -> list[dict]:
    """Split the inventory into deterministic, token-bounded chunks (§5.7)."""
    strategy = str(config.get("llm.chunk_strategy", "service"))
    budget = token_budget or int(config.get("llm.chunk_token_budget", 60000))
    target_for = config.target_for
    chunks: list[dict] = []
    grouped: dict[str, list[InventoryEntry]] = {}
    for entry in entries:
        target = target_for(entry.path)
        target_id = str(target.get("id")) if target else None
        if strategy == "dir":
            key = f"{target_id or 'repo'}::{Path(entry.path).parent.as_posix()}"
        else:
            unit = _service_unit(entry.path)
            key = f"{target_id or 'repo'}::{unit}"
        grouped.setdefault(key, []).append(entry)
    for key in sorted(grouped):
        group = grouped[key]
        loc = sum(entry.loc for entry in group)
        chunks.append(
            {
                "chunk_id": key.replace("::", ":"),
                "path": sorted({Path(entry.path).parent.as_posix() for entry in group})[0],
                "target_id": key.split("::")[0],
                "languages": sorted({entry.language for entry in group}),
                "loc": loc,
                "token_estimate": min(loc * 8, budget),
                "cache_hit": False,
                "scanned": True,
                "skip_reason": None,
            }
        )
    return chunks


def _service_unit(path: str) -> str:
    parts = Path(path).parts
    return parts[0] if len(parts) > 1 else "root"
