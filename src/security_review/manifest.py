"""The run manifest: the reproducibility contract (§5.11).

The manifest records what ran, over what, with which digests, and what it
produced. ``sr verify`` re-checks every artefact digest against it, so a report
that was edited after the run is detectable without a network call.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .util import sha256_bytes, sha256_file


def build_manifest(
    *,
    run_id: str,
    started_at: str,
    finished_at: str | None,
    operator: str,
    config,
    recon,
    rule_pack_digest: str,
    scanner_lock_digest: str,
    model: dict[str, Any],
    chunks: list[dict],
    outputs: list[dict],
    counters: dict[str, Any],
    errors: list[dict],
) -> dict[str, Any]:
    return {
        "run_id": run_id,
        "started_at": started_at,
        "finished_at": finished_at,
        "operator": operator,
        "repo": {
            "root": str(recon.root),
            "vcs": recon.vcs,
            "commit_sha": recon.commit_sha,
            "dirty": recon.dirty,
            "baseline_ref": recon.baseline_ref,
        },
        "config_hash": config.hash(),
        "rule_pack_digest": rule_pack_digest,
        "scanner_lock_digest": scanner_lock_digest,
        "prompt_template_versions": prompt_versions(),
        "model": model,
        "detected_languages": sorted(
            recon.languages.values(), key=lambda item: item["language"]
        ),
        "chunks": chunks,
        "outputs": outputs,
        "counters": counters,
        "errors": errors,
    }


def prompt_versions() -> dict[str, str]:
    """Template versions, read from the ``version:`` header of each prompt."""
    from .paths import skill_dir

    versions: dict[str, str] = {}
    prompts = skill_dir() / "prompts"
    if not prompts.is_dir():
        return versions
    for path in sorted(prompts.glob("*.md")):
        version = "1.0.0"
        for line in path.read_text(encoding="utf-8").splitlines()[:8]:
            if line.lower().startswith("version:"):
                version = line.split(":", 1)[1].strip()
                break
        versions[path.stem] = version
    return versions


def output_record(path: Path) -> dict[str, str]:
    return {"path": path.name, "sha256": sha256_file(path)}


def serialized(manifest: dict[str, Any]) -> str:
    return json.dumps(manifest, indent=2, sort_keys=False) + "\n"


def manifest_digest(manifest: dict[str, Any]) -> str:
    """Digest of the manifest body, excluding the artefact list.

    The report records this digest inside the report itself, and the manifest
    records the report's digest, so digesting the full manifest would be
    circular. ``sr verify`` recomputes the same body digest and checks each
    artefact digest separately.
    """
    body = {key: value for key, value in manifest.items() if key != "outputs"}
    return sha256_bytes(serialized(body).encode("utf-8"))


def verify_run(run_dir: Path, revoked: set[str] | None = None) -> tuple[bool, list[str]]:
    """Re-check every recorded artefact digest and the revocation list."""
    revoked = revoked or set()
    manifest_path = run_dir / "manifest.json"
    if not manifest_path.is_file():
        return False, [f"manifest not found: {manifest_path}"]
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    messages: list[str] = []
    ok = True
    if manifest.get("rule_pack_digest") in revoked:
        messages.append("rule pack digest is revoked")
        ok = False
    # Cross-binding: the report's attestation digest must name this manifest's
    # body. A report copied in from another run otherwise passes every
    # artefact-digest check while describing a different review.
    report_path = run_dir / "report.json"
    if report_path.is_file():
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
            recorded = (report.get("attestation") or {}).get("manifest_sha256")
        except json.JSONDecodeError:
            recorded = None
        if recorded is None:
            messages.append("report.json carries no manifest digest in its attestation")
            ok = False
        elif recorded != manifest_digest(manifest):
            messages.append(
                "report.json does not belong to this run: attestation digest "
                "does not match the manifest body"
            )
            ok = False
    run_resolved = run_dir.resolve()
    for output in manifest.get("outputs", []):
        path = run_dir / output["path"]
        # The manifest is untrusted input to the verifier: a path that escapes
        # the run directory is a tampering attempt, never an artefact to hash.
        resolved = path.resolve()
        if resolved != run_resolved and run_resolved not in resolved.parents:
            messages.append(f"artefact path escapes the run directory: {output['path']}")
            ok = False
            continue
        if not path.is_file():
            messages.append(f"missing artefact: {output['path']}")
            ok = False
            continue
        actual = sha256_file(path)
        if actual != output["sha256"]:
            messages.append(
                f"digest mismatch for {output['path']}: {actual} != {output['sha256']}"
            )
            ok = False
    return ok, messages
