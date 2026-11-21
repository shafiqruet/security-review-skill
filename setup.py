"""Build hook: put the model-visible skill bundle inside the wheel.

``pyproject.toml`` carries all package metadata; this file exists only for the
custom ``build_py`` step. Keeping it separate from the source tree means a wheel
installs a runnable CLI *and* the skill it reviews with, without the CLI package
reading a source checkout.
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py as _build_py
from setuptools.command.sdist import sdist as _sdist

ROOT = Path(__file__).resolve().parent


def _sync() -> None:
    sys.path.insert(0, str(ROOT / "tools"))
    from sync_skill_assets import sync  # noqa: PLC0415

    sync()


class build_py(_build_py):
    """Copy the bundle as package data, including its helper scripts.

    ``build_py`` collects package data from the manifest but skips ``.py`` files
    in a data directory, because it assumes they are modules of a package. The
    skill's ``scripts/`` helpers are not importable modules and must ship at
    their bundle paths, so copy any file the standard step left behind and
    register it as an output for the wheel.
    """

    def run(self) -> None:
        _sync()
        super().run()
        self._copy_bundle()

    def get_outputs(self, include_bytecode: int = 1) -> list[str]:
        outputs = list(super().get_outputs(include_bytecode))
        package = Path(self.build_lib) / "security_review"
        for name in ("_skill", "_fixtures"):
            for source in sorted((package / name).rglob("*")):
                if source.is_file():
                    path = str(source)
                    if path not in outputs:
                        outputs.append(path)
        return outputs

    def _copy_bundle(self) -> None:
        package_dir = Path(self.get_package_dir("security_review"))
        build_lib = Path(self.build_lib)
        for name in ("_skill", "_fixtures"):
            source_root = package_dir / name
            for source in sorted(source_root.rglob("*")):
                if not source.is_file():
                    continue
                relative = source.relative_to(package_dir)
                target = build_lib / "security_review" / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, target)
                output = os.path.join(str(build_lib), "security_review", str(relative))
                outputs = getattr(self, "outputs", None)
                if outputs is None:
                    outputs = self.outputs = []
                if output not in outputs:
                    outputs.append(output)


class sdist(_sdist):
    """An sdist must carry the same generated bundle the wheel does."""

    def run(self) -> None:
        _sync()
        super().run()


setup(cmdclass={"build_py": build_py, "sdist": sdist})
