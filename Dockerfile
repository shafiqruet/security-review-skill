# syntax=docker/dockerfile:1
#
# The container image bundles the CLI, the rule pack, and — when a build arg
# names them — the scanner binaries at pinned versions (§14.3). It runs as a
# non-root user, expects the repository to be mounted read-only, and writes only
# to the mounted output directory.
#
# Build:
#   docker build -t security-review .
# Run:
#   docker run --rm -v "$PWD:/repo:ro" -v "$PWD/.security-review:/out" \
#     security-review scan --repo /repo --output-dir /out

FROM python:3.12-slim AS build

WORKDIR /src
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1

COPY pyproject.toml setup.py MANIFEST.in README.md LICENSE ./
COPY tools ./tools
COPY plugins ./plugins
COPY src ./src
COPY tests/fixtures ./tests/fixtures

# setup.py runs tools/sync_skill_assets.py, which copies the skill bundle and
# the rule fixtures into the package before build_py collects them.
RUN python -m pip install .

FROM python:3.12-slim

ARG SCANNERS=""
# Scanner binaries are operator-supplied and pinned by tools/versions.lock.json
# (scripts/bootstrap.py --write-lock). Example for a custom image:
#   docker build --build-arg SCANNERS="semgrep gitleaks" -t security-review .
# The base image stays small and scanner-free; Mode 0 still runs.

RUN groupadd --gid 10001 reviewer \
 && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin reviewer \
 && mkdir -p /out /work \
 && chown 10001:10001 /out /work

COPY --from=build /usr/local/lib/python3.12/site-packages /usr/local/lib/python3.12/site-packages
COPY --from=build /usr/local/bin/sr /usr/local/bin/sr

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SR_CACHE=/home/reviewer/.cache/security-review

USER 10001:10001
WORKDIR /work

ENTRYPOINT ["sr"]
CMD ["--help"]
