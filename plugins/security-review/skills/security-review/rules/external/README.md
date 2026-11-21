# External rule packs

This directory is intentionally empty.

A third-party pack is accepted only when it is digest-pinned, its licence is
recorded in `references/provenance/rule-licenses.yaml`, and its findings are
labelled with the pack name. Registry rules from Semgrep are **not** bundled:
they are published under the Semgrep Rules License v1.0, which is not the
licence of this project, so shipping them inside the pack would misstate their
origin.

To add a pack:

1. Place it under `rules/external/<name>/`.
2. Record its origin, licence, version, and SHA-256 in
   `references/provenance/rule-licenses.yaml`.
3. Add the directory to `rules.packs` in the config.
4. Its findings carry `mapping_verified: false` unless every identifier also
   resolves in `references/standards/mappings.yaml`.

A pack without all four is not loaded.
