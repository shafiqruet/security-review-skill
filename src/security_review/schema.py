"""A dependency-free JSON Schema validator for the shipped contracts.

The skill must run with nothing but the Python standard library and PyYAML: a
review tool that cannot start without a package index is a review tool that does
not run in an air-gapped CI job. The contracts use a deliberate subset of JSON
Schema draft 2020-12, and this module implements exactly that subset:

``type`` (including a list of types), ``properties``, ``additionalProperties``,
``required``, ``items``, ``minItems``, ``maxItems``, ``minLength``,
``maxLength``, ``pattern``, ``enum``, ``const``, ``minimum``, ``maximum``,
``allOf``, ``if``/``then``/``not``, local ``$defs``, and ``$ref`` to a local
definition or to one of the shipped schema ``$id`` values.

An unsupported keyword raises :class:`ContractError` instead of being ignored:
a validator that silently skips an assertion is worse than no validator.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .errors import ContractError

SUPPORTED_KEYWORDS = {
    "$schema",
    "$id",
    "$defs",
    "$ref",
    "title",
    "description",
    "type",
    "properties",
    "additionalProperties",
    "required",
    "items",
    "minItems",
    "maxItems",
    "minLength",
    "maxLength",
    "pattern",
    "enum",
    "const",
    "minimum",
    "maximum",
    "allOf",
    "if",
    "then",
    "else",
    "not",
    "format",
    "default",
}

_TYPE_CHECKS = {
    "object": lambda value: isinstance(value, dict),
    "array": lambda value: isinstance(value, list),
    "string": lambda value: isinstance(value, str),
    "boolean": lambda value: isinstance(value, bool),
    "null": lambda value: value is None,
    "integer": lambda value: isinstance(value, int) and not isinstance(value, bool),
    "number": lambda value: isinstance(value, (int, float))
    and not isinstance(value, bool),
}


class SchemaStore:
    """Loads the shipped schemas and resolves ``$ref`` values between them."""

    def __init__(self, schema_dir: Path) -> None:
        self.schema_dir = schema_dir
        self._schemas: dict[str, dict[str, Any]] = {}
        self._by_id: dict[str, dict[str, Any]] = {}
        for path in sorted(schema_dir.glob("*.schema.json")):
            import json

            schema = json.loads(path.read_text(encoding="utf-8"))
            self._schemas[path.name] = schema
            self._by_id[schema.get("$id", path.name)] = schema

    def names(self) -> list[str]:
        return sorted(self._schemas)

    def get(self, name_or_id: str) -> dict[str, Any]:
        if name_or_id in self._schemas:
            return self._schemas[name_or_id]
        if name_or_id in self._by_id:
            return self._by_id[name_or_id]
        # A reference may name a file without its suffix.
        candidate = f"{name_or_id}.schema.json"
        if candidate in self._schemas:
            return self._schemas[candidate]
        raise ContractError("schema_not_found", f"unknown schema: {name_or_id}")

    def validate(self, document: Any, name_or_id: str) -> None:
        schema = self.get(name_or_id)
        errors: list[str] = []
        _validate(document, schema, schema, errors, path="$", store=self)
        if errors:
            raise ContractError(
                "schema_violation",
                f"{name_or_id}: " + "; ".join(errors[:10]),
            )

    def check(self, document: Any, name_or_id: str) -> list[str]:
        """Return violations instead of raising; used by fixtures and tests."""
        errors: list[str] = []
        schema = self.get(name_or_id)
        _validate(document, schema, schema, errors, path="$", store=self)
        return errors


def _resolve(ref: str, root: dict[str, Any], store_schemas: dict[str, Any] | None = None):
    if ref.startswith("#/"):
        target: Any = root
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if not isinstance(target, dict) or part not in target:
                raise ContractError("unknown_ref", f"unresolvable reference {ref}")
            target = target[part]
        return target
    return None


def _type_matches(value: Any, expected: str) -> bool:
    check = _TYPE_CHECKS.get(expected)
    if check is None:
        raise ContractError("unknown_type", f"unsupported type {expected!r}")
    return check(value)


def _validate(
    value: Any,
    schema: Any,
    root: dict[str, Any],
    errors: list[str],
    path: str,
    *,
    store: SchemaStore | None = None,
) -> None:
    if schema is True or schema == {}:
        return
    if schema is False:
        errors.append(f"{path}: no value is allowed here")
        return
    if not isinstance(schema, dict):
        raise ContractError("bad_schema", f"{path}: schema is not an object")

    unsupported = set(schema) - SUPPORTED_KEYWORDS
    if unsupported:
        raise ContractError(
            "unsupported_keyword",
            f"{path}: unsupported schema keyword(s): {', '.join(sorted(unsupported))}",
        )

    if "$ref" in schema:
        ref = schema["$ref"]
        target = _resolve(ref, root)
        if target is None:
            # Cross-document reference: resolved by the caller's store.
            if store is None:
                raise ContractError(
                    "unresolved_ref",
                    f"{path}: {ref} needs a schema store to resolve",
                )
            target = store.get(ref)
            _validate(value, target, target, errors, path, store=store)
            return
        _validate(value, target, root, errors, path, store=store)
        return

    if "type" in schema:
        expected = schema["type"]
        options = expected if isinstance(expected, list) else [expected]
        if not any(_type_matches(value, option) for option in options):
            errors.append(
                f"{path}: expected {' or '.join(options)}, got {type(value).__name__}"
            )
            return

    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: must equal {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: {value!r} is not one of {schema['enum']}")

    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{path}: shorter than {schema['minLength']}")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errors.append(f"{path}: longer than {schema['maxLength']}")
        if "pattern" in schema and re.search(schema["pattern"], value) is None:
            errors.append(f"{path}: does not match {schema['pattern']}")
        if schema.get("format") == "date-time" and not _is_datetime(value):
            errors.append(f"{path}: not an RFC 3339 date-time")
        if schema.get("format") == "date" and not re.fullmatch(
            r"\d{4}-\d{2}-\d{2}", value
        ):
            errors.append(f"{path}: not an ISO date")

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: below minimum {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path}: above maximum {schema['maximum']}")

    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            errors.append(f"{path}: fewer than {schema['minItems']} items")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errors.append(f"{path}: more than {schema['maxItems']} items")
        if "items" in schema:
            for index, item in enumerate(value):
                _validate(
                    item, schema["items"], root, errors, f"{path}[{index}]", store=store
                )

    if isinstance(value, dict):
        properties = schema.get("properties", {})
        for name in schema.get("required", []):
            if name not in value:
                errors.append(f"{path}: missing required property {name!r}")
        additional = schema.get("additionalProperties", True)
        for name, item in value.items():
            if name in properties:
                _validate(
                    item,
                    properties[name],
                    root,
                    errors,
                    f"{path}.{name}",
                    store=store,
                )
            elif additional is False:
                errors.append(f"{path}: unexpected property {name!r}")
            elif isinstance(additional, dict):
                _validate(
                    item, additional, root, errors, f"{path}.{name}", store=store
                )

    for index, subschema in enumerate(schema.get("allOf", [])):
        _validate(value, subschema, root, errors, f"{path}<allOf[{index}]>", store=store)

    if "if" in schema:
        branch_errors: list[str] = []
        _validate(value, schema["if"], root, branch_errors, path, store=store)
        if not branch_errors:
            if "then" in schema:
                _validate(value, schema["then"], root, errors, path, store=store)
        elif "else" in schema:
            _validate(value, schema["else"], root, errors, path, store=store)

    if "not" in schema:
        negated: list[str] = []
        _validate(value, schema["not"], root, negated, path, store=store)
        if not negated:
            errors.append(f"{path}: matches a forbidden shape")


def _is_datetime(value: str) -> bool:
    return bool(
        re.fullmatch(
            r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})",
            value,
        )
    )


def validate_document(
    document: Any, schema_dir: Path, name_or_id: str
) -> None:
    """Validate ``document`` against a shipped schema, resolving cross-refs."""
    store = SchemaStore(schema_dir)
    schema = store.get(name_or_id)
    errors: list[str] = []
    _validate(document, schema, schema, errors, path="$", store=store)
    if errors:
        raise ContractError(
            "schema_violation", f"{name_or_id}: " + "; ".join(errors[:10])
        )
