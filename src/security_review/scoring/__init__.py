"""Scoring: CVSS, the severity rubric, deduplication, fusion, and triage.

The model proposes metric values; this package computes every number (§8.1,
§2.5). Nothing here reads a prompt, and every function is deterministic for the
same inputs.
"""
