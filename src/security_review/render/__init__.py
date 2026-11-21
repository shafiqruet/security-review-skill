"""Renderings of the report contract: Markdown, SARIF, pull-request comment."""

from __future__ import annotations

from .report import (
    build_report,
    render_html,
    render_markdown,
    render_pr_comment,
    render_sarif,
)

__all__ = [
    "build_report",
    "render_html",
    "render_markdown",
    "render_pr_comment",
    "render_sarif",
]
