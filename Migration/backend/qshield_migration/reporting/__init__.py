"""Reporting and diff generation module."""

from .diff_engine import build_file_diff, combine_unified_patches
from .report_generator import build_migration_report, render_markdown_report

__all__ = [
    "build_file_diff",
    "build_migration_report",
    "combine_unified_patches",
    "render_markdown_report",
]
