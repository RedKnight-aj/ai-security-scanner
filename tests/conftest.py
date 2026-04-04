"""Shared fixtures for all scanner tests."""

from __future__ import annotations

import pytest

from src.scanner import AIScanner, Category, RuleLoader


@pytest.fixture
def loader() -> RuleLoader:
    """Return a fresh RuleLoader."""
    return RuleLoader()


@pytest.fixture
def scanner(loader: RuleLoader) -> AIScanner:
    """Return a scanner loaded with all expert rules."""
    return AIScanner(rules=loader.load_all())
