"""Shared fixtures: regenerate synthetic test files every session.

Fixtures live in tests/fixtures/generated/ (gitignored). They are built by
weighthound.demo.build_all (the same source of truth `weighthound demo` and
scripts/make_fixtures.py use) and are NEVER executed or loaded — see that
module's safety notes. Regeneration is unconditional on purpose (defect
C4): a cached generated/ dir masks fixture-set changes locally.
"""

from __future__ import annotations

import os

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GEN_DIR = os.path.join(ROOT, "tests", "fixtures", "generated")


@pytest.fixture(scope="session")
def fixtures_dir() -> str:
    # ALWAYS regenerate — never trust a cache. A stale generated/ silently
    # masks fixture-set changes locally while CI (fresh checkout) fails
    # (defect C4, 2026-12-30: mission-11 stego fixtures went unnoticed
    # locally; CI caught the files_scanned count). build_all is
    # deterministic and fast, so regenerating every session is cheap.
    from weighthound.demo import build_all

    build_all(GEN_DIR, verbose=False)
    return GEN_DIR


@pytest.fixture
def fx(fixtures_dir):
    """fx('benign.gguf') -> absolute path to a generated fixture."""

    def get(name: str) -> str:
        return os.path.join(fixtures_dir, name)

    return get