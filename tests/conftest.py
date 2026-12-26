"""Shared fixtures: generate synthetic test files once per session.

Fixtures live in tests/fixtures/generated/ (gitignored). They are created by
scripts/make_fixtures.py and are NEVER executed or loaded — see that script's
safety notes.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GEN_DIR = os.path.join(ROOT, "tests", "fixtures", "generated")
SCRIPT = os.path.join(ROOT, "scripts", "make_fixtures.py")


@pytest.fixture(scope="session")
def fixtures_dir() -> str:
    if not os.path.exists(os.path.join(GEN_DIR, "benign.gguf")):
        subprocess.run([sys.executable, SCRIPT], check=True, capture_output=True)
    return GEN_DIR


@pytest.fixture
def fx(fixtures_dir):
    """fx('benign.gguf') -> absolute path to a generated fixture."""

    def get(name: str) -> str:
        return os.path.join(fixtures_dir, name)

    return get