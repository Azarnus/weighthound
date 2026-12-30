#!/usr/bin/env python3
"""Generate synthetic test fixtures for weighthound.

THIN WRAPPER — the builders live in `weighthound.demo` (single source of
truth, shipped inside the wheel so `weighthound demo` can reuse them).
This script only fixes the dev-flow output directory.

SAFETY NOTES (read before editing):
- Malicious fixtures are *created*, never *executed/loaded*. The RCE pickle
  fixtures use the classic `__reduce__` tuple technique: pickling an object
  whose __reduce__ returns (callable, args) serializes a reference to the
  callable — it does NOT call it. Nothing in this flow runs any payload.
  (This is the same technique picklescan's own test suite uses.)
- Fixtures are deterministic: same bytes every run, no randomness
  (pinned by tests/test_demo.py).
- Output goes to tests/fixtures/generated/ (gitignored).

Usage: python scripts/make_fixtures.py [output-dir]
"""

from __future__ import annotations

import os
import sys

from weighthound.demo import build_all

DEFAULT_OUT = os.path.join(os.path.dirname(__file__), "..", "tests", "fixtures", "generated")


if __name__ == "__main__":
    build_all(sys.argv[1] if len(sys.argv) > 1 else DEFAULT_OUT)
