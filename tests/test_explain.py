"""`weighthound explain` — check catalog + per-check rationale (M09).

The explain command is the CLI face of checks_meta: it must list every
registered check, print the full What/Why(/Limits) block for one or more
ids, and exit 2 on unknown ids (same contract as the rest of the CLI).
"""

from __future__ import annotations

from weighthound import cli
from weighthound.checks_meta import CHECKS


def test_explain_catalog_lists_every_check(capsys):
    rc = cli.main(["explain"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "check catalog" in out
    for cid in CHECKS:
        assert cid in out, f"{cid} missing from catalog"
    # family grouping is visible
    assert "[GGUF]" in out and "[hf-repo]" in out


def test_explain_single_check_full_block(capsys):
    rc = cli.main(["explain", "GGUF-008"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "GGUF-008" in out
    assert "What:" in out and "Why:" in out
    # grounded content, not a stub
    assert "metadata" in out.lower()


def test_explain_case_insensitive(capsys):
    rc = cli.main(["explain", "gguf-008"])
    assert rc == 0
    assert "GGUF-008" in capsys.readouterr().out


def test_explain_multiple_checks(capsys):
    rc = cli.main(["explain", "GGUF-001", "PICKLE-001"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "GGUF-001" in out and "PICKLE-001" in out


def test_explain_unknown_check_exits_2(capsys):
    rc = cli.main(["explain", "NOPE-999"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "unknown check" in err


def test_explain_limits_field_rendered_when_present(capsys):
    # PICKLE-001 has a documented limits field; a check without one must not print "Limits:"
    rc = cli.main(["explain", "PICKLE-001", "GGUF-001"])
    out = capsys.readouterr().out
    assert rc == 0
    pickle_block = out.split("GGUF-001")[0]
    assert "Limits:" in pickle_block
    assert CHECKS["PICKLE-001"].limits
    assert not CHECKS["GGUF-001"].limits