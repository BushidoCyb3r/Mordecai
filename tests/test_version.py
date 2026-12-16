"""The version, the changelog and the running build agree."""

from __future__ import annotations

import re
from pathlib import Path

from mordecai import __version__, build

ROOT = Path(__file__).resolve().parent.parent


def test_changelog_has_a_section_for_this_version():
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## [Unreleased]" in text
    assert re.search(rf"^## \[{re.escape(__version__)}\] - \d{{4}}-\d{{2}}-\d{{2}}$", text, re.M), \
        f"CHANGELOG.md has no '## [{__version__}] - YYYY-MM-DD' section: add one when you bump the version"


def test_build_names_the_code(monkeypatch):
    b = build()
    assert b and " " not in b  # a tag, a tag-N-gHASH, or a bare hash in a checkout without tags
    import subprocess
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(OSError("no git")))
    assert build() == f"v{__version__}"
