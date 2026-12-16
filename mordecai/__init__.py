"""Mordecai - an agentic harness for Defensive Security Operations."""

__version__ = "0.3.0"   # also the release tag: v0.3.0; add its section to CHANGELOG.md
NAME = "Mordecai"


def build() -> str:
    """The running code's exact build from git: "v0.3.0" on a release, "v0.3.0-2-gabc1234" two commits after it,
    "-dirty" with uncommitted edits. Outside a git checkout, the version."""
    import subprocess
    from pathlib import Path
    try:
        r = subprocess.run(["git", "-C", str(Path(__file__).resolve().parent.parent), "describe", "--tags", "--always",
                            "--dirty"], capture_output=True, text=True, timeout=5)
        out = r.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        out = ""
    return out or f"v{__version__}"
