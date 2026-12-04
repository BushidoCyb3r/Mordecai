#!/usr/bin/env python3
"""Are the pins in config/local-tools.yaml still the newest upstream? Run weekly on GitHub (.github/workflows/pins.yml),
or by hand on a connected maintenance host; never needed where Mordecai runs. The EZ tools' links carry no version, so
their archives are downloaded into a temporary folder to compare SHA-256s; nothing is installed.
Exit 0: every pin is current; 10: some are behind (listed); anything else: the check itself failed."""

import sys
from pathlib import Path

from mordecai import localtools, rulesets

behind = rulesets.outdated(localtools.catalog(Path(__file__).resolve().parents[1] / "config")["sets"])
if not behind:
    print("Every pin in config/local-tools.yaml is the newest upstream.")
    sys.exit(0)
print("Pins in config/local-tools.yaml that are behind upstream:\n")
print("\n".join(f"- {b}" for b in behind))
print("\nTo update one: read the new release's notes, then set its version and sha256 in config/local-tools.yaml "
      "(SHA-256 of the file you checked) and run the tests.")
sys.exit(10)
