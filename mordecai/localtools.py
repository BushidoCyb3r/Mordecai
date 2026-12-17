"""Local programs the forensic tools use (config/local-tools.yaml): which ones the harness can use on this host, and how
to get each missing one. Mordecai installs none of them by itself: OS packages are yours to install, the Python ones
come with scripts/install.sh --forensics, and the third-party downloads are optional - fetched only when someone asks
for one (`mordecai local-tools fetch NAME`), pinned to a version and SHA-256, never by the installer.
"""

from __future__ import annotations

import fnmatch
import importlib.util
import json
import os
import shutil
import stat
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from . import rulesets
from .config import load_yaml
from .tools.forensics import DEFAULT_BINARIES

KIND = "local-tools"
# What each program is for, shown on the dashboard's Connectors page.
WHAT = {
    "file": "identify file types by content", "strings": "pull readable text out of binaries",
    "yara": "scan files with YARA rules", "yara-python": "YARA scanning inside Mordecai, when the yara program is missing",
    "volatility": "Volatility 3 - memory image analysis",
    "memprocfs": "MemProcFS - memory image analysis as a file system (processes, netstat, findevil, timelines)",
    "tshark": "read packet captures (PCAP)",
    "capa": "what a program can do (capabilities from its code)", "exiftool": "file metadata (read-only)",
    "hayabusa": "Windows event log (EVTX) timelines", "chainsaw": "Windows event log (EVTX) hunting with Sigma rules",
    "log2timeline": "plaso - super-timelines from disk images", "psort": "plaso - sort and export a timeline",
    "bulk_extractor": "carve emails, URLs, card numbers and more from raw data",
    "floss": "decode obfuscated strings in malware", "sigma": "convert Sigma rules into SIEM queries",
    "dotnet": ".NET runtime for the EZ tools", "fls": "The Sleuth Kit - list files in a disk image",
    "aleapp": "Android phone extractions", "ileapp": "iPhone extractions",
    "ez-tools": "Eric Zimmerman's Windows artifact parsers (registry, prefetch, LNK, ...)",
}
NOTICE = ("These are third-party programs. Fetch only the ones your organization allows on this host; every answer "
          "defaults to no.")


def catalog(config_dir: Path) -> dict[str, Any]:
    """config/local-tools.yaml with config/local-tools.local.yaml merged over it by name. Every download set must be
    pinned: one without a sha256 is refused, whatever the site file says."""
    cat: dict[str, Any] = {"packages": {}, "python": []}
    for f in (config_dir / f"{KIND}.yaml", config_dir / f"{KIND}.local.yaml"):
        if f.exists():
            d = load_yaml(f) or {}
            cat["packages"] = {**cat["packages"], **(d.get("packages") or {})}
            cat["python"] = list(d.get("python") or cat["python"])
    cat["sets"] = {n: {**s, "require_sha256": True} for n, s in rulesets.sources(config_dir, KIND).items()}
    return cat


def package_manager() -> str:
    return "dnf" if shutil.which("dnf") else "apt" if shutil.which("apt-get") else ""


def status(cfg: Any) -> list[tuple[str, str, str]]:
    """(name, where the harness finds it or "", how to get it) for every program the forensic tools use. Found the way
    the tools look: forensics.binaries (fetched sets included) on PATH, or the folder/path setting they read."""
    cat, f, pm = catalog(cfg.root), cfg.forensics, package_manager()
    bins = {**DEFAULT_BINARIES, **(f.get("binaries") or {})}
    rows = []
    for name in dict.fromkeys([*DEFAULT_BINARIES, *cat["packages"], *cat["sets"]]):
        pkg, st = cat["packages"].get(name) or {}, cat["sets"].get(name) or {}
        if setting := pkg.get("setting") or st.get("setting"):
            given = str(f.get(setting) or "")
            found = given if given and Path(given).exists() else ""
        else:
            found = shutil.which(str(bins.get(name, name))) or ""
        if found:
            how = ""
        elif name in cat["python"]:
            how = "scripts/install.sh --forensics (into .venv)"
        elif st:
            how = f"optional download, if your organization allows it: mordecai {KIND} fetch {name}"
        else:
            how = "; ".join([*([f"{pm} install {pkg[pm]}"] if pm and pkg.get(pm) else []), *([pkg["note"]] if pkg.get("note") else [])])
            how = how or f"install it on PATH, or set forensics.binaries.{name} in config/harness.yaml"
        rows.append((name, found, how))
    # Python modules the forensic tools import: MemProcFS (in forensics.memprocfs_python, else this interpreter), and
    # yara-python, which local_yara_scan uses when the yara program is missing
    for name, module in (("memprocfs", "memprocfs"), ("yara-python", "yara")):
        mp = str(f.get("memprocfs_python") or "") if name == "memprocfs" else ""
        spec = None if mp else importlib.util.find_spec(module)
        found = (mp if Path(mp).exists() else "") if mp else (spec.origin or module) if spec else ""
        rows.append((name, found, "" if found else "scripts/install.sh --forensics (into .venv)"))
    return rows


def report(cfg: Any, say: Callable[[str], None] = print) -> int:
    """Print status() and one install command for the missing packages. Returns how many programs are missing."""
    cat, pm = catalog(cfg.root), package_manager()
    lk = rulesets.lock(rulesets.data_dir(cfg))
    rows = status(cfg)
    for name, found, how in rows:
        mine = found and name in cat["sets"] and name in lk  # the lock also holds rule sets (capa, sigma): not programs
        fetched = f" (fetched {lk[name].get('version') or lk[name].get('fetched', '')})" if mine else ""
        say(f"  {'ok' if found else 'MISSING':8s} {name:15s} {found + fetched if found else how}")
    pkgs = [cat["packages"][n][pm] for n, found, _ in rows if not found and pm and (cat["packages"].get(n) or {}).get(pm)]
    if pkgs:
        say(f"  The missing packages, if you want them:  sudo {pm} install {' '.join(dict.fromkeys(pkgs))}")
    say(f"  Optional downloads ({', '.join(cat['sets'])}) are never fetched for you: fetch only the ones your "
        f"organization allows on this host (mordecai {KIND} fetch NAME, or setup to be asked about each; default no).")
    return sum(1 for _, found, _ in rows if not found)


# ---- the tool sweep (onboard tool playbook): find programs Mordecai cannot see, wire the ones the analyst approves ----
PATHS = "local-tools.paths.json"  # in data/: {name: {path, setting?, set}} for programs approved at a path found by the sweep
# Where programs are usually installed by hand. Searched a few levels deep; never the whole disk.
SEARCH_ROOTS = ("/opt", "/usr/local", "/usr/share", "/srv", "~/tools", "~/.local", "~/Downloads", "/snap/bin",
                "/var/lib/flatpak/exports/bin", "~/.local/share/flatpak/exports/bin")
SEARCH_DEPTH = 5
SEARCH_SECONDS = 30.0
SKIP_DIRS = {".git", ".cache", "__pycache__", "node_modules", "site-packages", "dist-packages", "Trash", "man", "doc",
             "locale", "icons", "fonts", "help", "completions", "testdata", "tests", "test"}
SCRIPTS = {"aleapp": "aleapp.py", "ileapp": "ileapp.py"}  # run with a Python, so they need not be executable


def sweep_targets(cfg: Any) -> dict[str, tuple[str, str]]:
    """{name: (file name or glob, setting or "")} for every program the sweep can look for by file name."""
    cat, f = catalog(cfg.root), cfg.forensics
    bins = {**DEFAULT_BINARIES, **(f.get("binaries") or {})}
    out: dict[str, tuple[str, str]] = {}
    for name in dict.fromkeys([*DEFAULT_BINARIES, *cat["packages"], *cat["sets"]]):
        pkg, st = cat["packages"].get(name) or {}, cat["sets"].get(name) or {}
        setting = str(pkg.get("setting") or st.get("setting") or "")
        if name in SCRIPTS:
            out[name] = (SCRIPTS[name], setting)
        elif st.get("bin"):
            out[name] = (str(st["bin"]).replace("{version}", "*"), "")
        elif not setting:  # a folder setting (ez_tools_dir) is not found by a file name
            out[name] = (Path(str(bins.get(name, name))).name, "")
    return out


def search(patterns: dict[str, str], skip: list[Path], roots: tuple[str, ...] | None = None,
           depth: int = SEARCH_DEPTH, seconds: float = SEARCH_SECONDS) -> dict[str, list[str]]:
    """{name: [paths]} of executable files (SCRIPTS: any file) whose name matches `patterns` {name: glob}, in `roots`
    (default SEARCH_ROOTS) up to `depth` folders down. Links to folders are not followed; `skip` folders (evidence,
    cases) are never entered."""
    roots = SEARCH_ROOTS if roots is None else roots
    found: dict[str, list[str]] = {n: [] for n in patterns}
    skip_real = {str(p.resolve()) for p in skip}
    end = time.monotonic() + seconds
    for root in dict.fromkeys(os.path.expanduser(r) for r in roots):
        base = len(Path(root).parts)
        for d, dirs, files in os.walk(root):
            if time.monotonic() > end:
                return found
            if os.path.realpath(d) in skip_real:
                dirs[:] = []
                continue
            if len(Path(d).parts) - base >= depth:
                dirs[:] = []
            dirs[:] = [x for x in dirs if x not in SKIP_DIRS and not x.startswith(".")]
            for fn in files:
                for name, pat in patterns.items():
                    if fnmatch.fnmatchcase(fn, pat) and len(found[name]) < 5 and os.path.isfile(p := os.path.join(d, fn)) \
                            and (name in SCRIPTS or os.access(p, os.X_OK)):
                        found[name].append(p)
    return found


def check_path(path: str, script: bool = False) -> str:
    """Why `path` must not be wired in as a program ("" when it may): it must be a file only root or this user can
    change, in a folder only they can change, and executable unless it is a script run with a Python."""
    p = Path(path)
    if not p.is_absolute():
        return "give an absolute path"
    real = p.resolve()
    if not real.is_file():
        return "not a file"
    if not script and not os.access(real, os.X_OK):
        return "not executable"
    for x in (real, real.parent):
        s = x.stat()
        if s.st_uid not in (0, os.getuid()):
            return f"{x} belongs to another user"
        if s.st_mode & stat.S_IWOTH or (x != real and s.st_mode & stat.S_IWGRP and s.st_gid != os.getgid()):
            return f"{x} can be changed by other users"
    return ""


def locate(cfg: Any) -> list[dict[str, Any]]:
    """Every program the forensic tools use: found (where), found by the sweep in a place Mordecai does not look (the
    paths, for the analyst to approve), or missing (how to get it)."""
    targets = sweep_targets(cfg)
    rows = status(cfg)
    lost = {n: targets[n][0] for n, found, _ in rows if not found and n in targets}
    skip = [Path(cfg.forensics_dir), *map(Path, cfg.evidence_roots), Path(cfg.cases_dir)]
    hits = search(lost, skip) if lost else {}
    out = []
    for name, found, how in rows:
        row: dict[str, Any] = {"name": name, "what": WHAT.get(name, "")}
        if found:
            row |= {"status": "found", "path": found}
        elif hits.get(name):
            row |= {"status": "found elsewhere", "paths": hits[name],
                    "next": "onboard_use_tool_path with the analyst's approval, then it is used like any other"}
        else:
            row |= {"status": "missing", "how": how}
        out.append(row)
    return out


def save_path(data: Path, name: str, path: str, setting: str = "") -> None:
    """Record a program the analyst approved at `path`; config reads it at start (see load_config)."""
    f = data / PATHS
    try:
        cur = json.loads(f.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        cur = {}
    cur[name] = {"path": str(Path(path).resolve()), **({"setting": setting} if setting else {}),
                 "set": datetime.now(timezone.utc).isoformat()[:19] + "Z"}
    data.mkdir(parents=True, exist_ok=True)
    tmp = f.with_suffix(".tmp")
    tmp.write_text(json.dumps(cur, indent=1), encoding="utf-8")
    tmp.replace(f)
