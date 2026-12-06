"""Public lists of built-in tools attackers abuse - LOLBAS (Windows), GTFOBins (Linux and other Unix), LOOBins
(macOS) - kept on this host by `mordecai rules fetch lolbas gtfobins loobins` (data/rules/lotl/). One read-only lookup
over all three: what a tool can be abused for, its ATT&CK ids, example command lines, usual paths and published
detections. The examples are for recognizing activity, never steps to run; the text is third-party data."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any


def _lolbas(data: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{"name": e["Name"], "platform": "windows", "list": "LOLBAS", "description": e.get("Description") or "",
             "uses": [{"use": c.get("Category") or "", "attack": [c["MitreID"]] if c.get("MitreID") else [],
                       "command": c.get("Command") or "", "why": c.get("Description") or "",
                       "privileges": c.get("Privileges") or ""} for c in e.get("Commands") or []],
             "paths": [p["Path"] for p in e.get("Full_Path") or [] if isinstance(p, dict) and p.get("Path")],
             "detections": [str(v) for d in e.get("Detection") or [] if isinstance(d, dict) for v in d.values() if v],
             "link": e.get("url") or ""} for e in data if isinstance(e, dict) and e.get("Name")]


def _gtfobins(data: dict[str, Any]) -> list[dict[str, Any]]:
    functions, exe, out = data.get("functions") or {}, data.get("executables") or {}, []
    for name, e in exe.items():
        target = e.get("alias")  # an alias (awk -> mawk) has no entry of its own
        src = (exe.get(target) or {}) if target else e
        out.append({"name": name, "platform": "linux", "list": "GTFOBins",
                    "description": f"same as {target}" if target else e.get("comment") or "",
                    "uses": [{"use": fn, "attack": (functions.get(fn) or {}).get("mitre") or [],
                              "command": x.get("code") or "", "context": sorted(x.get("contexts") or {})}
                             for fn, items in (src.get("functions") or {}).items() for x in items or []],
                    "paths": [], "detections": [], "link": f"https://gtfobins.github.io/gtfobins/{target or name}/"})
    return out


def _loobins(data: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{"name": e["name"], "platform": "macos", "list": "LOOBins", "description": e.get("short_description") or "",
             "uses": [{"use": u.get("name") or "", "attack": u.get("techniques") or [], "command": u.get("code") or "",
                       "why": u.get("description") or "", "tactics": u.get("tactics") or []}
                      for u in e.get("example_use_cases") or []],
             "paths": e.get("paths") or [],
             "detections": [d.get("name", "") + (f" ({d['url']})" if d.get("url") not in (None, "", "N/A") else "")
                            for d in e.get("detections") or [] if isinstance(d, dict)],
             "link": f"https://www.loobins.io/binaries/{e['name']}/"} for e in data if isinstance(e, dict) and e.get("name")]


def load(path: Path) -> list[dict[str, Any]]:
    """The tools in one list file, whichever of the three it is. ValueError when it is none of them (an error page,
    a changed format) or holds no tool: `mordecai rules fetch` installs nothing then."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    first = data[0] if isinstance(data, list) and data and isinstance(data[0], dict) else {}
    tools = (_gtfobins(data) if isinstance(data, dict) and "executables" in data else _lolbas(data) if "Commands" in first
             else _loobins(data) if "example_use_cases" in first else [])
    if not tools:
        raise ValueError(f"{Path(path).name}: not a LOLBAS, GTFOBins or LOOBins list, or no tools in it")
    return tools


def _key(name: str) -> str:
    """certutil, CertUtil.exe and C:\\Windows\\System32\\certutil.exe are one tool."""
    return re.split(r"[\\/]", name.strip())[-1].lower().removesuffix(".exe")


def lookup(folder: str, name: str = "", use: str = "", technique: str = "", platform: str = "",
           limit: int = 25) -> dict[str, Any]:
    root = Path(folder) if folder else None
    tools: list[dict[str, Any]] = []
    for f in sorted(root.glob("*.json")) if root and root.is_dir() else []:
        try:
            tools += load(f)
        except (OSError, ValueError):
            continue
    tools = [t for t in tools if not platform or t["platform"] == platform.lower()]
    if name.strip():
        found = [t for t in tools if _key(t["name"]) == _key(name)]
        return {"tools": found} if found else {
            "tools": [], "note": "not in LOLBAS, GTFOBins or LOOBins: that is no proof the tool is benign"}
    tech = technique.strip().upper().removeprefix("ATTACK.")
    rows = []
    for t in tools:
        hits = [u for u in t["uses"] if (not use or use.lower() in u["use"].lower()) and
                (not tech or any(a.upper() == tech or a.upper().startswith(tech + ".") for a in u["attack"]))]
        if hits:
            rows.append({"name": t["name"], "platform": t["platform"], "list": t["list"],
                         "uses": sorted({u["use"] for u in hits}), "attack": sorted({a for u in hits for a in u["attack"]})})
    rows.sort(key=lambda r: (r["platform"], r["name"].lower()))
    return {"matches": len(rows), "tools": rows[:max(1, min(limit, 200))]}
