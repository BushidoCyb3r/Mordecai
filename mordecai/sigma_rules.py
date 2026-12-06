"""The Sigma rules `mordecai rules fetch sigma` keeps on this host (forensics.sigma_rules_dir): search them, and find
one by its id, so an agent starts from a community rule instead of writing one from nothing. Read-only; a rule's
text is third-party data."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", re.I)
LEVELS = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def _rules(folder: str) -> list[tuple[Path, dict[str, Any], str]]:
    """(file, rule, file text) for each rule in the folder. Read on every call: about 0.35 s for the core+ package."""
    root = Path(folder) if folder else None
    if not root or not root.is_dir():  # never Path(""): that would read the working folder
        return []
    out = []
    for f in sorted(root.rglob("*.yml")):
        text = f.read_text(encoding="utf-8", errors="replace")
        try:
            docs = list(yaml.load_all(text, Loader=_LOADER))
        except yaml.YAMLError:
            continue
        out += [(f, d, text) for d in docs if isinstance(d, dict) and d.get("id")]
    return out


def find(folder: str, rule_id: str) -> Path | None:
    """The file holding the rule with this id, or None."""
    rid = rule_id.strip().lower()
    return next((f for f, d, _ in _rules(folder) if str(d["id"]).lower() == rid), None)


def search(folder: str, query: str = "", technique: str = "", logsource: str = "", limit: int = 25) -> dict[str, Any]:
    """Rules holding every word of `query` (anywhere in the rule), tagged with `technique` or one of its
    sub-techniques, and whose log source (product, category, service) holds every word of `logsource`."""
    words, src_words = query.lower().split(), logsource.lower().split()
    tech = technique.strip().lower().removeprefix("attack.")
    root, hits = Path(folder), []
    for f, d, text in _rules(folder):
        tags = [str(t).lower() for t in d.get("tags") or []]
        src = d.get("logsource") if isinstance(d.get("logsource"), dict) else {}
        where = "/".join(str(src[k]) for k in ("product", "category", "service") if src.get(k))
        low = text.lower()
        if (all(w in low for w in words) and all(w in where.lower() for w in src_words)
                and (not tech or any(t == f"attack.{tech}" or t.startswith(f"attack.{tech}.") for t in tags))):
            hits.append({"id": str(d["id"]), "title": d.get("title", ""), "level": d.get("level", ""),
                         "status": d.get("status", ""), "logsource": where,
                         "attack": [t[7:] for t in tags if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)],
                         "path": str(f.relative_to(root))})
    hits.sort(key=lambda h: (LEVELS.get(str(h["level"]), 5), h["title"]))
    version = root / "version.txt"
    package = " ".join(version.read_text(encoding="utf-8").split())[:120] if version.is_file() else ""
    return {"package": package, "matches": len(hits), "rules": hits[:max(1, min(limit, 100))]}
