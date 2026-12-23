"""Case workspace shared by the orchestrator agent and all experts.

cases/<CASE_ID>/
  case.json        structured state: notes, IOCs, timeline, findings, evidence register
  audit.jsonl      hash-chained audit log
  transcripts/     full agent conversations (training data for local models)
  artifacts/       spilled tool output, tool-generated files (timelines, carved files...)
  reports/         report drafts and finals (reports.py; report.md in older cases)
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

from . import handoff, huntplans
from .audit import fcntl
from .tools.registry import CURRENT_CALL, Tool, as_text, as_type, one_entry, schema
from .utf8 import clean, real_path

SEVERITIES = ["informational", "low", "medium", "high", "critical"]
IOC_TYPES = ["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "filename", "filepath", "registry",
             "email", "user", "process", "mutex", "ja3", "ja4", "useragent", "certificate", "other"]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> dict[str, str]:
    # MD5 and SHA-1 are evidence identifiers that other tools and reports quote, not a security check; without
    # usedforsecurity=False they raise on a FIPS-mode host (common on regulated RHEL / Rocky builds)
    h = {"md5": hashlib.md5(usedforsecurity=False), "sha1": hashlib.sha1(usedforsecurity=False), "sha256": hashlib.sha256()}
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            for x in h.values():
                x.update(chunk)
    return {k: v.hexdigest() for k, v in h.items()}


class Case:
    def __init__(self, cases_dir: Path, case_id: str):
        self.id = case_id
        self.dir = cases_dir / case_id
        for sub in ("transcripts", "artifacts"):
            (self.dir / sub).mkdir(parents=True, exist_ok=True)
        self.path = self.dir / "case.json"
        self._lock = threading.RLock()  # re-entrant: `data` is read inside a change too
        # the forensic jail (evidence roots + this case's folder), set by the harness: evidence is registered only from
        # there, so an agent cannot use the register to probe other files on this machine
        self.jail: Any = None
        self._seen: tuple[int, int] | None = None  # the file this copy of the data came from
        self._data: dict[str, Any] = {"id": case_id, "opened": _now(), "status": "open", "investigation": "", "notes": [],
                                     "iocs": [], "timeline": [], "findings": [], "evidence": [], "statements": []}
        with self._locked():
            if not self.path.exists():
                self._save()

    @property
    def data(self) -> dict[str, Any]:
        """The case as last saved, also by another process. Change it only through change()."""
        with self._lock:
            self._reload()
            return self._data

    def _reload(self) -> None:
        if (now := self._stamp()) and now != self._seen:
            data = clean(json.loads(self.path.read_text()))
            if not isinstance(data, dict):
                raise ValueError(f"invalid case file for {self.id}")
            data.setdefault("statements", [])
            if (data.get("id") != self.id
                    or not all(isinstance(data.get(k), str) for k in ("opened", "status"))
                    or not all(isinstance(data.get(k), list) and all(isinstance(r, dict) for r in data[k])
                               for k in ("notes", "iocs", "timeline", "findings", "evidence", "statements"))):
                raise ValueError(f"invalid case file for {self.id}")
            for r in (r for k in handoff.RECORD_LISTS.values() for r in data[k]):
                for f, v in r.items():  # an earlier version saved them as the model gave them, of any type
                    if f in ("attack_techniques", "affected_assets", "evidence", "recommended_actions"):
                        r[f] = as_type(v, {"type": "array", "items": {"type": "string"}})
                    elif f not in ("size", "hashes", "custody"):
                        r[f] = "" if v is None else as_text(v)
            self._data = data
            self._seen = now

    @property
    def artifacts(self) -> Path:
        return self.dir / "artifacts"

    def _stamp(self) -> tuple[int, int] | None:
        try:
            st = self.path.stat()
        except FileNotFoundError:
            return None
        return st.st_ino, st.st_mtime_ns

    @contextmanager
    def _locked(self) -> Iterator[None]:
        """One writer at a time, in this process and in others (dashboard + CLI), starting from what the last one saved."""
        with self._lock, open(self.dir / ".case.lock", "a") as fh:  # closing the file releases the lock
            if fcntl:
                fcntl.flock(fh, fcntl.LOCK_EX)
            self._reload()
            yield

    @contextmanager
    def change(self) -> Iterator[dict[str, Any]]:
        """Every change to the case goes through here: the current data, saved when the block ends."""
        with self._locked():
            try:
                yield self._data
                self._save()
            except BaseException:
                self._seen = None  # discard unsaved edits on the next read
                raise

    def _save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        huntplans.write_synced(tmp, json.dumps(self._data, indent=2, default=str))
        tmp.replace(self.path)
        self._seen = self._stamp()

    def _append(self, key: str, item: dict[str, Any]) -> str:
        with self.change() as d:
            return self._add(d, key, item)

    @staticmethod
    def _add(d: dict[str, Any], key: str, item: dict[str, Any]) -> str:
        item = {"id": f"{key[:3].upper()}-{len(d[key]) + 1:04d}", "ts": _now(), **item}
        d[key].append(item)
        return item["id"]

    # ---- tool handlers ----------------------------------------------------
    def add_note(self, text: str) -> str:
        call = CURRENT_CALL.get()  # the harness names the author, never the agent
        return f"recorded {self._append('notes', {'author': call.agent_id if call else 'agent', 'text': text})}"

    def add_ioc(self, type: str, value: str, context: str, confidence: str = "medium",
                attack_techniques: list[str] | None = None) -> str:
        with self.change() as d:
            for i in d["iocs"]:
                if i["type"] == type and i["value"] == value:
                    return f"IOC already recorded as {i['id']}"
            iid = self._add(d, "iocs", {"type": type, "value": value, "context": context, "confidence": confidence,
                                        "attack_techniques": attack_techniques or []})
        return f"recorded {iid}"

    def add_timeline_event(self, timestamp: str, description: str, host: str = "", source: str = "",
                           attack_technique: str = "") -> str:
        if not isinstance(timestamp, str):
            raise ValueError("timestamp must be text")
        with self.change() as d:
            eid = self._add(d, "timeline", {"event_time": timestamp, "host": host, "description": description,
                                            "source": source, "attack_technique": attack_technique})
            d["timeline"].sort(key=lambda e: e.get("event_time", ""))
        return f"recorded {eid}"

    def add_finding(self, title: str, severity: str, description: str, attack_techniques: list[str] | None = None,
                    affected_assets: list[str] | None = None, evidence: list[str] | None = None,
                    recommended_actions: list[str] | None = None, confidence: str = "medium") -> str:
        fid = self._append("findings", {
            "title": title, "severity": severity, "description": description, "confidence": confidence,
            "attack_techniques": attack_techniques or [], "affected_assets": affected_assets or [],
            "evidence": evidence or [], "recommended_actions": recommended_actions or [], "verdict": "unreviewed"})
        return f"recorded {fid}"

    def register_evidence(self, path: str, description: str, acquired_by: str = "") -> str:
        p = self.jail.check(path) if self.jail is not None else real_path(path).resolve()
        if not p.is_file():
            return f"ERROR: {p} is not a file"
        hashes = sha256_file(p)
        eid = self._append("evidence", {"path": clean(str(p)), "size": p.stat().st_size, "description": description,
                                        "acquired_by": acquired_by, "hashes": hashes, "custody": [
                                            {"ts": _now(), "action": "registered", "by": acquired_by or "harness"}]})
        return f"registered {eid} sha256={hashes['sha256']}"

    def verify_evidence(self, evidence_ids: list[str] | None = None) -> str:
        """Re-hash registered evidence and compare the FULL SHA-256 with the register (not a prefix). Each check is
        written to the item's chain of custody."""
        want = {e.strip().upper() for e in evidence_ids or [] if e.strip()}
        items = [e for e in self.data["evidence"] if not want or e["id"] in want]
        unknown = sorted(want - {e["id"] for e in items})
        rows, counts, checks = [], {"match": 0, "MISMATCH": 0, "missing": 0}, {}
        for e in items:
            try:
                p = real_path(e["path"])
            except ValueError:
                p = None
            if p is None:
                status, now = "ambiguous", ""
            elif not p.is_file():
                status, now = "missing", ""
            else:
                now = sha256_file(p)["sha256"]
                status = "match" if now == e["hashes"]["sha256"] else "MISMATCH"
            counts[status] = counts.get(status, 0) + 1
            checks[e["id"]] = {"ts": _now(), "action": f"verified: {status}", "by": "harness"}
            rows.append({"id": e["id"], "path": e["path"], "status": status, "registered_sha256": e["hashes"]["sha256"],
                         **({"now_sha256": now} if status == "MISMATCH" else {})})
        with self.change() as d:  # hashing took its time: others may have changed the case since
            for e in d["evidence"]:
                if e["id"] in checks:
                    e.setdefault("custody", []).append(checks[e["id"]])
        out = {"checked": len(rows), **counts, "full_sha256_compared": True, "evidence": rows}
        if unknown:
            out["unknown_ids"] = unknown
        if counts["match"] != len(rows):
            out["warning"] = "Evidence changed, is missing or has an ambiguous name. Please stop and tell the analyst."
        return json.dumps(out, indent=1)

    def save_artifact(self, filename: str, content: str) -> str:
        name = re.sub(r"[^A-Za-z0-9_.-]", "_", filename).lstrip(".") or "artifact.txt"
        folder = self.artifacts / "authored"
        kept = (folder / name).exists()
        out = huntplans.write_versioned(folder, name, content)  # an earlier version is kept in older/
        return f"saved {out} ({len(content)} chars)" + ("; the earlier version is kept in older/" if kept else "")

    def add_statement(self, question: str, answer: str, by: str, answered_at: str, event: str, asked: str,
                      topic: str = "") -> str:
        """An analyst's answer, quoted from the analyst's own message (event). question: as the agent words it; asked: the
        message the analyst really answered."""
        return self._append("statements", {"question": question, "answer": answer, "topic": topic, "by": by,
                                           "answered_at": answered_at, "event": event, "asked": asked})

    def record(self, rid: str) -> dict[str, Any] | None:
        """One record by its id (FIN-0001, IOC-0003, TIM-0002, EVI-0001, NOT-0004, STA-0001), or None."""
        want = rid.strip().upper()
        key = handoff.RECORD_LISTS.get(want[:3])
        with self._lock:
            return next((dict(r) for r in self.data.get(key, []) if r.get("id") == want), None) if key else None

    def set_verdict(self, finding_id: str, verdict: str, note: str = "",
                    on_change: Callable[[dict[str, Any]], None] | None = None) -> bool:
        with self.change() as d:
            for f in d["findings"]:
                if f["id"] == finding_id:
                    f["verdict"], f["verdict_note"] = verdict, note
                    if on_change:
                        on_change(f)
                    return True
        return False

    def summary(self, max_items: int = 25) -> str:
        d = self.data
        lines = [f"CASE {d['id']} status={d['status']} opened={d['opened']}", f"Investigation: {d.get('investigation', '')}"]
        lines.append(f"\nFindings ({len(d['findings'])}):")
        lines += [one_entry(f"  {f['id']} [{f['severity']}/{f['verdict']}] {f['title']} ATT&CK={','.join(f['attack_techniques'])}")
                  for f in d["findings"][-max_items:]]
        lines.append(f"\nIOCs ({len(d['iocs'])}):")
        lines += [one_entry(f"  {i['id']} {i['type']}={i['value']} ({i['confidence']}) {i['context'][:80]}") for i in d["iocs"][-max_items:]]
        lines.append(f"\nTimeline ({len(d['timeline'])} events, latest {max_items}):")
        lines += [one_entry(f"  {e['event_time']} {e['host']} {e['description'][:100]}") for e in d["timeline"][-max_items:]]
        lines.append(f"\nEvidence ({len(d['evidence'])}):")
        lines += [one_entry(f"  {e['id']} {e['path']} sha256={e['hashes']['sha256'][:16]}...") for e in d["evidence"]]
        if d["evidence"]:
            lines.append("  (hashes shortened here; case_verify_evidence compares the full SHA-256)")
        if d.get("statements"):
            lines.append(f"\nAnalyst statements ({len(d['statements'])}):")
            lines += [one_entry(f"  {s['id']} {handoff.statement_line(s)}") for s in d["statements"][-max_items:]]
        lines.append(f"\nNotes ({len(d['notes'])}, latest 10):")
        lines += [one_entry(f"  {n['ts'][:19]} {n['author']}: {n['text'][:160]}") for n in d["notes"][-10:]]
        return "\n".join(lines)

    # ---- tool definitions ---------------------------------------------------
    def tools(self) -> list[Tool]:
        S = {"type": "string"}
        L = {"type": "array", "items": {"type": "string"}}

        def threaded(fn: Any) -> Any:  # hashing an image takes minutes: not on the event loop
            return lambda **kw: asyncio.to_thread(fn, **kw)

        return [
            Tool("case_add_note", "Record an analyst-grade note (hypothesis, observation, decision) in the case file.",
                 schema({"text": S}, ["text"]), self.add_note),
            Tool("case_add_ioc", "Record an indicator of compromise with context and confidence.",
                 schema({"type": {"type": "string", "enum": IOC_TYPES}, "value": S, "context": S,
                         "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
                         "attack_techniques": L}, ["type", "value", "context"]), self.add_ioc),
            Tool("case_add_timeline_event", "Add an event to the incident timeline (ISO-8601 UTC timestamp).",
                 schema({"timestamp": S, "description": S, "host": S, "source": S, "attack_technique": S},
                        ["timestamp", "description"]), self.add_timeline_event),
            Tool("case_add_finding", "Record a finding: what happened, how bad, ATT&CK mapping, evidence, recommended actions.",
                 schema({"title": S, "severity": {"type": "string", "enum": SEVERITIES}, "description": S,
                         "attack_techniques": L, "affected_assets": L, "evidence": L, "recommended_actions": L,
                         "confidence": {"type": "string", "enum": ["low", "medium", "high"]}},
                        ["title", "severity", "description"]), self.add_finding),
            Tool("case_register_evidence", "Hash (MD5/SHA1/SHA256) and register an evidence file in the chain-of-custody register "
                 "(a file in the evidence roots or the case folder).",
                 schema({"path": S, "description": S, "acquired_by": S}, ["path", "description"]), threaded(self.register_evidence)),
            Tool("case_verify_evidence", "Re-hash registered evidence and compare the FULL SHA-256 with the chain-of-custody "
                 "register (the case summary shows only a prefix). Give evidence ids, or none for all. Use it before and "
                 "after analysis; each check is recorded in the item's custody log.",
                 schema({"evidence_ids": L}), threaded(self.verify_evidence)),
            Tool("case_save_artifact", "Save an authored text artifact into the case (detection rule, Sigma/YARA/Suricata rule, script, brief, IOC export).",
                 schema({"filename": S, "content": S}, ["filename", "content"]), self.save_artifact),
            Tool("case_summary", "Show the current case state: findings, IOCs, timeline, evidence, notes.",
                 schema({}), lambda: self.summary()),
        ]
