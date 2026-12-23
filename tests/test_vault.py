"""Evidence vault: files pulled from endpoints are stored read-only and never executable, executables are defanged,
and nothing in the evidence roots can be run by local_run."""

from __future__ import annotations

import asyncio
import base64
import importlib
import json
import os
import stat
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mordecai import vault  # noqa: E402
from mordecai.case import Case  # noqa: E402
from mordecai.tools.forensics import Forensics  # noqa: E402

CID, FID = "C.0123456789abcdef", "F.CT9A1B2C3D"
FILES = {  # endpoint path -> content
    "C:/Users/bob/AppData/Local/Temp/update.exe": b"MZ\x90\x00\x03\x00 fake PE",
    "/tmp/.x/kworkerd": b"\x7fELF\x02\x01\x01 fake ELF, no extension",
    "/home/bob/run.sh": b"#!/bin/sh\ntouch /tmp/should-never-exist\n",
    "C:/Windows/System32/winevt/Logs/Security.evtx": b"ElfFile\x00 not an ELF - an event log",
    "/home/bob/notes.txt": b"just text",
}


def mod(monkeypatch, tmp_path):
    monkeypatch.setenv("VELO_API_CONFIG", str(tmp_path / "unused.api.yaml"))
    monkeypatch.setenv("VELO_DOWNLOAD_DIR", str(tmp_path / "evidence" / "vault" / "velociraptor"))
    v = importlib.reload(importlib.import_module("mordecai.servers.velociraptor"))
    ups = [{"client_path": p, "file_size": len(b), "vfs_path": f"/clients/{CID}/collections/{FID}/uploads/{i}",
            "cc": p.replace(":", "").split("/")} for i, (p, b) in enumerate(FILES.items())]
    by_vfs = {u["vfs_path"]: FILES[u["client_path"]] for u in ups}

    @contextmanager
    def stub():
        yield None

    def query(stub, vql, params, max_rows):
        data = by_vfs[params["CaPath"]][int(params["CaOff"]):int(params["CaOff"]) + int(params["CaLen"])]
        return [{"b": base64.b64encode(data).decode()}], []

    monkeypatch.setattr(v, "_vql", lambda vql, params=None, max_rows=1000: [dict(u) for u in ups])
    monkeypatch.setattr(v, "_stub", stub)
    monkeypatch.setattr(v, "_query", query)
    return v


def test_detection():
    assert vault.is_executable("x", b"MZ\x90\x00") and vault.is_executable("x", b"\x7fELF\x02")
    assert vault.is_executable("x", b"#!/bin/") and vault.is_executable("evil.PS1", b"Write-Host")
    assert vault.is_executable("y", b"\xcf\xfa\xed\xfe")  # Mach-O
    assert not vault.is_executable("Security.evtx", b"ElfFile\x00") and not vault.is_executable("a.txt", b"hello")


def test_downloads_land_read_only_and_never_executable(monkeypatch, tmp_path):
    v = mod(monkeypatch, tmp_path)
    out = json.loads(v.download_flow_uploads(CID, FID))
    files = {f["client_path"]: f for f in out["files"]}
    flow = Path(out["vault"])
    assert flow == (tmp_path / "evidence" / "vault" / "velociraptor" / CID / FID).resolve()

    # executables and scripts are defanged by suffix; data files keep their names
    for p in ("C:/Users/bob/AppData/Local/Temp/update.exe", "/tmp/.x/kworkerd", "/home/bob/run.sh"):
        assert files[p]["executable_quarantined"] and files[p]["local_path"].endswith(".quarantined"), p
    for p in ("C:/Windows/System32/winevt/Logs/Security.evtx", "/home/bob/notes.txt"):
        assert not files[p]["executable_quarantined"] and not files[p]["local_path"].endswith(".quarantined"), p

    # every file 0400, every folder in the flow 0500; content and hashes intact
    for f in out["files"]:
        st = Path(f["local_path"]).stat()
        assert stat.S_IMODE(st.st_mode) == 0o400 and f["size_verified"]
        assert not os.access(f["local_path"], os.X_OK)
    for dirpath, _, _ in os.walk(flow):
        assert stat.S_IMODE(Path(dirpath).stat().st_mode) == 0o500, dirpath
    script = Path(files["/home/bob/run.sh"]["local_path"])
    assert script.read_bytes() == FILES["/home/bob/run.sh"]

    # trying to run it fails, and it cannot be modified or added to
    with pytest.raises(PermissionError):
        subprocess.run([str(script)], check=False)
    assert not Path("/tmp/should-never-exist").exists()
    with pytest.raises(PermissionError):
        open(script, "ab")
    with pytest.raises(PermissionError):
        (script.parent / "dropped.exe").write_bytes(b"MZ")

    # manifest has every file with its origin and hash
    lines = [json.loads(x) for x in (flow.parents[1] / "MANIFEST.jsonl").read_text().splitlines()]
    assert {x["client_path"] for x in lines} == set(FILES) and all(len(x["sha256"]) == 64 for x in lines)

    # downloading again leaves the stored evidence untouched
    again = json.loads(v.download_flow_uploads(CID, FID))
    assert all(f.get("already_in_vault") for f in again["files"])
    assert stat.S_IMODE(flow.stat().st_mode) == 0o500


def test_local_run_never_executes_files_from_evidence_or_vault(monkeypatch, tmp_path):
    ev = tmp_path / "evidence"
    trap = vault.ensure(ev / "vault") / "planted"
    trap.mkdir(mode=0o700)
    marker = tmp_path / "ran"
    fake = trap / "fls"  # named like an allowlisted tool
    fake.write_text(f"#!/bin/sh\ntouch {marker}\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{trap}:{os.environ.get('PATH', '')}")
    f = Forensics({"allowed_binaries": ["fls"]}, [ev], Case(tmp_path / "cases", "VAULT-1"))
    out = asyncio.run(f.run("fls", ["-h"]))
    assert out.startswith("ERROR: refusing to execute") and not marker.exists()


def test_an_interrupted_download_is_never_taken_for_the_evidence(monkeypatch, tmp_path):
    v = mod(monkeypatch, tmp_path)
    query, calls = v._query, []

    def dropping(stub, vql, params, max_rows):
        calls.append(1)
        if len(calls) == 2:
            raise RuntimeError("Velociraptor API UNAVAILABLE: connection lost")
        return query(stub, vql, params, max_rows)
    monkeypatch.setattr(v, "CHUNK", 8)
    monkeypatch.setattr(v, "_query", dropping)
    with pytest.raises(Exception, match="connection lost"):
        v.download_flow_uploads(CID, FID)
    flow = (tmp_path / "evidence" / "vault" / "velociraptor" / CID / FID)
    staging = flow.with_name(f".{FID}.partial")
    assert not [p for p in flow.rglob("*") if p.is_file()]
    assert [p.suffix for p in staging.iterdir()] == [".part"]
    out = json.loads(v.download_flow_uploads(CID, FID))["files"]  # the retry gets every file whole
    assert all(f["size_verified"] and "error" not in f for f in out)
    assert not list(staging.iterdir())


def test_download_preserves_a_real_part_file(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    monkeypatch.setitem(FILES, "/home/bob/notes.txt.part", b"also evidence")
    v = mod(monkeypatch, tmp_path)
    rows = v._vql("")
    monkeypatch.setattr(v, "_vql", lambda *a, **kw: rows[::-1])
    with ThreadPoolExecutor(2) as pool:
        downloads = list(pool.map(lambda _: json.loads(v.download_flow_uploads(CID, FID))["files"], range(2)))
    for files in downloads:
        for item in files:
            assert Path(item["local_path"]).read_bytes() == FILES[item["client_path"]]
    assert sum(bool(f.get("already_in_vault")) for files in downloads for f in files) == len(rows)


def test_a_short_download_or_stored_copy_is_reported(monkeypatch, tmp_path):
    v = mod(monkeypatch, tmp_path)
    rows = v._vql("")
    monkeypatch.setattr(v, "_vql", lambda *a, **k: [{**rows[4], "file_size": 99}])
    f = json.loads(v.download_flow_uploads(CID, FID))["files"][0]
    assert "INCOMPLETE" in f["error"] and f["local_path"].endswith(".part") and not f["size_verified"]
    # a sparse file: fewer bytes are uploaded than its size on the endpoint, and that is complete
    n = len(FILES["/home/bob/notes.txt"])
    monkeypatch.setattr(v, "_vql", lambda *a, **k: [{**rows[4], "file_size": 99, "uploaded_size": n}])
    f = json.loads(v.download_flow_uploads(CID, FID))["files"][0]
    assert f["size_verified"] and f["local_path"].endswith("notes.txt")
    # a partial copy an earlier version left in the vault
    monkeypatch.setattr(v, "_vql", lambda *a, **k: [{**rows[4], "file_size": 99}])
    f = json.loads(v.download_flow_uploads(CID, FID))["files"][0]
    assert f["already_in_vault"] and "INCOMPLETE" in f["error"]


def test_a_filter_says_when_not_every_row_was_searched(monkeypatch, tmp_path):
    v = mod(monkeypatch, tmp_path)
    monkeypatch.setattr(v, "_vql", lambda q, params=None, max_rows=1000: [{"Name": "x"}] * max_rows)
    out = json.loads(v.flow_results(CID, FID, "Windows.System.Pslist", where_regex="evil"))
    assert out["matched"] == 0 and "20,000 rows" in out["incomplete"]
    monkeypatch.setattr(v, "_vql", lambda q, params=None, max_rows=1000: [{"Name": "evil"}])
    out = json.loads(v.hunt_results("H.ABC", "Windows.System.Pslist", where_regex="evil"))
    assert out["matched"] == 1 and "incomplete" not in out
