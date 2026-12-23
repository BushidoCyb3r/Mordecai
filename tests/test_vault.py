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


def test_every_endpoint_file_gets_its_own_copy(monkeypatch, tmp_path):
    long = "n" * 246
    names = ["C:/U/отчет.xls", "C:/U/балан.xls", "C:/папка/a.txt", "C:/архив/a.txt",  # the same name when cleaned
             "C:/U/run.exe.quarantined", "C:/U/run.exe", "/b/run.exe", "/b/run.exe.quarantined",  # the suffix, in both orders
             "/case/A.txt", "/case/a.txt", "/d/x.txt", "/d/../d/./x.txt", "/..", f"/l/{long}.exe", f"/l/{long}.txt",
             "/f/a", "/f/a/b", "/g/a?/b", "/g/a!",  # a file where another path has a folder
             "second upload"]
    monkeypatch.setattr(sys.modules[__name__], "FILES", {p: f"file {i:04}".encode() for i, p in enumerate(names)})
    v = mod(monkeypatch, tmp_path)
    rows = v._vql("")
    rows[-1].update(client_path=names[0], cc=rows[0]["cc"])  # one endpoint path uploaded twice, with other content
    monkeypatch.setattr(v, "_vql", lambda *a, **k: rows)
    first, again = (json.loads(v.download_flow_uploads(CID, FID))["files"] for _ in range(2))
    for files in (first, again):
        assert [Path(f["local_path"]).read_bytes() for f in files] == list(FILES.values())
        assert not any("error" in f for f in files)
    assert not any(f.get("already_in_vault") for f in first) and all(f["already_in_vault"] for f in again)
    assert [f["local_path"] for f in first] == [f["local_path"] for f in again]
    assert all(f["local_path"].endswith(FID + f["client_path"]) for f in first[8:11])  # nothing to clean: the same path


def test_a_vault_of_an_older_version_keeps_its_files(monkeypatch, tmp_path):
    names = ["C:/U/отчет.xls", "C:/U/балан.xls", "/a/kept.txt", "/a/unrecorded.txt", "/a/moved?.txt", "/a/moved!.txt"]
    monkeypatch.setattr(sys.modules[__name__], "FILES", {p: f"file {i:04}".encode() for i, p in enumerate(names)})
    v = mod(monkeypatch, tmp_path)
    rows = v._vql("")
    monkeypatch.setattr(v, "_vql", lambda *a, **k: [rows[i] for i in (0, 2, 3, 5)])
    old = {f["client_path"]: f["local_path"] for f in json.loads(v.download_flow_uploads(CID, FID))["files"]}
    manifest = tmp_path / "evidence" / "vault" / "velociraptor" / "MANIFEST.jsonl"
    lines = [json.loads(x) for x in manifest.read_text().splitlines()]
    lines = [{k: x for k, x in e.items() if k != "vfs_path"} for e in lines if e["client_path"] != "/a/unrecorded.txt"]
    lines.insert(0, {**lines[-1], "client_path": "/a/moved?.txt"})  # it had this name before an analyst moved it out
    manifest.write_text("".join(json.dumps(e) + "\n" for e in lines) + '{"flow_id": "' + FID + "\n")
    monkeypatch.setattr(v, "_vql", lambda *a, **k: rows)
    files = json.loads(v.download_flow_uploads(CID, FID))["files"]
    assert all(Path(f["local_path"]).read_bytes() == FILES[f["client_path"]] and "error" not in f for f in files)
    kept = {f["client_path"]: f["local_path"] for f in files if f.get("already_in_vault")}
    assert kept == {p: old[p] for p in (names[0], names[2], names[5])}


@pytest.mark.parametrize("replacement", ["folder", "link", "linked_folder", "empty_linked_folder"])
def test_a_retry_needs_a_stored_file(monkeypatch, tmp_path, replacement):
    monkeypatch.setattr(sys.modules[__name__], "FILES", {"/notes/a.txt": b"one"})
    v = mod(monkeypatch, tmp_path)
    path = Path(json.loads(v.download_flow_uploads(CID, FID))["files"][0]["local_path"])
    with vault.writable(path.parent.parent):
        if replacement.endswith("linked_folder"):
            path.parent.rename(path.parent.with_name("old"))
            path.parent.symlink_to(path.parent.with_name("old"))
            if replacement == "empty_linked_folder":
                path.unlink()
        elif replacement == "folder":
            path.rename(path.with_suffix(".old"))
            path.mkdir()
        else:
            path.rename(path.with_suffix(".old"))
            path.symlink_to(path.with_suffix(".old"))
    item = json.loads(v.download_flow_uploads(CID, FID))["files"][0]
    assert not item.get("already_in_vault") and Path(item["local_path"]).read_bytes() == b"one"
    assert item["local_path"] != str(path)


@pytest.mark.parametrize("part", ["client", "collection", "staging", "manifest", "lock"])
def test_a_retry_requires_the_same_vault_layout(monkeypatch, tmp_path, part):
    from mordecai.servers.common import ToolError

    monkeypatch.setattr(sys.modules[__name__], "FILES", {"/a.txt": b"one"})
    v = mod(monkeypatch, tmp_path)
    flow = Path(json.loads(v.download_flow_uploads(CID, FID))["vault"])
    path = {"client": flow.parent, "collection": flow, "staging": flow.with_name(f".{FID}.partial"),
            "manifest": flow.parents[1] / "MANIFEST.jsonl", "lock": flow.with_name(f".{FID}.lock")}[part]
    original = path.rename(path.with_name("previous"))
    path.symlink_to(original)
    with pytest.raises(ToolError, match="vault path is a link"):
        v.download_flow_uploads(CID, FID)


def test_a_retry_keeps_unrecorded_copies_in_the_vault(monkeypatch, tmp_path):
    monkeypatch.setattr(sys.modules[__name__], "FILES", {"/a?.txt": b"one", "/a!.txt": b"two"})
    v = mod(monkeypatch, tmp_path)
    first = json.loads(v.download_flow_uploads(CID, FID))
    manifest = Path(first["vault"]).parents[1] / "MANIFEST.jsonl"
    manifest.write_text(manifest.read_text().splitlines(keepends=True)[0] + '{"flow_id":')
    retry = json.loads(v.download_flow_uploads(CID, FID))
    assert retry["files"][1]["local_path"] != first["files"][1]["local_path"]
    for item in first["files"] + retry["files"]:
        assert Path(item["local_path"]).read_bytes() == FILES[item["client_path"]]
    assert all(f["already_in_vault"] for f in json.loads(v.download_flow_uploads(CID, FID))["files"])


def test_a_filter_says_when_not_every_row_was_searched(monkeypatch, tmp_path):
    v = mod(monkeypatch, tmp_path)
    monkeypatch.setattr(v, "_vql", lambda q, params=None, max_rows=1000: [{"Name": "x"}] * max_rows)
    out = json.loads(v.flow_results(CID, FID, "Windows.System.Pslist", where_regex="evil"))
    assert out["matched"] == 0 and "20,000 rows" in out["incomplete"]
    monkeypatch.setattr(v, "_vql", lambda q, params=None, max_rows=1000: [{"Name": "evil"}])
    out = json.loads(v.hunt_results("H.ABC", "Windows.System.Pslist", where_regex="evil"))
    assert out["matched"] == 1 and "incomplete" not in out


def server(monkeypatch, tmp_path, rows, short=()):
    """The connector against a stand-in server that streams its rows in parts of max_row, as the real one does."""
    api_pb2 = pytest.importorskip("pyvelociraptor.api_pb2")
    v = mod(monkeypatch, tmp_path)
    monkeypatch.undo()  # the real _vql and _query

    class Stub:
        def Query(self, req, timeout):
            vql, env = req.Query[0].VQL, {e.key: e.value for e in req.env}
            out = rows
            if "read_file" in vql:
                data = env["CaPath"].encode()[:3 if env["CaPath"] in short else None]
                out = [{"b": base64.b64encode(data).decode()}]
            elif " LIMIT " in vql:
                out = rows[:int(vql.rpartition(" LIMIT ")[2])]
            for i in range(0, len(out), req.max_row):
                yield api_pb2.VQLResponse(Response=json.dumps(out[i:i + req.max_row]))

    @contextmanager
    def stub():
        yield Stub()
    monkeypatch.setattr(v, "_stub", stub)
    return v


def test_every_upload_of_a_large_collection_is_downloaded(monkeypatch, tmp_path):
    ups = [{"client_path": f"/d/{i:04}.txt", "vfs_path": f"/u/{i:04}", "file_size": 7, "cc": ["d", f"{i:04}.txt"]} for i in range(1100)]
    v = server(monkeypatch, tmp_path, ups, short={"/u/1099"})
    one = json.loads(v.download_flow_uploads(CID, FID, path_regex="1098.txt$"))  # beyond the first thousand
    assert (one["uploads_in_collection"], one["selected"], one["stored"], one["with_error"]) == (1100, 1, 1, 0)
    text = v.download_flow_uploads(CID, FID)
    out = json.loads(text)  # whole: the harness saves a long answer, and shows its start
    assert (out["uploads_in_collection"], out["selected"], out["stored"], out["with_error"]) == (1100, 1100, 1099, 1)
    assert out["files"][0]["client_path"] == "/d/1099.txt" and "INCOMPLETE" in out["files"][0]["error"]
    assert text.index("INCOMPLETE") < 2000 and text.index('"with_error"') < text.index('"files"')
    assert [f["client_path"] for f in out["files"] if f.get("already_in_vault")] == ["/d/1098.txt"]
    manifest = tmp_path / "evidence" / "vault" / "velociraptor" / "MANIFEST.jsonl"
    done = [e for e in map(json.loads, manifest.read_text().splitlines()) if e["size_verified"]]
    assert len({e["local_path"] for e in done}) == 1099 and all(Path(e["local_path"]).read_text() == e["vfs_path"] for e in done)

    assert [u["client_path"] for u in json.loads(v.flow_uploads(CID, FID))] == [u["client_path"] for u in ups]
    monkeypatch.setattr(v, "MAX_LISTED", 1000)
    listed = json.loads(v.flow_uploads(CID, FID))
    assert len(listed["rows"]) == 1000 and "download_flow_uploads" in listed["incomplete"]
    monkeypatch.setattr(v, "MAX_UPLOADS", 1099)
    assert v.download_flow_uploads(CID, FID).startswith("refusing: the collection has more than 1,099 uploads, nothing was downloaded")


def test_a_shortened_answer_says_so_and_a_whole_one_keeps_its_shape(monkeypatch, tmp_path):
    rows = [{"flow_id": FID, "state": "RUNNING" if i > 9 else "STOPPED", "level": "INFO", "message": f"line {i}"} for i in range(30)]
    v = server(monkeypatch, tmp_path, rows)
    for tool, args in ((v.list_clients, ("all",)), (v.client_flows, (CID,)), (v.list_artifacts, (".", "client")),
                       (v.flow_results, (CID, FID, "A.B")), (v.hunt_results, ("H.ABC", "A.B")), (v.run_server_vql, ("SELECT 1",))):
        out = json.loads(tool(*args, 10))
        assert len(out["rows"]) == 10 and "10 rows" in out["incomplete"], tool
        assert len(json.loads(tool(*args, 31))) == 30, tool
    assert len(json.loads(v.flow_results(CID, FID, "A.B", 30))) == 30  # exactly the limit is still the whole answer
    hunts = json.loads(v.list_hunts(10, "running"))
    assert hunts["rows"] == [] and "first 10 rows" in hunts["incomplete"]
    assert len(json.loads(v.list_hunts(30, "running"))) == 20

    monkeypatch.setattr(v, "_wait", lambda *a: {"state": "FINISHED", "rows": 30})
    out = json.loads(v.collect_artifact(CID, "A.B", max_rows=5))
    assert len(out["results"]) == 5 and "do not collect again" in out["incomplete"]
    assert "incomplete" not in json.loads(v.collect_artifact(CID, "A.B"))
    assert json.loads(v.flow_status(CID, FID))["logs"][-1] == "INFO: line 29"
