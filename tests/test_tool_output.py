"""Onboarded tools report complete counts. An output file is counted to its end however large it is: a 4.8 MB
Hayabusa CSV was once read only up to 4 MB, and the agent was told 6,061 detections where there were 7,123. Output
that does have to be cut (stdout past MAX_CAPTURE, a huge JSON file, long text) says so with `truncated`, so a
partial count is never passed off as the total. Runs without the sandbox (mode none), so it needs no bubblewrap."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import pytest

from mordecai import toolspecs
from mordecai.tools.forensics import PathJail

TOOL = r'''#!/usr/bin/env python3
import sys
a = sys.argv[1:]
n = int(a[a.index("-n") + 1])
if "-o" in a:  # a Hayabusa-like CSV: one quoted field spans two lines, so lines and records differ
    with open(a[a.index("-o") + 1], "w", newline="") as fh:
        fh.write("Timestamp,Level,RuleTitle,Details\n")
        for i in range(n):
            fh.write(f'2016-09-19T16:50:{i % 60:02d}Z,high,Metasploit SMB Authentication,"first line\nsecond line {i} {"x" * 300}"\n')
else:
    for i in range(n):
        print(f"hit {i} " + "y" * 300)
'''


def make_tool(tmp_path: Path) -> Path:
    tool = tmp_path / "opt" / "bigout" / "bigout"
    tool.parent.mkdir(parents=True)
    tool.write_text(TOOL)
    tool.chmod(0o755)
    return tool


def spec(tool: Path, **over) -> dict:
    s = {"name": "bigout", "binary": str(tool), "output": "csv", "output_from": "hits", "timeout_s": 60,
         "params": [{"name": "n", "type": "int", "required": True}, {"name": "hits", "type": "output_file", "ext": "csv"}],
         "argv": ["-n", "{n}", "-o", "{hits}"]}
    s.update(over)
    return s


def run(tool_spec: dict, args: dict, tmp_path: Path, name: str) -> dict:
    return asyncio.run(toolspecs.execute(tool_spec, args, PathJail([tmp_path]), tmp_path / "runs" / name,
                                         toolspecs.Sandbox("none")))


def test_an_output_file_is_counted_to_its_end(tmp_path, monkeypatch):
    monkeypatch.setattr(toolspecs, "MAX_CAPTURE", 20_000)  # far smaller than the file: the count must not depend on it
    out = run(spec(make_tool(tmp_path)), {"n": 400}, tmp_path, "csv")
    res = out["result"]
    f = Path(next(o["path"] for o in out["outputs"] if o["path"].endswith("hits.csv")))
    assert f.stat().st_size > 100_000
    assert res["rows"] == 400 and not res.get("truncated")
    assert res["columns"] == ["Timestamp", "Level", "RuleTitle", "Details"] and len(res["first"]) == toolspecs.ROWS
    assert res["first"][1]["Details"].startswith("first line\nsecond line 1 ")


def test_ndjson_and_lines_files_are_counted_to_their_end(tmp_path):
    f = tmp_path / "out.ndjson"
    f.write_text("".join(json.dumps({"i": i}) + "\n" for i in range(3000)) + "not json\n\n")
    res = toolspecs.parse_file("ndjson", f)
    assert res["rows"] == 3000 and res["unparsed_lines"] == 1 and res["first"][0] == {"i": 0}
    res = toolspecs.parse_file("lines", f)
    assert res["rows"] == 3001 and len(res["first"]) == toolspecs.ROWS


def test_cut_output_says_it_was_cut(tmp_path, monkeypatch):
    monkeypatch.setattr(toolspecs, "MAX_CAPTURE", 20_000)
    tool = make_tool(tmp_path)
    out = run(spec(tool, output="lines", output_from="stdout", params=[{"name": "n", "type": "int", "required": True}],
                   argv=["-n", "{n}"]), {"n": 400}, tmp_path, "stdout")
    res = out["result"]
    assert res["truncated"] is True and "cut at 20,000 bytes" in res["note"] and res["rows"] < 400
    small = run(spec(tool, output="lines", output_from="stdout", params=[{"name": "n", "type": "int", "required": True}],
                     argv=["-n", "{n}"]), {"n": 10}, tmp_path, "small")
    assert small["result"]["rows"] == 10 and "truncated" not in small["result"]
    big_json = tmp_path / "big.json"
    big_json.write_text("[" + ",".join("1" for _ in range(50)) + "]")
    monkeypatch.setattr(toolspecs, "MAX_JSON_FILE", 10)
    assert toolspecs.parse_file("json", big_json)["truncated"] is True
    monkeypatch.setattr(toolspecs, "MAX_JSON_FILE", 64_000_000)
    assert toolspecs.parse_file("json", big_json)["rows"] == 50
    text = tmp_path / "out.txt"
    text.write_text("z" * (toolspecs.TEXT + 5))
    assert toolspecs.parse_file("text", text)["truncated"] is True


def test_a_link_in_the_output_folder_is_read_only_inside_it(tmp_path):
    outside = tmp_path / "outside" / "private.csv"
    outside.parent.mkdir()
    outside.write_text("name\nprivate-value\n")
    tool = Path(_program(tmp_path, f"""import os, sys
hits = sys.argv[sys.argv.index("-o") + 1]
with open("run1.csv", "w") as fh:
    fh.write("name\\nown-value\\n")
os.symlink("run1.csv" if sys.argv[2] == "1" else {str(outside)!r}, hits)
os.symlink({str(outside)!r}, "copy.csv")
os.symlink({str(outside.parent)!r}, "folder")
os.mkfifo("pipe")
"""))
    inside = run(spec(tool), {"n": 1}, tmp_path, "inside")
    assert inside["result"]["first"] == [{"name": "own-value"}] and "error" not in inside["result"]
    assert [Path(o["path"]).name for o in inside["outputs"]] == ["hits.csv", "run1.csv"]
    assert "1 link(s)" in inside["skipped"] and "copy.csv" in inside["skipped"]
    out = run(spec(tool), {"n": 2}, tmp_path, "outside")
    assert "private-value" not in json.dumps(out) and toolspecs.sha256_file(outside) not in json.dumps(out)
    assert "hits.csv was not read" in out["result"]["error"] and "2 link(s)" in out["skipped"]
    assert [Path(o["path"]).name for o in out["outputs"]] == ["run1.csv"]
    nothing = run(spec(Path(_program(tmp_path, ""))), {"n": 1}, tmp_path, "nothing")
    assert nothing["result"] == {"format": "csv", "rows": 0, "columns": [], "first": []}
    assert nothing["outputs"] == [] and "skipped" not in nothing


def test_a_local_forensic_tool_says_when_its_output_was_cut(tmp_path, monkeypatch):
    import sys

    from mordecai.case import Case
    from mordecai.tools import forensics
    monkeypatch.setattr(forensics, "MAX_CAPTURE", 1000)
    fx = forensics.Forensics({}, [tmp_path], Case(tmp_path / "cases", "OUT-1"))
    cut = asyncio.run(fx._run([sys.executable, "-c", "print('a' * 5000)"]))
    assert cut.startswith("a" * 1000) and "[OUTPUT CUT: only the first 1,000 of 5,001 bytes" in cut
    whole = asyncio.run(fx._run([sys.executable, "-c", "print('b' * 10)"]))
    assert whole == "b" * 10 + "\n"


def _forensics(tmp_path):
    from mordecai.case import Case
    from mordecai.tools import forensics
    return forensics.Forensics({}, [tmp_path], Case(tmp_path / "cases", "OUT-2"))


def test_a_named_pipe_in_the_evidence_is_refused(tmp_path):
    fx = _forensics(tmp_path)
    os.mkfifo(tmp_path / "pipe")
    fd = os.open(tmp_path / "pipe", os.O_RDWR)  # a writer, so that opening it for reading cannot block this test
    try:
        for read in (fx.read_file, fx.list_dir, fx.jail.check):
            with pytest.raises(ValueError, match="pipe is a pipe, socket or device, not a file"):
                read(str(tmp_path / "pipe"))
        with pytest.raises(ValueError, match="pipe is a pipe, socket or device, not a file"):
            fx.jail.check_args([str(tmp_path / "pipe")], tmp_path)
    finally:
        os.close(fd)


def _program(tmp_path, body: str) -> str:
    import sys
    f = tmp_path / "prog"
    f.write_text(f"#!{sys.executable}\n{body}")
    f.chmod(0o755)
    return str(f)


def test_a_search_covers_the_whole_output(tmp_path, monkeypatch):
    """A match past MAX_CAPTURE was once dropped together with the notice that the output was cut."""
    from mordecai.tools import forensics
    monkeypatch.setattr(forensics, "MAX_CAPTURE", 1000)
    monkeypatch.setattr(forensics, "BATCH", 5000)  # lines cross batch borders
    fx = _forensics(tmp_path)
    prog = _program(tmp_path, "for i in range(20000): print('filler', i)\nprint('evil-c2.example.com')")
    monkeypatch.setattr(fx, "_which", lambda key: prog)
    (tmp_path / "s").write_bytes(b"x")
    s = str(tmp_path / "s")
    assert asyncio.run(fx.strings(s, grep="evil-c2")) == "evil-c2.example.com"
    assert asyncio.run(fx.strings(s, grep="^filler 1999[89]$")) == "filler 19998\nfiller 19999"
    assert "no matches in the whole input" in asyncio.run(fx.strings(s, grep="absent"))
    some = asyncio.run(fx.strings(s, max_lines=2))
    assert some.startswith("filler 0\nfiller 1\n... more lines") and "filler 2" not in some


def test_a_search_that_fails_or_times_out_says_so(tmp_path, monkeypatch):
    fx = _forensics(tmp_path)
    (tmp_path / "s").write_bytes(b"x")
    prog = _program(tmp_path, "import sys\nprint('one', flush=True)\nsys.exit('bad file')")
    monkeypatch.setattr(fx, "_which", lambda key: prog)
    out = asyncio.run(fx.strings(str(tmp_path / "s")))
    assert out.startswith("one\n[exit code 1]") and "bad file" in out
    _program(tmp_path, "import time\nprint('one', flush=True)\ntime.sleep(60)")
    fx.timeout = 1
    assert "only part of the input was searched" in asyncio.run(fx.strings(str(tmp_path / "s")))


def test_tshark_limits_the_matches_not_the_packets_read(tmp_path):
    import shutil
    import struct

    import pytest
    if not shutil.which("tshark"):
        pytest.skip("tshark is not installed")
    cap = tmp_path / "a.pcap"
    with open(cap, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i in range(1000):
            dst = 9 if i >= 900 else 2
            pkt = (b"\0" * 12 + b"\x08\0" + struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 0, 0, 64, 17, 0, bytes([10, 0, 0, 1]),
                                                       bytes([10, 0, 0, dst])) + struct.pack("!HHHH", 1000, 2000, 8, 0))
            fh.write(struct.pack("<IIII", i, 0, len(pkt), len(pkt)) + pkt)
    fx = _forensics(tmp_path)
    out = asyncio.run(fx.tshark(str(cap), "ip.dst==10.0.0.9", ["frame.number"], max_packets=3))
    assert out.startswith("frame.number\n901\n902\n903\n... more lines")


def test_hashing_evidence_does_not_stop_the_event_loop(tmp_path, monkeypatch):
    import threading

    from mordecai import case as case_mod
    from mordecai.tools import forensics
    fx = _forensics(tmp_path)
    (tmp_path / "img").write_bytes(b"x")
    real, on = case_mod.sha256_file, []

    def spy(p):
        on.append(threading.current_thread() is threading.main_thread())
        return real(p)
    monkeypatch.setattr(case_mod, "sha256_file", spy)
    monkeypatch.setattr(forensics, "sha256_file", spy)
    tools = {t.name: t.handler for t in fx.case.tools()}

    async def go():
        await fx.file_info(str(tmp_path / "img"))
        assert "registered EVI-0001" in await tools["case_register_evidence"](path=str(tmp_path / "img"), description="d")
        assert json.loads(await tools["case_verify_evidence"]())["match"] == 1
    asyncio.run(go())
    assert on == [False, False, False]
    assert [c["action"] for c in fx.case.data["evidence"][0]["custody"]] == ["registered", "verified: match"]

def test_one_line_across_batches_is_not_silently_split(tmp_path, monkeypatch):
    from mordecai.tools import forensics
    monkeypatch.setattr(forensics, "BATCH", 65536)
    fx = _forensics(tmp_path)
    prog = _program(tmp_path, "print('x' * 65533 + 'NEEDLE')")
    assert "NEEDLE" in asyncio.run(fx._first_lines([prog], 1, "NEEDLE"))
    _program(tmp_path, "print('x' * 200000 + 'NEEDLE')")
    assert "NEEDLE\n[a line over" in asyncio.run(fx._first_lines([prog], 1, "NEEDLE"))
    _program(tmp_path, "print('x' * 200000); print('NEEDLE')")
    assert "\nNEEDLE" in "\n" + asyncio.run(fx._first_lines([prog], 1, "NEEDLE"))
    monkeypatch.setattr(forensics, "MAX_CAPTURE", 1024)
    _program(tmp_path, "for i in range(20): print('x' * 1000)")
    out = asyncio.run(fx._first_lines([prog], 20))
    assert len(out) < 1200 and "OUTPUT CUT" in out


def test_timeout_kills_children_even_if_the_parent_exited(tmp_path):
    from mordecai.tools.forensics import collect
    marker = tmp_path / "survived"
    prog = _program(tmp_path, f"""import os, time
if not os.fork():
    time.sleep(0.8)
    open({str(marker)!r}, "w").close()""")

    async def go():
        proc = await asyncio.create_subprocess_exec(prog, stdout=asyncio.subprocess.PIPE, start_new_session=True)
        assert (await collect(proc, 100, 0.3))[-1]
        await asyncio.sleep(0.8)
        assert not marker.exists()
    asyncio.run(go())
