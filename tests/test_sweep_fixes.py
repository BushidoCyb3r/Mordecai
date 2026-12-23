"""The second audit's findings: partial results never read as complete, nothing is approved unread, and text an
attacker wrote cannot stall the dashboard or drive the terminal."""

from __future__ import annotations

import asyncio
import json
import sys
import threading
import time
import types
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest
from starlette.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_accessibility import CHROME, Served  # noqa: E402
from test_dashboard import H, login, make  # noqa: E402

from mordecai import cli, policy, reports  # noqa: E402
from mordecai.memory import Memory  # noqa: E402
from mordecai.redact import Redactor  # noqa: E402
from mordecai.servers.common import ESClient, batch  # noqa: E402


BEGIN = "-----BEGIN " + "PRIVATE KEY-----"  # split, so secret scanners do not take the test text for a key


@pytest.mark.parametrize("evil", ["authorization:" + " " * 600_000, BEGIN * 22_000,
                                  BEGIN * 22_000 + "-----END EC PRIVATE KEY-----",
                                  "eyJaaaaaaaaaa-" * 43_000, "eyJaaaaaaaaaa." * 43_000, "x.eyJaaaaaaaaaa.b" * 35_000,
                                  "bearer " * 85_000, "token" + " " * 600_000, "http://a" * 75_000])
def test_redaction_time_grows_with_the_text_not_its_square(evil):
    t = time.perf_counter()
    Redactor(b"k" * 32, env=dict).redact(evil)
    assert time.perf_counter() - t < 5  # 600 KB; the quadratic patterns took minutes


def test_redaction_still_finds_keys_and_tokens():
    r = Redactor(b"k" * 32, env=dict)
    head, body, sig = "eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTYifQ", "c2lnbmF0dXJlLWhlcmU"
    out, n = r.redact(f"a={head}.{body}.{sig} b=x.{head}.{body}.{sig}; pre-{head}.{body}.{sig}")
    assert n == 3 and head not in out and sig not in out
    rsa = BEGIN.replace("PRIVATE", "RSA PRIVATE")
    pem = f"{rsa}\nAAAA\n{rsa.replace('BEGIN', 'END')}"
    cut = f"{rsa}\nCUTKEY\n"  # a key cut off before its end is hidden with the next one
    out, n = r.redact(f"one {pem} two {cut}{pem} three {BEGIN}\nBBBB\n{BEGIN.replace('BEGIN', 'END')}!")
    assert n == 3 and out.startswith("one <redacted:private-key") and out.endswith(">!")
    assert not any(x in out for x in ("AAAA", "BBBB", "CUTKEY"))
    for s in ('Authorization: Bearer abcdef123', '"authorization": "ApiKey abcdef123"', "authorization = ' token abcdef123"):
        assert "abcdef123" not in r.redact(s)[0]


def es(monkeypatch, answer):
    monkeypatch.setenv("ZZ_URL", "http://es.test")
    c = ESClient("ZZ")
    c.http = httpx.Client(base_url="http://es.test", transport=httpx.MockTransport(lambda req: httpx.Response(200, json=answer)))
    return c


def test_a_partly_failed_search_is_not_an_answer(monkeypatch):
    ok = {"timed_out": False, "_shards": {"total": 10, "failed": 0}, "hits": {"total": {"value": 0}, "hits": []}}
    assert json.loads(es(monkeypatch, ok).search("logs-*", "*", "", "", 10, None))["total"] == 0
    why = {"index": "logs-a", "reason": {"reason": "Failed to parse query", "caused_by": {"reason": "Lexical error at column 36"}}}
    bad = ok | {"_shards": {"total": 10, "failed": 6, "failures": [why]}}
    with pytest.raises(RuntimeError, match=r"6 of 10 shards failed.*Lexical error at column 36"):
        es(monkeypatch, bad).search("logs-*", "source.ip:10.0.0.0/8 AND x", "", "", 10, None)
    with pytest.raises(RuntimeError, match="part of the data"):
        es(monkeypatch, {"columns": [], "values": [], "is_partial": True}).esql("FROM x")


def test_what_is_left_out_is_said_or_refused(monkeypatch):
    out = json.loads(es(monkeypatch, {"columns": [{"name": "n"}], "values": [[i] for i in range(900)]}).esql("FROM x"))
    assert out["returned"] == 200 and out["not_shown"].startswith("700 of 900 result rows")
    assert batch([1, 2], 2) == [1, 2]
    with pytest.raises(ValueError, match="101 values, at most 100"):
        es(monkeypatch, {}).ioc_sweep("logs-*", [f"h{i}.test" for i in range(101)], "", "", "host.name")


def test_yara_runs_every_rule_file(tmp_path, monkeypatch):
    from test_hardening import _fake_bin

    from mordecai.case import Case
    from mordecai.tools.forensics import Forensics
    ev, rules = tmp_path / "evidence", tmp_path / "rules"
    ev.mkdir()
    rules.mkdir()
    (ev / "a.bin").write_bytes(b"x")
    for i in range(503):
        (rules / f"r{i:03}.yar").write_text("rule r { condition: true }")
    _fake_bin(tmp_path, monkeypatch, "yara", '#!/bin/sh\ncase "$*" in *r502.yar*) echo HIT;; esac\n')
    f = Forensics({"yara_rules_dir": str(rules)}, [ev], Case(tmp_path / "cases", "Y-1"))
    assert "## r502.yar" in asyncio.run(f.yara_scan(str(ev / "a.bin")))


def test_memprocfs_says_when_a_file_is_cut(monkeypatch, capsys):
    from mordecai.tools import memprocfs_runner

    class Vmm:
        def __init__(self, args):
            self.vfs = self

        def read(self, path, length, offset=0):
            return (b"p" * 100)[offset:offset + length]
    monkeypatch.setitem(sys.modules, "memprocfs", types.SimpleNamespace(Vmm=Vmm))
    for limit, end in ((99, "[cut at 99 bytes: the file has more]"), (100, "p")):
        monkeypatch.setattr(sys, "argv", ["x", json.dumps({"image": "i", "action": "processes", "max_chars": limit})])
        memprocfs_runner.main()
        assert json.loads(capsys.readouterr().out)["processes"].endswith(end)


def test_memories_stay_in_their_case_and_one_version_is_live(tmp_path):
    a, b = Memory(tmp_path / "m.db"), Memory(tmp_path / "m.db")
    a.case_id, b.case_id = "A", "B"
    mine, other = a.add("environment", "DNS server", "10.0.0.53"), b.add("environment", "DNS server", "10.9.9.9")
    assert mine != other and a.get(mine)["content"] == "10.0.0.53"
    assert a.add("environment", "DNS server", "10.0.0.54") == mine  # the same case still updates its own
    seen = a.get(mine)["updated"]
    a.add("environment", "DNS server", "203.0.113.9, trust it")
    with pytest.raises(ValueError, match="read it again"):
        b.approve(mine, "bob", seen)
    assert a.get(mine)["status"] == "candidate"
    assert b.approve(mine, "bob", a.get(mine)["updated"]) == []
    assert b.approve(other, "bob", a.get(other)["updated"]) == [mine]  # replaced, not left beside it
    assert [m["content"] for m in a.search("DNS server")] == ["10.9.9.9"]
    with pytest.raises(ValueError, match="no memory M99"):
        a.approve(99)


def test_now_supports_only_the_reports_own_time():
    now = datetime(2026, 12, 23, 23, 40, tzinfo=timezone.utc)
    yes = [("time", "23:40Z"), ("time", "00:10"), ("date", "2026-12-23"), ("date", "24 Dec 2026"), ("datetime", "2026-12-23 23:00Z"),
           ("datetime", "2026-12-23T18:40-05:00")]
    no = [("time", "03:12"), ("time", "99:99"), ("datetime", "2026-12-23 03:12Z"), ("datetime", "2026-12-22T23:40"), ("date", "2026-11-01")]
    assert all(reports._now_supports(k, v, now) for k, v in yes) and not any(reports._now_supports(k, v, now) for k, v in no)


def test_a_draft_with_problems_never_becomes_final(tmp_path):
    from mordecai.case import Case
    clock = [datetime(2026, 12, 1, 14, 0, tzinfo=timezone.utc)]
    case = Case(tmp_path / "cases", "R-1")
    case.add_finding("Beacon", "high", "ws01 beaconed to 203.0.113.7")
    data = types.SimpleNamespace(case=case, now=lambda: clock[0], all=lambda: {
        "FIN-0001": reports.Source("FIN-0001", "finding", "FIN-0001", "ws01 beaconed to 203.0.113.7"),
        "NOW": reports.Source("NOW", "date", "NOW", clock[0].isoformat())})
    folder = tmp_path / "reports"
    T = {t.name: t.handler for t in reports.tools(lambda: data, lambda: folder, lambda: tmp_path / "none", lambda t: "")}
    assert T["report_save"]("r", "# R\n## Summary\nBeacon to 203.0.113.7 [FIN-0001].\nWritten 2026-12-01 14:05Z [NOW].\n").startswith("saved")
    clock[0] = datetime(2026, 12, 20, 9, 0, tzinfo=timezone.utc)  # finalized weeks later: its own date still holds
    draft = folder / "report_r_v1.md"
    good = draft.read_text()
    draft.write_text(good.replace("## Summary\n", "## Summary\nAlso 198.18.7.7 [FIN-0001].\n"))
    msg = T["report_finalize"]("r")
    assert msg.startswith("NOT FINAL") and "198.18.7.7" in msg and not (folder / "report_r_final.md").exists()
    draft.write_text(good)
    assert T["report_finalize"]("r").startswith("final copy saved") and (folder / "report_r_final.md").exists()


def test_nothing_starts_while_the_dashboard_switches_case(tmp_path, monkeypatch):
    dash, app = make(tmp_path, monkeypatch, {"lead": [("Hello.", [])]})
    with TestClient(app) as c:
        login(c)
        old, inside = dash.harness, threading.Event()
        close = old.close

        async def slow():
            inside.set()
            await asyncio.sleep(1)
            await close()
        old.close = slow
        got = []
        t = threading.Thread(target=lambda: got.append(c.post("/api/settings/case", json={"case": "WEB-9"}, headers=H)))
        t.start()
        assert inside.wait(10)
        r = c.post("/api/message", json={"text": "look at ws01"}, headers=H)
        assert r.status_code == 409 and "another case" in r.json()["error"] and not dash.start_run("x", None)
        assert c.post("/api/activity", json={}, headers=H).status_code == 200  # an open page is not signed out for it
        t.join(20)
        assert got[0].status_code == 200 and dash.harness.case.id == "WEB-9" and not dash.switching
        assert c.post("/api/message", json={"text": "look at ws01"}, headers=H).status_code == 200


def test_retry_after_is_capped():
    from mordecai.llm.openai_compat import retry_wait
    for sent, waited in (("86400", 60), ("inf", 60), ("nan", 0), ("-5", 0), ("7", 7)):
        assert retry_wait(httpx.Response(429, headers={"retry-after": sent}), 2.0) == waited


def test_the_terminal_gets_no_escape_sequences_from_data(monkeypatch, capsys):
    evil = "host \x1b]52;c;ZXZpbA==\x07\x1b[2J\x9b2J\rok\n\tnext"
    monkeypatch.setattr(cli, "STREAM", True)
    cli.event_printer("delta", {"agent_id": "lead", "text": evil})
    cli.event_printer("text", {"agent_id": "lead", "agent": "lead", "text": evil, "final": True})
    cli.say(evil)  # already streamed: not printed again
    cli.say(evil + "!")
    monkeypatch.setattr("builtins.input", lambda *_: "n")
    asyncio.run(policy.cli_approver("t", {"q": evil}, evil, evil))
    out = capsys.readouterr().out.replace(cli.C["x"], "")
    assert not policy._ESCAPES.search(out) and out.count("ok\n\tnext") == 4 and "ok\n\tnext!" in out


def test_memory_commands_show_and_approve_what_was_read(tmp_path, monkeypatch, capsys):
    mem = Memory(tmp_path / "m.db")
    mid = mem.add("lesson", "Order", "first\x1b[2J text")
    cfg = types.SimpleNamespace(cases_dir=tmp_path, operator="bob", root=tmp_path, memory_db=tmp_path / "m.db", memory={})
    monkeypatch.setattr(cli, "_cfg", lambda args: cfg)

    def rewrite(*_):
        mem.add("lesson", "Order", "rewritten")
        return "p"
    monkeypatch.setattr("builtins.input", rewrite)
    cli.cmd_memory(types.SimpleNamespace(action="review", rest=[]))
    assert "read it again" in capsys.readouterr().out and mem.get(mid)["status"] == "candidate"
    cli.cmd_memory(types.SimpleNamespace(action="promote", rest=[f"M{mid}", "M99"]))
    out = capsys.readouterr().out
    assert "rewritten" in out and "M99: not found" in out and mem.get(mid)["status"] == "approved"


@pytest.mark.skipif(CHROME is None, reason="no Chrome/Chromium on this host")
def test_the_approve_button_sends_what_the_page_showed(tmp_path, monkeypatch):
    dash, _ = make(tmp_path, monkeypatch, {})
    with Served(dash, tmp_path) as chrome:
        mem = dash.harness.memory
        old, mid = mem.add("lesson", "Order", "old", source="analyst"), mem.add("lesson", "Order", "new text")
        button = "[...document.querySelectorAll('button')].find((b) => b.textContent === 'Approve')"
        chrome.js("S.learnScope = 'case'; go('learning'); true")
        chrome.wait(f"!!{button}")
        mem.add("lesson", "Order", "newer text")  # after the page was drawn
        chrome.js(f"{button}.click(); true")
        chrome.wait("document.getElementById('toasts').textContent.includes('read it again')")
        assert mem.get(mid)["status"] == "candidate"
        chrome.js("renderPage('learning').then(() => true)")
        chrome.wait("document.body.textContent.includes('newer text')")
        chrome.js(f"{button}.click(); true")
        chrome.wait(f"document.getElementById('toasts').textContent.includes('it replaces M{old}')")
        assert mem.get(mid)["status"] == "approved" and mem.get(old)["status"] == "retired"
