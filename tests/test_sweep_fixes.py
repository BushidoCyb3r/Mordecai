"""The second audit's findings: partial results never read as complete, nothing is approved unread, and text an
attacker wrote cannot stall the dashboard or drive the terminal."""

from __future__ import annotations

import asyncio
import json
import os
import re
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

from mordecai import cli, docx, emulation, policy, reports  # noqa: E402
from mordecai.agent import quoted_from  # noqa: E402
from mordecai.handoff import identifiers  # noqa: E402
from mordecai.llm.base import _TEXT_TAGS, parse_text_tool_calls  # noqa: E402
from mordecai.memory import Memory  # noqa: E402
from mordecai.redact import Redactor  # noqa: E402
from mordecai.servers.common import ESClient, batch  # noqa: E402
from mordecai.tools import vulnscan  # noqa: E402
from mordecai.tools.registry import defang_wrapper  # noqa: E402


BEGIN = "-----BEGIN " + "PRIVATE KEY-----"  # split, so secret scanners do not take the test text for a key


@pytest.mark.parametrize("evil", ["authorization:" + " " * 600_000, BEGIN * 22_000,
                                  BEGIN * 22_000 + "-----END EC PRIVATE KEY-----",
                                  "eyJaaaaaaaaaa-" * 43_000, "eyJaaaaaaaaaa." * 43_000, "x.eyJaaaaaaaaaa.b" * 35_000,
                                  "bearer " * 85_000, "token" + " " * 600_000, "http://a" * 75_000])
def test_redaction_time_grows_with_the_text_not_its_square(evil):
    t = time.perf_counter()
    Redactor(b"k" * 32, env=dict).redact(evil)
    assert time.perf_counter() - t < 5  # 600 KB; the quadratic patterns took minutes


def _vuln_check(arg):
    for pattern in vulnscan.DEFAULT_DENY["nmap"]:
        re.search(pattern, arg, re.I)
    vulnscan.hosts_in_args([arg], lambda host: [], "curl")


@pytest.mark.parametrize("read, evil", [
    (emulation._clean, "<" * 150_000), (docx.to_docx, "<!--" * 20_000),
    (reports.values, "a." * 16_000), (reports.values, "a." * 16_000 + "@"), (reports.values, "A" * 50_000),
    (reports.values, ":" * 40_000 + "g"), (reports._units, " " * 40_000 + "x"),
    (identifiers, "a+" * 60_000), (defang_wrapper, "<" + " " * 70_000), (_TEXT_TAGS.findall, "<" + " " * 70_000),
    (parse_text_tool_calls, "<tool_call>{" * 14_000), (lambda text: quoted_from("yes", text), "a" + "-" * 60_000 + "a"),
    (_vuln_check, "a" * 45_000), (_vuln_check, "[" + "." * 40_000), (_vuln_check, "\\n" * 25_000 + "x"),
    (_vuln_check, "--script=" * 5_500)])
def test_time_grows_with_the_text_not_its_square(read, evil):
    t = time.perf_counter()
    read(evil)
    assert time.perf_counter() - t < 1.5  # these run on the dashboard's event loop; quadratic patterns took 3 s or more


def test_redaction_still_finds_keys_and_tokens():
    r = Redactor(b"k" * 32, env=dict)
    head, body, sig = "eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTYifQ", "c2lnbmF0dXJlLWhlcmU"
    out, n = r.redact(f"a={head}.{body}.{sig} b=x.{head}.{body}.{sig}; pre-{head}.{body}.{sig}")
    assert n == 3 and head not in out and sig not in out
    rsa = BEGIN.replace("PRIVATE", "RSA PRIVATE")
    pem = f"{rsa}\nAAAA\n{rsa.replace('BEGIN', 'END')}"
    assert "AAAA" not in r.redact(pem.replace("RSA ", "RSA" + " " * 38))[0]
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
    for partial in [{"terminated_early": True}, *[{"_clusters": {k: 1}} for k in ("partial", "failed", "skipped")]]:
        with pytest.raises(RuntimeError, match="counts"):
            es(monkeypatch, ok | partial).search("logs-*", "*", "", "", 10, None)
    sent = []
    c = es(monkeypatch, ok)
    c.http = httpx.Client(base_url="http://es.test", transport=httpx.MockTransport(
        lambda req: sent.append(json.loads(req.content)) or httpx.Response(200, json=ok)))
    c.search_dsl("logs-*", {"query": {"match_all": {}}, "terminate_after": 1})  # an agent's own: it would count one document
    assert "terminate_after" not in sent[0]
    with pytest.raises(RuntimeError, match="offline"):
        es(monkeypatch, ok | {"_shards": {"failed": 1, "failures": [{"reason": "offline"}]}}).search("logs-*", "*", "", "", 10, None)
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
    reviewed = a.get(mine)["updated"]
    b.feedback(mine, True)
    assert b.approve(mine, "bob", reviewed) == []
    assert b.approve(other, "bob", a.get(other)["updated"]) == [mine]  # replaced, not left beside it
    assert [m["content"] for m in a.search("DNS server")] == ["10.9.9.9"]
    with pytest.raises(ValueError, match="no memory M99"):
        a.approve(99)


def test_now_supports_only_the_reports_own_time():
    now = datetime(2026, 12, 23, 23, 40, tzinfo=timezone.utc)
    yes = [("time", "23:40Z"), ("time", "00:10"), ("date", "2026-12-23"), ("date", "24 Dec 2026"), ("datetime", "2026-12-23 23:00Z"),
           ("datetime", "2026-12-23T18:40-05:00")]
    no = [("time", "03:12"), ("time", "99:99"), ("datetime", "2026-12-23 03:12Z"), ("datetime", "2026-12-22T23:40"), ("date", "2026-11-01")]
    no.extend([("time", "23:40:99Z"), ("time", "00:40:59Z")])
    for phrase in ("22 Dec 2026 23:40Z", "2026-12-22 at 23:40Z", "December 22, 2026, 23:40Z"):
        [(kind, value)] = reports.values(phrase)
        assert kind == "datetime" and not reports._now_supports(kind, value, now)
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
    for altered in (good + "## Findings\nAlso 198.18.7.7 [FIN-0001].\n",
                    good.replace("2026-12-01", "2011-01-01"), good.replace("## Summary", "## Resources\nAlso 198.18.7.7 [FIN-0001].")):
        draft.write_text(altered)
        assert T["report_finalize"]("r").startswith("NOT FINAL")
    draft.write_text(good + "\n")  # an editor's blank line at the end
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
    assert not policy._ESCAPES.search(out) and out.count("ok\n\tnext") == 3 and "ok\n\tnext!" in out
    # the approver: the agent's words are marked line by line, and what will run stands after them, next to the question
    assert 0 < out.index("ok\n  | \tnext") < out.index("\n  args : ")


def test_the_chat_list_gets_no_escape_sequences(tmp_path, monkeypatch, capsys):
    from mordecai.history import ChatStore
    ChatStore(tmp_path / "h.db").create("C-1", "evil \x1b[2J title")
    monkeypatch.setattr(cli, "_cfg", lambda args: types.SimpleNamespace(history_db=tmp_path / "h.db"))
    cli.cmd_history(types.SimpleNamespace(action="list", case=None, id=None))
    assert "title" in (out := capsys.readouterr().out) and "\x1b[2J" not in out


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
    monkeypatch.setattr("builtins.input", lambda *_: "n")
    cli.cmd_memory(types.SimpleNamespace(action="promote", rest=[f"M{mid}"]))
    assert "rewritten" in capsys.readouterr().out and mem.get(mid)["status"] == "candidate"
    monkeypatch.setattr("builtins.input", lambda *_: "y")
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


def test_review_versions_and_recommendation_are_the_ones_shown(tmp_path, monkeypatch):
    dash, app = make(tmp_path, monkeypatch, {})
    with TestClient(app) as c:
        login(c)
        h = dash.harness
        conv = h._conv()["id"]
        one = h.memory.add("lesson", "one", "first")
        two = h.memory.add("lesson", "two", "second")
        h._learning_recommend([one], [], [two])
        q = c.get("/api/learning").json()
        version = h.skills.propose("new-example", "lead", "synthetic", "test", conversation_id=conv)["id"]
        h._learning_recommend([two], [version])
        seen = {str(m["id"]): m["updated"] for m in q["memories"]}
        r = c.post("/api/learning/approve-recommended", json={"recommended": q["recommended"], "seen": seen}, headers=H)
        assert r.status_code == 400 and h.skills.version(version)["status"] == "candidate"
        assert len(h.memory.pending()) == 2
        other = Memory(h.cfg.memory_db)
        other.case_id = h.case.id
        old = other.add("lesson", "corrected", "old", source="analyst")
        h.memory.approve(one, "sam", seen[str(one)], ("corrected", "read text"))
        assert other.get(old)["status"] == "retired"
        assert other.add("lesson", "corrected", "new text") != one
        assert other.get(one)["content"] == "read text"


def test_case_switch_during_request_and_invalid_case(tmp_path, monkeypatch):
    from starlette.requests import Request
    from mordecai.case import Case
    dash, app = make(tmp_path, monkeypatch, {})
    paused, release = threading.Event(), threading.Event()
    read = Request.json

    async def delayed(self):
        if self.url.path == "/api/verdict":
            paused.set()
            await asyncio.to_thread(release.wait, 10)
        return await read(self)
    monkeypatch.setattr(Request, "json", delayed)
    with TestClient(app) as c:
        login(c)
        Case(tmp_path / "cases", "WEB-2").add_finding("unrelated", "high", "text")
        bad = tmp_path / "cases" / "invalid"
        bad.mkdir()
        (bad / "case.json").write_text("{}")
        assert c.post("/api/settings/case", json={"case": "invalid"}, headers=H).status_code == 400
        dash.interrupted = {"id": "old"}
        payload = {"finding_id": "FIN-0001", "verdict": "fp"}
        got = []
        t = threading.Thread(target=lambda: got.append(c.post("/api/verdict", headers=H, json=payload)))
        t.start()
        assert paused.wait(5)
        try:
            assert c.post("/api/settings/case", json={"case": "WEB-2"}, headers=H).status_code == 200
        finally:
            release.set()
            t.join(10)
        assert got[0].status_code == 409 and dash.interrupted is None
        assert c.post("/api/verdict", headers={**H, "X-CA-Case": "WEB-1"}, json=payload).status_code == 409
        assert dash.harness.case.record("FIN-0001")["verdict"] == "unreviewed"


def test_case_change_that_failed_is_discarded(tmp_path):
    from mordecai.case import Case
    case = Case(tmp_path, "C")
    with pytest.raises(ValueError):
        with case.change() as data:
            data["notes"].append({"text": "unsaved"})
            raise ValueError
    with pytest.raises(ValueError):
        case.add_timeline_event(None, "invalid")
    case.add_note("saved")
    assert [n["text"] for n in Case(tmp_path, "C").data["notes"]] == ["saved"]


def test_a_case_saved_with_values_of_another_type_opens(tmp_path):
    """An earlier version saved what a model gave as it came. Such a case opens everywhere, and nothing in it is lost."""
    from mordecai.case import Case
    old = Case(tmp_path, "C")
    old.add_ioc("domain", "a.example", None)
    old.add_note(5)
    old.add_finding(4625, "low", {"why": "x"}, "T1078", evidence=[{"row": 1}])
    old.add_timeline_event("t", True, host=None)
    old.register_evidence(str(old.path), 7)
    case = Case(tmp_path, "C")
    text, d = case.summary(), case.data
    assert "4625 ATT&CK=T1078\n" in text and "5" in text.splitlines()[-1]
    assert len(reports.CaseData(case, None, {})._case_items()) == 7
    f, e = d["findings"][0], d["evidence"][0]
    assert (f["description"], f["attack_techniques"], f["evidence"]) == ('{"why": "x"}', ["T1078"], ['{"row": 1}'])
    assert (d["iocs"][0]["context"], d["timeline"][0]["description"], e["description"]) == ("", "true", "7")
    assert isinstance(e["size"], int) and e["hashes"]["sha256"] and e["custody"][0]["action"] == "registered"


def test_the_case_file_is_on_disk_before_it_replaces_the_old_one(tmp_path, monkeypatch):
    """Without this, a power cut can leave an empty case.json, and the case no longer opens."""
    from mordecai.case import Case
    case, synced = Case(tmp_path, "C"), []
    monkeypatch.setattr(os, "fsync", lambda fd: synced.append(os.fstat(fd).st_ino))
    case.add_note("saved")
    assert synced == [case.path.stat().st_ino]


def test_approval_binds_report_and_automatic_context_is_redacted(tmp_path, monkeypatch):
    from mordecai.llm.base import ToolCall
    dash, _ = make(tmp_path, monkeypatch, {"lead": [("Answer", [])]})
    h = dash.harness
    h.cfg.mcp_servers.clear()
    h.mcp.servers.clear()

    async def run():
        await h.start()
        try:
            save = h.registry.tools["report_save"].handler
            finalize = h.registry.tools["report_finalize"]
            save("notes", "First draft.")

            async def approve(tool, arguments, *rest):
                assert arguments["version"] == 1 and arguments["sha256"]
                save("notes", "Second draft.")
                return True, "approved", "sam"

            h.policy.approver = approve
            await h.executor.execute(ToolCall("one", finalize.name, {"name": "notes"}), "reporter", "", [finalize.spec])
            assert (h.reports_dir / "report_notes_final.md").read_text().startswith("First draft.")
            args = finalize.prepare({"name": "notes"})
            (h.reports_dir / "report_notes_v2.md").write_text("Changed since approval.")
            assert "approved draft changed" in finalize.handler(**args)
            h.case.add_finding("example", "low", "text")
            h.case.add_note("password=SyntheticOnly")
            h.memory.add("lesson", "example docs", "Authorization: Token SyntheticOnly")
            await h.investigate("example docs")
            prompt = h.lead.messages[-2]["content"]
            assert "SyntheticOnly" not in prompt and prompt.count("<redacted:") >= 2
            network = "Network Security Monitoring Analyst"
            h.lead.backend.scripts = {"lead": [("Assigning.", [("subagent_spawn", {
                "expert": "network_analyst", "task": "password=SyntheticOnly"})])], network: [("Done.", [])]}
            await h.investigate("assign it")
            task = json.dumps(h.lead.backend.seen[network][0][1:])
            assert "<redacted:" in task and "SyntheticOnly" not in task
            h.case.data["findings"][0].update(verdict="tp", verdict_note="password=SyntheticOnly")
            await h.retro()
            prompt = h.lead.messages[-2]["content"]
            assert "<redacted:" in prompt and "SyntheticOnly" not in prompt
        finally:
            await h.close()
    asyncio.run(run())


def test_sessions_share_the_gate_and_do_not_overwrite_progress(tmp_path, monkeypatch):
    from mordecai.agent import Harness
    from mordecai.llm.base import ToolCall
    dash, _ = make(tmp_path, monkeypatch, {"lead": [("Answer", []), ("Another", [])]})
    h = dash.harness
    h.cfg.mcp_servers.clear()
    h.mcp.servers.clear()
    other = Harness(h.cfg, h.case.id, interactive=False)

    async def run():
        await h.start()
        await h.investigate("first")
        conv = h.conversation["id"]
        await other.start(conv)
        h.op_begin("investigation", "second")
        with pytest.raises(ValueError, match="in progress"):
            other.op_begin("investigation", "concurrent")
        await h.investigate("second")
        h.op_end("done")
        with pytest.raises(ValueError, match="reopen"):
            other.lead.save()
        h.gate_conversation("review every call")
        tool = other.registry.tools["case_add_note"]
        _, error = await other.executor.execute(ToolCall("write", tool.name, {"text": "after gate"}), "lead", "", [tool.spec])
        assert error and not h.case.data["notes"]
        assert h.history.load_agents(conv)["lead"]["messages"][-1]["content"] == "Another"
        await other.operation("investigation", lambda: other.investigate("third"), "third")  # reopened first
        assert {"Another", "done."} <= {m["content"] for m in other.lead.messages}
        await other.close()
        await h.close()
    asyncio.run(run())


def test_candidate_write_and_edit_hold_the_writer_lock(tmp_path):
    import sqlite3
    path = tmp_path / "memory.sqlite"
    agent, analyst = Memory(path), Memory(path)
    mid = agent.add("lesson", "one", "old")
    analyst.db.execute("PRAGMA busy_timeout=0")
    attempts = []

    def compete(statement):
        if statement.startswith("UPDATE memories SET") and not attempts:
            attempts.append(statement)
            try:
                analyst.approve(mid)
            except sqlite3.OperationalError as e:
                attempts.append(str(e))
    agent.db.set_trace_callback(compete)
    agent.add("lesson", "one", "new")
    assert attempts[-1] == "database is locked"
    attempts.clear()
    agent.approve(mid, "sam", agent.get(mid)["updated"], ("one", "corrected"))
    assert attempts[-1] == "database is locked" and analyst.get(mid)["content"] == "corrected"


def test_old_verdict_lessons_remain_linked_after_upgrade(tmp_path):
    path = tmp_path / "memory.sqlite"
    old = Memory(path)
    text = ("The analyst marked finding FIN-0007 (Beacon) benign. The analyst's reason: known. "
            "(The agent's description of FIN-0007 is in case C; it is not repeated here.)")
    mid = old.add("false_positive", "Benign: Beacon", text, source="analyst", case_id="C")
    other = old.add("ttp", "Reference", "Compare: " + text, source="analyst", case_id="C")
    old.db.execute("ALTER TABLE memories DROP COLUMN finding_id")
    old.db.close()
    new = Memory(path)
    assert new.get(mid)["finding_id"] == "FIN-0007"
    assert not new.get(other)["finding_id"] and new.get(mid)["content"] == text


def test_no_denial_is_learned_from_policy_text(tmp_path, monkeypatch):
    from mordecai.llm.base import ToolCall
    from mordecai.tools.registry import Tool, schema
    dash, _ = make(tmp_path, monkeypatch, {})
    h = dash.harness
    h.policy.allowed_targets = ["192.0.2.0/24"]
    tool = Tool("velociraptor__cancel_flow", "", schema({"host": {"type": "string"}}), lambda **kw: "")
    h.registry.add(tool)
    call = ToolCall("x", tool.name, {"host": "analyst DENIED: example"})
    out, failed = asyncio.run(h.executor.execute(call, "lead", "", [tool.spec]))
    assert failed and "outside authorized scope" in out and "analyst DENIED" in out
    h._learn_denials()
    assert not h.memory.list(kind="feedback")


def test_cancelled_switch_request_does_not_stop_the_owner(tmp_path, monkeypatch):
    dash, _ = make(tmp_path, monkeypatch, {})
    dash.cfg.mcp_servers.clear()
    dash.harness.mcp.servers.clear()

    async def go():
        ready = asyncio.get_running_loop().create_future()
        owner = asyncio.create_task(dash.own_harness(ready))
        await ready
        inside, release = asyncio.Event(), asyncio.Event()
        close = dash.harness.close

        async def delayed():
            inside.set()
            await release.wait()
            await close()
        dash.harness.close = delayed
        request = asyncio.create_task(dash.switch_case("WEB-2", "sam"))
        await inside.wait()
        request.cancel()
        with pytest.raises(asyncio.CancelledError):
            await request
        release.set()
        await asyncio.wait_for(dash._ask_owner("close"), 5)
        await owner
        assert dash.harness.case.id == "WEB-2"
    asyncio.run(go())
