"""The conversation feed in a real browser: reload during a reply, following the newest line, opening steps, sending."""

from __future__ import annotations

import asyncio
import json
import sys
import time
from collections import deque
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_accessibility import CHROME, Served  # noqa: E402
from test_harness import TEST_USER, ScriptedBackend, write_config  # noqa: E402
from test_report_exports import LISTS, STEPS  # noqa: E402

GAP = "(S.ui.feedScroll.scrollHeight - S.ui.feedScroll.scrollTop - S.ui.feedScroll.clientHeight)"
# every sentence differs: the loop guard cuts off a reply that repeats itself
LONG = "\n\n".join(" ".join(f"Host ws{p}{n} made {p * 7 + n} connections to 203.0.113.{p * 6 + n}, near the interval seen before."
                            for n in range(6)) for p in range(12))
# resolves after the browser has laid out, painted and run its resize observers
SETTLE = "new Promise((r) => setTimeout(() => r(true), 400))"


@pytest.mark.skipif(CHROME is None, reason="no Chrome/Chromium on this host")
def test_feed_reload_scroll_expand_and_send(tmp_path, monkeypatch):
    from mordecai import agent as agent_mod
    from mordecai.config import load_config
    from mordecai.history import ChatStore
    from mordecai.web.app import Dashboard

    cfg = load_config(write_config(tmp_path))
    store = ChatStore(cfg.history_db)
    conv = store.create("FEED-1", "Long replies")
    t0 = time.time() - 7200
    for i in range(12):
        store.append(conv["id"], "s0", "analyst_message", {"text": f"Question {i}", "playbook": ""}, t0 + i * 10)
        store.append(conv["id"], "s0", "text", {"agent": "lead", "agent_id": "lead", "final": True,
                                                "text": LONG}, t0 + i * 10 + 5)
    iocs = [("case_add_ioc", {"type": "ipv4", "value": f"203.0.113.{i}", "context": "beacon"}) for i in range(1, 31)]
    fake = ScriptedBackend({"lead": [(LONG, []), ("Recording.", iocs), ("Recorded.", [])]})
    fake.delay = 0.01
    monkeypatch.setattr(agent_mod, "make_backend", lambda profile: fake)

    with Served(Dashboard(cfg, "FEED-1", token="test-token"), tmp_path) as c:
        # a conversation with long replies opens at its end
        c.wait("S.turns.length === 12 && S.connected")
        c.js(SETTLE)
        assert c.js(GAP) <= 1

        # the sidebar names the signed-in user, not the configured operator; older messages without a name keep it
        assert c.js("document.querySelector('.user .ellipsis').textContent") == TEST_USER
        assert c.js("document.querySelector('.feed .bubble-meta').textContent").startswith("tester")

        # your message shows before the server has answered
        assert c.js("S.ui.input.value = 'go'; sendOrStop(true); document.querySelector('.sending .bubble').textContent") == "go"
        c.wait("!!document.querySelector('.answer.live') && !document.querySelector('.sending')")
        assert c.js("S.turn.root.querySelector('.bubble-meta').textContent").startswith(TEST_USER)

        # reloading during a reply shows its text so far, and it keeps growing
        c.js("window.beforeReload = true; location.reload(); true")
        c.wait("!window.beforeReload && typeof S !== 'undefined' && S.connected && !!document.querySelector('.answer.live')")
        live = "document.querySelector('.answer.live').textContent.length"
        n = c.js(live)
        assert n > 0 and c.wait(f"{live} > {n + 100}")

        # a small scroll up stops the feed from following the reply; returning to the end follows it again
        c.js(SETTLE)
        assert c.js("S.running") and c.js(GAP) <= 1
        top = c.js("S.ui.feedScroll.scrollTop -= 60; S.ui.feedScroll.scrollTop")
        n = c.js(live)
        c.wait(f"{live} > {n + 100}")
        assert abs(c.js("S.ui.feedScroll.scrollTop") - top) <= 1 and c.js("!S.ui.jump.hidden")
        c.js("S.ui.jump.click(); true")
        c.js(SETTLE)
        assert c.js(GAP) <= 1
        c.wait("!S.running && !S.turn.running", 30)

        # opening the work list at the end of the feed leaves the row you clicked where it was
        c.js("S.ui.input.value = 'record them'; sendOrStop(true); true")
        c.wait("S.turn.text === 'record them' && !S.turn.running && S.turn.steps >= 30", 30)
        c.js("scrollBottom(); " + SETTLE)
        head = "S.turn.workHead.getBoundingClientRect().top"
        before = c.js(head)
        for _ in range(3):  # open, close, open
            c.js("S.turn.workHead.click(); " + SETTLE)
        assert c.js("S.turn.open") and c.js(GAP) > 100 and abs(c.js(head) - before) <= 1

        # a refused message goes away and its text returns to the message box
        c.js("S.ui.input.value = 'keep me'; S.playbook = 'nope'; sendOrStop(true); true")
        c.wait("!S.sent")
        assert c.js("[S.ui.input.value, S.playbook]") == ["keep me", "nope"]

        # drawn piece by piece, a reply looks the same as drawn whole; a long unfinished block is not redrawn every frame
        assert c.js(r"""(() => {
          const s = "## Head\n\npara **bold**\nmore\n\n- a\n- b\n\n```\ncode\n\n- not a list\n```\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\n> quote\n";
          const box = el("div");
          for (let i = 1; i <= s.length; i++) drawLive(box, s.slice(0, i), true);
          for (let i = 0; i < 200 && drawLive(box, s); i++);
          return box.firstChild.innerHTML === withCaret(md(s)).innerHTML; })()""")
        assert c.js(r"""(() => { const box = el("div"), s = "```\n" + "x = 1\n".repeat(500);
          drawLive(box, s); return drawLive(box, s + "y = 2\n".repeat(50)); })()""") is False

        # list items keep the numbers of the text; the caret is in the last item; endless nesting stays drawable
        for text, shown in LISTS:
            assert c.js("""((text) => { const n = (li) => li.parentElement.tagName === "UL" ? "•" : li.hasAttribute("value") ? li.value
                : li.previousElementSibling ? n(li.previousElementSibling) + 1 : 1;
              return [...md(text).querySelectorAll("li")].map(n); })(%s)""" % json.dumps(text)) == shown, text
        for text, shown in STEPS:
            assert c.js("[...md(%s).querySelectorAll('p')].map((p) => (p.className === 'substep' ? '>' : '') + p.textContent)"
                        % json.dumps(text)) == shown, text
        assert c.js(r"""withCaret(md("1. a\n   - b")).querySelector(".caret").parentElement.textContent""") == "b"
        assert c.js(r"""md(Array.from({ length: 300 }, (_, i) => " ".repeat(i) + "- a").join("\n")).querySelectorAll("ul").length""") < 50


@pytest.mark.skipif(CHROME is None, reason="no Chrome/Chromium on this host")
def test_an_older_state_does_not_hide_a_waiting_approval(tmp_path, monkeypatch):
    """/api/state answered before the approval request but arriving after it: the approval stays on the page. While the
    run waits, the case panel shows what the agents record, and leaves what you are reading and typing alone."""
    from mordecai import agent as agent_mod
    from mordecai.config import load_config
    from mordecai.llm.base import ToolCall
    from mordecai.web.app import Dashboard

    cfg = load_config(write_config(tmp_path))
    cfg.orchestration["lead_tools"] = ["*"]
    call = [("velociraptor__quarantine_host", {"client_id": "C.1111111111111111"})]
    fake = ScriptedBackend({"lead": [("Action summary: quarantine ws01.", call), ("Done.", [])]})
    monkeypatch.setattr(agent_mod, "make_backend", lambda profile: fake)
    dash = Dashboard(cfg, "FEED-2", token="test-token")
    h = dash.harness
    h.policy.posture = "respond"
    served = Served(dash, tmp_path)

    def record(agent_id, tool, **args):
        run = h.executor.execute(ToolCall("c", tool, args), "agent", "", h.registry.specs(["case_*"]), agent_id=agent_id)
        asyncio.run_coroutine_threadsafe(run, loop).result(10)

    with served as c:
        loop = served.server.servers[0].get_loop()
        c.wait("S.connected")
        # hold one state answer from before the message, and hand it to the next refresh
        c.js("api('/api/state').then((st) => { window.older = st; return true; })")
        c.js("S.ui.input.value = 'contain ws01'; sendOrStop(true); true")
        c.wait("S.pending.size === 1")
        c.js(SETTLE)  # the refreshes the message started are done
        c.js("""(async () => { const real = api; let held = window.older;
          api = async (p, ...a) => { if (p === '/api/state' && held) { const st = held; held = null; return st; } return real(p, ...a); };
          try { await refreshState(); } finally { api = real; } return held === null; })()""")
        assert c.js("[S.pending.size, S.running, !S.ui.banner.hidden]") == [1, True, True]
        assert "No longer pending" not in c.js("S.ui.feed.textContent")
        # a reply that ended after the state was made does not come back as one still being written
        loop.call_soon_threadsafe(dash.emit, "telemetry", {"agent_id": "lead", "context_pct": 7})
        c.wait("S.telemetry.context_pct === 7")
        c.js("""window.states = 0; { const real = api; api = async (p, ...a) => { const st = await real(p, ...a);
            if (p === '/api/state' && !states++) Object.assign(st, { last_seq: st.last_seq - 1, live: { lead: { text: 'ended', seq: 0 } } }); return st; }; }
          refreshState().then(() => true)""")
        assert c.js("[states, S.live.size]") == [2, 0]

        # subagents record without a pause: the panel shows it all the same, with few requests
        c.js("S.insp.open || toggleInsp(); states = 1; true")
        for i in range(8):
            record("SA-001", "case_add_finding", title=f"Finding {i}", severity="low", description="Seen on ws01.")
        deadline = time.time() + 10
        while c.js("document.querySelectorAll('.finding').length") < 8:
            assert time.time() < deadline, "the panel does not show the new findings"
            record("SA-001", "case_add_note", text="still at work")
            time.sleep(0.05)
        assert c.js("[S.running, document.querySelector('#case-tab-findings .count').textContent]") == [True, "8"]
        assert c.js("states") <= 4

        # a finding that sorts first leaves the one you are at where it is, with the selected text and the note
        item = "document.querySelector('[data-ref=\"FIN-0006\"]')"
        c.js(f"{item}.scrollIntoView(); {item}.querySelector('input').value = 'half typed'; getSelection().selectAllChildren({item}.querySelector('h3')); " + SETTLE)
        top = c.js(f"{item}.getBoundingClientRect().top")
        record("lead", "case_add_finding", title="Credential dumping", severity="critical", description="Seen on ws01.")
        c.wait("document.querySelector('.finding').dataset.ref === 'FIN-0009'")
        assert c.js(f"[getSelection().toString(), {item}.querySelector('input').value, S.running]") == ["Finding 5", "half typed", True]
        assert abs(c.js(f"{item}.getBoundingClientRect().top") - top) <= 2

        # with the mouse on a verdict button nothing moves under it, whatever asks for the state and however often it is
        # clicked; the new finding comes in when the mouse leaves, also to the tab
        def mouse(kind, selector="", **more):
            if selector:
                at[:] = c.js(f"(() => {{ const r = document.querySelector({selector!r}).getBoundingClientRect(); return [r.x + 5, r.y + 5]; }})()")
            c.send("Input.dispatchMouseEvent", {"type": kind, "x": at[0], "y": at[1], **more})
        at = []
        c.js("document.querySelector('.finding .tp').scrollIntoView({ block: 'center' }); true")
        mouse("mouseMoved", ".finding .tp")
        record("lead", "case_add_finding", title="Data theft", severity="critical", description="Seen on ws01.")
        c.js("refreshState().then(() => true)")
        for _ in range(2):
            mouse("mousePressed", button="left", clickCount=1)
            mouse("mouseReleased", button="left", clickCount=1)
            c.wait("document.querySelector('.finding .tp').getAttribute('aria-pressed') === 'true'")
            c.js("refreshState().then(() => true)")
        assert c.js("document.querySelectorAll('.finding').length") == 9
        assert [f["id"] for f in h.case.data["findings"] if f["verdict"] != "unreviewed"] == ["FIN-0009"]
        mouse("mouseMoved", "#case-tab-findings")
        c.wait("document.querySelectorAll('.finding').length === 10", 5)
        assert c.js("document.querySelectorAll('.finding .tp[aria-pressed=true]').length") == 1
        c.js("decide([...S.pending.keys()][0], false, 'no').then(() => true)")
        c.wait("!S.pending.size && !S.running")


@pytest.mark.skipif(CHROME is None, reason="no Chrome/Chromium on this host")
def test_conversation_start_drawers_and_time_chart(tmp_path, monkeypatch):
    from mordecai import agent as agent_mod
    from mordecai.config import load_config
    from mordecai.web.app import Dashboard

    table = "| Time (UTC) | Failures |\n| --- | --- |\n| 08:00 | 0 |\n| 08:01 | 3 |\n| 08:02 | 7 |\n| 08:03 | 1 |"
    fake = ScriptedBackend({"lead": [(table, [])]})
    monkeypatch.setattr(agent_mod, "make_backend", lambda profile: fake)
    with Served(Dashboard(load_config(write_config(tmp_path)), "FEED-3", token="test-token"), tmp_path) as c:
        c.wait("S.connected && document.querySelector('.hero').offsetWidth")
        assert c.js("S.ui.shortcuts.children.length") == 4
        assert c.js("planActions('report_x_v1.md').map((b) => b.textContent || b.title)") == ["Open", "View", ".docx", "Copy path"]
        c.js("S.st.models.push({name: 'x', label: 'Not ready', group: 'Local', ready: false, problem: 'p'}); fetchState = async () => S.st;"
             " openModelMenu(S.ui.modelBtn).then(() => 1)")
        c.wait("!!S.menu")
        assert c.js("[...S.menu.querySelectorAll('.menu-head')].map((h) => h.textContent)") == [
            "Organizational gateway", "Claude", "ChatGPT", "Gemini", "Local", "Other"]
        assert c.js("S.menu.textContent.includes('Not set up') && !S.menu.textContent.includes('Not ready')")
        c.js("closeMenu()")
        c.js("document.querySelector('.collapse').click()")
        assert c.js("!$('side').offsetWidth && document.activeElement.matches('.menu-btn')")
        c.js("document.activeElement.click()")
        assert c.js("!!$('side').offsetWidth")
        for width in [320, 390, 768]:
            c.send("Emulation.setDeviceMetricsOverride", {"width": width, "height": 760, "deviceScaleFactor": 1, "mobile": True})
            c.wait("narrow.matches && !$('side').offsetWidth")
            assert c.js("document.body.scrollWidth <= innerWidth && S.ui.shortcuts.scrollWidth <= S.ui.shortcuts.clientWidth")
            assert not any(c.js("__a11y.audit()").values())
        c.js("document.querySelector('.menu-btn').click()")
        assert c.js("$('main').inert && $('side').contains(document.activeElement)")
        c.key("Escape", "Escape", 27)
        assert c.wait("!$('main').inert && document.activeElement.matches('.menu-btn')")
        c.js("S.ui.inspBtn.click()")
        assert c.js("$('main').inert && $('insp').contains(document.activeElement)")
        c.key("Escape", "Escape", 27)
        assert c.wait("!$('main').inert && document.activeElement === S.ui.inspBtn")
        c.js("S.ui.shortcuts.children[1].click()")
        assert c.js("S.playbook === 'hunt' && document.activeElement === S.ui.input && !S.sent && !S.turns.length")
        c.js("setPlaybook(''); S.ui.input.value = 'Count failures'; S.ui.sendBtn.click()")
        c.wait("!!document.querySelector('.answer .time-chart')")
        assert c.js("!document.querySelector('.hero').offsetWidth && document.querySelector('.peak').title === '08:02 · 7'")
        assert c.js("document.querySelector('.time-chart summary').click(); document.querySelector('.time-chart table').rows.length") == 5
        assert c.js("""['08:07', '25:00', '08:00'].every(t => {
          const table = document.querySelector('.time-chart table').cloneNode(true);
          table.rows[2].cells[0].textContent = t;
          return !timeChart(table);
        })""")


@pytest.mark.skipif(CHROME is None, reason="no Chrome/Chromium on this host")
def test_flask_pours_only_on_first_send(tmp_path, monkeypatch):
    from mordecai import agent as agent_mod
    from mordecai.config import load_config
    from mordecai.web.app import Dashboard

    fake = ScriptedBackend({"lead": [("Done.", [])] * 3})
    monkeypatch.setattr(agent_mod, "make_backend", lambda profile: fake)
    with Served(Dashboard(load_config(write_config(tmp_path)), "FEED-4", token="test-token"), tmp_path) as c:
        c.wait("S.connected && S.ui.pourArt && S.ui.flask.offsetWidth")
        c.js("S.ui.sendBtn.click()")
        assert c.js("!S.sent && !document.querySelector('.pour')")
        submit = """S.ui.input.value = 'Review alerts'; S.ui.sendBtn.click();
                    [!!document.querySelector('.sending .bubble'), !!document.querySelector('.pour')]"""
        assert c.js(submit) == [True, True]
        # WebKit drops gradient fills when the animation references parts of an external SVG.
        assert c.js("""(() => {
          const svg = document.querySelector('.pour svg');
          return ['m-liquid', 'm-glow', 'm-tag', 'm-glass', 'm-cork'].every(id =>
            svg.querySelector('#' + id + ' stop') && svg.querySelector('[fill="url(#' + id + ')"]'));
        })()""")
        c.wait("!document.querySelector('.pour') && S.turns.length === 1 && !S.running && !!S.st.conversation")
        assert c.js(submit) == [True, False]
        c.wait("S.turns.length === 2 && !S.running && !S.turn.running")
        c.send("Emulation.setEmulatedMedia", {"features": [{"name": "prefers-reduced-motion", "value": "reduce"}]})
        c.js("newConversation()")
        c.wait("calmMotion.matches && !S.st.conversation && S.ui.flask.offsetWidth")
        assert c.js(submit) == [True, False]
        c.wait("S.turns.length === 1 && !S.running && !S.turn.running")


@pytest.mark.skipif(CHROME is None, reason="no Chrome/Chromium on this host")
def test_a_page_that_fell_behind_catches_up_by_itself(tmp_path, monkeypatch):
    """A page that stopped reading (a laptop that slept) connects again and shows what it missed, or how much."""
    from mordecai import agent as agent_mod
    from mordecai.config import load_config
    from mordecai.web.app import Dashboard

    cfg = load_config(write_config(tmp_path))
    cfg.orchestration["lead_tools"] = ["*"]
    call = [("velociraptor__quarantine_host", {"client_id": "C.1111111111111111"})]
    fake = ScriptedBackend({"lead": [("Action summary: quarantine ws01.", call), ("Done.", [])]})
    monkeypatch.setattr(agent_mod, "make_backend", lambda profile: fake)
    dash = Dashboard(cfg, "FEED-5", token="test-token")
    dash.harness.policy.posture = "respond"
    served = Served(dash, tmp_path)

    def emit(*events):
        served.server.servers[0].get_loop().call_soon_threadsafe(lambda: [dash.emit(k, d) for k, d in events])

    def fall_behind(*missed):  # in one go: the stream gets no turn to send, as when the page does not read
        emit(*missed, *[("telemetry", {})] * 10_001)

    with served as c:
        c.wait("S.connected")
        c.js("window.sameLoad = true; " + SETTLE)  # the refresh that loading the page started is done
        fall_behind()
        c.js("api('/api/message', {text: 'contain ws01'}).then(() => true)")
        c.wait("S.pending.size === 1 && !S.ui.banner.hidden")

        # a reply that started over meanwhile: its new text replaces the old
        emit(("delta", {"agent_id": "lead", "offset": 0, "text": "The first try, cut off halfway."}))
        c.wait("S.live.has('lead')")
        fall_behind(("delta", {"agent_id": "lead", "reset": True}),
                    ("delta", {"agent_id": "lead", "offset": 0, "text": "Second try"}))
        c.wait("S.live.get('lead')?.text === 'Second try'")

        # more than the server keeps: the page loads the conversation again and says that some of it is not there
        dash.events = deque(dash.events, maxlen=20)
        c.js("S.ui.input.value = 'half typed'; onComposerInput()")
        fall_behind(*[("rated", {})] * 40)
        c.wait("/^\\d+ earlier events not shown here/.test(S.ui.feed.textContent)")
        assert c.js("[S.pending.size, S.running, S.ui.input.value, window.sameLoad]") == [1, True, "half typed", True]
        c.js("decide([...S.pending.keys()][0], false, 'no').then(() => true)")
        c.wait("!S.pending.size && !S.running")


@pytest.mark.skipif(CHROME is None, reason="no Chrome/Chromium on this host")
def test_each_result_shows_under_its_own_call(tmp_path, monkeypatch):
    """Two calls of one tool in one step, the first ending last: each shows its own result, in the feed and in a
    subagent's thread, live and after a reload. Events from older versions, without a call id, show as before."""
    from mordecai import agent as agent_mod
    from mordecai.config import load_config
    from mordecai.history import ChatStore
    from mordecai.tools.forensics import Forensics
    from mordecai.web.app import Dashboard

    cfg = load_config(write_config(tmp_path))
    cfg.orchestration["lead_tools"] = ["*"]
    store = ChatStore(cfg.history_db)
    conv = store.create("FEED-6", "Saved by an older version")
    old = {"agent": "lead", "agent_id": "lead", "tool": "local_strings"}
    for kind, d in [("analyst_message", {"text": "Before", "playbook": ""}),
                    *[("decision", {**old, "args": {"path": f"{n}.bin"}, "tier": "auto", "allowed": True, "reason": ""}) for n in "abc"],
                    *[("result", {**old, "chars": 9, "error": False, "seconds": 0.1, "preview": f"text in {n}.bin"}) for n in "ab"],
                    ("run_end", {"label": "investigation", "ok": False, "stopped": True, "text": "Stopped by analyst."})]:
        store.append(conv["id"], "s0", kind, d, time.time() - 60)

    both = ("Both.", [("local_strings", {"path": p}) for p in ("slow.bin", "fast.bin")])
    fake = ScriptedBackend({
        "lead": [both, ("Delegating.", [("subagent_spawn", {"expert": "malware_analyst", "task": "read both"})]), ("Done.", [])],
        "Malware Analyst (static triage)": [both, ("Report.", [("submit_report", {"status": "completed", "summary": "read"})])]})
    monkeypatch.setattr(agent_mod, "make_backend", lambda profile: fake)
    dash = Dashboard(cfg, "FEED-6", token="test-token")
    fast_done = asyncio.Event()

    async def strings(self, path):
        if path == "slow.bin":
            await asyncio.wait_for(fast_done.wait(), 10)
            fast_done.clear()
        else:
            fast_done.set()
        return f"text in {path}"

    monkeypatch.setattr(Forensics, "strings", strings)
    # what each row of the tool shows when it is opened: [file asked for, result or state]
    rows = """((box) => [...box.querySelectorAll('button.step')].filter((s) => /\\.bin/.test(s.textContent)).map((s) => {
      if (s.getAttribute('aria-expanded') === 'false') s.click();
      const [args, out] = s.parentElement.querySelectorAll('pre');
      return [JSON.parse(args.textContent).path, out ? out.textContent : s.querySelector('.end').textContent]; }))"""
    right = [["slow.bin", "text in slow.bin"], ["fast.bin", "text in fast.bin"]]

    with Served(dash, tmp_path) as c:
        c.wait("S.connected")
        c.js("S.ui.input.value = 'go'; sendOrStop(true); true")
        for _ in range(2):  # live, then after a reload
            c.wait("S.connected && !S.running && S.turns.length === 2 && !S.turn.running && S.subs.get('SA-001')?.report", 30)
            assert c.js(f"{rows}(S.turns[0].root)") == [["a.bin", "text in a.bin"], ["b.bin", "text in b.bin"], ["c.bin", "No result"]]
            assert c.js(f"{rows}(S.turn.root)") == right
            c.js("openThread('SA-001'); " + SETTLE)
            assert c.js(f"{rows}(document.querySelector('.insp-body'))") == right
            assert c.js("document.querySelectorAll('.step .spin').length") == 0
            c.js("window.beforeReload = true; location.reload(); true")
            c.wait("!window.beforeReload && typeof S !== 'undefined'")

        # two subagents of one expert: an approval shows with the one that asked
        assert c.js("""(() => { for (const id of ['X-1', 'X-2']) sub(id, { expert: 'threat_hunter', status: 'running' });
          S.pending.set('p', { id: 'p', agent_id: 'X-2', tool: 'local_strings', why: '[threat_hunter] rule' });
          return ['X-1', 'X-2'].map((id) => isWaiting(sub(id))); })()""") == [False, True]
        c.js("openThread('X-1'); " + SETTLE)
        c.js("H.approval_request({id:'q', agent_id:'X-1', tool:'local_strings', arguments:{}, requested:1}, {ts:1}); " + SETTLE)
        assert c.js("document.querySelectorAll('#insp .approval').length") == 1
        c.js("H.approval_resolved({id:'q', approved:false}); " + SETTLE)
        assert c.js("document.querySelectorAll('#insp .approval').length") == 0
        # a subagent's call that was cut off does not look like it is still running
        thread = f"{rows}(document.querySelector('.insp-body'))"
        c.js("""subLog('X-1', 'decision', { tool: 'local_strings', args: { path: 'd.bin' }, tier: 'auto', allowed: true }, 0);
          openThread('X-1'); """ + SETTLE)
        assert c.js(thread) == [["d.bin", ""]]
        c.js("settleSubs({ subagents: [{ id: 'X-1', status: 'interrupted' }] }); " + SETTLE)
        assert c.js(thread) == [["d.bin", "No result"]]


@pytest.mark.skipif(CHROME is None, reason="no Chrome/Chromium on this host")
def test_the_approval_window_shows_what_will_run_before_the_agents_words(tmp_path, monkeypatch):
    from mordecai import agent as agent_mod
    from mordecai.config import load_config
    from mordecai.web.app import Dashboard

    cfg = load_config(write_config(tmp_path))
    cfg.orchestration["lead_tools"] = ["*"]
    message = "to \u202eeht tsoh\u202c \u3164 now  \n\n" + "\n".join(f"line {i} of the notice" for i in range(200))
    call = [("velociraptor__quarantine_host", {"client_id": "C.1111111111111111", "message": message})]
    said = "Read-only check of one host.\n\n" + LONG
    fake = ScriptedBackend({"lead": [(said, call), ("Done.", [])]})
    monkeypatch.setattr(agent_mod, "make_backend", lambda profile: fake)
    dash = Dashboard(cfg, "FEED-9", token="test-token")
    dash.harness.policy.posture = "respond"
    with Served(dash, tmp_path) as c:
        c.wait("S.connected")
        c.js("S.ui.input.value = 'check ws01'; sendOrStop(true); true")
        c.wait("S.pending.size === 1")
        for width, height in ((1280, 800), (375, 667)):
            c.send("Emulation.setDeviceMetricsOverride", {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": False})
            c.js("document.querySelector('.approval .btn-primary').click(); " + SETTLE)
            seen = "((n) => { const r = n.getBoundingClientRect(); return r.height > 0 && r.top >= 0 && r.bottom <= innerHeight && n.contains(document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2)); })"
            assert c.js(f"[document.querySelector('.dialog pre'), ...document.querySelectorAll('.dialog-foot button')].map({seen})") == [True] * 3
            shown = c.js("document.querySelector('.dialog pre').textContent")
            assert '"client_id": "C.1111111111111111"' in shown and "line 199 of the notice" in shown
            assert "to \\u{202e}eht tsoh\\u{202c} \\u{3164} now  \\n\\n\nline 0 of the notice\\n\n" in shown
            assert c.js("document.querySelector('.dialog').innerText.indexOf('line 199') < document.querySelector('.dialog').innerText.indexOf('Read-only check')")
            # it has the focus and a name, and the keyboard scrolls it
            assert "What will run" in c.js("document.activeElement === document.querySelector('.dialog pre') && __a11y.focused().name")
            c.key("End", "End", 35)
            c.wait("((n) => n.scrollTop > 0 && n.scrollTop + n.clientHeight >= n.scrollHeight - 2)(document.activeElement)", 5)
            assert not any((found := c.js("__a11y.audit()")).values()), found
            c.key("Escape", "Escape", 27)
        # a call approved before an interruption says so above what will run, also when it was asked before a restart
        again = "ALREADY APPROVED at 2026-12-01 10:00Z, before the interruption. It may already have run: check it."
        c.js(f"const p = [...S.pending.values()][0]; p.why = p.why.replace('] ', `] {again[:-1]}; `); p.restored = true; "
             "approvalCard(S.turn, { ...p, id: 'again' }, true); renderBanner(); openApproval(p.id); " + SETTLE)
        assert c.js("[...document.querySelector('.dialog pre').parentNode.querySelectorAll('.warn-card')].map((n) => n.textContent)")[1] == again
        assert c.js("document.querySelector('.dialog .warn-card:nth-child(2)').getBoundingClientRect().bottom <= document.querySelector('.dialog pre').getBoundingClientRect().top")
        assert "ALREADY" not in c.js("document.querySelector('.dialog .kv').textContent")
        assert c.js("[...document.querySelectorAll('.approval .warn-card')].map((n) => n.textContent)") == [again]
        assert again in c.js("S.ui.bannerTxt.textContent")
        assert not any((found := c.js("__a11y.audit()")).values()), found
        c.key("Escape", "Escape", 27)
        c.js("decide([...S.pending.keys()][0], false, 'no').then(() => true)")
        c.wait("!S.pending.size && !S.running")
        request = dash._public({"id": "offset", "agent_id": "lead", "tool": "local_read_file",
                                "arguments": {"offset": 9007199254740993}, "requested": time.time()})
        c.js(f"H.approval_request({json.dumps(request)}, {{ts:1}}); openApproval('offset'); " + SETTLE)
        assert "9007199254740993" in c.js("document.querySelector('.dialog pre').textContent")
