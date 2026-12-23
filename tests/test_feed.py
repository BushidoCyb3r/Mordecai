"""The conversation feed in a real browser: reload during a reply, following the newest line, opening steps, sending."""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_accessibility import CHROME, Served  # noqa: E402
from test_harness import TEST_USER, ScriptedBackend, write_config  # noqa: E402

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


@pytest.mark.skipif(CHROME is None, reason="no Chrome/Chromium on this host")
def test_an_older_state_does_not_hide_a_waiting_approval(tmp_path, monkeypatch):
    """/api/state answered before the approval request but arriving after it: the approval stays on the page."""
    from mordecai import agent as agent_mod
    from mordecai.config import load_config
    from mordecai.web.app import Dashboard

    cfg = load_config(write_config(tmp_path))
    cfg.orchestration["lead_tools"] = ["*"]
    call = [("velociraptor__quarantine_host", {"client_id": "C.1111111111111111"})]
    fake = ScriptedBackend({"lead": [("Action summary: quarantine ws01.", call), ("Done.", [])]})
    monkeypatch.setattr(agent_mod, "make_backend", lambda profile: fake)
    dash = Dashboard(cfg, "FEED-2", token="test-token")
    dash.harness.policy.posture = "respond"
    with Served(dash, tmp_path) as c:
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
