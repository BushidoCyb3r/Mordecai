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
