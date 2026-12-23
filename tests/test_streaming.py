"""Token streaming: provider parsing (OpenAI-compatible SSE, Anthropic SDK stream), the agent's delta events,
the dashboard's live-text catch-up, and fallbacks when a gateway will not stream."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import httpx
import pytest
from starlette.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_dashboard import login, make  # noqa: E402
from test_harness import ScriptedBackend, write_config  # noqa: E402

from mordecai import agent as agent_mod  # noqa: E402
from mordecai.config import ModelProfile, load_config  # noqa: E402
from mordecai.history import ChatStore  # noqa: E402
from mordecai.llm import openai_compat  # noqa: E402
from mordecai.llm.base import ToolCallTextFilter, ToolSpec  # noqa: E402
from mordecai.llm.openai_compat import OpenAICompatBackend  # noqa: E402

TOOLS = [ToolSpec("case_add_ioc", "Record an IOC", {"type": "object", "properties": {"type": {"type": "string"}, "value": {"type": "string"}}})]
MSGS = [{"role": "system", "content": "sys"}, {"role": "user", "content": "go"}]


def sse_lines(chunks: list) -> bytes:
    out = []
    for c in chunks:
        out.append("data: " + (c if isinstance(c, str) else json.dumps(c)) + "\n\n")
    return "".join(out).encode()


def oa_backend(handler, **profile) -> OpenAICompatBackend:
    b = OpenAICompatBackend(ModelProfile(name="t", provider="openai_compat", model="m", base_url="http://llm.test/v1", **profile))
    b.client = httpx.AsyncClient(base_url="http://llm.test/v1", transport=httpx.MockTransport(handler))
    return b


def delta(content=None, tool_calls=None, finish=None):
    d = {}
    if content is not None:
        d["content"] = content
    if tool_calls is not None:
        d["tool_calls"] = tool_calls
    return {"choices": [{"index": 0, "delta": d, "finish_reason": finish}]}


STREAM = [
    delta("Pivoting "), delta("on the flow."),
    delta(tool_calls=[{"index": 0, "id": "call_1", "type": "function", "function": {"name": "case_add_ioc", "arguments": ""}}]),
    delta(tool_calls=[{"index": 0, "function": {"arguments": "{\"type\": \"ipv4\", "}}]),
    delta(tool_calls=[{"index": 0, "function": {"arguments": "\"value\": \"203.0.113.7\"}"}}]),
    # a second call whose name arrives split, and a server that repeats it in full
    delta(tool_calls=[{"index": 1, "id": "call_2", "function": {"name": "case_add", "arguments": "{\"type\": "}}]),
    delta(tool_calls=[{"index": 1, "function": {"name": "_ioc", "arguments": "\"domain\", \"value\": \"cdn-static.example\"}"}}]),
    delta(tool_calls=[{"index": 1, "function": {"name": "case_add_ioc"}}]),
    delta(finish="tool_calls"),
    {"choices": [], "usage": {"prompt_tokens": 50, "completion_tokens": 12}},
    "[DONE]",
]


def test_openai_stream_reassembles_text_and_tool_calls():
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content)
        seen.append(body)
        assert body["stream"] is True and body["stream_options"] == {"include_usage": True}
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse_lines(STREAM))

    b = oa_backend(handler)
    pieces = []
    r = asyncio.run(b.chat(MSGS, TOOLS, on_delta=pieces.append))
    assert "".join(pieces) == r.text == "Pivoting on the flow."
    assert [(c.id, c.name, c.arguments) for c in r.tool_calls] == [
        ("call_1", "case_add_ioc", {"type": "ipv4", "value": "203.0.113.7"}),
        ("call_2", "case_add_ioc", {"type": "domain", "value": "cdn-static.example"})]
    assert r.stop_reason == "tool_calls" and r.usage == {"input": 50, "output": 12}
    assert r.assistant_message["tool_calls"][0]["function"]["name"] == "case_add_ioc"

    # without a sink the request is not streamed
    def plain(req):
        assert "stream" not in json.loads(req.content)
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}]})
    assert asyncio.run(oa_backend(plain).chat(MSGS, TOOLS)).text == "ok"
    # profile.stream = false turns it off even with a sink
    out = []
    assert asyncio.run(oa_backend(plain, stream=False).chat(MSGS, TOOLS, on_delta=out.append)).text == "ok" and out == []


def test_streamed_arguments_must_be_an_object():
    chunk = delta(tool_calls=[{"index": 0, "id": "c1", "function": {"name": "case_summary", "arguments": []}}])
    b = oa_backend(lambda req: httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse_lines([chunk, "[DONE]"])))
    assert asyncio.run(b.chat(MSGS, TOOLS, on_delta=lambda t: None)).tool_calls[0].parse_error


def test_half_an_emoji_from_the_model_is_written_out_and_two_halves_are_joined():
    chunks = [delta("\ud83d"), delta("\ude00 seen \ud83d"),
              delta(tool_calls=[{"index": 0, "id": "c1", "function": {"name": "case_add_ioc", "arguments": '{"value": "\\ud83d'}}]),
              delta(tool_calls=[{"index": 0, "function": {"arguments": '\\ude00 \\ud83d"}'}}], finish="tool_calls"), "[DONE]"]
    events = []

    class A:
        name = agent_id = "lead"

        def on_event(self, k, d):
            events.append(d)

    async def go():
        sink = agent_mod._DeltaSink(A())

        def each(piece):  # every piece is shown as it comes
            sink(piece)
            sink.flush()
        return await oa_backend(lambda req: httpx.Response(200, headers={"content-type": "text/event-stream"},
                                                           content=sse_lines(chunks))).chat(MSGS, TOOLS, on_delta=each)

    r = asyncio.run(go())
    assert r.text == r.assistant_message["content"] == "\U0001f600 seen \\ud83d"
    assert r.tool_calls[0].arguments == {"value": "\U0001f600 \\ud83d"}
    assert json.loads(r.assistant_message["tool_calls"][0]["function"]["arguments"]) == r.tool_calls[0].arguments
    assert [(d["text"], d["offset"]) for d in events] == [("\U0001f600 seen ", 0)]  # the last half waits for its other half


def test_text_mode_tool_calls_are_not_streamed():
    chunks = [delta("Checking the "), delta("host.<tool"), delta('_call>{"name": "case_add_ioc", "arguments": {"type": "ipv4", '),
              delta('"value": "10.1.2.3"}}</tool_call>'), delta(finish="stop"), "[DONE]"]

    def handler(req):
        return httpx.Response(200, content=sse_lines(chunks))

    pieces = []
    r = asyncio.run(oa_backend(handler, tool_mode="text").chat(MSGS, TOOLS, on_delta=pieces.append))
    assert "".join(pieces) == "Checking the host."  # the <tool_call> block never reaches the screen
    assert r.text == "Checking the host." and r.tool_calls[0].arguments == {"type": "ipv4", "value": "10.1.2.3"}

    # a held partial tag that turns out to be text is released at the end
    f_out = []
    f = ToolCallTextFilter(f_out.append)
    f.feed("a <to")
    assert "".join(f_out) == "a "
    f.feed("p> b")
    f.flush()
    assert "".join(f_out) == "a <top> b"


def test_gateway_that_refuses_streaming_falls_back():
    calls = []

    def handler(req):
        body = json.loads(req.content)
        calls.append(bool(body.get("stream")))
        if body.get("stream"):
            return httpx.Response(400, json={"error": {"message": "stream not supported"}})
        return httpx.Response(200, json={"choices": [{"message": {"content": "plain answer"}, "finish_reason": "stop"}],
                                         "usage": {"prompt_tokens": 3, "completion_tokens": 2}})

    b = oa_backend(handler)
    out = []
    assert asyncio.run(b.chat(MSGS, TOOLS, on_delta=out.append)).text == "plain answer"
    assert asyncio.run(b.chat(MSGS, TOOLS, on_delta=out.append)).text == "plain answer"
    assert calls == [True, False, False] and b.stream_ok is False  # asked once, then stopped asking

    # a request that is bad either way surfaces the server's error and keeps streaming enabled
    def bad(req):
        return httpx.Response(400, json={"error": {"message": "context length exceeded"}})
    b2 = oa_backend(bad)
    with pytest.raises(RuntimeError, match="context length exceeded"):
        asyncio.run(b2.chat(MSGS, TOOLS, on_delta=out.append))
    assert b2.stream_ok is True


@pytest.mark.parametrize("ctype", ["application/json", ""])  # labelled JSON, or unlabelled
def test_gateway_that_ignores_stream_flag(ctype):
    body = json.dumps({"choices": [{"message": {"content": "whole reply", "tool_calls": [
        {"id": "c1", "type": "function", "function": {"name": "case_add_ioc", "arguments": "{\"type\": \"ipv4\", \"value\": \"10.1.2.3\"}"}}]},
        "finish_reason": "tool_calls"}], "usage": {"prompt_tokens": 9, "completion_tokens": 4}}).encode()

    def handler(req):
        return httpx.Response(200, headers={"content-type": ctype} if ctype else {}, content=body)

    b = oa_backend(handler)
    out = []
    r = asyncio.run(b.chat(MSGS, TOOLS, on_delta=out.append))
    assert r.text == "whole reply" and "".join(out) == "whole reply" and r.tool_calls[0].arguments["value"] == "10.1.2.3"
    assert r.usage == {"input": 9, "output": 4} and b.stream_ok is False


def test_dropped_stream_retries_and_resets_partial_text(monkeypatch):
    async def no_sleep(_s):
        return None
    monkeypatch.setattr(openai_compat.asyncio, "sleep", no_sleep)

    class Broken(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield sse_lines([delta("Half a sen")])
            raise httpx.RemoteProtocolError("peer closed connection without sending complete message body")

    attempts = []

    def handler(req):
        attempts.append(1)
        if len(attempts) == 1:
            return httpx.Response(200, stream=Broken())
        return httpx.Response(200, content=sse_lines([delta("Whole sentence."), delta(finish="stop"), "[DONE]"]))

    events = []
    r = asyncio.run(oa_backend(handler).chat(MSGS, TOOLS, on_delta=events.append))
    assert r.text == "Whole sentence." and len(attempts) == 2
    assert events == ["Half a sen", None, "Whole sentence."]  # None = discard what was shown


# ---------------------------------------------------------------------------
# Anthropic: the SDK's stream helper over a mocked transport
# ---------------------------------------------------------------------------
def anthropic_sse(model: str) -> bytes:
    evs = [
        ("message_start", {"type": "message_start", "message": {"id": "msg_1", "type": "message", "role": "assistant", "model": model,
                                                                  "content": [], "stop_reason": None, "stop_sequence": None,
                                                                  "usage": {"input_tokens": 40, "output_tokens": 1}}}),
        ("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
        ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Recording "}}),
        ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "the C2 address."}}),
        ("content_block_stop", {"type": "content_block_stop", "index": 0}),
        ("content_block_start", {"type": "content_block_start", "index": 1,
                                 "content_block": {"type": "tool_use", "id": "toolu_1", "name": "case_add_ioc", "input": {}}}),
        ("content_block_delta", {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": "{\"type\": \"ipv4\", "}}),
        ("content_block_delta", {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": "\"value\": \"203.0.113.7\"}"}}),
        ("content_block_stop", {"type": "content_block_stop", "index": 1}),
        ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "tool_use", "stop_sequence": None}, "usage": {"output_tokens": 30}}),
        ("message_stop", {"type": "message_stop"}),
    ]
    return "".join(f"event: {k}\ndata: {json.dumps(v)}\n\n" for k, v in evs).encode()


@pytest.mark.parametrize("model", ["claude-test-model", "claude-opus-5-6"])  # plain and server-side-fallback (beta) paths
def test_anthropic_stream_forwards_text(model):
    anthropic = pytest.importorskip("anthropic")
    hx = pytest.importorskip("httpx2")  # the SDK's HTTP client package
    from mordecai.llm.anthropic_backend import AnthropicBackend

    reqs = []

    def handler(req):
        reqs.append(req)
        return hx.Response(200, headers={"content-type": "text/event-stream"}, content=anthropic_sse(model))

    b = AnthropicBackend(ModelProfile(name="c", provider="anthropic", model=model, api_key="test-key"))
    b.client = anthropic.AsyncAnthropic(api_key="test-key", base_url="http://anthropic.test", max_retries=0,
                                        http_client=hx.AsyncClient(transport=hx.MockTransport(handler)))
    pieces = []
    r = asyncio.run(b.chat(MSGS, TOOLS, on_delta=pieces.append))
    assert "".join(pieces) == r.text == "Recording the C2 address."
    assert [(c.name, c.arguments) for c in r.tool_calls] == [("case_add_ioc", {"type": "ipv4", "value": "203.0.113.7"})]
    assert r.usage == {"input": 40, "output": 30, "cached": 0} and r.stop_reason == "tool_use"
    body = json.loads(reqs[0].content)
    assert body["stream"] is True
    # prompt caching: system prompt (with the tools before it) and the newest message are breakpoints
    assert body["system"][-1]["cache_control"] == {"type": "ephemeral"} and body["system"][-1]["text"] == "sys"
    assert body["messages"][-1]["content"][-1] == {"type": "text", "text": "go", "cache_control": {"type": "ephemeral"}}
    if model == "claude-opus-5-6":
        assert "server-side-fallback" in reqs[0].headers.get("anthropic-beta", "")


def test_openai_responses_replays_its_items_and_streams():
    from mordecai.llm import make_backend

    reasoning = {"type": "reasoning", "id": "rs_1", "summary": [], "encrypted_content": "opaque"}
    call = {"type": "function_call", "id": "fc_1", "call_id": "call_1", "name": "case_add_ioc", "arguments": '{"value": "203.0.113.7"}'}
    say = {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "Done."}]}
    usage = {"input_tokens": 50, "output_tokens": 9, "input_tokens_details": {"cached_tokens": 40}}
    answers = [[{"type": "response.completed", "response": {"status": "completed", "output": [reasoning, call], "usage": usage}}],
               [{"type": "response.output_text.delta", "delta": "Do"}],  # the stream drops: the text so far is taken back
               [{"type": "response.output_text.delta", "delta": "Done."},
                {"type": "response.completed", "response": {"status": "completed", "output": [say], "usage": usage}}],
               [{"type": "response.incomplete", "response": {"status": "incomplete", "output": [reasoning, call],
                                                             "incomplete_details": {"reason": "max_output_tokens"}}}],
               [{"type": "response.completed", "response": {"status": "completed", "output": [{**call, "arguments": []}]}}]]
    bodies = []

    def handler(req):
        assert req.url.path == "/v1/responses"
        bodies.append(json.loads(req.content))
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse_lines(answers[len(bodies) - 1]))

    b = make_backend(ModelProfile(name="o", provider="openai_responses", model="m", base_url="http://llm.test/v1",
                                  extra_body={"reasoning": {"effort": "low"}}))
    b.client = httpx.AsyncClient(base_url="http://llm.test/v1", transport=httpx.MockTransport(handler))

    async def go():
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(openai_compat.asyncio, "sleep", no_wait)
            pieces, msgs = [], list(MSGS)
            r = await b.chat(msgs, TOOLS, pieces.append)
            assert [(c.id, c.arguments) for c in r.tool_calls] == [("call_1", {"value": "203.0.113.7"})]
            assert r.usage == {"input": 50, "output": 9, "cached": 40}
            msgs += [r.assistant_message, {"role": "tool", "tool_call_id": "call_1", "name": "case_add_ioc", "content": "ok"}]
            assert (await b.chat(msgs, TOOLS, pieces.append)).text == "Done." and pieces == ["Do", None, "Done."]
            msgs[2].pop("_native")  # after a compaction: rebuilt from the neutral form
            cut = await b.chat(msgs, TOOLS, pieces.append)
            assert cut.stop_reason == "length" and not cut.tool_calls and "_native" not in cut.assistant_message
            assert (await b.chat(msgs, TOOLS, pieces.append)).tool_calls[0].parse_error

    async def no_wait(_):
        return None

    asyncio.run(go())
    out = {"type": "function_call_output", "call_id": "call_1", "output": "ok"}
    assert bodies[0]["instructions"] == "sys" and bodies[0]["store"] is False and bodies[0]["reasoning"] == {"effort": "low"}
    assert bodies[2]["input"] == [{"role": "user", "content": "go"}, reasoning, call, out]
    assert [i.get("type") for i in bodies[3]["input"]] == [None, "function_call", "function_call_output"]


def test_gemini_thought_signature_is_sent_back():
    sig = {"google": {"thought_signature": "opaque"}}
    chunk = delta(tool_calls=[{"index": 0, "id": "c1", "extra_content": sig, "function": {"name": "case_add_ioc", "arguments": "{}"}}])
    b = oa_backend(lambda req: httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse_lines([chunk, "[DONE]"])))
    r = asyncio.run(b.chat(MSGS, TOOLS, on_delta=lambda t: None))
    assert r.assistant_message["tool_calls"][0]["extra_content"] == sig


def test_gemini_gets_the_placeholder_for_calls_another_model_made():
    sent = []

    def answer(req):
        sent.append(json.loads(req.content)["messages"])
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}]})

    def call(i, **kw):
        return {"id": i, "type": "function", "function": {"name": "x", "arguments": "{}"}, **kw}

    sig = {"google": {"thought_signature": "opaque"}}
    msgs = [{"role": "user", "content": "go"}, {"role": "assistant", "content": None, "tool_calls": [call("a"), call("b")]},
            {"role": "assistant", "content": None, "tool_calls": [call("c", extra_content=sig), call("d")]}]
    before = json.dumps(msgs)
    for url in ("https://generativelanguage.googleapis.com/v1beta/openai", "http://127.0.0.1:1/v1"):
        b = oa_backend(answer)
        b.profile.base_url = url
        asyncio.run(b.chat(msgs, TOOLS))
    google, other = sent
    assert google[1]["tool_calls"][0]["extra_content"] == {"google": {"thought_signature": "skip_thought_signature_validator"}}
    assert "extra_content" not in google[1]["tool_calls"][1]
    assert google[2] == msgs[2]  # Gemini's own signature is left alone
    assert other == msgs and json.dumps(msgs) == before


# ---------------------------------------------------------------------------
# Agent and dashboard
# ---------------------------------------------------------------------------
def test_agent_emits_ordered_deltas_that_are_never_persisted(tmp_path, monkeypatch):
    cfg = load_config(write_config(tmp_path))
    answer = "## Situation report\n- **ws01** beacons to `203.0.113.7` every 60 s\n- Containment pending"
    fake = ScriptedBackend({"lead": [("Recording the IOC first.", [("case_add_ioc", {"type": "ipv4", "value": "203.0.113.7",
                                                                                         "context": "C2"})]),
                                     (answer, [])]})
    monkeypatch.setattr(agent_mod, "make_backend", lambda profile: fake)
    events = []

    async def go():
        h = agent_mod.Harness(cfg, "STREAM-1", interactive=False, on_event=lambda k, d: events.append((k, d)))
        await h.start(new=True)
        out = await h.investigate("Scope the beacon")
        conv = h.conversation["id"]
        await h.close()
        return out, conv

    out, conv = asyncio.run(go())
    assert out == answer
    lead = [(k, d) for k, d in events if d.get("agent_id") == "lead" and k in ("delta", "text", "telemetry")]
    # per model call: deltas, then the text event, then telemetry
    calls, cur = [], []
    for k, d in lead:
        cur.append((k, d))
        if k == "telemetry":
            calls.append(cur)
            cur = []
    assert len(calls) == 2
    for call, expected in zip(calls, ["Recording the IOC first.", answer]):
        kinds = [k for k, _ in call]
        assert kinds[-2:] == ["text", "telemetry"] and set(kinds[:-2]) == {"delta"}
        deltas = [d for k, d in call if k == "delta"]
        pos = 0
        for d in deltas:  # contiguous offsets
            assert d["offset"] == pos
            pos += len(d["text"])
        assert "".join(d["text"] for d in deltas) == expected == call[-2][1]["text"]
        assert call[-1][1]["ttft"] is not None
    kinds = {e["kind"] for e in ChatStore(cfg.history_db).events(conv)}
    assert "text" in kinds and "delta" not in kinds and "telemetry" not in kinds


def test_delta_sink_coalesces_and_discards(tmp_path):
    events = []

    class A:
        name, agent_id = "lead", "lead"

        def on_event(self, k, d):
            events.append(d)

    async def go():
        sink = agent_mod._DeltaSink(A())
        for w in ["a", "b", "c"]:
            sink(w)
        await asyncio.sleep(agent_mod.DELTA_INTERVAL_S * 3)  # one timer flush for all three pieces
        sink("d")
        sink.flush()
        sink("e")
        sink(None)  # provider restarted: drop what was shown
        sink("f")
        sink.flush()
    asyncio.run(go())
    assert events == [{"agent": "lead", "agent_id": "lead", "text": "abc", "offset": 0},
                      {"agent": "lead", "agent_id": "lead", "text": "d", "offset": 3},
                      {"agent": "lead", "agent_id": "lead", "reset": True},
                      {"agent": "lead", "agent_id": "lead", "text": "f", "offset": 0}]


def test_dashboard_keeps_live_text_for_late_joiners(tmp_path, monkeypatch):
    dash, app = make(tmp_path, monkeypatch, {})
    with TestClient(app) as c:
        login(c)
        dash.emit("delta", {"agent": "network_analyst", "agent_id": "SA-001", "text": "Beacon to ", "offset": 0})
        dash.emit("delta", {"agent": "network_analyst", "agent_id": "SA-001", "text": "203.0.113.7", "offset": 10})
        dash.emit("delta", {"agent": "lead", "agent_id": "lead", "text": "Plan: ", "offset": 0})
        st = c.get("/api/state").json()
        assert st["live"]["SA-001"]["text"] == "Beacon to 203.0.113.7" and st["live"]["lead"]["text"] == "Plan: "
        assert st["live"]["SA-001"]["seq"] <= st["last_seq"]
        assert not [e for e in c.get("/api/events/poll?after=0").json() if e["kind"] == "delta"]  # never replayed
        dash.emit("delta", {"agent": "lead", "agent_id": "lead", "reset": True})
        dash.emit("text", {"agent": "network_analyst", "agent_id": "SA-001", "text": "Beacon to 203.0.113.7", "final": False})
        assert c.get("/api/state").json()["live"] == {}


def test_anthropic_usage_counts_cached_prompt_tokens():
    """With prompt caching, input_tokens is only the uncached tail: the prompt's size includes cache reads and writes."""
    from types import SimpleNamespace

    from mordecai.llm.anthropic_backend import usage_of
    u = SimpleNamespace(input_tokens=12, output_tokens=300, cache_read_input_tokens=41000, cache_creation_input_tokens=900)
    assert usage_of(u) == {"input": 41912, "output": 300, "cached": 41000}
    assert usage_of(SimpleNamespace(input_tokens=5, output_tokens=7)) == {"input": 5, "output": 7, "cached": 0}


def test_a_dropped_stream_is_asked_for_again(monkeypatch):
    async def no_wait(s):
        waits.append(s)
    waits, replies = [], []
    monkeypatch.setattr(openai_compat.asyncio, "sleep", no_wait)

    def handler(req):
        return httpx.Response(200, content=sse_lines(replies.pop(0)))
    whole = [delta("Host is "), delta("clean."), delta(finish="stop"), "[DONE]"]
    replies += [[delta("Host is ")], whole]
    b = oa_backend(handler)
    assert asyncio.run(b.chat(MSGS, TOOLS, on_delta=lambda t: None)).text == "Host is clean." and not replies
    # known to mark the end: a reply that never gets one is an error, not an answer
    replies += [[delta("Host is ")]] * 5
    with pytest.raises(httpx.RemoteProtocolError):
        asyncio.run(b.chat(MSGS, TOOLS, on_delta=lambda t: None))
    # a server that never marks the end still works, and is asked twice only the first time (it may word it differently)
    replies += [[delta("It is fine.")], [delta("Fine.")], [delta("Fine.")]]
    b = oa_backend(handler)
    assert [asyncio.run(b.chat(MSGS, TOOLS, on_delta=lambda t: None)).text for _ in range(2)] == ["Fine.", "Fine."] and not replies


def test_retry_after_may_be_a_date(monkeypatch):
    async def no_wait(s):
        waits.append(s)
    waits = []
    monkeypatch.setattr(openai_compat.asyncio, "sleep", no_wait)
    after = ["Wed, 21 Oct 2026 07:28:00 GMT", "7", None]

    def handler(req):
        if after:
            h = after.pop(0)
            return httpx.Response(429, headers={"retry-after": h} if h else {})
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}]})
    assert asyncio.run(oa_backend(handler).chat(MSGS, TOOLS)).text == "ok" and waits == [2.0, 7.0, 8.0]


def test_an_answer_cut_at_the_output_limit_is_continued(tmp_path, monkeypatch):
    from mordecai.llm.base import LLMResponse, ToolCall
    replies = []

    class Cutting:
        profile_name, context_tokens = "fake", 100000

        async def chat(self, messages, tools, on_delta=None):
            seen.append(messages[-1]["content"])
            text, stop = replies.pop(0)
            message, calls = {"role": "assistant", "content": text}, []
            if stop == "tool_calls":
                calls = [ToolCall("c1", "no_such_tool", {})]
                message["tool_calls"] = [{"id": "c1", "type": "function", "function": {"name": "no_such_tool", "arguments": "{}"}}]
            return LLMResponse(text, calls, message, stop, {"input": 1, "output": 1})

        async def aclose(self):
            pass
    seen: list[str] = []
    monkeypatch.setattr(agent_mod, "make_backend", lambda profile: Cutting())
    h = agent_mod.Harness(load_config(write_config(tmp_path)), "CUT-1", interactive=False)

    async def go():
        await h.start()
        try:
            replies.extend([("The host is not", "length"), (" compromised.", "stop")])
            one = await h.investigate("check it")
            replies.extend([("a\n[output truncated at max_tokens; tool calls dropped]", "max_tokens"), ("b", "length"), ("c", "length")])
            two = await h.investigate("again")
            conv = h.conversation["id"]
            finals = [e["data"]["text"] for e in h.history.events_of(conv, "text") if e["data"]["final"]]
            assert finals == [one, two]
            h.open_conversation(conv)
            assert await h.lead.resume() == two
            replies.append(("Interrupted", "length"))
            with pytest.raises(IndexError):  # the next model call never finishes
                await h.investigate("third")
            h.open_conversation(conv)
            assert h.lead.unfinished()
            replies.append((" answer", "stop"))
            assert await h.lead.resume() == "Interrupted answer"
            replies.extend([("", "length"), ("Part one, ", "length"), ("", "length"), ("part two.", "stop")])
            assert await h.investigate("long thinking") == "Part one, part two."
            assert all(m["content"] for m in h.lead.messages)  # some servers refuse an empty message
            h.lead.max_steps = 1
            replies.extend([("Part one", "length"), ("Final report.", "stop")])
            texts = lambda: [e["data"]["text"] for e in h.history.events_of(conv, "text")]  # noqa: E731
            assert await h.investigate("out of steps") == "Final report." and texts()[-2:] == ["Part one", "Final report."]
            h.lead.max_steps = 9
            replies.extend([("So far: ", "length"), ("", "tool_calls"), ("Done.", "stop")])
            assert await h.investigate("then a tool") == "Done." and texts()[-2:] == ["So far:", "Done."]
            replies.append(("ws01 was compromised", "length"))
            with pytest.raises(IndexError):  # the next model call fails: what it had said stays in the feed
                await h.investigate("fails")
            h.lead.repair("failed")
            assert texts()[-1] == "ws01 was compromised" and not h.lead.fragments
            return one, two
        finally:
            await h.close()
    one, two = asyncio.run(go())
    assert one == "The host is not compromised." and "cut off at the output limit" in seen[1]
    assert two.startswith("abc\n") and "not complete" in two
