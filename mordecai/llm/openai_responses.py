"""OpenAI's Responses API: the only one where OpenAI's reasoning models call tools with reasoning on.

Stateless: nothing is stored at OpenAI (store: false). The model's output items, with their encrypted reasoning, are
replayed word for word through the private "_native" key, so it keeps its reasoning between tool calls.
Connection, authentication and retries are those of the chat-completions backend.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx

from .base import DeltaFn, LLMResponse, ToolCall, ToolSpec
from .openai_compat import _RETRY_ERRORS, OpenAICompatBackend, _StreamRefused, retry_wait


class OpenAIResponsesBackend(OpenAICompatBackend):
    path = "/responses"

    @staticmethod
    def _convert(messages: list[dict[str, Any]]) -> tuple[str, list[dict[str, Any]]]:
        system: list[str] = []
        items: list[dict[str, Any]] = []
        for m in messages:
            role = m["role"]
            if role == "system":
                system.append(m["content"])
            elif role == "tool":
                items.append({"type": "function_call_output", "call_id": m["tool_call_id"], "output": m["content"]})
            elif "_native" in m:
                items.extend(m["_native"])
            else:
                if m.get("content"):
                    items.append({"role": role, "content": m["content"]})
                items.extend({"type": "function_call", "call_id": tc["id"], "name": tc["function"]["name"],
                              "arguments": tc["function"]["arguments"]} for tc in m.get("tool_calls") or [])
        return "\n\n".join(system), items

    async def _stream(self, body: dict[str, Any], on_delta: DeltaFn) -> dict[str, Any]:
        """Streaming request; returns the finished response object, as a plain request does."""
        delay = 2.0
        for attempt in range(5):
            emitted = False
            try:
                async with self.client.stream("POST", self.path, json={**body, "stream": True}) as r:
                    if r.status_code >= 400:
                        error = (await r.aread()).decode(errors="replace")[:1000]
                        if r.status_code in (400, 404, 415, 422):
                            raise _StreamRefused(error)
                        if attempt == 4 or not (r.status_code in (408, 429) or r.status_code >= 500):
                            raise RuntimeError(f"{self.profile.name}: HTTP {r.status_code}: {error}")
                        await asyncio.sleep(retry_wait(r, delay))
                        delay *= 2
                        continue
                    async for line in r.aiter_lines():
                        if not line.startswith("data:"):
                            continue
                        try:
                            ev = json.loads(line[5:])
                        except json.JSONDecodeError:
                            continue
                        kind = ev.get("type")
                        if kind in ("response.output_text.delta", "response.refusal.delta") and ev.get("delta"):
                            on_delta(ev["delta"])
                            emitted = True
                        elif kind in ("response.completed", "response.incomplete", "response.failed"):
                            return ev["response"]
                        elif kind == "error":
                            raise RuntimeError(f"{self.profile.name}: stream error: {json.dumps(ev)[:1000]}")
                raise httpx.RemoteProtocolError("the stream ended before the response did")
            except _RETRY_ERRORS:
                if attempt == 4:
                    raise
                if emitted:  # the response restarts from scratch
                    on_delta(None)
                await asyncio.sleep(delay)
                delay *= 2
        raise RuntimeError("unreachable")

    async def chat(self, messages: list[dict[str, Any]], tools: list[ToolSpec], on_delta: DeltaFn | None = None) -> LLMResponse:
        instructions, items = self._convert(messages)
        body: dict[str, Any] = {"model": self.profile.model, "instructions": instructions, "input": items,
                                "max_output_tokens": self.profile.max_output_tokens, "store": False,
                                "include": ["reasoning.encrypted_content"], **self.profile.extra_body}
        if tools:
            body["tools"] = [{"type": "function", "name": t.name, "description": t.description, "parameters": t.parameters,
                              "strict": False} for t in tools]
        data = None
        if on_delta and self.stream_ok:
            try:
                data = await self._stream(body, on_delta)
            except _StreamRefused:
                data = await self._post(body)  # a bad request fails here too, with the server's real error
                self.stream_ok = False
        if data is None:
            data = await self._post(body)
        if data.get("status") == "failed":
            raise RuntimeError(f"{self.profile.name}: {json.dumps(data.get('error'))[:1000]}")

        output = data.get("output") or []
        text = "".join(p.get("text") or p.get("refusal") or "" for o in output if o["type"] == "message" for p in o["content"])
        usage = data.get("usage") or {}
        used = {"input": usage.get("input_tokens", 0), "output": usage.get("output_tokens", 0),
                "cached": (usage.get("input_tokens_details") or {}).get("cached_tokens", 0)}
        if data.get("status") == "incomplete":  # a tool call may be cut off: run none, and do not replay the items
            why = (data.get("incomplete_details") or {}).get("reason") or "unknown reason"
            text = (text + f"\n[output cut off: {why}; tool calls dropped]").strip()
            return LLMResponse(text, [], {"role": "assistant", "content": text},
                               "length" if why == "max_output_tokens" else why, used)

        calls: list[ToolCall] = []
        for o in output:
            if o["type"] == "function_call":
                try:
                    raw = o["arguments"]
                    args = json.loads(raw or "{}") if isinstance(raw, str) else raw
                    calls.append(ToolCall(o["call_id"], o["name"], args))
                except json.JSONDecodeError as e:
                    calls.append(ToolCall(o["call_id"], o["name"], {}, f"invalid JSON arguments: {e}"))
        assistant: dict[str, Any] = {"role": "assistant", "content": text or None, "_native": output}
        if calls:
            assistant["tool_calls"] = [{"id": c.id, "type": "function", "function": {"name": c.name, "arguments": json.dumps(c.arguments)}}
                                       for c in calls]
        return LLMResponse(text, calls, assistant, "tool_calls" if calls else "stop", used)
