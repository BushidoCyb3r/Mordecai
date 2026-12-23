"""Shared helpers for the Mordecai MCP connector servers."""

from __future__ import annotations

import functools
import json
import os
import re
import ssl
import sys
from typing import Any, Callable

import httpx
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

READ = ToolAnnotations(read_only_hint=True, destructive_hint=False, open_world_hint=False)
ACTION = ToolAnnotations(read_only_hint=False, destructive_hint=True, open_world_hint=False)


def tool_factory(mcp: Any) -> Callable[[ToolAnnotations], Callable]:
    """`@tool(READ)` - registers an MCP tool whose failures reach the agent with the real reason
    (HTTP status, auth error, DNS failure...) instead of a generic error, so it can adapt."""

    def tool(annotations: ToolAnnotations) -> Callable:
        def deco(fn: Callable) -> Callable:
            @functools.wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                try:
                    return fn(*args, **kwargs)
                except ToolError:
                    raise
                except Exception as e:
                    raise ToolError(f"{type(e).__name__}: {str(e)[:2000]}") from e

            return mcp.tool(annotations=annotations)(wrapper)

        return deco

    return tool


def env(name: str, default: str = "", required: bool = False) -> str:
    v = os.environ.get(name, default)
    if required and not v:
        print(f"missing required environment variable {name}", file=sys.stderr)
        raise SystemExit(2)
    return v


def tls_verify(value: str) -> Any:
    """'true'/'false' or a CA bundle path (e.g. your organization's root CAs)."""
    if value.lower() in ("", "1", "true", "yes"):
        return True
    if value.lower() in ("0", "false", "no"):
        return False
    return value


def tls_context(verify: bool | str, cert: str | tuple[str, str] | None = None) -> bool | ssl.SSLContext:
    """`verify` as httpx and httpx2 now take it. True or False stay as they are, so each library keeps its own default
    trust store. A CA bundle path (a file or a folder) or a client certificate becomes the ssl.SSLContext those
    libraries used to build from them (passing them directly is deprecated). A client certificate is kept alongside a CA
    path: httpx silently dropped it there, and httpx2 refuses the pair."""
    if isinstance(verify, str):
        ctx = ssl.create_default_context(capath=verify) if os.path.isdir(verify) else ssl.create_default_context(cafile=verify)
    elif cert:
        ctx = httpx.create_ssl_context(verify=verify)  # httpx's own default trust store (or none, for False)
    else:
        return verify
    if cert:
        certfile, keyfile = (cert, None) if isinstance(cert, str) else (cert[0], cert[1] or None)
        ctx.load_cert_chain(certfile, keyfile)
    return ctx


def dumps(obj: Any, limit: int = 60000) -> str:
    s = json.dumps(obj, indent=1, default=str, ensure_ascii=False)
    return s if len(s) <= limit else s[:limit] + f"\n...[truncated {len(s) - limit} chars - narrow the query]"


def batch(values: list[Any], limit: int) -> list[Any]:
    """The values, or an error when there are more than one call handles: values left out would read as "not found"."""
    if len(values) > limit:
        raise ValueError(f"{len(values)} values, at most {limit} in one call: nothing was done. Send them in batches")
    return values


_INDEX_PART = re.compile(r"^-?[A-Za-z0-9.*:][A-Za-z0-9_.*:+-]*$")


def check_index(index: str) -> str:
    """An index, data stream or pattern list as Elasticsearch names them (logs-*, .ds-x, remote:logs-*, a,-b), and
    nothing else: it goes into the request path, so a '/', '?' or '#' (or a part starting with '_', how Elasticsearch
    names its APIs) could turn a search into another API call - _delete_by_query with the search's own query, say."""
    s = (index or "").strip()
    parts = s.split(",")
    if not s or len(s) > 1000 or not all(_INDEX_PART.match(x) and not x.lstrip("-").startswith("_") for x in parts):
        raise ValueError(f"index: index names or patterns such as logs-*, logs-zeek-so or logs-*,-logs-old; got {index!r}")
    return s


class ESHTTPError(RuntimeError):
    def __init__(self, status: int, text: str):
        super().__init__(f"HTTP {status}: {text[:2000]}")
        self.status = status


def _stream_name(index: str) -> str:
    """'.ds-logs-zeek-so-2026.10.25-000016' -> 'logs-zeek-so' (backing index -> data stream)."""
    return re.sub(r"-\d{4}\.\d{2}\.\d{2}-\d+$", "", index.removeprefix(".ds-"))


class ESClient:
    """Minimal Elasticsearch / OpenSearch client (used by the Elastic and Security Onion servers)."""

    def __init__(self, prefix: str):
        url = env(f"{prefix}_URL", required=True)
        headers = {"Content-Type": "application/json"}
        auth = None
        if env(f"{prefix}_API_KEY"):
            headers["Authorization"] = f"ApiKey {env(f'{prefix}_API_KEY')}"
        elif env(f"{prefix}_USER"):
            auth = (env(f"{prefix}_USER"), env(f"{prefix}_PASS"))
        self.time_field = env(f"{prefix}_TIME_FIELD", "@timestamp")
        self.max_hits = int(env(f"{prefix}_MAX_HITS", "200"))
        # a limit Elasticsearch itself enforces on every _search: the client timeout alone leaves a heavy query
        # (leading wildcards over weeks) running on the cluster after we stopped waiting
        self.search_timeout = env(f"{prefix}_SEARCH_TIMEOUT", "60s")
        if not re.fullmatch(r"[1-9][0-9]{0,5}(ms|s|m)", self.search_timeout):
            raise ValueError(f"{prefix}_SEARCH_TIMEOUT: a duration such as 60s, 90000ms or 2m")
        self.http = httpx.Client(base_url=url.rstrip("/"), headers=headers, auth=auth,
                                 verify=tls_context(tls_verify(env(f"{prefix}_VERIFY", "true"))), timeout=float(env(f"{prefix}_TIMEOUT", "120")))

    def req(self, method: str, path: str, body: Any = None, params: dict[str, Any] | None = None) -> Any:
        search = method == "POST" and path.endswith("/_search") and isinstance(body, dict)
        if search:  # always ours: a body passed through from an agent (search_dsl) cannot lift it
            body = {**body, "timeout": self.search_timeout}
        r = self.http.request(method, path, json=body, params=params)
        if r.status_code >= 400:
            raise ESHTTPError(r.status_code, r.text)
        res = r.json()
        if search and isinstance(res, dict) and res.get("timed_out"):
            # partial counts would read as facts ("only 3 hits"): refuse them and say how to get a full answer
            raise RuntimeError(f"the search hit the {self.search_timeout} limit on the cluster and returned only part "
                               "of the data: narrow the time window, the index or the query (avoid leading wildcards) "
                               "and run it again")
        if isinstance(res, dict):
            clusters = res.get("_clusters") or {}
            early = res.get("terminated_early") and not (search and body.get("terminate_after") == 1)  # 1: "is there any?"
            if early or any(clusters.get(k) for k in ("failed", "partial", "skipped")):
                raise RuntimeError("the search ended early or missed clusters, so counts and zeros would be wrong")
        shards = (res.get("_shards") or {}) if isinstance(res, dict) else {}
        if shards.get("failed") or (isinstance(res, dict) and (res.get("is_partial") or res.get("shard_failures"))):
            # HTTP 200 with part of the data (a shard down, or a query some indices could not parse): same rule
            why = (shards.get("failures") or res.get("shard_failures") or [{}])[0]
            while isinstance(why, dict):
                why = why.get("caused_by") or why.get("reason") or "no reason given"
            raise RuntimeError(f"part of the data could not be searched ({shards.get('failed') or 'some'} of "
                               f"{shards.get('total') or 'the'} shards failed), so counts and zeros would be wrong. First "
                               f"reason: {str(why)[:500]}. Correct the query (quote values that contain / or :), or "
                               "narrow the index; if a shard is down, tell the analyst")
        return res

    def inventory(self, pattern: str) -> list[dict[str, Any]]:
        """Data streams/indices with doc counts and newest event, using only the `read` privilege (a terms
        aggregation on _index) - works with a least-privilege read-only API key, unlike _cat/_data_stream."""
        body = {"size": 0, "aggs": {"i": {"terms": {"field": "_index", "size": 2000},
                                          "aggs": {"last": {"max": {"field": self.time_field}},
                                                   "future": {"filter": {"range": {self.time_field: {"gt": "now+1h"}}}}}}}}
        res = self.req("POST", f"/{check_index(pattern or '*')}/_search", body, params={"ignore_unavailable": "true"})
        out: dict[str, dict[str, Any]] = {}
        for b in res["aggregations"]["i"]["buckets"]:
            s = out.setdefault(_stream_name(b["key"]), {"name": _stream_name(b["key"]), "docs": 0, "backing_indices": 0, "last_event": None})
            s["docs"] += b["doc_count"]
            s["backing_indices"] += 1
            if fut := (b.get("future") or {}).get("doc_count", 0):  # dated after now: a mis-parsed timestamp
                s["future_dated"] = s.get("future_dated", 0) + fut
                s["future_note"] = ("events dated in the future (usually a year-less syslog time put in the wrong year, "
                                    "or a device clock): a window ending at now leaves them out; search with end set "
                                    "past them to see them, and tell the analyst")
            last = b["last"].get("value_as_string")
            if last and (s["last_event"] is None or last > s["last_event"]):
                s["last_event"] = last
        return sorted(out.values(), key=lambda s: -s["docs"])

    def time_filter(self, start: str, end: str) -> dict[str, Any]:
        return {"range": {self.time_field: {"gte": start or "now-24h", "lte": end or "now"}}}

    def search(self, index: str, query: str, start: str, end: str, size: int, fields: list[str] | None,
               sort_desc: bool = True) -> str:
        body: dict[str, Any] = {
            "size": min(size or 50, self.max_hits),
            "query": {"bool": {"filter": [self.time_filter(start, end)]}},
            "sort": [{self.time_field: {"order": "desc" if sort_desc else "asc"}}],
            "track_total_hits": True,
        }
        if query and query.strip() not in ("*", ""):
            body["query"]["bool"]["must"] = [{"query_string": {"query": query, "analyze_wildcard": True}}]
        if fields:
            body["_source"] = fields
        res = self.req("POST", f"/{check_index(index)}/_search", body)
        hits = res.get("hits", {})
        total = hits.get("total", {}).get("value", 0)
        docs = [{"_index": h["_index"], "_id": h["_id"], **h.get("_source", {})} for h in hits.get("hits", [])]
        out: dict[str, Any] = {"total": total, "returned": len(docs)}
        if len(docs) < total:  # say so in the data itself: small models generalize from whatever rows they see
            out["sample"] = (f"SAMPLE: {len(docs)} of {total} matching events, newest first. Fine to read; before you "
                             f"decide anything from it (hosts, src->dst pairs, counts, a pattern, a verdict), go back and "
                             f"verify over the full window with pair_counts or field_values.")
        out["hits"] = docs
        return dumps(out)

    def pair_counts(self, index: str, query: str, start: str, end: str, a: str, b: str, size: int) -> str:
        """Count events per (a, b) value pair over the WHOLE window - e.g. who talked to whom."""
        n = max(1, min(size or 20, 100))
        body: dict[str, Any] = {
            "size": 0, "track_total_hits": True,
            "query": {"bool": {"filter": [self.time_filter(start, end)]}},
            "aggs": {"a": {"terms": {"field": a, "size": n}, "aggs": {"b": {"terms": {"field": b, "size": n}}}},
                     "a_n": {"cardinality": {"field": a}}, "b_n": {"cardinality": {"field": b}}},
        }
        if query and query.strip() not in ("*", ""):
            body["query"]["bool"]["must"] = [{"query_string": {"query": query, "analyze_wildcard": True}}]
        res = self.req("POST", f"/{check_index(index)}/_search", body, params={"ignore_unavailable": "true"})
        total = res.get("hits", {}).get("total", {}).get("value", 0)
        aggs = res.get("aggregations") or {}
        pairs = sorted(((x["key"], y["key"], y["doc_count"]) for x in aggs.get("a", {}).get("buckets", [])
                        for y in x.get("b", {}).get("buckets", [])), key=lambda t: -t[2])[:n]
        covered = sum(c for _, _, c in pairs)
        out: dict[str, Any] = {"query": query or "*", "total_events": total, f"distinct_{a}": aggs.get("a_n", {}).get("value"),
                               f"distinct_{b}": aggs.get("b_n", {}).get("value"),
                               "pairs": [f"{x} -> {y}: {c}" for x, y, c in pairs]}
        if covered < total:
            out["not_in_pairs"] = (f"{total - covered} of {total} events are not in these pairs (more pairs than size={n}, "
                                   f"or events without {a}/{b}). Raise size or narrow the query before saying 'all'.")
        return dumps(out)

    def search_dsl(self, index: str, body: dict[str, Any]) -> str:
        body = dict(body)
        body["size"] = min(int(body.get("size", 50)), self.max_hits)
        body.pop("terminate_after", None)  # it would count only the first documents
        res = self.req("POST", f"/{check_index(index)}/_search", body)
        return dumps({"total": res.get("hits", {}).get("total"), "hits": [h.get("_source") for h in res.get("hits", {}).get("hits", [])],
                      "aggregations": res.get("aggregations")})

    def esql(self, query: str) -> str:
        # without KEEP, ES|QL returns every mapped field (thousands on a SIEM) - drop all-null columns server-side
        # (drop_null_columns, ES 8.13+) and again client-side for older clusters
        res = self.req("POST", "/_query", {"query": query}, params={"format": "json", "drop_null_columns": "true"})
        cols = [c["name"] for c in res.get("columns", [])]
        found = res.get("values", [])
        rows = found[: self.max_hits]
        keep = [i for i in range(len(cols)) if any(i < len(r) and r[i] is not None for r in rows)] if rows else list(range(len(cols)))
        if len(keep) < len(cols):
            cols, rows = [cols[i] for i in keep], [[r[i] for i in keep] for r in rows]
        out = {"columns": cols, "rows": rows, "returned": len(rows)}
        if len(found) > len(rows):
            out["not_shown"] = (f"{len(found) - len(rows)} of {len(found)} result rows are not shown: aggregate (STATS), SORT, "
                                "or narrow the query before saying 'all'")
        return dumps(out)

    def eql(self, index: str, query: str, start: str, end: str, size: int) -> str:
        body = {"query": query, "size": min(size or 50, self.max_hits), "filter": self.time_filter(start, end)}
        res = self.req("POST", f"/{check_index(index)}/_eql/search", body)
        h = res.get("hits", {})
        out = {"total": h.get("total"), "events": [e.get("_source") for e in h.get("events", [])],
               "sequences": [[e.get("_source") for e in s.get("events", [])] for s in h.get("sequences", [])]}
        return dumps(out)

    def indices(self, pattern: str) -> str:
        try:
            res = self.req("GET", f"/_cat/indices/{check_index(pattern or '*')}", params={"format": "json", "h": "index,docs.count,store.size,health",
                                                                            "s": "index", "expand_wildcards": "open"})
            return dumps(res[:500])
        except ESHTTPError as e:
            if e.status != 403:
                raise
        return dumps({"source": "aggregation on _index (API key lacks monitor/view_index_metadata - expected for read-only keys)",
                      "streams": self.inventory(pattern)[:500]})

    def field_values(self, index: str, field: str, query: str, start: str, end: str, size: int, rare: bool) -> str:
        body: dict[str, Any] = {
            "size": 0,
            "query": {"bool": {"filter": [self.time_filter(start, end)]}},
            "aggs": {"v": {"terms": {"field": field, "size": min(size or 25, 500),
                                     "order": {"_count": "asc" if rare else "desc"}}}},
        }
        if query and query.strip() not in ("*", ""):
            body["query"]["bool"]["must"] = [{"query_string": {"query": query}}]
        res = self.req("POST", f"/{check_index(index)}/_search", body)
        return dumps({"field": field, "mode": "rarest" if rare else "top",
                      "buckets": [(b["key"], b["doc_count"]) for b in res["aggregations"]["v"]["buckets"]]})

    def ioc_sweep(self, index: str, values: list[str], start: str, end: str, group_field: str) -> str:
        filters = {v: {"query_string": {"query": '"' + v.replace('"', "") + '"'}} for v in batch(values, 100)}
        body = {
            "size": 0,
            "query": {"bool": {"filter": [self.time_filter(start or "now-30d", end)]}},
            "aggs": {"ioc": {"filters": {"filters": filters}, "aggs": {
                "first": {"min": {"field": self.time_field}}, "last": {"max": {"field": self.time_field}},
                "where": {"terms": {"field": group_field, "size": 10}},
                "idx": {"terms": {"field": "_index", "size": 5}}}}},
        }
        res = self.req("POST", f"/{check_index(index)}/_search", body)
        out = {}
        for v, b in res["aggregations"]["ioc"]["buckets"].items():
            out[v] = {"hits": b["doc_count"]}
            if b["doc_count"]:
                out[v].update(first_seen=b["first"].get("value_as_string"), last_seen=b["last"].get("value_as_string"),
                              top_hosts=[(x["key"], x["doc_count"]) for x in b["where"]["buckets"]],
                              indices=[x["key"] for x in b["idx"]["buckets"]])
        return dumps(out)
