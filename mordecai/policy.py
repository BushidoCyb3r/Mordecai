"""Action policy engine + analyst approval gate.

Every tool call - local, MCP, or delegated - passes through `PolicyGate.authorize()` in code.
The model cannot bypass it: a call that is not authorized is never executed, and the
model is told why.

Tiers (least to most restrictive):
  auto     - run without asking (read-only hunting, case notes)
  notify   - run, but announce to the analyst and audit prominently
  approve  - stop and require an analyst decision
  deny     - never run

Resolution order for a call:
  0. built-in floors: HUMAN_GATED tools (and HUMAN_GATED_ARGS calls, such as a false-positive MISP sighting) are
     never below `approve`; under the gate-everything floor
     (GATE_ALL_EXPERTS / GATE_ALL_PLAYBOOKS) every call by the gated agent or in the gated conversation is `approve`.
  1. posture: in "observe" posture anything above `notify` is denied (except rules with `observe: ask`, and
     read-only calls that only need approval because of the gate-everything floor).
  2. rules in policy.yaml (tool glob + optional argument globs): a `deny` rule wins wherever it sits in the file,
     so a broader auto/notify/approve rule above it (misp__*) can never let through what it denies
     (*__delete*), and it matches in any case and on any one item of a list argument; among the other rules the
     first match wins.
  3. MCP tool annotations, only for servers listed in trust_annotations_from.
  4. default_tier.
  Then for active tiers (notify/approve) the scope check runs:
  - a target argument outside the authorized scope -> deny
  - a target argument that is a protected asset   -> escalate to approve
  - no target argument at all (a fleet-wide hunt, server VQL) -> the approval says SCOPE NOT CHECKED; a Velociraptor
    hunt without include_labels is denied, since it runs on every endpoint
  A protected asset also escalates an auto-tier call (a rule may have made an active tool auto), unless the call is
  known not to act on a system: a tool its trusted server marks read-only, or one of the harness's own tools
  (HARNESS_OWN: case notes, memory, plans, reports, local file analysis).
"""

from __future__ import annotations

import asyncio
import fnmatch
import ipaddress
import re
import json
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable

from .audit import AuditLog
from .config import load_yaml

TIERS = ["auto", "notify", "approve", "deny"]

# Built-in human-in-the-loop floor. Anything that changes an endpoint, runs on one, or pulls files from it through
# Velociraptor needs an analyst's approval no matter what policy.yaml says: a rule can make these `deny`, but never
# `auto` or `notify`. Quarantine, collection, hunts, memory images and evidence downloads all land here.
HUMAN_GATED = (
    "velociraptor*__collect_artifact", "velociraptor*__create_hunt", "velociraptor*__acquire_memory",
    "velociraptor*__download_flow_uploads", "velociraptor*__label_client",
    "velociraptor*__quarantine_host", "velociraptor*__unquarantine_host", "velociraptor*__run_server_vql",
    "vuln_*",  # vulnerability assessment: scanners and command-line tools, listing them and saving the report
    "onboard_use_tool_path",  # chooses the program a forensic tool runs: the analyst approves each one
)
# The same floor for one kind of call, by argument value (globs, any case). A MISP sighting of type false_positive tells
# every MISP user, and the instances it shares with, that an indicator is harmless: an attacker who can get an agent to
# file one has whitewashed their indicator, so it is never silent.
HUMAN_GATED_ARGS: tuple[tuple[str, dict[str, list[str]], str], ...] = (
    ("misp*__add_sighting", {"sighting_type": ["false_positive"]}, "marks an indicator a false positive in shared intel"),
)

# Built-in "gate everything" floor. Every action - reads, case notes, memory, skills, the final report - taken by
# one of these experts, or by any agent in a conversation that ran one of these playbooks or used one of these
# experts, needs an analyst's approval. policy.yaml (gate_everything:) can add experts and playbooks, never remove these.
GATE_ALL_EXPERTS = ("vuln_assessor",)
GATE_ALL_PLAYBOOKS = ("vulnerability_assessment",)
# (agent, tool, arguments) -> why this call must be approved under the gate-everything floor, or "" if not
GateHook = Callable[[str, str, dict[str, Any]], str]

# The harness's own tools (no MCP server): they read and write its records - case file, memory, skills, plans,
# reports, ATT&CK - or analyze evidence files on this machine, and never reach another system. A protected asset named
# in one (a timeline entry about the domain controller) needs no approval; an auto-tier call to any other tool does.
HARNESS_OWN = ("case_*", "memory_*", "skill_*", "subagent_*", "submit_report", "learning_*", "hunt_plan_*", "emulation_*",
               "report_*", "attack_*", "local_*", "onboard_*")


def missing_shipped_rules(site: Path, shipped: Path) -> list[dict[str, Any]]:
    """Rules of the shipped policy.yaml that a site policy file has no rule for (same tool glob and argument globs). A site
    file is a copy made at install time, so rules that later updates add are missing from it, and the tools they
    cover fall to its default tier (usually approve, which OBSERVE denies). A site rule of its own for the same
    match, at any tier, is the site's choice and is not reported."""
    try:
        if not site.exists() or not shipped.exists() or site.resolve() == shipped.resolve():
            return []

        def key(r: dict[str, Any]) -> tuple[str, str]:
            return str(r.get("match")), json.dumps(r.get("args") or {}, sort_keys=True)
        have = {key(r) for r in load_yaml(site).get("rules") or [] if isinstance(r, dict)}
        return [r for r in load_yaml(shipped).get("rules") or [] if isinstance(r, dict) and key(r) not in have]
    except (OSError, ValueError, AttributeError):
        return []


def drift_note(site: Path, shipped: Path) -> str:
    """One warning for doctor and start when the site policy file lacks shipped rules, or "" when it has them all."""
    missing = missing_shipped_rules(site, shipped)
    if not missing:
        return ""
    default = (load_yaml(site) or {}).get("default_tier", "approve")
    names = ", ".join(f"{r['match']} ({r.get('tier')})" for r in missing)
    return (f"your policy file {site.name} has no rule for {len(missing)} rule(s) that {shipped.name} now ships: {names}. "
            f"The calls they cover get a later rule or the default tier ({default}) instead. Copy them from "
            f"{shipped.name} into {site.name}, in the same place (the first matching rule wins), or add your own rule "
            "for each to keep a different choice.")


def policy_drift_note(cfg: Any) -> str:
    """drift_note for an installation: its policy file (harness.policy) against the policy.yaml shipped next to it."""
    return drift_note(Path(cfg.policy_path), Path(cfg.root) / "policy.yaml")


def is_mactime(binary: str, real: Path) -> bool:
    return any(Path(n).name.lower().startswith("mactime") for n in (binary, real))  # Debian: mactime-sleuthkit


def human_gated(tool: str, arguments: dict[str, Any] | None = None) -> str:
    """Why this call is on the built-in human-in-the-loop floor ("" when it is not)."""
    if any(fnmatch.fnmatchcase(tool, p) for p in HUMAN_GATED):
        return ("touches an endpoint" if tool.startswith("velociraptor") else "vulnerability assessment"
                if tool.startswith("vuln_") else "chooses which program a forensic tool runs")
    args = arguments or {}
    if tool == "local_run" and (binary := args.get("binary")):
        exe = shutil.which(binary)
        if is_mactime(binary, Path(exe).resolve() if exe else Path(binary)):
            return "mactime requires analyst approval"
    for pattern, want, why in HUMAN_GATED_ARGS:
        if fnmatch.fnmatchcase(tool, pattern) and all(
                any(fnmatch.fnmatchcase(str(args.get(k, "")).lower(), g.lower()) for g in globs) for k, globs in want.items()):
            return why
    return ""


@dataclass
class Decision:
    tier: str
    allowed: bool
    reason: str
    rule: str = ""
    approved_by: str = ""
    by: str = ""  # the signed-in dashboard user who approved or denied it, when the approver names one
    analyst_denied: bool = False
    approved_before: str = ""  # when the same call was approved before an interruption that cut it off


@dataclass
class Rule:
    match: str
    tier: str
    args: dict[str, list[str]] = field(default_factory=dict)
    note: str = ""
    observe: str = ""  # "ask": an approve-tier action that may still be requested in OBSERVE posture (collection)

    def matches(self, tool: str, arguments: dict[str, Any]) -> bool:
        # A deny rule compares tool names and argument values in any case, so writing a name another way
        # (windows.system.powershell) cannot step around it. Other rules match exactly as written.
        fold = str.lower if self.tier == "deny" else str
        # A list argument matches when every item does, but a deny rule when any item does, so a harmless value
        # added to the list (args: [-p, plugin.py, x.doc]) cannot step around it.
        each = any if self.tier == "deny" else all
        if not fnmatch.fnmatchcase(fold(tool), fold(self.match)):
            return False
        for key, patterns in self.args.items():
            val = arguments.get(key)
            vals = val if isinstance(val, list) else [val]
            if val is None or not each(
                any(fnmatch.fnmatchcase(fold(str(v)), fold(p)) for p in patterns) for v in vals
            ):
                return False
        return True


def _matches_target(value: str, patterns: list[str]) -> bool:
    for p in patterns:
        try:
            net = ipaddress.ip_network(p, strict=False)
            try:
                if ipaddress.ip_address(value) in net:
                    return True
            except ValueError:
                try:  # a range target (10.0.5.0/24) is in scope only if all of it is
                    sub = ipaddress.ip_network(value, strict=False)
                    if sub.version == net.version and sub.subnet_of(net):
                        return True
                except ValueError:
                    pass
            continue
        except ValueError:
            pass
        if fnmatch.fnmatchcase(value.lower().rstrip("."), p.lower().rstrip(".")):  # dc.lab. is dc.lab
            return True
    return False


def _is_net(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def _is_range(value: str) -> bool:
    return _is_net(value) and ipaddress.ip_network(value, strict=False).num_addresses > 1


def _overlaps(value: str, patterns: list[str]) -> bool:
    """A range (10.0.1.0/24) that shares an address with a pattern."""
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return False
    for p in patterns:
        try:
            other = ipaddress.ip_network(p, strict=False)
        except ValueError:
            continue
        if net.version == other.version and net.overlaps(other):
            return True
    return False


# (approved, note[, who decided: "" when nobody did, as after a timeout])
Approver = Callable[[str, dict[str, Any], str, str], Awaitable[tuple[bool, str] | tuple[bool, str, str]]]
# (tool, target value) -> aliases of that target (e.g. a Velociraptor client id -> hostname, fqdn, last IP)
TargetResolver = Callable[[str, str], Awaitable[list[str]]]


class PolicyGate:
    def __init__(self, path: Path, audit: AuditLog, approver: Approver, posture: str | None = None):
        cfg = load_yaml(path)
        self.path = path
        self.audit = audit
        self.approver = approver
        self.posture = posture or cfg.get("posture", "respond")
        if self.posture not in ("observe", "respond"):
            raise ValueError("posture must be 'observe' or 'respond'")
        self.default_tier = cfg.get("default_tier", "approve")
        self.trust_annotations_from = set(cfg.get("trust_annotations_from", []))
        scope = cfg.get("scope") or {}
        self.scope_enforce = bool(scope.get("enforce", True))
        # "targets" is always a target key: the vulnerability tools put every host they touch there
        self.target_keys = list(dict.fromkeys([*scope.get("target_arg_keys", ["host", "hostname", "ip", "client_id", "target"]),
                                               "targets"]))
        self.allowed_targets = [str(x) for x in scope.get("allowed_targets", [])]
        self.protected_assets = [str(x) for x in scope.get("protected_assets", [])]
        self.rules = [
            Rule(match=r["match"], tier=r["tier"], args=r.get("args") or {}, note=r.get("note", ""),
                 observe=str(r.get("observe", "")))
            for r in cfg.get("rules", [])
        ]
        for r in self.rules:
            if r.tier not in TIERS:
                raise ValueError(f"Policy rule {r.match}: bad tier {r.tier}")
        self._approval_lock = asyncio.Lock()  # one approval prompt at a time across parallel experts
        self.target_resolver: TargetResolver | None = None
        gate = cfg.get("gate_everything") or {}
        self.gate_all_experts = set(GATE_ALL_EXPERTS) | {str(x) for x in gate.get("experts") or []}
        self.gate_all_playbooks = set(GATE_ALL_PLAYBOOKS) | {str(x) for x in gate.get("playbooks") or []}
        self.gate_hook: GateHook | None = None  # set by the harness (it knows conversations and subagents)
        self.approved_before: Callable[[], str] | None = None  # set by the harness: Decision.approved_before

    # ---- classification -------------------------------------------------
    def classify(
        self, tool: str, arguments: dict[str, Any], annotations: dict[str, Any] | None = None, server: str = ""
    ) -> tuple[str, str]:
        tier, why = self._classify(tool, arguments, annotations, server)
        if tier in ("auto", "notify") and (floor := human_gated(tool, arguments)):
            return "approve", f"{why}; raised to approve by the built-in human gate ({floor})"
        return tier, why

    def _rule(self, tool: str, arguments: dict[str, Any]) -> Rule | None:
        """The rule that decides this call: any matching deny rule, else the first matching rule."""
        matching = [r for r in self.rules if r.matches(tool, arguments)]
        return next((r for r in matching if r.tier == "deny"), matching[0] if matching else None)

    def _classify(
        self, tool: str, arguments: dict[str, Any], annotations: dict[str, Any] | None = None, server: str = ""
    ) -> tuple[str, str]:
        if r := self._rule(tool, arguments):
            return r.tier, f"rule '{r.match}'" + (f" ({r.note})" if r.note else "")
        if annotations and server in self.trust_annotations_from:
            if annotations.get("destructive_hint"):
                return "approve", f"annotation destructive_hint from trusted server {server}"
            if annotations.get("read_only_hint"):
                return "auto", f"annotation read_only_hint from trusted server {server}"
        return self.default_tier, "default_tier"

    def _targets(self, arguments: dict[str, Any]) -> list[str]:
        out: list[str] = []
        for k in self.target_keys:
            v = arguments.get(k)
            if isinstance(v, list):
                out.extend(str(x) for x in v)
            elif v not in (None, ""):
                out.append(str(v))
        return out

    # ---- authorization ---------------------------------------------------
    async def authorize(
        self,
        tool: str,
        arguments: dict[str, Any],
        rationale: str,
        agent: str,
        annotations: dict[str, Any] | None = None,
        server: str = "",
        call_id: str = "",
    ) -> Decision:
        tier, why = self.classify(tool, arguments, annotations, server)
        gated = self.gate_hook(agent, tool, arguments) if self.gate_hook else ""
        raised = bool(gated) and tier in ("auto", "notify")
        if gated and tier != "deny":
            tier, why = "approve", f"{why}; {gated}"
        reads_only = self.known_read_only(tool, annotations, server)
        before = self.approved_before() if self.approved_before else ""
        decision = await self._decide(tool, arguments, rationale, agent, tier, why, ask_in_observe=raised,
                                      reads_only=reads_only, before=before,
                                      reaches=not reads_only and not (not server and fnmatch.fnmatchcase(tool, "vuln_*")))
        decision.approved_before = before
        self.audit.record(
            "policy_decision",
            agent=agent,
            **({"call_id": call_id} if call_id else {}),
            tool=tool,
            arguments=arguments,
            tier=decision.tier,
            allowed=decision.allowed,
            reason=decision.reason,
            approved_by=decision.approved_by,
            **({"by": decision.by} if decision.by else {}),
            **({"approved_before": before} if before else {}),
            rationale=rationale[:2000],
        )
        return decision

    def known_read_only(self, tool: str, annotations: dict[str, Any] | None, server: str) -> bool:
        """The call cannot act on a system: its trusted server marks the tool read-only, or it is one of the harness's
        own tools (HARNESS_OWN). Such an auto-tier call that names a protected asset runs without approval."""
        if server:
            return bool(annotations and server in self.trust_annotations_from and annotations.get("read_only_hint")
                        and not annotations.get("destructive_hint"))
        return any(fnmatch.fnmatchcase(tool, p) for p in HARNESS_OWN)

    async def _names(self, tool: str, arguments: dict[str, Any]) -> dict[str, list[str]]:
        """Each target argument with its aliases (a client id -> hostname/fqdn/IP), so CIDR/hostname rules apply."""
        targets = self._targets(arguments)
        names: dict[str, list[str]] = {t: [t] for t in targets}
        if tool == "vuln_run" and "resolved" in arguments:
            return {t: [t, *arguments["resolved"].get(t, [])] for t in targets}
        if targets and self.target_resolver and (self.allowed_targets or self.protected_assets):
            for t in targets:
                names[t] += [a for a in await self.target_resolver(tool, t) if a]
        return names

    def _protected(self, names: dict[str, list[str]]) -> list[str]:
        """Targets that are, or hold, a protected asset. An asset protected by name may be anywhere in a range: nothing
        tells which address it has, so every range is marked while there is one."""
        by_name = [p for p in self.protected_assets if not _is_net(p)]
        protected = [t if not (_is_range(t) and by_name) else f"{t} (may hold {', '.join(by_name)})" for t, ns in names.items()
                if _is_range(t) and by_name or any(_matches_target(n, self.protected_assets) or _overlaps(n, self.protected_assets) for n in ns)]

        if self.protected_assets and self.target_resolver:  # it may be one: nobody can tell while the lookup fails
            protected += [f"{t} (name lookup failed: may be protected)" for t, ns in names.items()
                          if ns == [t] and t not in protected and re.fullmatch(r"C\.[0-9a-f]{16}", t)]
        return protected

    async def _decide(self, tool, arguments, rationale, agent, tier, why, ask_in_observe: bool = False,
                      reads_only: bool = False, reaches: bool = True, before: str = "") -> Decision:
        """reads_only: the call cannot act on a system (known_read_only). reaches: it may reach systems the scope
        covers (not a read, not a local vuln_* tool, which names its hosts in `targets` and checks them itself)."""
        if tier == "deny":
            return Decision("deny", False, f"denied by policy: {why}", why)
        if self.posture == "observe" and tier == "approve" and not ask_in_observe:  # gate-raised reads may still ask
            rule = self._rule(tool, arguments)
            if not (rule and rule.observe == "ask" and rule.tier == "approve"):
                return Decision("deny", False, "denied: harness is in OBSERVE posture (no response actions)", why)
            why = f"{why}; OBSERVE posture allows asking for this collection"

        if tier in ("notify", "approve"):
            names = await self._names(tool, arguments)
            if self.scope_enforce and self.allowed_targets and not names and reaches:
                # nothing in the arguments says where it acts, so the scope check has nothing to check
                if fnmatch.fnmatchcase(tool, "velociraptor*__create_hunt") and not arguments.get("include_labels"):
                    return Decision("deny", False, "denied: a hunt without include_labels runs on every endpoint, and "
                                    "the policy limits the authorized scope (allowed_targets). Label the in-scope endpoints "
                                    "and hunt by those labels.", why)
                why = (f"{why}; SCOPE NOT CHECKED: this call names no target (host, ip, client_id...), so nothing "
                       "limits it to the authorized scope - check what it reaches")
            if self.scope_enforce and self.allowed_targets:
                outside = [t for t, ns in names.items() if not any(_matches_target(n, self.allowed_targets) for n in ns)]
                if outside:
                    detail = "; ".join(f"{t} = {names[t][1:] or 'unresolvable'}" for t in outside)
                    return Decision("deny", False, f"denied: target(s) outside authorized scope ({detail})", why)
                if any(len(ns) > 1 for ns in names.values()):
                    why = f"{why}; in scope as {[ns for ns in names.values()]}"
            protected = self._protected(names)
            if protected:
                tier, why = "approve", f"{why}; PROTECTED ASSET {protected}"
        elif tier == "auto" and self.protected_assets and not reads_only:
            # a rule may have made an active tool auto: a protected asset still needs the analyst
            if protected := self._protected(await self._names(tool, arguments)):
                tier, why = "approve", f"{why}; PROTECTED ASSET {protected} (approval even for an auto-tier tool)"

        if tier == "auto":
            return Decision("auto", True, why, why)
        if tier == "notify":
            return Decision("notify", True, why, why)

        # first, so a long reason cannot push it out of sight (the page looks for these words: againOf in app.js)
        again = (f"ALREADY APPROVED at {before}, before the interruption. It may already have run: check the result on the "
                 "target before you approve it again; ") if before else ""
        async with self._approval_lock:
            ok, note, *who = await self.approver(tool, arguments, rationale, f"[{agent}] {again}{why}")
        by = who[0] if who else ""  # the dashboard names the signed-in user; the CLI has only the configured operator
        if ok:
            return Decision("approve", True, f"approved by analyst: {note}".strip(), why, by or self.audit.operator, by)
        if who and not by:  # a timeout or an automatic answer: "analyst DENIED" is learned as the analyst's judgment
            return Decision("approve", False, f"not approved, no analyst decided: {note}", why)
        return Decision("approve", False, f"analyst DENIED: {note or 'no reason given'}", why, by=by, analyst_denied=True)


_ESCAPES = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def terminal_safe(v: Any) -> Any:
    """Text from agents and the data they read, without control characters (also inside lists and dicts): an escape
    sequence in a log line could otherwise clear the screen, hide text or fill the clipboard of the analyst's terminal."""
    if isinstance(v, str):
        return _ESCAPES.sub("", v)
    if isinstance(v, dict):
        return {k: terminal_safe(x) for k, x in v.items()}
    return [terminal_safe(x) for x in v] if isinstance(v, (list, tuple)) else v


# ---- approvers --------------------------------------------------------------
async def cli_approver(tool: str, arguments: dict[str, Any], rationale: str, why: str) -> tuple[bool, str]:
    tool, rationale, why = terminal_safe((tool, rationale, why))  # json.dumps escapes what the arguments hold

    def ask() -> tuple[bool, str]:
        bar = "=" * 78
        print(f"\n{bar}\n  APPROVAL REQUIRED  {why}\n{bar}")
        if rationale:  # marked, and before the arguments: what runs stands next to the question
            print("  the agent's own words:\n  | " + rationale.strip()[:1500].replace("\n", "\n  | "))
        print(f"  tool : {tool}")
        print("  args : " + json.dumps(arguments, indent=2, default=str).replace("\n", "\n         "))
        print(bar)
        while True:
            ans = input("  Approve? [y]es / [n]o : ").strip().lower()
            if ans in ("y", "yes", "n", "no"):
                break
        note = input("  Note / reason (feeds the agent's learning): ").strip()
        return ans.startswith("y"), note

    return await asyncio.to_thread(ask)


async def deny_all_approver(tool, arguments, rationale, why) -> tuple[bool, str, str]:
    return False, "non-interactive run: approvals auto-denied", ""
