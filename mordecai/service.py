"""Start and stop the dashboard as a background service (scripts/start.sh, scripts/stop.sh).

start: makes sure the sign-in account exists (asks for it on the first start), makes sure a TLS certificate exists
for the addresses it serves on (self-signed, renewed before it expires or when this host's addresses change),
launches the dashboard detached from the terminal, waits until it is ready, and prints the sign-in links with this
start's access token. Every start has a new token; the previous one stops working.

Where it listens: 0.0.0.0 (every interface: browsers on other devices can reach it, over HTTPS) or 127.0.0.1 (this
host only, plain HTTP). A saved "auto" from older versions means 0.0.0.0.

stop: stops the running dashboard cleanly (it finishes writing the audit log and chat history).

Neither touches your data: cases, conversations, memory, skills, audit logs, plans and the account stay as they are.
Runtime files (pid, log, the current token) live in run/ (mode 700), next to config/.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from .config import HarnessConfig
from .policy import policy_drift_note
from .web import account

READY_TIMEOUT_S = 180
STOP_TIMEOUT_S = 30


# ---- settings ----------------------------------------------------------------------------------------
STARTUP_KEYS = ("host", "case", "posture", "firewall", "model")  # start-up defaults (Settings: all but firewall; model: the picker)
MAX_PARALLEL = 8  # the most subagents at once the Settings page offers
CASE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
ALL, LOCAL = "0.0.0.0", "127.0.0.1"  # every interface (other devices can connect) | this host only


def normalize_host(value: Any) -> str:
    """The address to listen on: 0.0.0.0 (also "", auto and all) for every interface, 127.0.0.1 (also localhost) for
    this host only, or one IP address of this host."""
    v = str(value or "").strip().lower()
    if v in ("", "auto", "all", ALL):
        return ALL
    if v in ("localhost", LOCAL):
        return LOCAL
    if _is_ip(v):
        return v
    raise ValueError("address: 0.0.0.0 (all interfaces), 127.0.0.1 (this host only) or an IP address of this host")


def dashboard_settings_path(cfg: HarnessConfig) -> Path:
    """The server-side settings the dashboard's Settings page saves (banner, start-up defaults)."""
    sp = Path(str((cfg.raw.get("dashboard") or {}).get("settings_path") or Path(cfg.cases_dir) / "_dashboard_settings.json"))
    return sp if sp.is_absolute() else cfg.root / sp


def _read_settings(cfg: HarnessConfig) -> dict[str, Any]:
    try:
        data = json.loads(dashboard_settings_path(cfg).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _write_settings(cfg: HarnessConfig, data: dict[str, Any]) -> None:
    path = dashboard_settings_path(cfg)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    os.replace(tmp, path)


def saved_startup(cfg: HarnessConfig) -> dict[str, Any]:
    serve = _read_settings(cfg).get("serve")
    out = {k: v for k, v in serve.items() if k in STARTUP_KEYS} if isinstance(serve, dict) else {}
    if out.get("model") not in cfg.models:  # a profile removed since it was picked: back to default_model
        out.pop("model", None)
    return out


def saved_expert_models(cfg: HarnessConfig) -> dict[str, str]:
    """Each expert's model chosen on the dashboard ("" = the same as Mordecai). Overrides harness.yaml."""
    em = _read_settings(cfg).get("expert_models")
    return {str(k): str(v) for k, v in em.items()} if isinstance(em, dict) else {}


def save_expert_model(cfg: HarnessConfig, expert: str, model: str) -> None:
    data = _read_settings(cfg)
    data["expert_models"] = {**saved_expert_models(cfg), expert: model}
    _write_settings(cfg, data)


def check_max_parallel(n: Any) -> int:
    if type(n) is not int or not 1 <= n <= MAX_PARALLEL:
        raise ValueError(f"subagents at once: a whole number from 1 to {MAX_PARALLEL}")
    return n


def saved_max_parallel(cfg: HarnessConfig) -> int | None:
    """Subagents at once as chosen on the dashboard, else None. Overrides orchestration.max_parallel in harness.yaml."""
    try:
        return check_max_parallel(_read_settings(cfg).get("max_parallel"))
    except ValueError:
        return None


def save_max_parallel(cfg: HarnessConfig, n: Any) -> None:
    _write_settings(cfg, {**_read_settings(cfg), "max_parallel": check_max_parallel(n)})


def validate_startup(values: dict[str, Any]) -> dict[str, str]:
    """Clean start-up defaults from the Settings page: host 0.0.0.0 | 127.0.0.1 | an IP address; case '' (the most
    recently used) or a case id; posture observe | respond."""
    out: dict[str, str] = {}
    out["host"] = normalize_host(values.get("host", ALL))
    case = str(values.get("case", "")).strip()
    if case and not CASE_RE.match(case):
        raise ValueError("case: letters, digits, . _ - (up to 64), or empty for the most recently used case")
    out["case"] = case
    posture = str(values.get("posture", "observe")).strip()
    if posture not in ("observe", "respond"):
        raise ValueError("posture: observe or respond")
    out["posture"] = posture
    if model := str(values.get("model", "")).strip():
        out["model"] = model  # Mordecai's model profile from the picker (the caller checked it is usable)
    firewall = str(values.get("firewall", "")).strip()
    if firewall not in ("", "open", "leave"):
        raise ValueError("firewall: open or leave")
    if firewall:
        out["firewall"] = firewall  # open the dashboard's port in the firewall while it runs, or leave it as it is
    return out


def save_startup(cfg: HarnessConfig, **values: str) -> None:
    """Remember start-up choices (from start.sh's questions or the Settings page) as the next start's defaults."""
    data = _read_settings(cfg)
    serve = data.get("serve") if isinstance(data.get("serve"), dict) else {}
    data["serve"] = {**serve, **validate_startup({**{"host": ALL, "case": "", "posture": "observe"}, **serve, **values})}
    _write_settings(cfg, data)


def ask_startup(cfg: HarnessConfig, opts: dict[str, Any], ask=input) -> dict[str, Any]:
    """start.sh's questions: posture, address and case. Enter keeps the default (the last choice); an option given
    on the command line skips its question. The answers become the next start's defaults."""
    cur = {"host": ALL, "case": "", "posture": "observe",
           **{k: v for k, v in (((cfg.raw.get("dashboard") or {}).get("serve")) or {}).items() if k in STARTUP_KEYS and v},
           **{k: v for k, v in saved_startup(cfg).items() if v}}
    answers: dict[str, str] = {}
    out = dict(opts)
    print("Start-up choices - press Enter to keep the [default]:")
    if not opts.get("posture"):
        d = cur["posture"] if cur["posture"] in ("observe", "respond") else "observe"
        while True:
            a = ask(f"  Posture: observe (watch and investigate; response actions are refused) or respond (response "
                    f"actions allowed, each approved by you) [{d}]: ").strip().lower() or d
            if a in ("o", "observe", "r", "respond"):
                answers["posture"] = out["posture"] = "observe" if a.startswith("o") else "respond"
                break
            print("    type observe or respond")
    if not (opts.get("host") or opts.get("localhost")):
        try:
            d = "2" if normalize_host(cur["host"]) == LOCAL else "1"
        except ValueError:
            d = "1"
        reach = ", ".join(host_addresses()) or "this host's addresses"
        while True:
            a = ask(f"  Serve on: 1) all interfaces, 0.0.0.0 (HTTPS; other devices reach it at {reach}) or 2) this host "
                    f"only, 127.0.0.1 [{d}]: ").strip().lower() or d
            if a in ("1", "2", "all", ALL, "network", "local", "localhost", LOCAL):
                answers["host"] = out["host"] = LOCAL if a in ("2", "local", "localhost", LOCAL) else ALL
                break
            print("    type 1 or 2")
    if not opts.get("case"):
        d = cur["case"] or latest_case(cfg)
        recent = sorted((x for x in Path(cfg.cases_dir).glob("*") if x.is_dir() and not x.name.startswith(("_", "."))),
                        key=lambda x: x.stat().st_mtime, reverse=True)[:8]
        if recent:
            print(f"    cases: {', '.join(x.name for x in recent)}")
        while True:
            a = ask(f"  Case: an existing case or a new case id [{d}]: ").strip() or d
            if CASE_RE.match(a):
                answers["case"] = out["case"] = a
                break
            print("    letters, digits, . _ - (up to 64 characters)")
    if answers:
        save_startup(cfg, **answers)
    print()
    return out


def settings(cfg: HarnessConfig, opts: dict[str, Any]) -> dict[str, Any]:
    """What a start uses: command-line options, else the start-up defaults saved on the dashboard's Settings page,
    else harness.yaml dashboard.serve, else built-in defaults."""
    serve = {**dict(((cfg.raw.get("dashboard") or {}).get("serve")) or {}), **saved_startup(cfg)}
    out = {k: opts.get(k) if opts.get(k) not in (None, "") else serve.get(k) for k in
           ("host", "port", "case", "posture", "model", "tls_cert", "tls_key")}
    if opts.get("localhost"):
        out["host"] = LOCAL
    out["host"] = normalize_host(out["host"])
    out["port"] = int(out["port"] or 8765)
    out["case"] = out["case"] or latest_case(cfg)
    out["posture"] = out["posture"] or "observe"
    rel = lambda p, d: (Path(os.path.expanduser(str(p or d))) if Path(str(p or d)).is_absolute()  # noqa: E731
                        else cfg.root / str(p or d))
    out["tls_cert"] = rel(out["tls_cert"], "secrets/tls/dashboard.crt")
    out["tls_key"] = rel(out["tls_key"], "secrets/tls/dashboard.key")
    out["run_dir"] = run_dir(cfg)
    return out


def run_dir(cfg: HarnessConfig) -> Path:
    raw = ((cfg.raw.get("dashboard") or {}).get("serve") or {}).get("run_dir") or "../run"
    p = Path(os.path.expanduser(str(raw)))
    return (p if p.is_absolute() else cfg.root / p).resolve()


def primary_address() -> str:
    """This host's main IPv4 address (the one its default route uses). No packet is sent."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def host_addresses() -> list[str]:
    """This host's own IPv4 addresses (loopback left out), the main one first: where other devices reach a dashboard
    listening on 0.0.0.0, and the addresses its certificate must name."""
    found: list[str] = []
    if shutil.which("ip"):
        for line in _out(["ip", "-o", "-4", "addr", "show", "scope", "global"]).splitlines():
            parts = line.split()
            if "inet" in parts[:-1]:
                addr = parts[parts.index("inet") + 1].split("/")[0]
                if _is_ip(addr) and not addr.startswith("127."):
                    found.append(addr)
    main = primary_address()
    if not main.startswith("127."):
        found.insert(0, main)
    return list(dict.fromkeys(found))


def latest_case(cfg: HarnessConfig) -> str:
    cases = [d for d in Path(cfg.cases_dir).glob("*") if d.is_dir() and not d.name.startswith(("_", "."))]
    return max(cases, key=lambda d: d.stat().st_mtime).name if cases else "CASE-0001"


def loopback(host: str) -> bool:
    return host in ("127.0.0.1", "localhost", "::1")


def public_url(host: str, port: int) -> str:
    """The address a browser uses for a dashboard listening on `host` (never 0.0.0.0, which is not an address to
    browse to): this host's main address when it listens on every interface."""
    if loopback(host):
        return f"http://127.0.0.1:{port}"
    shown = (host_addresses() or [LOCAL])[0] if host == ALL else host
    return f"https://{f'[{shown}]' if ':' in shown else shown}:{port}"


# ---- the host firewall ------------------------------------------------------------------------------------------------
# The firewalls the common distributions switch on: firewalld (RHEL, Rocky, Alma, Fedora, CentOS, openSUSE) and ufw
# (Ubuntu, and Debian, Kali or Mint when it is installed and enabled). Debian, Kali and Ubuntu ship with none active,
# so a dashboard on 0.0.0.0 is reachable there as it is. Rules written by hand (nftables, iptables) cannot be read
# without root, so start says nothing about them.
FIREWALL_STATE = "firewall.json"  # in run/: what start opened, so stop removes exactly that again
UFW_CONF = Path("/etc/ufw/ufw.conf")


def _tool(name: str) -> str:
    """A system tool's path, also when it lives in an sbin folder a normal user's PATH lacks (Debian, for ufw)."""
    found = shutil.which(name)
    if found:
        return found
    for d in ("/usr/sbin", "/sbin", "/usr/bin", "/bin"):
        p = Path(d) / name
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
    return ""


def firewall_closed(port: int) -> list[str]:
    """firewalld: the active zones that do not open `port`/tcp, so browsers on other devices cannot connect. [] when
    they all do, when firewalld is not running, or when it cannot tell (no permission): never a guess."""
    fc = _tool("firewall-cmd")
    if not fc:
        return []

    def run(*args: str) -> tuple[int, str]:
        code, out = 1, ""
        for _ in range(3):  # firewalld's D-Bus replies are sometimes lost ("Did not receive a reply"): ask again
            try:
                r = subprocess.run([fc, *args], capture_output=True, text=True, timeout=10)
                code, out = r.returncode, r.stdout
            except (OSError, subprocess.TimeoutExpired):
                code, out = 1, ""
            if code == 0:
                break
            time.sleep(0.3)
        return code, out

    code, state = run("--state")
    if code != 0 or state.strip() != "running":
        return []
    code, active = run("--get-active-zones")
    zones = [ln.split()[0] for ln in active.splitlines() if ln.strip() and not ln.startswith((" ", "\t"))]
    if code != 0 or not zones:
        return []
    closed = []
    for z in zones:
        code, ports = run(f"--zone={z}", "--list-ports")
        if code != 0:
            return []  # it would not say (permissions): no guess
        if not any(_covers(e, port) for e in ports.split()):
            closed.append(z)
    return closed


def _covers(spec: str, port: int) -> bool:
    """A firewall port entry (8765/tcp, 8000-9000/tcp, 8000:9000/tcp, 80,8765/tcp, 8765) opens `port` over TCP."""
    ports, _, proto = spec.partition("/")
    if proto not in ("", "tcp"):
        return False
    for part in ports.split(","):
        lo, _, hi = part.replace(":", "-").partition("-")
        if lo.isdigit() and (hi.isdigit() or not hi) and int(lo) <= port <= int(hi or lo):
            return True
    return False


def _ufw_enabled() -> bool:
    """ufw is switched on (its config file says so; a normal user can read that, though not its rules)."""
    try:
        conf = UFW_CONF.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return bool(_tool("ufw")) and re.search(r"(?mi)^\s*ENABLED\s*=\s*yes\s*$", conf) is not None


def _ufw_allows(status: str, port: int) -> bool:
    """`ufw status` output has a rule that allows `port`/tcp in (the site's own rule: never removed by stop)."""
    for line in status.splitlines():
        parts = line.split()
        if len(parts) >= 2 and "ALLOW" in parts[1:3] and _covers(parts[0], port):
            return True
    return False


def firewall_blocks(port: int) -> tuple[str, list[str]]:
    """Which firewall may keep other devices out of `port`: ("firewalld", the zones that do not open it), ("ufw", [])
    when ufw is on (its rules need root to read, so it only may), or ("", []) when none does, as far as it can tell."""
    if zones := firewall_closed(port):
        return "firewalld", zones
    if _ufw_enabled():
        return "ufw", []
    return "", []


def firewall_note(port: int, blocks: tuple[str, list[str]] | None = None) -> str:
    """A warning when the firewall may keep other devices out of the dashboard's port, with the ways in."""
    kind, zones = firewall_blocks(port) if blocks is None else blocks
    if not kind:
        return ""
    what = (f"the host firewall (firewalld, zone {', '.join(zones)}) does not open port {port}/tcp, so browsers on "
            "other devices cannot connect" if kind == "firewalld" else
            f"the host firewall (ufw) is on and may keep browsers on other devices out of port {port}/tcp (its rules "
            "need root to read)")
    return (f"{what}. Start with --open-firewall to open it while the dashboard runs (sudo asks for your password; "
            "stop closes it again), or use the SSH tunnel below.")


def _sudo(argv: list[str], interactive: bool, capture: bool = False) -> tuple[bool, str]:
    """A command through sudo. Interactive, sudo may ask for the password on this terminal; otherwise it must not
    ask (-n) and fails instead. Returns (succeeded, its output when captured)."""
    sudo = _tool("sudo")
    if not sudo or not argv[0]:
        return False, ""
    for _ in range(3):
        try:
            r = subprocess.run([sudo, *([] if interactive else ["-n"]), *argv],
                               stdin=None if interactive else subprocess.DEVNULL,
                               stdout=subprocess.PIPE if capture else subprocess.DEVNULL, text=True, timeout=120)
        except (OSError, subprocess.TimeoutExpired):
            return False, ""
        if r.returncode in (0, 1):  # done, or it said no (a wrong password is not asked for again and again)
            return r.returncode == 0, r.stdout or ""
        time.sleep(0.3)  # firewalld's D-Bus reply was lost: try again (sudo remembers the password meanwhile)
    return False, ""


def _remember_opened(rd: Path, state: dict[str, Any]) -> None:
    fd = os.open(rd / FIREWALL_STATE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(state, fh)


def open_firewall(rd: Path, port: int, kind: str, zones: list[str], interactive: bool) -> tuple[bool, str]:
    """Let other devices reach `port`/tcp until stop: (it is open now, what happened).
    firewalld: a runtime rule per zone - nothing permanent, and a reboot or a firewalld reload removes it as well.
    ufw: an `allow` rule (ufw has no runtime-only rules), added only when no rule of the site's allows the port
    already, so stop never removes one it did not add."""
    if kind == "firewalld":
        fc = _tool("firewall-cmd")
        opened = []
        for z in zones:
            if not _sudo([fc, f"--zone={z}", f"--add-port={port}/tcp"], interactive)[0]:
                break
            opened.append(z)
        if opened:  # remembered even when only part of it worked, so stop removes what was opened
            _remember_opened(rd, {"kind": "firewalld", "port": port, "zones": opened})
        if len(opened) == len(zones):
            return True, f"port {port}/tcp is open while it runs (scripts/stop.sh closes it again)"
        return False, ("sudo did not open it" + ("" if interactive else " (no terminal to ask for the password)")
                       + f"; zone {zones[len(opened)]} still blocks port {port}/tcp")
    if kind == "ufw":
        ufw = _tool("ufw") or "ufw"
        ok, status = _sudo([ufw, "status"], interactive, capture=True)
        if not ok:
            return False, "sudo did not run ufw" + ("" if interactive else " (no terminal to ask for the password)")
        if "Status: active" not in status:
            return True, "ufw is not active: nothing blocks the port"
        if _ufw_allows(status, port):
            return True, f"ufw already allows port {port}/tcp (a rule of this host's, left as it is)"
        if not _sudo([ufw, "allow", f"{port}/tcp"], interactive)[0]:
            return False, f"sudo did not add the ufw rule; ufw may still block port {port}/tcp"
        _remember_opened(rd, {"kind": "ufw", "port": port})
        return True, f"port {port}/tcp is allowed in ufw while it runs (scripts/stop.sh removes the rule again)"
    return True, ""


def close_firewall(rd: Path, interactive: bool) -> str:
    """Remove what open_firewall added (stop calls it). Returns what was done, or how to finish it by hand."""
    f = rd / FIREWALL_STATE
    try:
        fs = f.lstat()
        st = json.loads(f.read_text(encoding="utf-8"))
        port, kind = int(st["port"]), str(st.get("kind", "firewalld"))
    except (OSError, ValueError, KeyError, TypeError):
        return ""
    # what goes to sudo comes from this file: use it only if it is ours, nobody else can write it, and it holds a
    # port and zone names (never, say, port 22 or an option smuggled in as a zone)
    zones_raw = st.get("zones") or []
    bad = (stat.S_ISLNK(fs.st_mode) or (hasattr(os, "getuid") and fs.st_uid != os.getuid())
           or bool(fs.st_mode & 0o022) or not 1024 <= port <= 65535 or kind not in ("ufw", "firewalld")
           or not isinstance(zones_raw, list)
           or not all(isinstance(z, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", z) for z in zones_raw))
    if bad:
        return (f"Did not touch the firewall: {f} does not look like the one start wrote (owner, permissions or "
                "content). Check it, and remove any rule start added by hand (sudo firewall-cmd --list-ports / "
                "sudo ufw status).")
    if kind == "ufw":
        ufw = _tool("ufw") or "ufw"
        if _sudo([ufw, "delete", "allow", f"{port}/tcp"], interactive)[0]:
            f.unlink(missing_ok=True)
            return f"Removed the ufw rule for port {port}/tcp again."
        return (f"The ufw rule for port {port}/tcp is still there (ufw rules stay across reboots). Remove it with: "
                f"sudo ufw delete allow {port}/tcp")
    zones = [str(z) for z in st.get("zones") or []]
    fc = _tool("firewall-cmd")
    left = [z for z in zones if not _sudo([fc, f"--zone={z}", f"--remove-port={port}/tcp"], interactive)[0]]
    if not left:
        f.unlink(missing_ok=True)
        return f"Closed port {port}/tcp in the firewall again."
    return (f"Port {port}/tcp is still open in the firewall (zone {', '.join(left)}) until a reboot or a firewalld "
            f"reload. Close it now with: sudo firewall-cmd --zone={left[0]} --remove-port={port}/tcp")


def want_firewall(cfg: HarnessConfig, port: int, kind: str, zones: list[str], opts: dict[str, Any], ask=input,
                  interactive: bool = True) -> bool:
    """Whether this start opens the port: --open-firewall / --no-open-firewall, else the question (Enter keeps the
    last answer), else the last answer. The answer is remembered for the next start."""
    if opts.get("open_firewall") is not None:
        return bool(opts["open_firewall"])
    saved = saved_startup(cfg).get("firewall", "")
    if not interactive or opts.get("yes"):
        return saved == "open"
    d = "n" if saved == "leave" else "y"
    why = (f"the firewall (firewalld, zone {', '.join(zones)}) blocks it" if kind == "firewalld" else
           "ufw (the firewall) is on and may block it")
    after = ("stop closes it again and nothing permanent changes" if kind == "firewalld" else
             "stop removes the rule again")
    while True:
        a = ask(f"  Other devices may not reach port {port}: {why}.\n"
                f"  Open it while the dashboard runs? sudo asks for your password; {after} [{d}]: ").strip().lower() or d
        if a in ("y", "yes", "n", "no"):
            save_startup(cfg, firewall="open" if a.startswith("y") else "leave")
            return a.startswith("y")
        print("    type y or n")


def tunnel_hint(host: str, port: int) -> str:
    """How a browser on another device reaches the dashboard through SSH, with no firewall change (SSH is usually
    allowed already): the tunnel ends at this host's 127.0.0.1, where the dashboard listens in either mode."""
    import getpass

    try:
        user = getpass.getuser()
    except (KeyError, OSError):
        user = "<user>"
    where = (host_addresses() or [socket.gethostname()])[0]
    link = "the sign-in link above" if loopback(host) else f"https://127.0.0.1:{port}/login?token=<the token above>"
    return (f"run  ssh -L {port}:127.0.0.1:{port} {user}@{where}  on that device, keep it open, and open {link} "
            "there")


def wsl() -> bool:
    """Running in WSL (Windows Subsystem for Linux): its kernel release names Microsoft."""
    try:
        return "microsoft" in Path("/proc/sys/kernel/osrelease").read_text().lower()
    except OSError:
        return False


def wsl_hint(host: str, port: int) -> str:
    """Where the dashboard opens in WSL, in place of the SSH tunnel: WSL passes 127.0.0.1 through to the Windows
    browser in either networking mode, and the Windows firewall, not Linux, decides what other devices reach."""
    if loopback(host):
        return "open the sign-in link in this PC's Windows browser; other devices cannot reach this address"
    where = f"the https://127.0.0.1:{port} link" if host == ALL else "the sign-in link"
    return (f"in this PC's Windows browser, use {where}. Other devices need WSL's mirrored networking and a Hyper-V "
            f"firewall rule for port {port} (SETUP.md section 0b)")


# ---- TLS -------------------------------------------------------------------------------------------------
def cert_names(host: str) -> list[str]:
    """The names a dashboard listening on `host` is reached by: every address of this host for 0.0.0.0, else that
    address; plus 127.0.0.1, the host name and localhost (a browser on the host)."""
    addrs = host_addresses() if host == ALL else [host]
    return list(dict.fromkeys([*(f"IP:{a}" if _is_ip(a) else f"DNS:{a}" for a in addrs), "IP:127.0.0.1",
                               f"DNS:{socket.gethostname()}", "DNS:localhost"]))


def ensure_cert(cert: Path, key: Path, host: str) -> tuple[str, bool]:
    """A self-signed certificate valid for `host` (for 0.0.0.0: every address of this host); made or renewed when
    missing, expiring within 30 days, or not naming an address it is now reached by. Returns (SHA-256 fingerprint,
    renewed)."""
    if not shutil.which("openssl"):
        raise SystemExit("openssl is needed to create the dashboard's TLS certificate (or pass --localhost)")
    alt = cert_names(host)
    fresh = cert.exists() and key.exists() and _ok(["openssl", "x509", "-checkend", str(30 * 86400), "-noout",
                                                    "-in", str(cert)])
    if fresh:
        san = _out(["openssl", "x509", "-noout", "-ext", "subjectAltName", "-in", str(cert)])
        have = {x.strip().replace("IP Address:", "IP:") for x in san.replace("\n", ",").split(",")}
        fresh = all(a in have for a in alt if a.startswith("IP:") and a != "IP:127.0.0.1")
    if not fresh:
        cert.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(cert.parent, 0o700)
        name = socket.gethostname()
        old_umask = os.umask(0o077)
        try:
            r = subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                                "-nodes", "-days", "365", "-keyout", str(key), "-out", str(cert),
                                "-subj", f"/CN=Mordecai ({name})",
                                "-addext", "subjectAltName=" + ",".join(alt),
                                "-addext", "basicConstraints=critical,CA:FALSE",
                                "-addext", "extendedKeyUsage=serverAuth"], capture_output=True, text=True)
        finally:
            os.umask(old_umask)
        if r.returncode != 0:
            raise SystemExit(f"could not create the TLS certificate: {r.stderr.strip()[-400:]}")
        os.chmod(key, 0o600)
    fp = _out(["openssl", "x509", "-noout", "-fingerprint", "-sha256", "-in", str(cert)]).strip().split("=", 1)[-1]
    return fp, not fresh


def _is_ip(v: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in v else socket.AF_INET, v)
        return True
    except OSError:
        return False


def _ok(argv: list[str]) -> bool:
    return subprocess.run(argv, capture_output=True).returncode == 0


def _out(argv: list[str]) -> str:
    return subprocess.run(argv, capture_output=True, text=True).stdout


# ---- processes ---------------------------------------------------------------------------------------
def _cmdline(pid: int) -> list[str]:
    try:
        return Path(f"/proc/{pid}/cmdline").read_bytes().decode(errors="replace").split("\0")
    except OSError:
        return []


def _is_dashboard(pid: int, config: Path | None = None) -> bool:
    """A live process of this user running `mordecai ... dashboard`, with this installation's config when
    `config` is given (so a recycled pid, or another install's dashboard, is never signalled)."""
    try:
        if os.stat(f"/proc/{pid}").st_uid != os.getuid():
            return False
    except OSError:
        return False
    argv = _cmdline(pid)
    joined = " ".join(argv)
    if not (("mordecai" in joined or "mordecai" in joined) and {"dashboard", "gui"} & set(argv)):
        return False
    return config is None or _config_of(pid, argv) == config


def _config_of(pid: int, argv: list[str]) -> Path | None:
    """The harness.yaml a mordecai process runs with: --config, else $MORDECAI_CONFIG, else config/harness.yaml in its
    working directory."""
    try:
        cwd = Path(os.readlink(f"/proc/{pid}/cwd"))
        env = dict(x.split("=", 1) for x in Path(f"/proc/{pid}/environ").read_bytes().decode(errors="replace")
                   .split("\0") if "=" in x)
    except OSError:
        return None
    path = argv[argv.index("--config") + 1] if "--config" in argv[:-1] else env.get("MORDECAI_CONFIG") or "config/harness.yaml"
    p = Path(path)
    return (p if p.is_absolute() else cwd / p).resolve()


def running(cfg: HarnessConfig) -> list[int]:
    """This installation's dashboards: the one in run/dashboard.pid, plus any started by hand with the same config."""
    mine = Path(cfg.config_path).resolve() if cfg.config_path else None
    pids: list[int] = []
    for d in Path("/proc").glob("[0-9]*"):
        p = int(d.name)
        if p != os.getpid() and _is_dashboard(p, mine):
            pids.append(p)
    return pids


def _url_of(cfg: HarnessConfig) -> str:
    try:
        return json.loads((run_dir(cfg) / "dashboard.json").read_text()).get("url", "")
    except (OSError, json.JSONDecodeError):
        return ""


# ---- first-time layout -------------------------------------------------------------------------------------
MODELS_LOCAL = """# Site model profiles (git-ignored). Merged over config/models.yaml, which documents every field:
# add your own profiles here, override fields of a shipped one, set default_model, or hide one with
# `enabled: false`. Secrets stay in config/.env as ${VARIABLES}.
#
# default_model: claude-sonnet
models: {}
"""


def ensure_layout(cfg: HarnessConfig) -> list[str]:
    """Create whatever the installation needs and does not have yet: folders, and the site config files from their
    templates. Only ever creates; never overwrites, empties or deletes anything. Returns what it created."""
    made: list[str] = []
    home = cfg.root.parent.resolve()

    def folder(p: Path, mode: int) -> None:
        p = Path(p).resolve()
        if not p.exists():
            if not (p == home or home in p.parents):  # outside the install (e.g. a mounted evidence share)
                return
            p.mkdir(parents=True, mode=mode)
            os.chmod(p, mode)
            made.append(f"{p.relative_to(home)}/")

    def file(p: Path, text: str, mode: int = 0o600) -> None:
        if p.exists():
            return
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)  # O_EXCL: never replace an existing file
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        made.append(str(p.resolve().relative_to(home)))

    folder(cfg.root / "secrets", 0o700)
    folder(cfg.root / "secrets" / "tls", 0o700)
    folder(run_dir(cfg), 0o700)
    folder(Path(cfg.cases_dir), 0o750)
    folder(Path(cfg.forensics_dir), 0o750)
    for r in cfg.evidence_roots:
        folder(Path(r), 0o750)
    folder(Path(cfg.forensics.get("vault_dir") or Path(cfg.evidence_roots[0]) / "vault"), 0o700)
    folder(Path(cfg.memory_db).parent, 0o750)
    folder(Path(cfg.history_db).parent, 0o750)
    new_policy = False
    if (cfg.root / "policy.yaml").exists() and not (cfg.root / "policy.local.yaml").exists():
        file(cfg.root / "policy.local.yaml", "# Site policy: copy of policy.yaml. Fill in scope.allowed_targets and "
             "scope.protected_assets (SETUP.md section 9).\n# Git-ignored. Selected with MORDECAI_POLICY=policy.local.yaml in "
             "config/.env.\n" + (cfg.root / "policy.yaml").read_text(encoding="utf-8"))
        new_policy = True
    if (cfg.root / "env.example").exists() and not (cfg.root / ".env").exists():
        text = (cfg.root / "env.example").read_text(encoding="utf-8")
        text = re.sub(r"(?m)^MORDECAI_OPERATOR=.*$", f"MORDECAI_OPERATOR={os.environ.get('USER') or 'analyst'}", text)
        if new_policy or (cfg.root / "policy.local.yaml").exists():
            text = re.sub(r"(?m)^MORDECAI_POLICY=.*$", "MORDECAI_POLICY=policy.local.yaml               # your site's scope (git-ignored)", text)
        file(cfg.root / ".env", text)
    if (cfg.root / "models.yaml").exists():
        file(cfg.root / "models.local.yaml", MODELS_LOCAL, 0o640)
    return made


# ---- start / stop ----------------------------------------------------------------------------------------
def start(cfg: HarnessConfig, config_path: str, opts: dict[str, Any]) -> int:
    made = ensure_layout(cfg)
    if made:
        print("Set up what was missing (nothing existing was changed):\n  " + "\n  ".join(made) + "\n")
    live = running(cfg)
    if live:
        url = _url_of(cfg)
        print(f"Mordecai is already running (pid {', '.join(map(str, live))}){f' at {url}' if url else ''}.")
        if not sys.stdin.isatty():
            print("Stop it with scripts/stop.sh, then start it again for a new access token.")
            return 1
        if input("Restart it with a new access token? Signed-in browsers must sign in again and a running operation "
                 "is stopped; your data stays. [y/N] ").strip().lower() not in ("y", "yes"):
            print("Left it running.")
            return 1
        stop(cfg)
        print()
    if cfg.env_file is not None:
        from .config import secret_permission_warnings
        warns = secret_permission_warnings(cfg.env_file.path)
        if warns:
            print("Warning: secrets readable by other users (fix, then restart):\n  " + "\n  ".join(warns) + "\n")
    acct = account.default_path(cfg)
    if not account.exists(acct):
        if not sys.stdin.isatty():
            print("No dashboard account yet. Run scripts/start.sh in a terminal (it asks for a username and password),"
                  " or: mordecai account create")
            return 1
        print("First start: create the dashboard sign-in account.\n")
        if account.interactive(acct, "create") != 0:
            return 1
        print()
    if sys.stdin.isatty() and not opts.get("yes") and not opts.get("foreground_child"):
        opts = ask_startup(cfg, opts)
    s = settings(cfg, opts)
    argv = [_mordecai(), "--config", str(Path(config_path).resolve()), "dashboard", "--case", s["case"],
            "--posture", s["posture"], "--host", s["host"], "--port", str(s["port"]), "--run-dir", str(s["run_dir"])]
    if s["model"]:
        argv += ["--model", s["model"]]
    fingerprint = ""
    if not loopback(s["host"]):
        fingerprint, renewed = ensure_cert(s["tls_cert"], s["tls_key"], s["host"])
        argv += ["--tls-cert", str(s["tls_cert"]), "--tls-key", str(s["tls_key"])]
        if renewed:
            print(f"Made a new TLS certificate for {s['host']} ({s['tls_cert']}).")
    if _port_busy(s["host"], s["port"]):
        print(f"Port {s['port']} on {s['host']} is in use by another program. Free it or pass --port.")
        return 1
    rd = s["run_dir"]
    rd.mkdir(parents=True, exist_ok=True)
    os.chmod(rd, 0o700)
    (rd / "dashboard.json").unlink(missing_ok=True)
    # listening on every interface while the firewall keeps other devices out: open the port for this run, if wanted
    kind, closed = firewall_blocks(s["port"]) if s["host"] == ALL else ("", [])
    fw_status, fw_note = "", firewall_note(s["port"], (kind, closed))
    if kind and want_firewall(cfg, s["port"], kind, closed, opts, interactive=sys.stdin.isatty()):
        print(f"Opening port {s['port']}/tcp in the firewall ({kind}) while it runs (sudo may ask for your password)...",
              flush=True)
        ok, fw_status = open_firewall(rd, s["port"], kind, closed, interactive=sys.stdin.isatty())
        fw_note = "" if ok else f"could not open the firewall: {fw_status}. {fw_note}"
        fw_status = fw_status if ok else ""
    env = {k: v for k, v in os.environ.items() if k != "MORDECAI_DASHBOARD_TOKEN"}
    if opts.get("foreground"):
        os.execve(argv[0], argv, env)  # serve() prints the link and token; Ctrl+C stops it
    log = rd / "dashboard.log"
    if log.exists():
        os.replace(log, rd / "dashboard.log.1")
    fd = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as out:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, env=env,
                                cwd=str(cfg.root.parent), start_new_session=True, close_fds=True)
    (rd / "dashboard.pid").write_text(str(proc.pid))
    print(f"Starting Mordecai (case {s['case']}, posture {s['posture'].upper()})"
          f" - connectors take a few seconds...", flush=True)
    state = None
    deadline = time.time() + READY_TIMEOUT_S
    while time.time() < deadline:
        if proc.poll() is not None:
            tail = log.read_text(errors="replace").strip().splitlines()[-15:]
            print("It stopped during start-up. Last lines of run/dashboard.log:\n  " + "\n  ".join(tail))
            (rd / "dashboard.pid").unlink(missing_ok=True)
            if closed_again := close_firewall(rd, interactive=sys.stdin.isatty()):
                print(closed_again)
            return 1
        try:
            st = json.loads((rd / "dashboard.json").read_text())
            if st.get("pid") == proc.pid:
                state = st
                break
        except (OSError, json.JSONDecodeError):
            pass
        time.sleep(0.5)
    if not state:
        print(f"Not ready after {READY_TIMEOUT_S}s; it is still starting. Check run/dashboard.log, or stop it with "
              f"scripts/stop.sh.")
        return 1
    conn = state.get("connectors") or {}
    ok = sum(1 for v in conn.values() if str(v).startswith("connected"))
    # listening on every interface: the other addresses work too, and so does 127.0.0.1 from this host
    also = ([f"https://{a}:{s['port']}" for a in host_addresses()[1:]] + [f"https://127.0.0.1:{s['port']}"]
            if s["host"] == ALL else [])
    print(f"""
  Mordecai is running (pid {proc.pid})
  Case {state['case']} · model {state['model']} · posture {str(state['posture']).upper()} · connectors {ok}/{len(conn)} connected

  Sign in:       {state['url']}/login?token={state['token']}
""" + "".join(f"""                 {u}/login?token={state['token']}
""" for u in also) + f"""  Access token:  {state['token']}
                 New at every start; the previous one no longer works. Keep it private.
  Then enter your username and password.
""" + (f"""  Certificate:   self-signed. Your browser warns once; check this SHA-256 fingerprint matches:
                 {fingerprint}
""" if fingerprint else "") + f"""
  Log: {log}     Stop: scripts/stop.sh
""")
    if fw_status:
        print(f"  Firewall:      {fw_status}")
    if fw_note:
        print(f"  note: {fw_note}")
    if wsl():
        print(f"  WSL: {wsl_hint(s['host'], s['port'])}")
    elif s["host"] == LOCAL or fw_note:  # other devices cannot connect directly: the way in that needs no change
        print(f"  From another device through SSH (no firewall change): {tunnel_hint(s['host'], s['port'])}")
    for name, v in conn.items():
        if not str(v).startswith("connected"):
            print(f"  note: connector {name}: {v}")
    if note := policy_drift_note(cfg):
        print(f"  note: {note}")
    try:
        why = cfg.model(state.get("model") or None).problem()
    except KeyError as e:
        why = str(e)
    if why:
        print(f"  note: the model {state.get('model')} is not set up yet: {why}.\n"
              "        Choose a ready one in the dashboard's model picker, or set it up (SETUP.md section 1).")
    return 0


def stop(cfg: HarnessConfig) -> int:
    rd = run_dir(cfg)
    pids = running(cfg)
    if not pids:
        print("Mordecai is not running.")
        (rd / "dashboard.pid").unlink(missing_ok=True)
        (rd / "dashboard.json").unlink(missing_ok=True)
        if closed := close_firewall(rd, interactive=sys.stdin.isatty()):  # e.g. after a --foreground run
            print(closed)
        return 0
    for p in pids:
        try:
            os.kill(p, signal.SIGTERM)  # a clean shutdown: audit log and chat history are closed properly
        except ProcessLookupError:
            pass
    deadline = time.time() + STOP_TIMEOUT_S
    while time.time() < deadline and any(_is_dashboard(p) for p in pids):
        time.sleep(0.3)
    forced = [p for p in pids if _is_dashboard(p)]  # the same processes, if they are still there
    for p in forced:
        try:
            if os.getpgid(p) == p:  # started by start.sh in its own process group: take its connectors with it
                os.killpg(p, signal.SIGKILL)
            else:  # started by hand inside a shell's group: never signal the shell
                os.kill(p, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    (rd / "dashboard.pid").unlink(missing_ok=True)
    (rd / "dashboard.json").unlink(missing_ok=True)  # the old access token is gone with it
    print(f"Stopped Mordecai (pid {', '.join(map(str, pids))})"
          + (f"; had to force pid {', '.join(map(str, forced))}" if forced else "")
          + ". Your cases, conversations, memory, skills and audit logs are untouched.")
    if closed := close_firewall(rd, interactive=sys.stdin.isatty()):
        print(closed)
    return 0


def _mordecai() -> str:
    exe = Path(sys.executable).with_name("mordecai")
    return str(exe) if exe.exists() else (shutil.which("mordecai") or "mordecai")


def _port_busy(host: str, port: int) -> bool:
    """True when something already listens where the dashboard would: tried by binding, as the server will (with
    SO_REUSEADDR, so connections still closing from a previous run do not count). 0.0.0.0 overlaps every address."""
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(fam, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, port))
        except OSError:
            return True
    return False
