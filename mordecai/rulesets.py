"""Rules and reference data the tools read, kept on this host so nothing is downloaded while the harness runs.

config/rules.yaml lists the sets (YARA, Sigma and capa rules, MITRE ATT&CK, Volatility symbols, nuclei templates,
the LOLBAS, GTFOBins and LOOBins lists):
where each comes from and where it goes under data/. Each is fetched once - by scripts/install.sh, which asks about
each, or `mordecai rules` - from its source, an internal mirror or a local path. An air-gapped host gets them from a
bundle made on a connected host (`mordecai rules bundle`, then `mordecai rules import` here). data/rules.lock.json
records what is installed: where it came from, the SHA-256 of what was downloaded, and when.

A download shows its progress, fails when no byte has come for STALL seconds, and fails when it takes longer than the
set's `timeout` (seconds, config/rules.yaml): a slow or stalled link ends with a message, never a silent wait.

The optional third-party programs in config/local-tools.yaml (`mordecai local-tools`) use the same machinery: a set's
`sha256` pins what it downloads (anything else is refused before it is installed), `url` and `sha256` can differ per
CPU architecture, `files` makes one set of several archives, and `bin` names the program in it, which must be a Linux
program built for this machine and is the only file made executable.
"""

from __future__ import annotations

import fnmatch
import io
import json
import os
import platform
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Callable, TextIO

import httpx

from . import lotl_catalog
from .config import load_yaml
from .toolspecs import sha256_file

LOCK = "rules.lock.json"
STALL = 60            # seconds without a byte before a download fails
TIMEOUT = 1800        # a set's whole download, unless its spec sets `timeout`
CHUNK = 1 << 20


class TooSlow(OSError):
    """A download that went past its time limit. It fails that set only."""


class Progress:
    """One line per download: MiB received of the total, and the rate. Redrawn in place on a terminal, a line about
    every 10% otherwise (a log or a pipe)."""

    def __init__(self, label: str, out: TextIO | None = None) -> None:
        self.label, self.out = label, out if out is not None else sys.stderr
        self.tty = bool(getattr(self.out, "isatty", lambda: False)())
        self.start = self.last = time.monotonic()
        self.step = -1
        self.shown = False

    def update(self, done: int, total: int | None) -> None:
        now = time.monotonic()
        if self.tty:
            if now - self.last < 0.5:
                return
        else:
            step = done * 10 // total if total else int(now - self.start) // 30
            if step == self.step:
                return
            self.step = step
        self.last = now
        rate = done / max(now - self.start, 1e-6) / 1048576
        size = f"{done / 1048576:.0f} of {total / 1048576:.0f} MiB" if total else f"{done / 1048576:.0f} MiB"
        line = f"    {self.label}: {size}, {rate:.1f} MiB/s"
        self.out.write(f"\r{line:<70}" if self.tty else line + "\n")
        self.out.flush()
        self.shown = True

    def note(self, text: str) -> None:
        self.end()
        self.out.write(f"    {self.label}: {text}\n")
        self.out.flush()

    def end(self) -> None:
        if self.tty and self.shown:
            self.out.write("\n")
            self.out.flush()
        self.shown = False


def sources(config_dir: Path, kind: str = "rules") -> dict[str, dict[str, Any]]:
    """The sets in config/<kind>.yaml (rules, local-tools), with config/<kind>.local.yaml merged over them by name
    (enabled: false drops one)."""
    sets: dict[str, dict[str, Any]] = {}
    for f in (config_dir / f"{kind}.yaml", config_dir / f"{kind}.local.yaml"):
        if f.exists():
            for name, spec in ((load_yaml(f) or {}).get("sets") or {}).items():
                sets[str(name)] = {**sets.get(str(name), {}), **(spec or {})}
    return {k: v for k, v in sets.items() if v.get("enabled", True) is not False}


def data_dir(cfg: Any) -> Path:
    return (Path(cfg.root) / ".." / "data").resolve()


def _dest(data: Path, dest: str) -> Path:
    """A set's place under data/: relative, never out of it."""
    p = PurePosixPath(str(dest))
    if not str(dest) or p.is_absolute() or ".." in p.parts:
        raise ValueError(f"dest {dest!r}: a relative path under data/")
    return data.joinpath(*p.parts)


def lock(data: Path) -> dict[str, Any]:
    try:
        d = json.loads((data / LOCK).read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_lock(data: Path, entries: dict[str, Any]) -> None:
    data.mkdir(parents=True, exist_ok=True)
    tmp = data / (LOCK + ".tmp")
    tmp.write_text(json.dumps(entries, indent=1, sort_keys=True), encoding="utf-8")
    os.replace(tmp, data / LOCK)


def installed(data: Path, spec: dict[str, Any]) -> bool:
    d = _dest(data, spec["dest"])
    return d.is_file() or (d.is_dir() and any(d.iterdir()))


def unavailable(spec: dict[str, Any]) -> str:
    """Why a set cannot be fetched on this host (capa rules without capa installed, no download for this CPU), or ""."""
    try:
        for item in _items(spec):
            _url(item)
    except ValueError as e:
        return str(e)
    return ""


ELF_MACHINE = {"x86_64": 62, "aarch64": 183}  # e_machine in an ELF header


def machine() -> str:
    """This host's CPU architecture as release files name it (x86_64, aarch64)."""
    m = platform.machine().lower()
    return {"amd64": "x86_64", "arm64": "aarch64"}.get(m, m)


def _for_machine(value: Any, what: str) -> Any:
    """A spec value, or {architecture: value} for downloads that differ per CPU."""
    if not isinstance(value, dict):
        return value
    if machine() not in value:
        raise ValueError(f"no {what} for this machine ({machine()}); there is one for {', '.join(value)}")
    return value[machine()]


def _items(spec: dict[str, Any]) -> list[dict[str, Any]]:
    """The downloads a set is made of: the set itself, or each of its `files` (each unpacked into a folder named after
    its archive), which take the set's other keys (version, strip, format) unless they give their own."""
    return [{**spec, **f} for f in spec["files"]] if spec.get("files") else [spec]


def _check_program(path: Path) -> None:
    """A set's program must be a Linux (ELF) program for this machine: anything else is refused, not made executable."""
    with open(path, "rb") as fh:
        head = fh.read(20)
    if len(head) < 20 or head[:4] != b"\x7fELF":
        raise ValueError(f"{path.name} is not a Linux program (ELF)")
    if int.from_bytes(head[18:20], "little" if head[5] == 1 else "big") != ELF_MACHINE.get(machine()):
        raise ValueError(f"{path.name} is built for another CPU than this {machine()} host")


def _program(built: Path, name: str, spec: dict[str, Any]) -> str:
    """The path under data/ of the program the set's `bin` names ("" without one), checked and made executable."""
    if not spec.get("bin"):
        return ""
    pattern = str(spec["bin"]).replace("{version}", str(spec.get("version", "")))
    hits = sorted(p for p in built.rglob(pattern) if p.is_file())
    if not hits:
        raise ValueError(f"{name}: no program {pattern} in its files")
    _check_program(hits[0])
    os.chmod(hits[0], 0o755)
    return (PurePosixPath(str(spec["dest"])) / hits[0].relative_to(built).as_posix()).as_posix()


def _url(spec: dict[str, Any]) -> str:
    url = str(_for_machine(spec["url"], "download")).replace("{version}", str(spec.get("version", "")))
    if "{capa}" in url:
        from importlib.metadata import PackageNotFoundError, version
        try:
            url = url.replace("{capa}", version("flare-capa"))
        except PackageNotFoundError:
            raise ValueError("needs the installed capa's version: install it first (scripts/install.sh --forensics), "
                             "or set url in config/rules.local.yaml") from None
    return url


def _download(url: str, to: Path, transport: Any = None, limit: float = TIMEOUT,
              progress: Progress | None = None) -> None:
    """From the network (http/https), or a copy of a local path or file:// URL (a mounted share, a mirror on disk).
    Fails after STALL seconds without a byte, or after `limit` seconds in all."""
    deadline = time.monotonic() + limit

    def check(done: int, total: int | None) -> None:
        if progress:
            progress.update(done, total)
        if time.monotonic() > deadline:
            got = f"{done / 1048576:.0f}" + (f" of {total / 1048576:.0f}" if total else "")
            raise TooSlow(f"{url}: not done after {limit:.0f} s ({got} MiB came). A slow link: raise `timeout` for "
                          f"this set in config/rules.local.yaml, use a mirror, or bring it in a bundle")

    if url.startswith(("http://", "https://")):
        with httpx.Client(follow_redirects=True, timeout=httpx.Timeout(STALL, connect=30), transport=transport) as c:
            with c.stream("GET", url) as r:
                r.raise_for_status()
                total = int(r.headers["content-length"]) if r.headers.get("content-length", "").isdigit() else None
                done = 0
                with open(to, "wb") as fh:
                    for chunk in r.iter_bytes():  # as it arrives: a fixed size would wait for it
                        fh.write(chunk)
                        done += len(chunk)
                        check(done, total)
    else:
        src = Path(os.path.expanduser(url.removeprefix("file://")))
        total, done = src.stat().st_size, 0
        with open(src, "rb") as i, open(to, "wb") as o:
            while chunk := i.read(CHUNK):
                o.write(chunk)
                done += len(chunk)
                check(done, total)


def _member(name: str, strip: str) -> PurePosixPath | None:
    """An archive member's path inside the set (its top folder dropped when it matches `strip`), or None for one that
    would land outside it."""
    p = PurePosixPath(name)
    if p.is_absolute() or ".." in p.parts or not p.parts:
        return None
    if strip and len(p.parts) > 1 and fnmatch.fnmatchcase(p.parts[0], strip):
        p = PurePosixPath(*p.parts[1:])
    return p


def _write(into: Path, rel: PurePosixPath, src: Any) -> None:
    target = into.joinpath(*rel.parts)
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "wb") as fh:
        shutil.copyfileobj(src, fh)


def _extract(archive: Path, fmt: str, into: Path, strip: str = "", under: str = "") -> int:
    """Regular files only (no links, devices or paths that climb out); `under`: only members below this folder."""
    top = PurePosixPath(under).parts if under else ()

    def keep(name: str) -> PurePosixPath | None:
        rel = _member(name, strip)
        if rel is None or rel.parts[:len(top)] != top:  # equal: a one-file set (a bundle's attack JSON)
            return None
        return PurePosixPath(*rel.parts[len(top):])

    n = 0
    if fmt == "zip":
        with zipfile.ZipFile(archive) as z:
            for info in z.infolist():
                if info.is_dir() or stat.S_ISLNK(info.external_attr >> 16):
                    continue
                if (rel := keep(info.filename)) is not None:
                    with z.open(info) as src:
                        _write(into, rel, src)
                    n += 1
        return n
    with tarfile.open(archive, "r:*") as tf:
        for m in tf:
            if m.isfile() and (rel := keep(m.name)) is not None:
                _write(into, rel, tf.extractfile(m))
                n += 1
    return n


def _check_attack(path: Path) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("type") != "bundle" or not any(o.get("type") == "x-mitre-collection" for o in data.get("objects") or []):
        raise ValueError("not an ATT&CK STIX bundle (no x-mitre-collection object)")


def _remove(p: Path) -> None:
    if p.is_dir() and not p.is_symlink():
        shutil.rmtree(p)
    elif p.exists() or p.is_symlink():
        p.unlink()


def _place(dest: Path, built: Path) -> None:
    """Replace the set's folder or file with the one just built."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    old = dest.with_name(dest.name + ".old")
    _remove(old)  # left by a run that stopped half-way
    if dest.exists() or dest.is_symlink():
        os.replace(dest, old)
    os.replace(built, dest)
    _remove(old)


def fetch(data: Path, name: str, spec: dict[str, Any], transport: Any = None,
          out: TextIO | None = None) -> dict[str, Any]:
    """Download (or copy) one set and install it under data/, showing progress on `out` (default stderr). A file that
    does not match its pinned sha256, or a `bin` that is not a program for this machine, installs nothing.
    Returns its lock entry."""
    items = _items(spec)
    urls = [_url(i) for i in items]
    limit = float(spec.get("timeout") or TIMEOUT)
    progress = Progress(name, out)
    dest = _dest(data, spec["dest"])
    data.mkdir(parents=True, exist_ok=True)
    shas: list[str] = []
    with tempfile.TemporaryDirectory(dir=data, prefix=".fetch-") as tmp:
        built = Path(tmp) / "set"
        for n, (item, url) in enumerate(zip(items, urls)):
            if item.get("require_sha256") and not item.get("sha256"):
                raise ValueError(f"{url}: no pinned sha256, so it is not downloaded")
            got = Path(tmp) / f"download-{n}"
            try:
                _download(url, got, transport, limit, progress)
            finally:
                progress.end()
            sha = sha256_file(got)
            if (want := str(_for_machine(item.get("sha256") or "", "pinned sha256")).lower()) and sha != want:
                raise ValueError(f"{url}: SHA-256 is {sha}, not the pinned {want}, so nothing was installed. The file "
                                 "changed upstream or on the way: check the new release before you update the pin (sha256 "
                                 "in a config/*.local.yaml)")
            shas.append(sha)
            fmt = item.get("format") or ("zip" if url.endswith(".zip") else "tar.gz" if url.endswith((".tar.gz", ".tgz"))
                                         else "file")
            if fmt == "file":
                if item.get("check") == "attack":
                    _check_attack(got)
                elif item.get("check") == "lotl":
                    lotl_catalog.load(got)
                built = got
                continue
            into = built / PurePosixPath(url.split("?")[0]).name.split(".")[0] if len(items) > 1 else built
            progress.note("extracting")
            if not _extract(got, fmt, into, str(item.get("strip") or ""), str(item.get("under") or "")):
                raise ValueError(f"{url}: no files in the archive")
        prog = _program(built, name, spec)
        _place(dest, built)
    entry = {"dest": spec["dest"], "url": urls[0] if len(urls) == 1 else urls,
             "sha256": shas[0] if len(shas) == 1 else shas, "fetched": datetime.now(timezone.utc).isoformat()[:19] + "Z",
             **({"version": str(spec["version"])} if spec.get("version") else {}), **({"bin": prog} if prog else {})}
    _save_lock(data, {**lock(data), name: entry})
    return entry


def bundle(data: Path, sets: dict[str, dict[str, Any]], out: Path, names: list[str] | None = None) -> tuple[list[str], str]:
    """One file with the installed sets (all, or `names`) and their lock entries, for an air-gapped host.
    Returns (sets bundled, the bundle's SHA-256)."""
    have = [n for n, s in sets.items() if installed(data, s)]
    chosen = names or have
    if missing := [n for n in chosen if n not in have]:
        raise ValueError(f"not installed here, so not bundled: {', '.join(missing)}")
    if not chosen:
        raise ValueError("no sets are installed here: fetch them first (mordecai rules fetch)")
    lk = lock(data)
    entries = {n: {**lk.get(n, {}), "dest": sets[n]["dest"]} for n in chosen}
    with tarfile.open(out, "w:gz") as tf:
        for n in chosen:
            tf.add(_dest(data, sets[n]["dest"]), arcname=f"data/{sets[n]['dest']}")
        raw = json.dumps(entries, indent=1, sort_keys=True).encode()
        info = tarfile.TarInfo(LOCK)
        info.size = len(raw)
        tf.addfile(info, io.BytesIO(raw))
    return chosen, sha256_file(out)



def age_days(entry: dict[str, Any], now: datetime | None = None) -> int | None:
    """Days since a set was fetched (an imported bundle keeps the date its maker fetched it), or None if unknown."""
    try:
        when = datetime.fromisoformat(str(entry.get("fetched") or entry.get("imported")))
    except ValueError:
        return None
    return ((now or datetime.now(timezone.utc)) - when).days


def stale(data: Path, sets: dict[str, dict[str, Any]]) -> str:
    """A note naming the installed sets older than their `refresh_days` (config/rules.yaml), or "". Dates only: nothing
    is looked up on the network."""
    lk = lock(data)
    old = {n: d for n, s in sets.items() if s.get("refresh_days") and n in lk
           and (d := age_days(lk[n])) is not None and d > int(s["refresh_days"])}
    return (f"older than their refresh_days: {', '.join(f'{n} ({d} days)' for n, d in old.items())} - "
            f"mordecai rules fetch {' '.join(old)} (air-gapped: import a newer bundle)") if old else ""


GITHUB_RELEASE = re.compile(r"https://github\.com/([\w.-]+/[\w.-]+)/releases/download/v?\{version\}/")


def outdated(sets: dict[str, dict[str, Any]], transport: Any = None) -> list[str]:
    """One line for each pinned set that has moved upstream (empty: every pin is current). A versioned set on GitHub
    releases: its latest release. One without a version (the EZ tools' links): each file is downloaded into a temporary
    folder and its SHA-256 compared with the pin - nothing is installed. For a connected maintenance host or CI
    (scripts/check_pins.py), never the harness at run time."""
    token = os.environ.get("GITHUB_TOKEN")  # sent to the GitHub API only: more lookups an hour
    out: list[str] = []
    with httpx.Client(transport=transport, timeout=60, follow_redirects=True) as http:
        for name, spec in sets.items():
            if spec.get("version"):
                urls = spec["url"].values() if isinstance(spec["url"], dict) else [spec["url"]]
                repo = next((m[1] for u in urls if (m := GITHUB_RELEASE.match(str(u)))), None)
                if not repo:
                    out.append(f"{name}: not checked (its url is not a GitHub release)")
                    continue
                r = http.get(f"https://api.github.com/repos/{repo}/releases/latest",
                             headers={"Authorization": f"Bearer {token}"} if token else {})
                r.raise_for_status()
                if (latest := str(r.json()["tag_name"]).removeprefix("v")) != str(spec["version"]):
                    out.append(f"{name}: pinned {spec['version']}, latest release {latest} (github.com/{repo}/releases)")
                continue
            for item in _items(spec):
                url, want = _url(item), str(_for_machine(item.get("sha256") or "", "pinned sha256")).lower()
                with tempfile.TemporaryDirectory() as tmp:
                    _download(url, Path(tmp) / "f", transport)
                    if (sha := sha256_file(Path(tmp) / "f")) != want:
                        out.append(f"{name}: {url} changed upstream (sha256 now {sha})")
    return out

def import_bundle(data: Path, path: Path, sha256: str = "", sets: dict[str, dict[str, Any]] | None = None) -> list[str]:
    """Install the sets in a bundle made by bundle() on another host. Nothing is downloaded. `sets` is this host's
    catalogue: it decides which sets come in, where they go and which file is a program, never the bundle's own list.
    Everything is checked before the first set is placed."""
    got, sets = sha256_file(Path(path)), sets or {}
    if sha256 and got != sha256.lower():
        raise ValueError(f"{path}: SHA-256 is {got}, not {sha256}: the file changed on the way")
    data.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "r:*") as tf:
        if (size := sum(m.size for m in tf)) > shutil.disk_usage(data).free // 2:
            raise ValueError(f"{path}: it unpacks to {size >> 20} MiB, more than half of the free disk space here: free "
                             "some space first, or bundle fewer sets")
        member = tf.extractfile(LOCK) if LOCK in tf.getnames() else None
        entries = json.loads(member.read()) if member else None
    if not isinstance(entries, dict) or not entries:
        raise ValueError(f"{path}: not a rules bundle (no {LOCK} inside)")
    if unknown := [n for n, e in entries.items()
                   if n not in sets or not isinstance(e, dict) or e.get("dest") != sets[n]["dest"]]:
        raise ValueError(f"{path}: nothing was imported, because this host's catalogue does not list "
                         f"{', '.join(map(repr, unknown))} (or keeps it in another place). Rule sets come in with "
                         "`mordecai rules import`, programs with `mordecai local-tools import`. Otherwise use the "
                         "same version of Mordecai on both hosts, add your own sets to config/rules.local.yaml (programs: "
                         "config/local-tools.local.yaml) here too, or bundle only the sets this host knows "
                         "(name them after the bundle's file name)")
    for name in (n for n in entries if sets[n].get("require_sha256")):  # programs: only the bundle's own hash proves them
        if not sha256:
            raise ValueError(f"{path}: nothing was imported, because it brings programs ({name}) and only its SHA-256 "
                             "shows that they are unchanged. Give it with --sha256 <hex>: `mordecai local-tools bundle` "
                             "printed it on the host that made the bundle (sha256sum on the file there shows it again)")
        pins = [str(_for_machine(i.get("sha256") or "", "pinned sha256")).lower() for i in _items(sets[name])]
        if entries[name].get("sha256") != (pins[0] if len(pins) == 1 else pins):
            raise ValueError(f"{path}: nothing was imported, because its {name} is not the download pinned here for "
                             f"{machine()} (version or CPU differs, or it was not fetched by Mordecai). Fetch and bundle "
                             "it with the same version of Mordecai and the same config/local-tools.local.yaml as here")
    with tempfile.TemporaryDirectory(dir=data, prefix=".import-") as tmp:
        for name, entry in entries.items():
            built = Path(tmp) / name
            if not _extract(Path(path), "tar.gz", built, under=f"data/{entry['dest']}"):
                raise ValueError(f"{path}: {name} has no files in the bundle")
            if (prog := _program(built, name, sets[name])) != entry.get("bin", ""):
                raise ValueError(f"{path}: nothing was imported, because {name}'s program {entry.get('bin')} is not the one "
                                 f"this host's catalogue names ({prog or 'none'})")
            entry["imported"] = datetime.now(timezone.utc).isoformat()[:19] + "Z"
        for name, entry in entries.items():
            _place(_dest(data, entry["dest"]), Path(tmp) / name)  # a one-file set was extracted as that file
    _save_lock(data, {**lock(data), **entries})
    return list(entries)


def setup(data: Path, sets: dict[str, dict[str, Any]], ask: Callable[[str], str] = input,
          say: Callable[[str], None] = print, transport: Any = None, out: TextIO | None = None,
          kind: str = "rules") -> int:
    """The installer's decision gates: for each set not installed yet, ask whether to fetch it now (Enter takes the
    set's default). A set this host cannot fetch yet is passed over with the reason, and not asked about. Ctrl-C
    during a download skips that set; at a question it ends the questions. A source that cannot be reached ends the
    questions with how to bring the sets in by hand. Returns how many sets failed."""
    failed = 0
    for name, spec in sets.items():
        if installed(data, spec):
            say(f"  ok    {name}: {_dest(data, spec['dest'])}")
            continue
        if why := unavailable(spec):
            say(f"  skip  {name}: {why}")
            continue
        default = bool(spec.get("default"))
        q = (f"  Download {name}: {spec.get('what', '')} ({spec.get('size', 'size unknown')}; "
             f"{spec.get('license', 'license: see the source')})? [{'Y/n' if default else 'y/N'}] ")
        try:
            a = ask(q).strip().lower()
        except (KeyboardInterrupt, EOFError):
            say(f"\n  stopped: no more sets asked about (later: mordecai {kind} setup)")
            return failed
        if not (a.startswith("y") or (not a and default)):
            say(f"  skip  {name} (later: mordecai {kind} fetch {name})")
            continue
        try:
            fetch(data, name, spec, transport, out)
            say(f"  ok    {name}: {_dest(data, spec['dest'])}")
        except KeyboardInterrupt:
            failed += 1
            say(f"\n  skip  {name}: stopped (Ctrl-C); nothing was changed. Later: mordecai {kind} fetch {name}")
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ProxyError) as e:  # no route to the source
            say(f"  FAIL  {name}: cannot reach {spec.get('url')}: {type(e).__name__}: {e}")
            say(f"  No internet here? Make a bundle on a connected host (mordecai {kind} fetch, then mordecai {kind} "
                f"bundle FILE) and run mordecai {kind} import FILE here, or point url at a local mirror in "
                f"config/{kind}.local.yaml.")
            return failed + 1
        except (ValueError, OSError, httpx.HTTPError) as e:  # this set only: a stall, too slow, a 404, a bad archive
            failed += 1
            say(f"  FAIL  {name}: {type(e).__name__}: {e}")
    return failed
