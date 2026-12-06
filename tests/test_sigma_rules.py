"""The community Sigma rules on this host: search them, and use one by its id."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mordecai import sigma_rules  # noqa: E402
from mordecai.case import Case  # noqa: E402
from mordecai.config import _with_sigma_rules  # noqa: E402
from mordecai.tools.forensics import Forensics  # noqa: E402

CERTUTIL = ("title: Certutil download\nid: 19b08b1c-861d-4e75-a1ef-ea0c1baf202b\nstatus: test\nlevel: high\n"
            "tags: [attack.command-and-control, attack.t1105]\nlogsource: {product: windows, category: process_creation}\n"
            "detection:\n  sel:\n    Image|endswith: '\\certutil.exe'\n    CommandLine|contains: urlcache\n  condition: sel\n")
RUNDLL = ("title: Rundll32 without arguments\nid: 1775e15e-b61b-4d14-a1a3-80981298085a\nlevel: critical\n"
          "tags: [attack.t1218.011]\nlogsource: {product: windows, category: process_creation}\n"
          "detection:\n  sel:\n    Image|endswith: '\\rundll32.exe'\n  condition: sel\n")
CURL = ("title: Curl run\nid: 0f6c2c55-9a43-4f1e-8d7b-3b2e1c4d5a66\nlevel: high\ntags: [attack.t1105]\n"
        "logsource: {product: linux, category: process_creation}\n"
        "detection:\n  sel:\n    process.executable|endswith: /curl\n  condition: sel\n")


def pack(tmp_path: Path) -> Path:
    root = tmp_path / "sigma"
    for name, text in (("windows/a.yml", CERTUTIL), ("windows/b.yml", RUNDLL), ("linux/c.yml", CURL),
                       ("broken.yml", "title: [unclosed\n")):
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    return root


def test_search_filters_and_order(tmp_path):
    root = str(pack(tmp_path))

    def ids(**kw):
        return [r["id"][:8] for r in sigma_rules.search(root, **kw)["rules"]]

    assert ids(technique="T1218") == ["1775e15e"]  # a technique finds its sub-techniques
    assert ids(technique="attack.t1105", logsource="windows") == ["19b08b1c"]
    assert ids(query="CERTUTIL urlcache") == ["19b08b1c"]  # every word, any case
    assert ids(query="certutil curl") == []
    assert ids(logsource="process_creation") == ["1775e15e", "19b08b1c", "0f6c2c55"]  # critical first, then by title
    hit = sigma_rules.search(root, query="rundll32")["rules"][0]
    assert hit["attack"] == ["t1218.011"] and hit["logsource"] == "windows/process_creation" and hit["path"] == "windows/b.yml"
    assert sigma_rules.find("", "19b08b1c-861d-4e75-a1ef-ea0c1baf202b") is None  # no folder: never the working folder


def test_tools_take_a_rule_by_id(tmp_path):
    root = pack(tmp_path)
    (tmp_path / "ev").mkdir()
    f = Forensics({"sigma_rules_dir": str(root)}, [tmp_path / "ev"], Case(tmp_path / "cases", "SIG-1"))
    got = json.loads(f.sigma_search(id="19B08B1C-861D-4E75-A1EF-EA0C1BAF202B"))
    assert got["path"] == "windows/a.yml" and "urlcache" in got["rule"]
    assert f._rule_file(" 19b08b1c-861d-4e75-a1ef-ea0c1baf202b ") == root / "windows/a.yml"
    with pytest.raises(FileNotFoundError):
        f._rule_file("00000000-0000-0000-0000-000000000000")
    assert f.sigma_search().startswith("ERROR")  # no criteria
    bare = Forensics({}, [tmp_path / "ev"], Case(tmp_path / "cases", "SIG-2"))
    assert "rules fetch sigma" in bare.sigma_search(query="certutil")
    servers = _with_sigma_rules({"so": {"module": "m", "env": None}, "web": {"url": "u"}}, str(root))
    assert servers == {"so": {"module": "m", "env": {"MORDECAI_SIGMA_RULES": str(root)}}, "web": {"url": "u"}}


def test_chainsaw_gets_the_level_floor(tmp_path, monkeypatch):
    """chainsaw loads only the rules at or above min_level, as hayabusa does with -m."""
    import asyncio

    from mordecai.tools import forensics
    root = pack(tmp_path)
    (tmp_path / "ev").mkdir()
    (tmp_path / "ev" / "a.evtx").write_bytes(b"")
    f = Forensics({"sigma_rules_dir": str(root)}, [tmp_path / "ev"], Case(tmp_path / "cases", "SIG-3"))
    monkeypatch.setattr(forensics.shutil, "which", lambda c: "/x/chainsaw" if c == "chainsaw" else None)
    seen: list = []

    async def fake_run(argv, timeout=None, cwd=None):
        seen.append(argv)
        return ""

    monkeypatch.setattr(f, "_run", fake_run)

    def levels(*min_level):
        asyncio.run(f.evtx_hunt(str(tmp_path / "ev" / "a.evtx"), *min_level))
        return [seen[-1][i + 1] for i, a in enumerate(seen[-1]) if a == "--level"]

    assert levels() == ["critical", "high", "medium"]  # the default floor
    assert levels("high") == ["critical", "high"]
    assert levels("informational")[-1] == "info"  # chainsaw's name for it
