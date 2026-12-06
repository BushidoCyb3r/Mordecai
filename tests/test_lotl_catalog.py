"""LOLBAS, GTFOBins and LOOBins kept on this host: the download check and the lookup."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mordecai import lotl_catalog, rulesets  # noqa: E402
from mordecai.case import Case  # noqa: E402
from mordecai.tools.forensics import Forensics  # noqa: E402

LOLBAS = [{"Name": "Certutil.exe", "Description": "Certificate tool", "url": "https://lolbas.example/Certutil/",
           "Commands": [{"Command": "certutil.exe -urlcache -f {REMOTEURL} {PATH}", "Description": "Download a file",
                         "Usecase": "Download", "Category": "Download", "Privileges": "User", "MitreID": "T1105"},
                        {"Command": "certutil -decode {PATH} {PATH}", "Description": "Decode", "Category": "Decode",
                         "MitreID": "T1140"}],
           "Full_Path": [{"Path": "C:\\Windows\\System32\\certutil.exe"}], "Detection": [{"Sigma": "https://sigma.example/1"}]},
          {"Name": "Rundll32.exe", "Description": "Runs DLLs", "Commands": [
              {"Command": "rundll32.exe {PATH},Entry", "Category": "Execute", "MitreID": "T1218.011"}]}]
GTFOBINS = {"functions": {"download": {"mitre": ["T1105"]}, "shell": {"mitre": ["T1059"]}},
            "contexts": {"unprivileged": {}, "sudo": {}},
            "executables": {"curl": {"functions": {"download": [{"code": "curl http://x/y -o z",
                                                                 "contexts": {"unprivileged": None, "sudo": None}}]}},
                            "mawk": {"functions": {"shell": [{"code": "mawk 'BEGIN {system(\"/bin/sh\")}'",
                                                              "contexts": {"unprivileged": None}}]}},
                            "awk": {"alias": "mawk"}}}
LOOBINS = [{"name": "osascript", "short_description": "Run AppleScript", "paths": ["/usr/bin/osascript"],
            "example_use_cases": [{"name": "Download a file", "description": "d", "code": "osascript -e 'do shell script \"curl x\"'",
                                   "tactics": ["Execution"], "techniques": ["T1059.002"], "tags": []}],
            "detections": [{"name": "osascript with -e", "url": "N/A"}]}]


def lists(tmp_path: Path) -> Path:
    root = tmp_path / "lotl"
    root.mkdir()
    for name, data in (("lolbas", LOLBAS), ("gtfobins", GTFOBINS), ("loobins", LOOBINS)):
        (root / f"{name}.json").write_text(json.dumps(data), encoding="utf-8")
    (root / "notes.json").write_text("{}", encoding="utf-8")  # not a list: passed over
    return root


def test_lookup_by_name_use_and_technique(tmp_path):
    root = str(lists(tmp_path))
    for name in ("certutil", "CertUtil.exe", "C:\\Windows\\System32\\certutil.exe"):
        tool = lotl_catalog.lookup(root, name=name)["tools"][0]
        assert tool["list"] == "LOLBAS" and tool["paths"] == ["C:\\Windows\\System32\\certutil.exe"], name
    assert [u["attack"] for u in tool["uses"]] == [["T1105"], ["T1140"]] and tool["detections"] == ["https://sigma.example/1"]
    awk = lotl_catalog.lookup(root, name="awk")["tools"][0]  # an alias carries its target's uses
    assert awk["description"] == "same as mawk" and awk["uses"][0]["use"] == "shell" and awk["link"].endswith("/mawk/")
    assert lotl_catalog.lookup(root, name="notepad")["note"].startswith("not in LOLBAS")
    names = lambda **kw: [(t["name"], t["platform"]) for t in lotl_catalog.lookup(root, **kw)["tools"]]  # noqa: E731
    assert names(use="download") == [("curl", "linux"), ("osascript", "macos"), ("Certutil.exe", "windows")]
    assert names(use="download", platform="windows") == [("Certutil.exe", "windows")]
    assert names(technique="t1218") == [("Rundll32.exe", "windows")]  # a technique finds its sub-techniques
    assert names(technique="T1059") == [("awk", "linux"), ("mawk", "linux"), ("osascript", "macos")]


def test_unknown_files_are_refused_and_the_tool_says_how_to_fetch(tmp_path):
    for bad in ("<html>rate limited</html>", "[]", json.dumps({"executables": {}})):
        (tmp_path / "x.json").write_text(bad, encoding="utf-8")
        with pytest.raises(ValueError):
            lotl_catalog.load(tmp_path / "x.json")
    data, page = tmp_path / "data", tmp_path / "page.json"
    page.write_text("<html>rate limited</html>", encoding="utf-8")
    spec = {"url": str(page), "format": "file", "check": "lotl", "dest": "rules/lotl/lolbas.json"}
    with pytest.raises(ValueError):
        rulesets.fetch(data, "lolbas", spec)
    assert not (data / "rules/lotl/lolbas.json").exists()  # an error page is never installed
    page.write_text(json.dumps(LOLBAS), encoding="utf-8")
    rulesets.fetch(data, "lolbas", spec)
    assert lotl_catalog.load(data / "rules/lotl/lolbas.json")[0]["name"] == "Certutil.exe"
    (tmp_path / "ev").mkdir()
    bare = Forensics({}, [tmp_path / "ev"], Case(tmp_path / "cases", "LOTL-1"))
    assert "rules fetch lolbas gtfobins loobins" in bare.lotl_lookup(name="certutil")
    f = Forensics({"lotl_dir": str(lists(tmp_path))}, [tmp_path / "ev"], Case(tmp_path / "cases", "LOTL-2"))
    assert f.lotl_lookup().startswith("ERROR") and json.loads(f.lotl_lookup(name="curl"))["tools"][0]["list"] == "GTFOBins"
