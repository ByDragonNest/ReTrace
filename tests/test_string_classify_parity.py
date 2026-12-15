"""Batch 21 fix round: the strings classifier and its SPA mirror agree, and neither is quadratic.

`reforge/string_signal.classify` and `strKindStatic` in `reforge/web/app.js` must give every
string the same category ("keep the two in lockstep"); batch 21 changed the Python host-name rule
and the SPA kept the old one. The parity test runs the SPA's function in node (skipped when node
is not installed) over the same inputs.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from reforge import string_signal as ss

APP = (Path(__file__).resolve().parent.parent / "reforge" / "web" / "app.js").read_text(
    encoding="utf-8")

SAMPLES = [
    # host names
    "update.example.com", "api.vendor.io", "www.example.it", "licensing.vendor.co.uk:8443/check",
    "mirror.example.org/files/setup.bin", "host.local.corp",
    # not host names (the real run's url bucket, generic shapes)
    "Texts.txt", "v1.2", "System.IO", "this.name", "logger.info", "user.id", "example.it",
    "System.Net.Http", "1.2.3", "a.b", "config.json.bak", "readme.md", "script.py", "lib.so",
    "Foo.Bar.Baz", "x.COM", "build.20.com", "kernel32.dll", "report.log", "settings.ini",
    # other categories, unchanged
    "https://example.com/a", "10.0.0.1:8080", "cmd.exe /c del", "HKLM\\Software\\Vendor",
    "password=", "AES-256", "-verbose", "failed to open file", "plain words only", "",
    "user@example.com", "S-1-5-21-1-2-3", "\\\\.\\pipe\\vendor", "C:\\temp\\x.dat",
    # long and adversarial
    "a." * 3000 + "com", "x" * 5000 + " update.example.com", "é.example.com", "naïve.example.com",
]


def _js_classifier() -> str:
    start = APP.index("const STR_CLASSIFY_MAX")
    fn = APP.index("function strKindStatic(", start)
    return APP[start:APP.index("\n}\n", fn) + 3]


def test_the_spa_mirror_classifies_like_the_server():
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    script = _js_classifier() + (
        "\nconst inp = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
        "process.stdout.write(JSON.stringify(inp.map(strKindStatic)));\n")
    res = subprocess.run([node, "-e", script], input=json.dumps(SAMPLES), capture_output=True,
                         text=True, timeout=60)
    assert res.returncode == 0, res.stderr
    js = json.loads(res.stdout)
    mismatches = [(s[:60], p, j) for s, p, j in zip(SAMPLES, map(ss.classify, SAMPLES), js,
                                                     strict=True) if p != j]
    assert mismatches == []


def test_the_mirror_carries_the_same_top_level_domains():
    js = _js_classifier()
    for name, tlds in (("STR_TLDS", ss._TLDS), ("STR_TLDS_WITH_SUBDOMAIN", ss._TLDS_WITH_SUBDOMAIN)):
        i = js.index(f"const {name}=")
        body = js[i:js.index(".split(", i)]
        words = set(" ".join(part for part in body.split('"')[1::2]).split())
        assert words == set(tlds), name
    assert f"const STR_CLASSIFY_MAX={ss.MAX_CLASSIFY};" in js


def test_the_host_rule_reads_hosts_and_not_dotted_names():
    for host in ("update.example.com", "api.vendor.io", "www.example.it"):
        assert ss.classify(host) == "url", host
    for name in ("Texts.txt", "v1.2", "System.IO", "this.name", "logger.info", "example.it"):
        assert ss.classify(name) != "url", name


@pytest.mark.parametrize("text", ["a." * 50000 + "1", "a" * 100000 + "@", "a-" * 50000,
                                  "-." * 50000, "a." * 50000 + "com"])
def test_classify_is_bounded_on_a_long_string(text):
    """"a." * 50000 + "1" took 22 seconds: the e-mail pattern is quadratic. Bounded by
    MAX_CLASSIFY; the bound here is generous for a slow CI machine."""
    t = time.perf_counter()
    ss.classify(text)
    assert time.perf_counter() - t < 2.0
