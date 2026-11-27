"""reforge/libs.py: banner coverage, and bounds on attacker-shaped input.

The target is untrusted. Before W1-9 review fixes, a 1 MB file of distinct "Qt a.b.c" banners
yielded 89,034 findings, and 20 MB of UTF-16 "A" peaked at about 800 MB while scanning.
"""
import time
import tracemalloc

import pytest

from reforge import libs

MB = 1024 * 1024


def _components(data: bytes):
    return {(c["library"], c["version"]) for c in libs.scan(data)["components"]}


@pytest.mark.parametrize("banner,expected", [
    (b"mbed TLS 2.28.8", ("mbedTLS", "2.28.8")),
    (b"Mbed TLS 3.6.0", ("mbedTLS", "3.6.0")),        # the 3.x spelling
    (b"mbedTLS 2.16.0", ("mbedTLS", "2.16.0")),
    (b" deflate 1.3 Copyright 1995-2023 Jean-loup Gailly and Mark Adler ", ("zlib", "1.3")),
    (b" deflate 1.3.1 Copyright 1995-2024 Jean-loup Gailly and Mark Adler ", ("zlib", "1.3.1")),
    (b" inflate 1.2.13 Copyright 1995-2022 Mark Adler ", ("zlib", "1.2.13")),
])
def test_banner_forms_are_detected(banner, expected):
    assert expected in _components(b"\x00junk\x00" + banner + b"\x00")


def test_a_banner_in_utf16_is_detected_by_the_baseline():
    data = b"\x00\x01" + "libpng version 1.6.37".encode("utf-16le") + b"\x00\x00"
    assert ("libpng", "1.6.37") in _components(data)


def test_a_utf16_banner_across_a_chunk_boundary_is_still_seen(monkeypatch):
    monkeypatch.setattr(libs, "WIDE_CHUNK", 64)
    monkeypatch.setattr(libs, "_WIDE_OVERLAP", 20)
    text = "x" * 55 + "OpenSSL 3.0.13 " + "-" * 50     # one run, cut at 64 chars mid-banner
    assert ("OpenSSL", "3.0.13") in _components(text.encode("utf-16le"))


def test_versions_per_library_are_capped():
    data = b" ".join(b"Qt %d.%d.0" % (i // 100, i % 100) for i in range(5000))
    res = libs.scan(data)
    assert len(res["components"]) == libs.MAX_VERSIONS_PER_LIBRARY
    assert res["truncated"] and any("Qt" in n for n in res["notes"])


def test_total_components_are_capped():
    banners = [b"OpenSSL %d.0.0", b"LibreSSL %d.0.0", b"mbed TLS %d.0.0", b"wolfSSL %d.0.0",
               b"zlib version %d.0.0", b"libpng version %d.0.0", b"libcurl/%d.0.0",
               b"SQLite %d.0.0", b"PCRE2 %d.0", b"expat_%d.0.0", b"libxml2 %d.0.0",
               b"bzip2-%d.0.0", b"libssh2_%d.0.0", b"OpenSSH_%d.0", b"nginx/%d.0.0",
               b"libjpeg-turbo version %d.0.0", b"FreeType %d.0.0", b"Lua %d.0.0",
               b"Zstandard v%d.0.0", b"Boost %d.0.0", b"LIBTIFF, Version %d.0.0",
               b"c-ares %d.0.0"]
    data = b"\x00".join(b % i for b in banners for i in range(1, 9))
    res = libs.scan(data)
    assert len(res["components"]) == libs.MAX_COMPONENTS
    assert res["truncated"]
    assert any(f"more than {libs.MAX_COMPONENTS} components" in n for n in res["notes"])


def test_audit_and_render_say_when_the_list_was_cut(tmp_path):
    target = tmp_path / "t.bin"
    target.write_bytes(b" ".join(b"Boost 1.%d.0" % i for i in range(30)))
    res = libs.audit(str(target))
    assert res["truncated"] is True
    assert len(res["findings"]) == libs.MAX_VERSIONS_PER_LIBRARY
    assert "Truncated: Boost: more than" in res["text"]


def test_scan_file_reads_at_most_limit_plus_one_bytes(tmp_path, monkeypatch):
    target = tmp_path / "big.bin"
    target.write_bytes(b"OpenSSL 1.0.2u " + b"\x00" * 4096 + b"zlib version 1.2.8")
    reads = []
    real_open = open

    def tracking_open(path, mode="r", *a, **kw):
        fh = real_open(path, mode, *a, **kw)
        real_read = fh.read

        class Wrapped:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                fh.close()

            def read(self, n=-1):
                reads.append(n)
                return real_read(n)
        return Wrapped()

    monkeypatch.setattr("builtins.open", tracking_open)
    res = libs.scan_file(str(target), limit=1024)
    assert reads and all(0 <= n <= 1024 for n in reads), reads
    assert sum(reads) <= 1025
    assert ("OpenSSL", "1.0.2u") in {(c["library"], c["version"]) for c in res["components"]}
    assert ("zlib", "1.2.8") not in {(c["library"], c["version"]) for c in res["components"]}
    assert res["truncated"] and "only the first" in res["notes"][0]


_ADVERSARIAL = {
    "utf16-one-run": lambda: b"A\x00" * (10 * MB),
    "utf16-short-runs": lambda: (b"A\x00" * 6 + b"\x01") * (20 * MB // 13),
    "distinct-qt": lambda: b"".join(b"Qt %d.%d.%d " % (i // 10000, (i // 100) % 100, i % 100)
                                    for i in range(2_000_000))[:20 * MB],
    "same-banner": lambda: b"OpenSSL 1.1.1k " * (20 * MB // 15),
    "utf16-distinct-qt": lambda: b"".join(
        ("Qt %d.%d.%d " % (i // 10000, (i // 100) % 100, i % 100)).encode("utf-16le")
        for i in range(1_000_000))[:20 * MB],
}


@pytest.mark.parametrize("name", sorted(_ADVERSARIAL))
def test_20mb_adversarial_input_is_bounded_in_time_memory_and_output(name):
    data = _ADVERSARIAL[name]()
    tracemalloc.start()
    try:
        t0 = time.perf_counter()
        res = libs.scan(data)
        elapsed = time.perf_counter() - t0
        _cur, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert len(res["components"]) <= libs.MAX_COMPONENTS
    per_lib = {}
    for c in res["components"]:
        per_lib[c["library"]] = per_lib.get(c["library"], 0) + 1
    assert all(n <= libs.MAX_VERSIONS_PER_LIBRARY for n in per_lib.values())
    # The input itself is allocated before tracing starts; this is what scanning adds on top.
    assert peak < 64 * MB, f"{name}: scanning peaked at {peak / MB:.0f} MB"
    assert elapsed < 20, f"{name}: {elapsed:.1f}s"
