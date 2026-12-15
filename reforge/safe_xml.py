"""Entity-safe XML reading for untrusted artifacts (slice P0-S3, threat T-2).

`xml.etree.ElementTree` does not fetch external entities, but it *does* expand internal ones, so
a few hundred bytes of declarations expand to gigabytes in memory - the "billion laughs" attack.
Three parsers read attacker-supplied XML, and two of them (`artifact_overview`, `heuristics`) run
**automatically on upload**, before any human looks at the file. An uploaded Procmon export is
therefore enough to take the process down.

The guard is a refusal, not a sanitiser: a document carrying a DOCTYPE or an ENTITY declaration is
rejected outright. Legitimate Sysinternals Procmon exports, pcap sidecars and the other XML this
product reads carry neither, so nothing is lost by refusing them, and refusing is the only
mitigation that does not depend on getting expansion accounting right.

No new dependency: `defusedxml` would also work, but it is one more thing to ship, pin, scan and
keep current for a check that is a few lines of the standard library's expat.
"""
from __future__ import annotations

import xml.etree.ElementTree as _ET
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Literal

#: Read size of the prolog check. The check streams the whole prolog, whatever its length.
_CHUNK = 64 * 1024


class UnsafeXMLError(ValueError):
    """The document declares a DTD or entities and is refused before parsing."""


class _RootReached(Exception):
    pass


def assert_safe(path: str | Path) -> None:
    """Refuse XML that declares a DTD or entities. Raises UnsafeXMLError.

    Not a scan of the first bytes: a comment or processing instruction of any length may come
    before the DOCTYPE (a 70 KB comment walked past the old 64 KB head scan). expat reads the
    prolog, streaming and in linear time, refuses at the first DOCTYPE or ENTITY declaration, and
    stops at the root element: XML allows no DTD after it.
    """
    import xml.parsers.expat as expat

    def refuse(what: str):
        def handler(*_args: Any) -> None:
            raise UnsafeXMLError(
                f"XML declares a {what}; refused before parsing (entity expansion can exhaust "
                "memory). Re-export the file without a DTD.")
        return handler

    def root(*_args: Any) -> None:
        raise _RootReached()

    parser = expat.ParserCreate()
    parser.StartDoctypeDeclHandler = refuse("DOCTYPE")
    parser.EntityDeclHandler = refuse("ENTITY")
    parser.StartElementHandler = root
    try:
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(_CHUNK)
                parser.Parse(chunk, not chunk)
                if not chunk:
                    return
    except _RootReached:
        return
    except (OSError, expat.ExpatError):
        return                      # the parser below will raise a more useful error


_Event = Literal["start", "end", "comment", "pi", "start-ns", "end-ns"]


def iterparse(source: str | Path, events: tuple[_Event, ...] = ("end",)) -> Iterator[Any]:
    """`ET.iterparse` with the entity guard applied first. Same streaming behaviour."""
    assert_safe(source)
    # noqa justified: this is the one guarded entry point. assert_safe() has already refused any
    # DTD or entity declaration, which is the attack S314 is about. Every other parse site in the
    # product goes through here, so an unguarded ET.iterparse elsewhere stays visible to the linter.
    return _ET.iterparse(source, events=events)  # noqa: S314
