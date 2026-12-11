"""Bounded tool output for the bundled MCP servers: one truncation marker everywhere (W4-4).

A tool whose answer is longer than it may return used to end with a bare `…(truncated)`: no
total, and no way to get the rest. A small model then either stopped there or repeated the call.
Every marker written here starts with `…(truncated: `, says what was shown out of how much, and
says what call gets the rest:

    …(truncated: showing 1-100 of 312 functions; call again with offset=100)
    …(truncated: showing 1-100 references; there may be more; call again with offset=100)
    …(truncated: showing 13650 of 20512 characters; ask for less: one sink, a lower max_depth)

`page` cuts a list by offset and limit; `cap` cuts a text report at a character budget, marker
included, so a manifest's `max_output_chars` equal to the server's cap never cuts the marker off.

Standard library only, like `_contract`: a server that imports this stays as standalone as before.
"""
from __future__ import annotations

import re
from typing import Iterable, List, Optional, Sequence

__all__ = ["MARKER", "more", "page", "cap", "past_the_end", "names_pattern"]

#: How every truncation marker of the bundled servers starts.
MARKER = "…(truncated: "


def more(start: int, shown: int, total: Optional[int], unit: str = "items",
         call: str = "call again") -> str:
    """The marker after `shown` items read from offset `start`. `total` None: the source did not
    say how many there are (a 1.x Ghidra plugin page), so the marker says there may be more.
    `call`: what to call for the rest, when it is not this tool (a composite embedding a list)."""
    start, shown = max(0, int(start)), max(0, int(shown))
    if not shown:
        if total is not None and start >= int(total):
            return past_the_end(start, int(total), unit)
        # Nothing fitted (a time budget ran out first): the same offset, asked for less.
        return (f"{MARKER}no {unit} shown from offset {start}; {call} with offset={start} "
                "and a lower limit)")
    nxt = start + shown
    span = f"{start + 1}-{nxt}"
    if total is None:
        return f"{MARKER}showing {span} {unit}; there may be more; {call} with offset={nxt})"
    return f"{MARKER}showing {span} of {int(total)} {unit}; {call} with offset={nxt})"


def past_the_end(offset: int, total: int, unit: str = "items") -> str:
    """The answer to an offset at or past the end of a list that is not empty."""
    return (f"(offset {int(offset)} is past the end: there are {int(total)} {unit}; "
            "call again with a lower offset)")


def page(items: Sequence[str], offset: int, limit: int, unit: str = "items",
         max_chars: int = 0) -> List[str]:
    """`items[offset:offset+limit]`, then the marker when items are left after them, or a note
    when the offset is past the end. `items` is the whole list: the total is known.
    `max_chars`: the page also stops before its items reach that many characters (one item at
    least), so a page never runs into the server's cap and loses its marker."""
    offset, limit = max(0, int(offset)), max(1, int(limit))
    total = len(items)
    chunk = list(items[offset:offset + limit])
    if not chunk and total and offset >= total:
        return [past_the_end(offset, total, unit)]
    if max_chars:
        size = 0
        for i, item in enumerate(chunk):
            size += len(item) + 1
            if size > max_chars and i:
                chunk = chunk[:i]
                break
    if offset + len(chunk) < total:
        chunk.append(more(offset, len(chunk), total, unit))
    return chunk


def cap(text: str, limit: int, hint: str) -> str:
    """`text` when it fits in `limit` characters; else its head, cut at a line end when one is
    near, and the marker, `hint` saying how to ask for less. The result never exceeds `limit`."""
    text = str(text)
    if len(text) <= limit:
        return text
    hint = (hint or "ask for less").strip().rstrip(".")
    # The shown count is not known before the cut, and the cut depends on the marker's length:
    # the count is written with as many digits as the total has, which is enough for any cut.
    width = len(str(len(text)))
    room = limit - len(f"\n{MARKER}showing {'9' * width} of {len(text)} characters; {hint})")
    if room <= 0:
        return f"{MARKER}{len(text)} characters; {hint})"[:limit]
    head = text[:room]
    cut = head.rfind("\n")
    if cut >= room * 3 // 4:
        head = head[:cut]
    return f"{head}\n{MARKER}showing {len(head)} of {len(text)} characters; {hint})"


def names_pattern(names: Iterable[str]) -> str:
    """A JSON Schema `pattern` for a string of comma-separated names from a closed set (empty
    allowed): the set is in the schema, so a wrong name is refused before the call with the
    legal ones in view, instead of being learnt from a failed call."""
    alternatives = "|".join(re.escape(n) for n in sorted(set(names), key=lambda n: (-len(n), n)))
    return rf"^ *(?:(?:{alternatives}) *(?:,|$) *)*$"
