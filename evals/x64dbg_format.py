"""The x64dbg server's answer shapes, as taped (batch 13).

Under ReTrace's host (`RETRACE_HOST_FRAMES=1`) every tool of `servers/x64dbg.py` is registered
through `_tool_with_contract`, whose `_shown` decides what an MCP client receives of the tool's
Python result, and FastMCP then turns that into text content (`_convert_to_content` in
`mcp.server.fastmcp.utilities.func_metadata`):

* a dict is passed through `_contract.visible_data` (bidi overrides, zero-width and tag
  characters, U+2028/U+2029, DEL and the C1 controls written as visible `\\uXXXX`), then FastMCP
  writes it as `pydantic_core.to_json(result, fallback=str, indent=2)`: pretty-printed, two-space
  indent, one member per line, `", "` never used, `": "` after a key, non-ASCII written as it is
  (not `\\u` escaped), `[]` / `{}` for empty containers;
* a plain-text reply on one line is `_contract.one_line`d (the same text when it is printable
  ASCII), and FastMCP sends the string as it is;
* a plain-text reply of several lines is `_contract.target_block` with the reply's first
  `_TEXT_REPLY_CAP` characters: under the host, a bare `text` fence, and one line saying what was
  cut when the cap cut it;
* a list is not one JSON text: FastMCP gives each element its own text content (nested lists
  flattened), each element shown by these rules, and the host joins the text contents with
  newlines (`MCPHost._flatten`; no content at all is "(no output)").

The server cannot be imported here (it needs the MCP SDK and `requests` at import time, and the
scenario loader stays standard-library only), so this module REPLICATES that formatting as pure
functions, reusing `bridge_format`'s copies of the contract's sanitisers, and
`tests/test_eval_x64dbg_format.py` pins it: the real server's tools run in-process (a fake x64dbg
plugin answering, `RETRACE_HOST_FRAMES=1`) through FastMCP's own `call_tool`, on the same inputs
and on every taped x64dbg answer, and must give the same text. `_TEXT_REPLY_CAP` is read from the
server's source, not copied.

`to_json` covers what the plugin's JSON can hold (dicts with string keys, lists, strings, ints,
bools, None, and floats whose shortest form has no exponent); anything else raises `FormatError`
rather than guess how pydantic_core writes it.
"""
from __future__ import annotations

import json
import math
from functools import lru_cache
from typing import Any, Dict, List, Optional

#: What the host answers for a call whose result has no text content (`MCPHost._flatten`).
from reforge.evidence import NO_OUTPUT

from .bridge_format import (_LANG, SERVERS, FormatError, _body, _constants, fence_for, is_hidden,
                            one_line)

SERVER = SERVERS / "x64dbg.py"
#: Tool names of this server as the host qualifies them.
PREFIX = "x64dbg__"


@lru_cache(maxsize=1)
def constants() -> Dict[str, Any]:
    """`_TEXT_REPLY_CAP` of servers/x64dbg.py, read from its source."""
    return _constants(SERVER, ("_TEXT_REPLY_CAP",))


# --------------------------------------------------------------------------- servers/_contract.py
def _visible_str(text: str) -> str:
    if text.isascii() and "\x7f" not in text:
        return text
    out = []
    for ch in text:
        code = ord(ch)
        if code < 0x20 or not is_hidden(ch):
            out.append(ch)
        else:
            out.append(f"\\u{code:04x}")
    return "".join(out)


def visible_data(value: Any) -> Any:
    """`_contract.visible_data`: every string of `value`, keys included, with the characters JSON
    leaves raw written as visible `\\uXXXX`; other values as they are."""
    if isinstance(value, str):
        return _visible_str(value)
    if isinstance(value, dict):
        return {(_visible_str(k) if isinstance(k, str) else k): visible_data(v)
                for k, v in value.items()}
    if isinstance(value, list):
        return [visible_data(v) for v in value]
    if isinstance(value, tuple):
        return tuple(visible_data(v) for v in value)
    return value


def target_block(value: Any, limit: Optional[int] = None, *, lang: str = "text",
                 keep: str = "tail") -> str:
    """`_contract.target_block` under ReTrace's host: the bare fence, and the cut line."""
    body, shown, total = _body(value, limit, keep)
    f = fence_for(body)
    info = lang if isinstance(lang, str) and _LANG.fullmatch(lang) else "text"
    out = f"{f}{info}\n{body}\n{f}"
    if shown < total:
        which = "first" if keep == "head" else "last"
        out += f"\n(the {which} {shown} of {total} characters shown)"
    return out


# --------------------------------------------------------------------------- pydantic_core.to_json
def _check(value: Any) -> None:
    if value is None or isinstance(value, (bool, int)):
        return
    if isinstance(value, float):
        if not math.isfinite(value) or "e" in repr(value):
            raise FormatError(f"the float {value!r} is not replicated")
        return
    if isinstance(value, str):
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
            raise FormatError("a string with a lone surrogate is not replicated")
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise FormatError(f"a {type(k).__name__} key is not replicated")
            _check(k)
            _check(v)
        return
    if isinstance(value, (list, tuple)):
        for v in value:
            _check(v)
        return
    raise FormatError(f"a {type(value).__name__} value is not replicated")


def to_json(value: Any) -> str:
    """`pydantic_core.to_json(value, fallback=str, indent=2).decode()` for the values the plugin's
    JSON holds: the same text as the standard library's pretty printer with non-ASCII kept."""
    _check(value)
    return json.dumps(value, indent=2, ensure_ascii=False)


# --------------------------------------------------------------------------- the server and FastMCP
def shown(result: Any) -> Any:
    """`servers/x64dbg.py:_shown`: what the tool's wrapper hands FastMCP for `result`."""
    if isinstance(result, str):
        if "\n" in result.strip():
            return target_block(result, constants()["_TEXT_REPLY_CAP"], keep="head")
        return one_line(result)
    if isinstance(result, (list, tuple)):
        return [shown(item) for item in result]
    return visible_data(result)


def contents(value: Any) -> List[str]:
    """FastMCP's `_convert_to_content`: the text contents of what a tool returned."""
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [text for item in value for text in contents(item)]
    if not isinstance(value, str):
        value = to_json(value)
    return [value]


def answer(result: Any) -> str:
    """The text ReTrace's host reads of a tool that returned `result` (a dict, a list, a string,
    None...): the wrapper's `_shown`, FastMCP's text contents, joined as the host joins them."""
    parts = contents(shown(result))
    return "\n".join(parts) if parts else NO_OUTPUT


# --------------------------------------------------------------------------- reading answers back
def _read_fence(text: str) -> Optional[str]:
    lines = text.split("\n")
    if len(lines) < 3 or not lines[0].startswith("```") or not lines[0].endswith("text"):
        return None
    run = lines[0][:-len("text")]
    if set(run) != {"`"} or lines[-1] != run or run in lines[1:-1]:
        return None
    return "\n".join(lines[1:-1])


def reshape(tool: str, text: str) -> Optional[str]:
    """The server's answer rebuilt from what `text` holds (a JSON object, a fenced multi-line reply
    or one line of text), or None when `text` holds none of them (a list's several contents, a
    fence the cap cut). Equal to `text` exactly when the taped answer is shaped the way the server
    shapes it. Only this server's tools (`x64dbg__...`) are read."""
    if not str(tool).startswith(PREFIX):
        return None
    body = str(text).rstrip("\n")
    if body.startswith("{"):
        try:
            value = json.loads(body)
        except ValueError:
            return None
        if not isinstance(value, dict):
            return None
        try:
            return answer(value)
        except FormatError:
            return None
    if body.startswith("```"):
        code = _read_fence(body)
        return None if code is None else answer(code)
    if body.startswith("["):
        return None
    return answer(body)
