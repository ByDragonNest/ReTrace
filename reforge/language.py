"""English only (owner decision S3): the product's one detector of Italian text.

ReTrace ships in English, and text an analyst writes into the library (skills and roles, batch
26) must be English too: it reaches the model next to ReTrace's own prompts. The detector is the
one the localisation tests have used over everything that ships since 2026-10-13: a list of words
that are Italian and not also English, matched whole and case-insensitively, with snake case
split first. The test suite imports `IT_WORD` and `italian_in` from here, so the guard over the
product and the check on the analyst's text can never drift apart.

The word list is data (`data/italian_words.json`), not code: a regular expression made of Italian
words would itself be flagged by the scans that keep the code English.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

_WORDS_FILE = Path(__file__).resolve().parent / "data" / "italian_words.json"


def _pattern() -> str:
    doc = json.loads(_WORDS_FILE.read_text(encoding="utf-8"))
    words = [str(w) for group in doc["groups"] for w in group["words"]]
    if not words:
        raise RuntimeError(f"{_WORDS_FILE} lists no word: the English-only guard would pass "
                           "anything")
    return r"\b(?:" + "|".join(words) + r")\b"


#: A word that is Italian and not also English (`data/italian_words.json`).
IT_WORD = re.compile(_pattern(), re.I)


def italian_in(text: str):
    """The first Italian word in `text`, as a match, or None. `_` is a word character, so `\\b`
    never fires inside a snake-case name (a download name shipped Italian that way until W3-7):
    snake case is split before a second match."""
    text = str(text or "")
    return IT_WORD.search(text) or IT_WORD.search(text.replace("_", " "))


def italian_line(text: str) -> int | None:
    """The 1-based line of `text` where the first Italian word is, or None. What a refusal may
    say about the text without repeating any of it."""
    for n, line in enumerate(str(text or "").splitlines() or [""], 1):
        if italian_in(line):
            return n
    return None
