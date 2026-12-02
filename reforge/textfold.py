"""Text as a reader sees it: one look-alike table and one folding pass, shared.

ReTrace matches its own marker and label words inside text it did not write (the agent's frame
markers, `agent.defuse_markers`; the report's label phrases, `report_pt.neutralise_labels`). A
writer can spell those words with letters that print the same and are other code points
(Cyrillic "е", Greek "Ο", Lisu, Cherokee, small capitals), with a non-breaking or Hangul-filler
space, or with a non-ASCII hyphen. `fold` gives the text as a reader sees it, with a map back to
the original, so a match on the folded text is a span of the original.

Dependency-free on purpose: the agent, the reporting path and (in a follow-up) redaction import
it without importing each other.
"""
from __future__ import annotations

import unicodedata
from typing import Dict, List, Tuple

#: Letters that print like a Latin letter, folded to it. The union of the agent's marker table
#: and redaction's look-alike table (W25-1), plus the Cherokee and Armenian look-alikes of the
#: W25-6 review. Every value is one ASCII letter.
CONFUSABLE: Dict[str, str] = {
    # Cyrillic
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h",
    "о": "o", "р": "p", "с": "c", "т": "t", "у": "y", "х": "x",
    "ѕ": "s", "і": "i", "ј": "j", "һ": "h", "ӏ": "l", "ԁ": "d",
    "ԛ": "q", "ԝ": "w",
    "Ѕ": "S", "І": "I", "Ј": "J", "А": "A", "В": "B", "Е": "E",
    "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C",
    "Т": "T", "У": "Y", "Х": "X", "Ү": "Y", "Ӏ": "I", "Ԁ": "D",
    "Ԛ": "Q", "Ԝ": "W",
    # Greek
    "α": "a", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p",
    "τ": "t", "υ": "u", "ϲ": "c", "ϳ": "j",
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I",
    "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T",
    "Υ": "Y", "Χ": "X", "Ϲ": "C",
    # Coptic
    "ⲁ": "a", "ⲟ": "o", "ⲣ": "p", "ⲥ": "c",
    # Latin small capitals, IPA and dotless letters
    "ᴀ": "a", "ʙ": "b", "ᴄ": "c", "ᴅ": "d", "ᴇ": "e", "ɢ": "g",
    "ʜ": "h", "ɪ": "i", "ᴊ": "j", "ᴋ": "k", "ʟ": "l", "ᴍ": "m",
    "ɴ": "n", "ᴏ": "o", "ᴘ": "p", "ʀ": "r", "ꜱ": "s", "ᴛ": "t",
    "ᴜ": "u", "ᴠ": "v", "ᴡ": "w", "ʏ": "y", "ᴢ": "z",
    "ɑ": "a", "ɡ": "g", "ı": "i", "İ": "I", "ȷ": "j",
    # Lisu
    "ꓮ": "A", "ꓐ": "B", "ꓚ": "C", "ꓓ": "D", "ꓰ": "E", "ꓝ": "F",
    "ꓖ": "G", "ꓧ": "H", "ꓲ": "I", "ꓙ": "J", "ꓗ": "K", "ꓡ": "L",
    "ꓟ": "M", "ꓠ": "N", "ꓳ": "O", "ꓑ": "P", "ꓣ": "R", "ꓢ": "S",
    "ꓔ": "T", "ꓴ": "U", "ꓦ": "V", "ꓪ": "W", "ꓫ": "X", "ꓬ": "Y",
    "ꓜ": "Z",
    # Cherokee
    "Ꭰ": "D", "Ꭱ": "R", "Ꭲ": "T", "Ꭹ": "Y", "Ꭺ": "A", "Ꭻ": "J",
    "Ꭼ": "E", "Ꮃ": "W", "Ꮇ": "M", "Ꮋ": "H", "Ꮍ": "Y", "Ꮐ": "G",
    "Ꮒ": "h", "Ꮓ": "Z", "Ꮟ": "b", "Ꮢ": "R", "Ꮪ": "S", "Ꮮ": "L",
    "Ꮯ": "C", "Ꮲ": "P", "Ꮶ": "K", "Ᏼ": "B",
    # Armenian
    "Օ": "O", "օ": "o", "Ս": "U", "ս": "u", "հ": "h", "ո": "n",
    "ց": "g", "Լ": "L",
}
#: The same, as a `str.translate` table.
CONFUSABLES = str.maketrans(CONFUSABLE)

#: Letters that print as nothing or as a blank (Hangul fillers, the braille blank): read as a
#: space, like the Unicode space separators (category Zs).
BLANK_LETTERS = "ᅟᅠㅤﾠ⠀"


def fold_char(ch: str) -> str:
    """One character (already NFKC) as a reader sees it: a look-alike letter as its Latin
    letter, any dash (category Pd) or minus sign as `-`, any space separator or blank letter as
    a space; anything else unchanged."""
    if ch in CONFUSABLE:
        return CONFUSABLE[ch]
    if ch == "−" or (ord(ch) > 0x7f and unicodedata.category(ch) == "Pd"):
        return "-"
    if ch in BLANK_LETTERS or (ord(ch) > 0x7f and unicodedata.category(ch) == "Zs"):
        return " "
    return ch


def fold(text: str) -> Tuple[str, List[int]]:
    """`text` as a reader sees it (NFKC, format and combining characters dropped, each character
    through `fold_char`), and for each folded character the index of the character of `text` it
    came from. Linear in the length of the text."""
    out: List[str] = []
    where: List[int] = []
    for i, ch in enumerate(text):
        for c in unicodedata.normalize("NFKC", ch):
            if unicodedata.category(c) in ("Cf", "Mn", "Me"):
                continue
            out.append(fold_char(c))
            where.append(i)
    return "".join(out), where
