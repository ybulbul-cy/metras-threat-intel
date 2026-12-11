"""Arabic text normalization that keeps a map back to the original characters.

Signals of security value (URLs, digits, phone numbers, Latin words) are kept; only orthographic
variation that does not change meaning is folded, so evidence spans can be shown on the original text.
"""
from __future__ import annotations

import re
import unicodedata

DIACRITICS = {chr(c) for c in range(0x064B, 0x0653)} | {"ٰ", "ـ"}  # harakat, dagger alef, tatweel
FOLD = {"أ": "ا", "إ": "ا", "آ": "ا", "ٱ": "ا", "ى": "ي", "ؤ": "و", "ئ": "ي", "ة": "ه", "گ": "ك", "ڤ": "ف",
        "پ": "ب", "چ": "ج", "ک": "ك", "ی": "ي"}
DIGITS = {**{chr(0x0660 + i): str(i) for i in range(10)}, **{chr(0x06F0 + i): str(i) for i in range(10)}}
INVISIBLE = {"​", "‌", "‍", "‎", "‏", "‪", "‫", "‬", "‭", "‮",
             "⁦", "⁧", "⁨", "⁩", "﻿", "­"}


def normalize(text: str) -> tuple[str, list[int]]:
    """Returns (normalized, mapping) where mapping[i] is the original index of normalized char i."""
    out: list[str] = []
    mapping: list[int] = []
    prev_space = True
    for idx, ch in enumerate(text):
        if ch in INVISIBLE or ch in DIACRITICS:
            continue
        for c in unicodedata.normalize("NFKC", ch):
            c = DIGITS.get(c, c)
            c = FOLD.get(c, c)
            c = c.lower()
            if c.isspace():
                if prev_space:
                    continue
                c = " "
                prev_space = True
            else:
                prev_space = False
            out.append(c)
            mapping.append(idx)
    while out and out[-1] == " ":
        out.pop()
        mapping.pop()
    return "".join(out), mapping


def original_span(mapping: list[int], start: int, end: int) -> tuple[int, int]:
    """Maps a [start, end) span of the normalized text back to the original text."""
    if not mapping or start >= len(mapping):
        return 0, 0
    end = min(end, len(mapping))
    return mapping[start], mapping[end - 1] + 1


def has_invisible_controls(text: str) -> bool:
    return any(ch in INVISIBLE for ch in text)


# A scheme/www URL, or a bare host name with any alphabetic TLD (file names such as report.pdf excluded).
_FILE_EXT = "pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|csv|mp[34]|exe|apk"
URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"']+|(?<![@\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
                    r"(?!(?:" + _FILE_EXT + r")\b)(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})\b(?![@\w-]|\.\w)(?:[/?#][^\s<>\"']*)?", re.I)
