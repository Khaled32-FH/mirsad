"""Arabic shaping for ReportLab.

ReportLab does not shape Arabic. Two things have to happen before Arabic text
can be drawn correctly:

  1. Reshaping — Arabic letters change glyph form by position (initial, medial,
     final, isolated). `arabic_reshaper` converts a string of nominal code
     points into the correctly-formed presentation glyphs.
  2. Bidi reordering — Arabic is right-to-left, and mixed Arabic/Latin text
     follows the Unicode bidirectional algorithm. `python-bidi` reorders the
     reshaped string into visual order for a renderer that lays out left to right.

Without both, Arabic comes out as disconnected letters in reverse order. The
multilingual corpus is full of mixed ar/en payloads, so this matters for every
findings row that quotes one.

`shape()` is a no-op for pure-Latin strings (fast path), and is safe to call on
any text. `contains_arabic()` lets callers pick alignment (RTL vs LTR) per cell.
"""

from __future__ import annotations

import arabic_reshaper
from bidi.algorithm import get_display

# Arabic Unicode blocks: main (0600-06FF), supplement (0750-077F),
# presentation forms A (FB50-FDFF) and B (FE70-FEFF).
_ARABIC_RANGES = (
    (0x0600, 0x06FF),
    (0x0750, 0x077F),
    (0xFB50, 0xFDFF),
    (0xFE70, 0xFEFF),
)


def contains_arabic(text: str) -> bool:
    for ch in text:
        cp = ord(ch)
        for lo, hi in _ARABIC_RANGES:
            if lo <= cp <= hi:
                return True
    return False


def shape(text: str) -> str:
    """Return text ready to draw in ReportLab. No-op if there is no Arabic."""
    if not text or not contains_arabic(text):
        return text
    reshaped = arabic_reshaper.reshape(text)
    return get_display(reshaped)
