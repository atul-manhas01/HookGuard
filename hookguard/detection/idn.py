'''Unicode helpers for IDN homograph detection (standard library only).

A homograph attack registers a domain whose letters merely *look* like a trusted one, for example
a Cyrillic "a" (U+0430) in place of the Latin "a" (U+0061). Two signals catch it:

  1. Mixed scripts inside one label (Latin + Cyrillic/Greek). Real sites almost never do this.
  2. A "skeleton": map look-alike letters to their Latin twin and compare to known brands.
'''
from __future__ import annotations

import unicodedata
from dataclasses import dataclass

# Look-alike letter -> Latin twin. Every code point is written as an escape so the table cannot
# be damaged by an editor that normalises "confusing" characters.
CONFUSABLES = {
    '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c', '\u0443': 'y',
    '\u0445': 'x', '\u0456': 'i', '\u0458': 'j', '\u0455': 's', '\u0501': 'd', '\u04bb': 'h',
    '\u051b': 'q', '\u051d': 'w', '\u04cf': 'l', '\u043a': 'k',          # Cyrillic
    '\u03bf': 'o', '\u03bd': 'v', '\u03b9': 'i', '\u03b1': 'a', '\u03c1': 'p',  # Greek
    '\u0261': 'g', '\u0131': 'i',                                        # Latin-block twins
}

# Zero-width and soft characters that are invisible in an address bar.
INVISIBLE = frozenset('\u200b\u200c\u200d\u2060\ufeff\u00ad\u034f\u180e\u061c')
# Dot look-alikes that browsers treat as a label separator.
DOT_LIKE = '\u3002\uff0e\uff61'

_CJK_GROUP = ('HIRAGANA', 'KATAKANA', 'CJK', 'HANGUL', 'BOPOMOFO')


def char_script(ch: str) -> str | None:
    '''Script of a letter ("LATIN", "CYRILLIC", ...). Digits, marks and punctuation return None.
    Japanese/Korean/Chinese scripts are grouped as "CJK" because they legitimately mix.'''
    if ch.isascii():
        return 'LATIN' if ch.isalpha() else None
    if not unicodedata.category(ch).startswith('L'):
        return None
    first = unicodedata.name(ch, '').split(' ', 1)[0]
    if first in _CJK_GROUP:
        return 'CJK'
    return first or 'UNKNOWN'


def skeleton(label: str) -> str:
    '''Reduce a label to a lowercase ASCII-looking form: NFKC, look-alikes mapped to Latin,
    accents stripped. Used only for comparison, never shown as the real domain.'''
    text = unicodedata.normalize('NFKC', label).lower()
    text = ''.join(CONFUSABLES.get(ch, ch) for ch in text)
    decomposed = unicodedata.normalize('NFD', text)
    return ''.join(ch for ch in decomposed if unicodedata.category(ch) != 'Mn')


@dataclass(frozen=True)
class LabelAnalysis:
    scripts: frozenset
    mixed_script: bool
    non_ascii: bool
    invisible: bool
    skeleton: str
    skeleton_is_ascii: bool
    whole_script_lookalike: bool   # no Latin letters at all, yet it maps cleanly onto Latin


def analyze_label(label: str) -> LabelAnalysis:
    scripts = {s for s in map(char_script, label) if s}
    non_ascii = not label.isascii()
    sk = skeleton(label)
    sk_ascii = sk.isascii()
    letters_non_latin = [c for c in label if char_script(c) not in (None, 'LATIN')]
    has_latin = 'LATIN' in scripts
    return LabelAnalysis(
        scripts=frozenset(scripts),
        mixed_script=len(scripts) > 1,
        non_ascii=non_ascii,
        invisible=any(ch in INVISIBLE for ch in label),
        skeleton=sk,
        skeleton_is_ascii=sk_ascii,
        whole_script_lookalike=bool(letters_non_latin) and not has_latin and sk_ascii,
    )
