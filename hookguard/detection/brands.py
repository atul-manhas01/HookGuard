'''Brand matching: does this text mention a well-known brand, and does the host really own it?

Matching is token based on purpose. Plain substring matching flags "pineapple.com" for Apple, so
short keywords must equal a whole token (split on dots, hyphens, digits boundaries and so on).
Long keywords (default 6+ characters, e.g. "paypal") are also matched inside a token
("paypalsecure"). Two evasion tricks are handled as well:
  * look-alike digits/symbols  ->  "paypa1", "amaz0n", "g00gle"
  * one-character typos        ->  "gooogle", "paypall", "micorsoft"
'''
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

_NON_ALNUM = re.compile(r'[^a-z0-9]+')
_LEET_L = str.maketrans({'0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't',
                         '8': 'b', '$': 's', '@': 'a'})
_LEET_I = str.maketrans({'0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't',
                         '8': 'b', '$': 's', '@': 'a'})
_MAX_TOKEN = 40  # bound the work done per token


@dataclass(frozen=True)
class Brand:
    name: str
    keywords: tuple[str, ...]   # normalised: lowercase letters/digits only
    domains: tuple[str, ...]    # domains the brand legitimately owns


@dataclass(frozen=True)
class BrandHit:
    brand: Brand
    kind: str    # 'exact' | 'substring' | 'leet' | 'typo'
    token: str   # the piece of text that matched


def tokenize(text: str) -> list[str]:
    return [t for t in _NON_ALNUM.split(text.lower()) if t]


def within_one_edit(a: str, b: str) -> bool:
    '''True when a != b and they differ by one insert/delete/substitute/adjacent swap.'''
    if a == b or abs(len(a) - len(b)) > 1 or len(a) > _MAX_TOKEN or len(b) > _MAX_TOKEN:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        return (len(diff) == 2 and diff[1] == diff[0] + 1
                and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]])
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    i = 0
    while i < len(short) and short[i] == long_[i]:
        i += 1
    return short[i:] == long_[i + 1:]


class BrandMatcher:
    def __init__(self, brands: Iterable[Brand], substring_min_len: int = 6,
                 typosquat: bool = True, leet: bool = True) -> None:
        self.brands = tuple(brands)
        self.substring_min_len = substring_min_len
        self.typosquat = typosquat
        self.leet = leet

    @staticmethod
    def _owns(host: str, brand: Brand) -> bool:
        return any(host == d or host.endswith('.' + d) for d in brand.domains)

    def owner_of(self, host: str) -> Brand | None:
        '''The brand that legitimately owns ``host`` (or one of its parent domains), if any.'''
        host = host.lower().strip('.')
        for brand in self.brands:
            if self._owns(host, brand):
                return brand
        return None

    def find(self, text: str, host: str = '') -> list[BrandHit]:
        '''Brand mentions in ``text`` that are NOT justified by ``host`` owning the brand.
        At most one hit per brand, the most direct kind of match wins.'''
        tokens = tokenize(text)[:64]
        if not tokens:
            return []
        collapsed = ''.join(tokens)
        hits: list[BrandHit] = []
        for brand in self.brands:
            if host and self._owns(host.lower(), brand):
                continue
            hit = self._match_brand(brand, tokens, collapsed)
            if hit:
                hits.append(hit)
        return hits

    def _match_brand(self, brand: Brand, tokens: list[str], collapsed: str) -> BrandHit | None:
        for kw in brand.keywords:
            if kw in tokens:
                return BrandHit(brand, 'exact', kw)
            if len(kw) >= self.substring_min_len:
                for tok in tokens:
                    if kw in tok:
                        return BrandHit(brand, 'substring', tok)
                if kw in collapsed:  # multi-word brand written with separators
                    return BrandHit(brand, 'substring', kw)
        if self.leet:
            for tok in tokens:
                if not any(c.isdigit() or c in '$@' for c in tok):
                    continue
                for variant in {tok.translate(_LEET_L), tok.translate(_LEET_I)}:
                    for kw in brand.keywords:
                        if variant == kw or (len(kw) >= self.substring_min_len and kw in variant):
                            return BrandHit(brand, 'leet', tok)
        if self.typosquat:
            for tok in tokens:
                for kw in brand.keywords:
                    if len(kw) >= 6 and within_one_edit(tok, kw):
                        return BrandHit(brand, 'typo', tok)
        return None


def build_matcher(brand_cfg: list[dict], substring_min_len: int = 6, typosquat: bool = True,
                  leet: bool = True) -> BrandMatcher:
    brands = []
    for item in brand_cfg:
        kws = tuple(_NON_ALNUM.sub('', k.lower()) for k in item['keywords'])
        brands.append(Brand(item['name'], tuple(k for k in kws if k),
                            tuple(d.lower() for d in item['domains'])))
    return BrandMatcher(brands, substring_min_len, typosquat, leet)
