"""Explainable comparison of a domain with the reviewed list of official reference domains.

Techniques reported:
- homoglyph: after mapping look-alike characters to a common skeleton the label equals a reference label
- typosquat: small edit distance (Damerau-Levenshtein <= 2, scaled by length) to a reference label
- combosquat: the reference label appears inside a longer label, e.g. "<brand>-secure-login"
- brand_in_subdomain: the reference label is a subdomain of an unrelated registrable domain
- tld_swap: same label as a reference but under a different public suffix
A match is an indicator for a person to weigh, never proof that the site is malicious.
"""
from __future__ import annotations

import unicodedata
from dataclasses import dataclass

# Characters mapped to the Latin/ASCII letter they are commonly confused with (subset; see data/PROVENANCE.md).
_SINGLE = {
    # Cyrillic
    "а": "a", "в": "b", "е": "e", "ё": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p", "с": "c", "т": "t",
    "у": "y", "х": "x", "ѕ": "s", "і": "i", "ї": "i", "ј": "j", "ԁ": "d", "ԛ": "q", "ԝ": "w", "һ": "h", "ӏ": "l",
    "ɡ": "g", "ь": "b", "ո": "n", "ս": "u", "ց": "g", "օ": "o",
    # Greek
    "α": "a", "β": "b", "ε": "e", "η": "n", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u",
    "χ": "x", "ω": "w", "ϲ": "c",
    # Latin variants and digits
    "ı": "i", "ł": "l", "ŀ": "l", "ƚ": "l", "ɩ": "i", "ʟ": "l", "0": "o", "1": "l", "3": "e", "5": "s", "|": "l",
    "!": "i", "$": "s", "@": "a",
    # Arabic letters with commonly swapped variants (normalised to one form)
    "ى": "ي", "ی": "ي", "ئ": "ي", "ک": "ك", "ة": "ه", "ۀ": "ه", "أ": "ا", "إ": "ا", "آ": "ا", "ٱ": "ا", "ؤ": "و",
    # Arabic-Indic and Persian digits
    "٠": "o", "١": "l", "٣": "3", "٥": "o", "۰": "o", "۱": "l",
}
_MULTI = [("rn", "m"), ("vv", "w"), ("cl", "d"), ("nn", "m")]


def skeleton(label: str) -> str:
    text = unicodedata.normalize("NFKC", label).lower()
    text = "".join(ch for ch in unicodedata.normalize("NFKD", text) if not unicodedata.combining(ch))
    text = "".join(_SINGLE.get(ch, ch) for ch in text)
    for a, b in _MULTI:
        text = text.replace(a, b)
    return text.replace("-", "").replace("_", "")


def scripts_of(label: str) -> set[str]:
    found = set()
    for ch in label:
        if ch.isdigit() or ch in "-_":
            continue
        name = unicodedata.name(ch, "")
        found.add(name.split(" ")[0] if name else "UNKNOWN")
    return found


def damerau(a: str, b: str, limit: int = 3) -> int:
    """Optimal string alignment distance, stopped early once it exceeds `limit`."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2, prev = None, list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 is not None and i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > limit:
            return limit + 1
        prev2, prev = prev, cur
    return prev[-1]


@dataclass
class Match:
    technique: str
    reference: str
    entity: str
    distance: int | None
    detail: str

    def as_dict(self) -> dict:
        return {"technique": self.technique, "reference_domain": self.reference, "entity": self.entity,
                "distance": self.distance, "detail": self.detail}


def _label_and_suffix(domain: str) -> tuple[str, str]:
    label, _, suffix = domain.partition(".")
    return label, suffix


def compare(host_unicode: str, registrable_ascii: str, registrable_unicode: str, references: list[dict]) -> dict:
    """Returns {'official': ref|None, 'matches': [Match...]} for one URL host."""
    official = next((r for r in references if r["official_domain"] == registrable_ascii), None)
    if official:
        return {"official": official, "matches": []}
    label_u, suffix = _label_and_suffix(registrable_unicode)
    skel = skeleton(label_u)
    host_labels = host_unicode.split(".")
    sub_labels = host_labels[: -len(registrable_unicode.split("."))] if registrable_unicode else []
    matches: list[Match] = []
    for ref in references:
        ref_label_ascii, ref_suffix = _label_and_suffix(ref["official_domain"])
        ref_label = ref.get("label_unicode") or ref_label_ascii
        ref_skel = skeleton(ref_label)
        if len(ref_skel) < 3:
            continue
        entity = ref.get("entity", "")
        if label_u == ref_label and suffix != ref_suffix:
            matches.append(Match("tld_swap", ref["official_domain"], entity, 0,
                                 f"same name as the official domain under a different suffix (.{suffix})"))
            continue
        if label_u != ref_label and label_u.replace("-", "") == ref_label.replace("-", ""):
            matches.append(Match("typosquat", ref["official_domain"], entity, 1,
                                 "same name as the official domain with hyphens added or removed"))
            continue
        if skel == ref_skel and label_u != ref_label:
            changed = sorted({c for c in label_u if c not in ref_label})
            matches.append(Match("homoglyph", ref["official_domain"], entity, 0,
                                 "uses characters that look like the official name: " + " ".join(
                                     f"U+{ord(c):04X}" for c in changed[:6])))
            continue
        limit = 1 if len(ref_skel) <= 5 else 2
        dist = damerau(skel, ref_skel, limit)
        if 0 < dist <= limit:
            matches.append(Match("typosquat", ref["official_domain"], entity, dist,
                                 f"differs from the official name by {dist} edit(s)"))
            continue
        if len(ref_skel) >= 4 and ref_skel in skel and skel != ref_skel:
            matches.append(Match("combosquat", ref["official_domain"], entity, None,
                                 "contains the official name with extra words"))
            continue
        if any(skeleton(s) == ref_skel or (len(ref_skel) >= 4 and ref_skel in skeleton(s)) for s in sub_labels):
            matches.append(Match("brand_in_subdomain", ref["official_domain"], entity, None,
                                 "official name appears as a subdomain of an unrelated domain"))
    return {"official": None, "matches": matches[:5]}
