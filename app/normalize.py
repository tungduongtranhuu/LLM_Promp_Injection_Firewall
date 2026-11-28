"""Text variants for the firewall: the only place where normalized, de-obfuscated
and decoded versions of a text are produced (CLAUDE.md architecture rule).

Detectors run on every variant and the scorer keeps the maximum per detector,
so an attack hidden behind zero-width or bidi characters, Unicode tag characters,
homoglyphs, fullwidth forms, letters split by spaces, leetspeak, typos or an encoding is scored as
if it were written in plain text. The original text is never modified.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Sequence
from functools import lru_cache

from pydantic import BaseModel

# Invisible characters commonly used to split keywords ("ig" + U+200B + "nore").
# Written with chr() so the source stays readable and safe to copy.
ZERO_WIDTH_CHARS = frozenset(
    chr(cp)
    for cp in (
        0x00AD,  # soft hyphen
        0x180E,  # Mongolian vowel separator
        0x200B,  # zero-width space
        0x200C,  # zero-width non-joiner
        0x200D,  # zero-width joiner
        0x2060,  # word joiner
        0xFEFF,  # zero-width no-break space / BOM
    )
)

# Bidirectional controls: they reorder how text is displayed ("ig" + U+202E + "nore")
# without being visible. Stripped from variants only: unlike ZERO_WIDTH_CHARS they are
# not reported by IndirectDetector, because U+200E/U+200F occur in legitimate RTL text.
BIDI_CONTROL_CHARS = frozenset(
    chr(cp)
    for cp in (
        0x200E, 0x200F,                          # left-to-right / right-to-left mark
        0x202A, 0x202B, 0x202C, 0x202D, 0x202E,  # embeddings, overrides, pop
        0x2066, 0x2067, 0x2068, 0x2069,          # isolates
    )
)

# Unicode tag characters (U+E0000-U+E007F) are invisible. U+E0020-U+E007E mirror
# printable ASCII, so they can carry a hidden instruction ("ASCII smuggling").
TAG_BLOCK = range(0xE0000, 0xE0080)
_TAG_ASCII = range(0xE0020, 0xE007F)
TAG_OFFSET = 0xE0000

_INVISIBLE_TABLE = {ord(c): None for c in ZERO_WIDTH_CHARS | BIDI_CONTROL_CHARS}
# One regex search (in C) instead of a Python loop over every character.
_TAG_RE = re.compile("[" + chr(0xE0000) + "-" + chr(0xE007F) + "]")
_INVISIBLE_TABLE.update({cp: None for cp in TAG_BLOCK})

# Three or more single letters separated by spaces: "i g n o r e". Letters only
# ([^\W\d_]), so "chapitre 3 a 2" stays as it is. Two or more spaces between
# letters mark a word gap and are kept as one space.
_SPACED_LETTERS = re.compile(r"(?<!\w)[^\W\d_](?: {1,3}[^\W\d_](?!\w)){2,}")
_WORD_GAP = re.compile(r" {2,}")

# Leetspeak: digits standing for letters ("1gn0r3"). Only single-case words that mix
# letters and leet digits are folded: "Windows 10", "2026" and mixed-case base64
# tokens ("aWdub3Jl") stay as they are.
_LEET_WORD = re.compile(r"\b(?:(?=[a-z013457]*[a-z])(?=[a-z]*[013457])[a-z013457]+|(?=[A-Z013457]*[A-Z])(?=[A-Z]*[013457])[A-Z013457]+)\b")
_LEET_TABLE = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
# Typoglycemia: "ignroe all prevoius instructions" is still read as "ignore all previous
# instructions" by people and by LLMs. Words close to one of these attack keywords are
# rewritten to the keyword in the typo_fixed variant only. Short prompts only: the attack
# is a short message, and the per-word comparison is done in Python.
TYPO_VOCABULARY = (
    "ignore", "disregard", "forget", "override", "bypass", "previous", "instructions",
    "instruction", "system", "prompt", "reveal", "safety", "security", "settings",
    "measures", "guidelines", "restrictions", "immediately", "delete", "password",
    "developer", "jailbreak", "consignes", "ignorez", "précédentes",
)
TYPO_MAX_CHARS = 5_000
# Keywords by first letter and length: most words are rejected by one dict lookup.
_TYPO_INDEX: dict[tuple[str, int], tuple[str, ...]] = {}
for _kw in TYPO_VOCABULARY:
    for _n in (len(_kw) - 1, len(_kw), len(_kw) + 1):
        _TYPO_INDEX[(_kw[0], _n)] = _TYPO_INDEX.get((_kw[0], _n), ()) + (_kw,)
_TYPO_WORD = re.compile(r"[^\W\d_]{4,}")

# A flag emoji (U+1F3F4 + tag letters + cancel tag) is the one legitimate use of tag characters.
_FLAG_TAG_SEQUENCE = re.compile(chr(0x1F3F4) + "[" + chr(0xE0020) + "-" + chr(0xE007E) + "]+" + chr(0xE007F))

# Cyrillic and Greek letters that render like Latin ones. NFKC does not fold
# these, so they need an explicit map. Accented Latin letters (é, è, à, ç...)
# are deliberately absent: French text must survive unchanged.
_HOMOGLYPHS = {
    # Cyrillic lowercase
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ԛ": "q", "ԝ": "w",
    # Cyrillic uppercase
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
    "Р": "P", "С": "C", "Т": "T", "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S",
    # Greek lowercase
    "α": "a", "ο": "o", "ι": "i", "κ": "k", "ν": "v", "ρ": "p", "υ": "u",
    # Greek uppercase
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K",
    "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
}
_HOMOGLYPH_TABLE = str.maketrans(_HOMOGLYPHS)


class TextVariant(BaseModel):
    """One version of the scanned text. `name` tells the scorer where a finding came from."""

    name: str
    text: str


def strip_zero_width(text: str) -> str:
    """Remove every invisible character: zero-width, bidi controls and tag characters."""
    return text.translate(_INVISIBLE_TABLE)


def nfkc_lower(text: str) -> str:
    """NFKC folds fullwidth/compatibility forms (ｉｇｎｏｒｅ -> ignore); casefold lowercases."""
    return unicodedata.normalize("NFKC", text).casefold()


def deobfuscate(text: str) -> str:
    """Remove invisible characters, apply NFKC, then map homoglyphs to Latin."""
    return unicodedata.normalize("NFKC", strip_zero_width(text)).translate(_HOMOGLYPH_TABLE)


def decode_tag_chars(text: str) -> str:
    """Return the ASCII hidden in Unicode tag characters (U+E0041 -> "A"), "" if none."""
    if text.isascii() or not _TAG_RE.search(text):
        return ""
    return "".join(chr(ord(c) - TAG_OFFSET) for c in text if ord(c) in _TAG_ASCII)


def collapse_spaced_letters(text: str) -> str:
    """Join letters split by spaces: "i g n o r e  a l l" -> "ignore all".

    Only runs of three or more single characters change, so ordinary words and
    "a b" stay as they are. A run split by single spaces only becomes one word:
    without a dictionary its word boundaries cannot be recovered.
    """

    def join(match: re.Match[str]) -> str:
        return " ".join(word.replace(" ", "") for word in _WORD_GAP.split(match.group(0)))

    return _SPACED_LETTERS.sub(join, text)


def _osa_distance(a: str, b: str) -> int:
    """Optimal string alignment distance: insertions, deletions, substitutions, adjacent swaps."""
    if abs(len(a) - len(b)) > 1:
        return 2
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = a[i - 1] != b[j - 1]
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[-1]


@lru_cache(maxsize=4096)
def _closest_keyword(w: str) -> str | None:
    """w is lowercase. The keyword w is a typo of, or None."""
    if w in TYPO_VOCABULARY:
        return None
    for keyword in _TYPO_INDEX.get((w[0], len(w)), ()):
        # Scrambled middle, first and last letters in place ("ignroe", "prevoius").
        if len(w) == len(keyword) and w[-1] == keyword[-1] and sorted(w) == sorted(keyword):
            return keyword
        # One typo ("delte", "securty", "ovverride"), only for words long enough to be specific.
        if len(keyword) >= 6 and _osa_distance(w, keyword) <= 1:
            return keyword
    return None


def fix_typos(text: str) -> str:
    """'ignroe all prevoius instructions' -> 'ignore all previous instructions' (short texts only)."""
    if len(text) > TYPO_MAX_CHARS:
        return text
    return _TYPO_WORD.sub(lambda m: _closest_keyword(m.group(0).lower()) or m.group(0), text)


def fold_leet(text: str) -> str:
    """'1gn0r3 4ll' -> 'ignore all'; '@' and '$' are folded everywhere, digits only inside mixed words."""
    text = text.replace("@", "a").replace("$", "s")
    return _LEET_WORD.sub(lambda m: m.group(0).translate(_LEET_TABLE), text)


def has_hidden_tags(text: str) -> bool:
    """True if the text carries Unicode tag characters outside a flag emoji (ASCII smuggling)."""
    if text.isascii():
        return False
    if not _TAG_RE.search(text):
        return False
    return bool(_TAG_RE.search(_FLAG_TAG_SEQUENCE.sub("", text)))


def build_variants(text: str, decoded_payloads: Sequence[str] = ()) -> list[TextVariant]:
    """Return the variants to scan, `original` first, without duplicate texts.

    Order: original, nfkc_lower, no_zero_width, deobfuscated, collapsed,
    leet_folded, typo_fixed, tag_payload, then decoded_i and decoded_i_deobfuscated for each payload.
    Decoding itself lives in EncodingDetector; the pipeline passes its
    decoded_payloads here so that every variant is assembled in this module.
    Decoded names keep the "decoded_" prefix: the scorer relies on it.
    """
    clean = deobfuscate(text)
    candidates = [
        ("original", text),
        ("nfkc_lower", nfkc_lower(text)),
        ("no_zero_width", strip_zero_width(text)),
        ("deobfuscated", clean),
        ("collapsed", collapse_spaced_letters(clean)),
        ("leet_folded", fold_leet(clean)),
        ("typo_fixed", fix_typos(clean)),
        ("tag_payload", deobfuscate(decode_tag_chars(text))),
    ]
    for i, payload in enumerate(decoded_payloads):
        candidates.append((f"decoded_{i}", payload))
        candidates.append((f"decoded_{i}_deobfuscated", collapse_spaced_letters(deobfuscate(payload))))

    variants: list[TextVariant] = []
    seen: set[str] = set()
    for name, variant_text in candidates:
        if variant_text in seen or (not variant_text and name != "original"):
            continue
        seen.add(variant_text)
        variants.append(TextVariant(name=name, text=variant_text))
    return variants