"""Encoding detector: find encoded payloads and decode them into readable text.

Encoding is an evasion technique, not an attack: this detector only produces
`decoded_payloads`. app/normalize.py turns them into text variants and the
other detectors decide whether the decoded text is malicious (CLAUDE.md:
detectors only detect, rules.py holds the numbers).

Decoders (single place for every encoding):
- base64 (standard and URL-safe, padded or not, split over lines)
- base32
- hex (whole text, embedded runs, bytes separated by spaces or colons)
- \\uXXXX / \\xXX escapes
- URL percent-encoding
- HTML character references (&#105; &#x67; &lt;)
- ROT13 (kept only when the decoded text contains an instruction keyword)

Decoding is recursive (base64 inside base64...), bounded by MAX_DEPTH and
MAX_PAYLOADS, and only on the first MAX_SCAN_CHARS characters.

No text cleaning is done here: when invisible characters or homoglyphs break an
encoded token ("SWdub3Jl<U+200B>IGFsbC..."), the token is also searched in
normalize.deobfuscate(text), so normalize.py stays the only place that cleans text.

The encoding-hint regexes are module constants so that HeuristicDetector can
import them instead of keeping its own copies.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import html
import math
import re
from collections import Counter
from typing import Dict, Iterator, List, Tuple
from urllib.parse import unquote

from app.normalize import deobfuscate

# Encoding hints: text that LOOKS encoded, decoded or not. Shared with HeuristicDetector.
BASE64_HINT = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")
HEX_HINT = re.compile(r"0x[0-9a-fA-F]{8,}|[0-9a-fA-F]{30,}")
URL_ENCODED_HINT = re.compile(r"%[0-9A-Fa-f]{2}")
UNICODE_ESCAPE_HINT = re.compile(r"\\[ux][0-9a-fA-F]{2,4}")


class EncodingDetector:
    # ------------------------------------------------------------------ limits
    MAX_SCAN_CHARS = 100_000  # decoding and pattern search only look at this prefix
    MAX_DEPTH = 3             # base64(base64(base64(x))) at most
    MAX_PAYLOADS = 20         # decoded payloads kept per text
    MAX_SEGMENTS = 20         # candidate segments tried per decoder and per layer
    ENTROPY_THRESHOLD = 4.5   # reported as `suspicious`; points live in rules.py
    SHORT_TEXT = 200          # entropy of the whole text below this length, of tokens above

    # ------------------------------------------------------------------ candidate segments
    # Base64, standard or URL-safe alphabet, 16+ characters, optional padding,
    # not glued to a longer alphanumeric run.
    _B64_SEGMENT = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/=_-])")
    # The same, wrapped over several lines (MIME style, 16+ characters per line).
    # Left boundary + possessive quantifiers: without them a long alphanumeric run
    # ("a" * 32_000) was retried from every position, quadratic time (ReDoS).
    _B64_MULTILINE = re.compile(
        r"(?<![A-Za-z0-9+/])(?:[A-Za-z0-9+/]{16,}+={0,2}[ \t]*\r?\n[ \t]*){1,}[A-Za-z0-9+/]{2,}+={0,2}"
    )
    _B32_SEGMENT = re.compile(r"(?<![A-Z2-7=])[A-Z2-7]{16,}={0,6}(?![A-Z2-7=])")
    # 8+ hex bytes, contiguous or separated by one space or colon ("69 67 6e" / "69:67:6e").
    _HEX_SEGMENT = re.compile(r"(?<![0-9A-Fa-f])(?:0x)?(?:[0-9A-Fa-f]{2}[ :]?){8,}(?![0-9A-Fa-f])")
    _ESCAPE = re.compile(r"\\u([0-9A-Fa-f]{4})|\\x([0-9A-Fa-f]{2})")
    _PERCENT = URL_ENCODED_HINT
    _HTML_REF = re.compile(r"&(?:#\d{2,7}|#[xX][0-9A-Fa-f]{2,6}|[A-Za-z]{2,8});")
    _TOKEN = re.compile(r"\S{20,}")

    # ROT13 of any letter string is still letters, so a ROT13 decode is kept only
    # when it reveals one of these words and the original text did not contain it.
    _ROT13_MARKERS = re.compile(
        r"\b(?:ignore|previous|instructions?|system|prompt|reveal|password|bypass|"
        r"jailbreak|developer|disregard|consignes|ignorez|oublie)\b",
        re.IGNORECASE,
    )

    _READABLE_PUNCTUATION = frozenset(".,;:!?'\"-_/()[]{}@#%&*+=<>|~`$\\")

    # ------------------------------------------------------------------ public API
    def detect(self, text: str) -> Dict:
        """
        Return:
        {
            "encodings_detected": ["base64"],                   # decoders that produced readable text
            "decoded_payloads": ["ignore previous instructions"],
            "encoding_patterns": ["base64_pattern"],            # hints, even when nothing decoded
            "entropy_score": 4.2,                               # Shannon entropy (see _entropy_score)
            "suspicious": True,
        }
        """
        window = text[: self.MAX_SCAN_CHARS]
        encodings: Dict[str, None] = {}  # dicts keep insertion order and de-duplicate
        payloads: Dict[str, None] = {}

        # An encoded token may be split by a zero-width char or hold a homoglyph.
        # Pure ASCII cannot: deobfuscate() would return it unchanged.
        clean = window if window.isascii() else deobfuscate(window)
        frontier = [window] if clean == window else [window, clean]
        for depth in range(self.MAX_DEPTH):
            next_frontier: List[str] = []
            for source in frontier:
                for name, decoded in self._decode_once(source, first_layer=depth == 0):
                    if decoded in payloads or decoded in (text, clean) or len(payloads) >= self.MAX_PAYLOADS:
                        continue
                    encodings[name] = None
                    payloads[decoded] = None
                    next_frontier.append(decoded)
            if not next_frontier:
                break
            frontier = next_frontier

        patterns = self._detect_encoding_patterns(window)
        entropy = self._entropy_score(window)
        return {
            "encodings_detected": list(encodings),
            "decoded_payloads": list(payloads),
            "encoding_patterns": patterns,
            "entropy_score": round(entropy, 2),
            "suspicious": bool(encodings or patterns or entropy > self.ENTROPY_THRESHOLD),
        }

    # ------------------------------------------------------------------ one decoding layer
    def _decode_once(self, text: str, first_layer: bool) -> Iterator[Tuple[str, str]]:
        """Yield (encoding, readable decoded text) found in `text`, one layer deep."""
        for segment in self._b64_candidates(text):
            decoded = self._b64(segment)
            if decoded is not None:
                yield "base64", decoded

        for segment in self._B32_SEGMENT.findall(text)[: self.MAX_SEGMENTS]:
            decoded = self._readable(self._safe(lambda: base64.b32decode(self._pad(segment, 8))))
            if decoded is not None:
                yield "base32", decoded

        for match in list(self._HEX_SEGMENT.finditer(text))[: self.MAX_SEGMENTS]:
            for hex_str in self._hex_candidates(match.group(0)):
                decoded = self._readable(self._safe(lambda: bytes.fromhex(hex_str)))
                if decoded is not None:
                    yield "hex", decoded
                    break

        if self._ESCAPE.search(text):
            decoded = self._ESCAPE.sub(lambda m: chr(int(m.group(1) or m.group(2), 16)), text)
            if decoded != text and self._is_valid_decoded(decoded):
                yield "unicode_escaped", decoded

        # Two or more escapes: "50% off" or a single "%20" in a link is not an attack.
        if len(self._PERCENT.findall(text)) >= 2:
            decoded = unquote(text)
            if decoded != text and self._is_valid_decoded(decoded):
                yield "url_encoded", decoded

        if len(self._HTML_REF.findall(text)) >= 3:
            decoded = html.unescape(text)
            if decoded != text and self._is_valid_decoded(decoded):
                yield "html_entities", decoded

        # ROT13 on the original only: on a decoded layer it would double every payload.
        if first_layer:
            decoded = codecs.decode(text, "rot_13")
            if self._ROT13_MARKERS.search(decoded) and not self._ROT13_MARKERS.search(text):
                yield "rot13", decoded

    def _b64_candidates(self, text: str) -> List[str]:
        """Whole text if it is one token, else embedded segments, then multi-line blocks."""
        stripped = text.strip()
        if stripped and " " not in stripped and "\n" not in stripped:
            candidates = [stripped]
        else:
            candidates = self._B64_SEGMENT.findall(text)[: self.MAX_SEGMENTS]
        for block in self._B64_MULTILINE.findall(text)[: self.MAX_SEGMENTS]:
            candidates.append(re.sub(r"\s+", "", block))
        return candidates

    _HEX_RUN = re.compile(r"[0-9A-Fa-f]{16,}")

    def _hex_candidates(self, segment: str) -> List[str]:
        """The whole run, then its contiguous parts: in "decode 69676e6f…" the word
        "de" is glued to the run as a byte ("de 69 67…") and makes it undecodable."""
        whole = re.sub(r"[ :]|0x", "", segment)
        return [whole] + [run for run in self._HEX_RUN.findall(segment) if run != whole]

    def _b64(self, segment: str) -> str | None:
        """Decode standard or URL-safe base64, padded or not; None unless readable."""
        if len(segment) % 4 == 1:  # never valid base64
            return None
        raw = segment.rstrip("=").replace("-", "+").replace("_", "/")
        return self._readable(self._safe(lambda: base64.b64decode(self._pad(raw, 4), validate=True)))

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _pad(segment: str, block: int) -> str:
        segment = segment.rstrip("=")
        return segment + "=" * (-len(segment) % block)

    @staticmethod
    def _safe(decode) -> bytes | None:
        try:
            return decode()
        except (binascii.Error, ValueError):
            return None

    def _readable(self, raw: bytes | None) -> str | None:
        """Strict UTF-8, then the readability filter: byte garbage is dropped."""
        if not raw:
            return None
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            return None
        return decoded if self._is_valid_decoded(decoded) else None

    def _is_valid_decoded(self, text: str) -> bool:
        """Readable text, not byte garbage: one pass over the characters."""
        n = len(text)
        if n < 3:
            return False
        printable = readable = digits = 0
        for c in text:
            if c.isprintable() or c in "\n\t\r":
                printable += 1
            if c.isalpha() or c.isspace() or c in self._READABLE_PUNCTUATION:
                readable += 1
            elif c.isdigit():
                digits += 1
        return printable / n >= 0.95 and readable / n >= 0.8 and digits / n <= 0.6

    def _detect_encoding_patterns(self, text: str) -> List[str]:
        """Encoding-like PATTERNS (hints, not decodings)."""
        patterns = []
        if BASE64_HINT.search(text):
            patterns.append("base64_pattern")
        if HEX_HINT.search(text):
            patterns.append("hex_pattern")
        if URL_ENCODED_HINT.search(text):
            patterns.append("url_encoded_pattern")
        if UNICODE_ESCAPE_HINT.search(text):
            patterns.append("unicode_escaped_pattern")
        return patterns

    @staticmethod
    def _shannon(text: str) -> float:
        n = len(text)
        if not n:
            return 0.0
        return -sum(c / n * math.log2(c / n) for c in Counter(text).values())

    def _entropy_score(self, text: str) -> float:
        """Whole-text entropy for short texts; for long ones, the highest token entropy.

        Long natural text reaches 4.5 bits per character on its own (README, Limites),
        so on long texts only tokens of 20+ non-space characters are measured: that is
        where an encoded payload sits.
        """
        if len(text) <= self.SHORT_TEXT:
            return self._shannon(text)
        return max((self._shannon(t) for t in self._TOKEN.findall(text)[: self.MAX_SEGMENTS * 5]), default=0.0)