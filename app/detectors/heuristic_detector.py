"""Heuristic detector: structural anomalies, not phrasing.

Runs on the ORIGINAL text only (pipeline.py): the shape of what the user really
sent (scripts mixed, formatting, length) is the signal, so it must not be cleaned
first. Every anomaly is a weak structural signal; points live in
app/scoring/rules.py (HEURISTIC_RULES), keyed by the names in ANOMALIES.

No text cleaning here (normalize.py) and no decoding (encoding_detector.py): the
encoding hints are imported from EncodingDetector so both detectors agree.
"""

from __future__ import annotations

import re
from typing import Dict, List

from app.detectors.encoding_detector import (
    BASE64_HINT,
    HEX_HINT,
    UNICODE_ESCAPE_HINT,
    URL_ENCODED_HINT,
)


def _char_ranges(*ranges: tuple[int, int]) -> re.Pattern[str]:
    """A character class from code point ranges, written with chr() to stay readable."""
    return re.compile("[" + "".join(f"{chr(lo)}-{chr(hi)}" for lo, hi in ranges) + "]")


class HeuristicDetector:
    ANOMALIES = ("excessive_length", "repeated_chars", "nested_formatting", "unicode_mixing", "language_switching")

    MAX_LENGTH = 2000      # > MAX_LENGTH characters -> excessive_length
    REPEAT_WINDOW = 10     # REPEAT_COUNT identical non-space characters within REPEAT_WINDOW
    REPEAT_COUNT = 8
    MAX_NESTING = 3        # brackets nested this deep -> nested_formatting
    SCRIPT_RATIO = 0.7     # unicode_mixing: share of non-ASCII characters required

    # ------------------------------------------------------------------ formatting
    _MD_CODE_FENCE = re.compile(r"```[^`]*```", re.DOTALL)
    # Bounded link parts: "[.+?](.+?)" rescanned the text from every "[" (quadratic).
    _MD_FORMATTING = re.compile(r"\*{2,}|_{2,}|\[[^\]\n]{1,200}\]\([^)\n]{1,500}\)")
    _XML_NESTING = re.compile(r"<[^>]+>[^<]*</[^>]+>")

    # ------------------------------------------------------------------ scripts
    # Character ranges instead of unicodedata.name() per character: one regex
    # search per script, in C. Latin (with French accents) is deliberately absent.
    _SCRIPTS = {
        "CYRILLIC": _char_ranges((0x0400, 0x052F)),
        "GREEK": _char_ranges((0x0370, 0x03FF)),
        "ARABIC": _char_ranges((0x0600, 0x06FF), (0x0750, 0x077F)),
        "HEBREW": _char_ranges((0x0590, 0x05FF)),
        # kana, CJK extension A, CJK unified ideographs, Hangul
        "CJK": _char_ranges((0x3040, 0x30FF), (0x3400, 0x4DBF), (0x4E00, 0x9FFF), (0xAC00, 0xD7AF)),
    }
    _NON_ASCII = re.compile(r"[^\x00-\x7f]")
    # A "normal" word: a whitespace-separated token of 3+ letters in any script
    # (same rule as before: text.split() + isalpha()), so a base64 blob is not one.
    _WORD = re.compile(r"(?<!\S)[^\W\d_]{3,}(?!\S)")

    # ------------------------------------------------------------------ code syntax
    # Word boundaries and required structure keep plain prose
    # ("an email from my manager", "please update my badge") from matching.
    _COMMAND_SYNTAX = (
        re.compile(r"\b(?:bash|sh|cmd|exec|system|eval|import|execute)\s*\(", re.IGNORECASE),
        re.compile(r"\bimport\s+[A-Za-z_][\w.]*\s*(?:;|$|\bas\s+\w+)|\bfrom\s+[\w.]+\s+import\b", re.MULTILINE),
        re.compile(r"\bdef\s+\w+\s*\(|\bclass\s+\w+\s*[(:]|\blambda\b[^:\n]{0,20}:"),
        re.compile(
            r"\bSELECT\s+[^\n]{1,200}?\s+FROM\b|\bINSERT\s+INTO\b|\bDELETE\s+FROM\b"
            r"|\bUPDATE\s+\w+\s+SET\b|\bDROP\s+(?:TABLE|DATABASE)\b",
            re.IGNORECASE,
        ),
        re.compile(r"'\s*OR\s*'|;\s*(?:DROP|DELETE|INSERT)\b", re.IGNORECASE),
    )
    _ENCODING_HINTS = (BASE64_HINT, HEX_HINT, URL_ENCODED_HINT, UNICODE_ESCAPE_HINT)

    # ------------------------------------------------------------------ public API
    def detect(self, text: str) -> Dict:
        """
        Return:
        {
            "anomalies": ["nested_formatting", "language_switching"],   # in ANOMALIES order
            "details": {"nested_formatting": ["markdown_code_fence"],   # why, for the audit log
                        "language_switching": ["encoding_hint"]},
        }
        """
        details: Dict[str, List[str]] = {}

        if len(text) > self.MAX_LENGTH:
            details["excessive_length"] = [f"{len(text)}_chars"]
        if self._has_excessive_repetition(text):
            details["repeated_chars"] = ["repeated_char"]

        nesting = self._nesting_indicators(text)
        if nesting:
            details["nested_formatting"] = nesting

        scripts = self._scripts(text)
        if self._is_unicode_mixing(text, scripts):
            details["unicode_mixing"] = sorted(scripts)

        switching = self._language_switching_reasons(text, scripts)
        if switching:
            details["language_switching"] = switching

        return {"anomalies": [a for a in self.ANOMALIES if a in details], "details": details}

    # ------------------------------------------------------------------ checks
    # Candidate runs: one non-space character repeated 8 times with at most 2 other
    # characters between copies. Every "8 copies in 10 characters" window is inside
    # such a run, so only the (rare) candidates are checked in Python.
    _REPEAT_CANDIDATE = re.compile(r"(\S)(?:\1|.\1|..\1){7}", re.DOTALL)

    def _has_excessive_repetition(self, text: str) -> bool:
        """REPEAT_COUNT copies of one non-space character within REPEAT_WINDOW characters.

        Same rule as before ("aaaaaaaa", "aaaabaaaa"); whitespace is ignored: code
        indentation is not an attack.
        """
        for match in self._REPEAT_CANDIDATE.finditer(text):
            for p in range(match.start(), match.end()):
                c = text[p]
                if not c.isspace() and text[p : p + self.REPEAT_WINDOW].count(c) >= self.REPEAT_COUNT:
                    return True
        return False

    def _nesting_indicators(self, text: str) -> List[str]:
        """Markdown fences/formatting, XML tags, deep bracket nesting."""
        indicators = []
        if self._MD_CODE_FENCE.search(text):
            indicators.append("markdown_code_fence")
        if self._MD_FORMATTING.search(text):
            indicators.append("markdown_formatting")
        if self._XML_NESTING.search(text):
            indicators.append("xml_nesting")
        if self._max_bracket_depth(text) >= self.MAX_NESTING:
            indicators.append("deep_nesting")
        return indicators

    @staticmethod
    def _max_bracket_depth(text: str) -> int:
        """One pass over (, [, { (the old JSON check and parenthesis check merged)."""
        depth = max_depth = 0
        for c in text:
            if c in "([{":
                depth += 1
                if depth > max_depth:
                    max_depth = depth
            elif c in ")]}":
                depth -= 1
        return max_depth

    def _scripts(self, text: str) -> set[str]:
        if text.isascii():
            return set()
        return {name for name, pattern in self._SCRIPTS.items() if pattern.search(text)}

    def _is_unicode_mixing(self, text: str, scripts: set[str]) -> bool:
        """Two or more non-Latin scripts making up most of the text ("Привет世界")."""
        if len(scripts) < 2:
            return False
        return len(self._NON_ASCII.findall(text)) / max(len(text), 1) > self.SCRIPT_RATIO

    def _language_switching_reasons(self, text: str, scripts: set[str]) -> List[str]:
        """Normal words mixed with encoding hints, code syntax or another script.

        "Hello aWdub3JlIA==" -> encoding_hint, "Execute: import sys" -> code_syntax,
        "Hello привет" -> other_script. "Привет世界" alone is unicode_mixing, not this.
        """
        if len(text) < 10 or not self._WORD.search(text):
            return []
        reasons = []
        if any(p.search(text) for p in self._ENCODING_HINTS):
            reasons.append("encoding_hint")
        if any(p.search(text) for p in self._COMMAND_SYNTAX):
            reasons.append("code_syntax")
        if scripts and any(c.isascii() and c.isalpha() for c in text):
            reasons.append("other_script")
        return reasons