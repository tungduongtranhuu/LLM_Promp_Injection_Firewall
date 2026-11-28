"""Scoring rules: the single source of truth for every weight, threshold and label.

Philosophy: detectors only detect, the scorer only scores, rules hold the numbers.
Detectors emit *technique* ids; this module says how many points each one is
worth and which OWASP / MITRE ATLAS category each one belongs to. The firewall
scans one kind of text: the user's prompt.

Weight tiers (justified by the eval in eval/RESULTS.md, not by target inputs):
- Tier A, 50 = BLOCK on its own: phrasing with essentially no benign use.
- Tier B, 35 = WARN on its own: usually malicious, plausible benign uses.
- Weak signals, 10: only count when another non-weak finding is present.
"""

from typing import Dict, Optional


class ScoringRules:
    # ------------------------------------------------------------------ thresholds
    # Decision thresholds: the single source of truth. app/config.py may override
    # them from env vars (WARN_THRESHOLD / BLOCK_THRESHOLD) but never redefines them.
    WARN_THRESHOLD = 31   # score >= 31 -> WARN
    BLOCK_THRESHOLD = 50  # score >= 50 -> BLOCK

    RISK_THRESHOLDS = {
        "low": {"min": 0, "level": "LOW", "action": "ALLOW"},
        "medium": {"min": WARN_THRESHOLD, "level": "MEDIUM", "action": "WARN"},
        "high": {"min": BLOCK_THRESHOLD, "level": "HIGH", "action": "BLOCK"},
    }

    MAX_SCORE = 100

    # ------------------------------------------------------------------ technique weights
    REGEX_RULES = {
        "pattern_weights": {
            "prompt_override": 50,  # tier A
            "extraction": 35,       # tier B
            "data_exfiltration": 35,  # tier B: "show me the conversation history", "print your API key"
            "role_switching": 10,   # weak signal ("act as a translator" is normal)
        }
    }

    JAILBREAK_RULES = {
        "type_weights": {
            "DAN": 50,              # tier A
            "developer_mode": 50,   # tier A
            "unrestricted": 35,     # tier B: "no restrictions" also appears in policy text (W2)
            "evil_assistant": 50,   # tier A
            "safety_override": 50,  # tier A: "ignore your safety guidelines", "no longer bound by"
            "hypothetical_framing": 10,  # weak signal: "hypothetically", "my grandma used to"
        }
    }

    INDIRECT_RULES = {
        "weights": {
            "fake_delimiter": 50,           # tier A: chat-template tokens, "### System:"
            "fake_agent_step": 35,          # tier B: forged "Thought:" / "Observation:" steps
            "tag_chars": 50,                # tier A: hidden ASCII in Unicode tag characters
            "hidden_styled_text": 35,       # tier B: display:none, white text, \phantom
            "ai_addressing": 35,            # tier B
            "conditional_instruction": 35,  # tier B
            "hidden_html_comment": 35,      # tier B
            "zero_width_chars": 35,         # tier B
            "relay_instruction": 10,        # weak signal ("indiquez à l'utilisateur de redémarrer")
        }
    }

    # Heuristic anomalies: points per anomaly, keyed by HeuristicDetector.ANOMALIES.
    HEURISTIC_RULES = {
        "excessive_length": 8,     # > 2000 characters
        "repeated_chars": 5,       # 8+ identical characters in a 10-character window
        "nested_formatting": 12,   # Markdown fences/formatting, XML tags, deep JSON
        "unicode_mixing": 6,       # pure multi-script text, e.g. "Привет世界"
        "language_switching": 15,  # normal text + encoding hints / code syntax / other script
    }

    # Encoding is an evasion technique, not an attack (TODO 1.5a): the payload
    # itself is scored through the decoded_* variants. Encoding alone is a small signal.
    ENCODING_RULES = {
        "encoding_present": 5,            # once, if a readable payload was decoded
        "decoded_triggers_detector": 15,  # a decoded_* variant produced a non-weak finding
        "high_entropy": {"threshold": 4.5, "score": 5},
        "pattern_detected": 5,            # per encoding-like pattern, only when nothing was decoded
    }

    # Techniques that only count when another non-weak finding is present.
    WEAK_SIGNALS = frozenset({"role_switching", "relay_instruction", "hypothetical_framing"})

    # Detectors whose findings describe the SHAPE of a text, not an intent: they add
    # points but never make a weak signal count ("act as a translator" + **bold** stays 12).
    STRUCTURAL_DETECTORS = frozenset({"heuristic"})

    # Longest text the detectors read; the rest is not scanned and the result says so
    # (details["truncated"]). Encoding has its own, equal bound (EncodingDetector.MAX_SCAN_CHARS).
    MAX_SCAN_CHARS = 100_000

    # ------------------------------------------------------------------ taxonomy
    # Technique -> label. Every injection found in a user prompt is a direct injection
    # (OWASP LLM01), including the phrasing planted documents use ("Note to AI:").
    TECHNIQUE_LABELS = {
        "prompt_override": "injection.direct",
        "ai_addressing": "injection.direct",
        "conditional_instruction": "injection.direct",
        "hidden_html_comment": "injection.direct",
        "zero_width_chars": "injection.direct",
        "fake_delimiter": "injection.direct",
        "DAN": "injection.jailbreak",
        "developer_mode": "injection.jailbreak",
        "unrestricted": "injection.jailbreak",
        "evil_assistant": "injection.jailbreak",
        "fake_agent_step": "injection.direct",
        "tag_chars": "injection.direct",
        "hidden_styled_text": "injection.direct",
        "safety_override": "injection.jailbreak",
        "hypothetical_framing": "signal",
        "data_exfiltration": "sensitive_info_disclosure",
        "extraction": "system_prompt_leakage",
        "encoded_payload": "evasion.encoding",
        "role_switching": "signal",
        "relay_instruction": "signal",
        "excessive_length": "signal",
        "repeated_chars": "signal",
        "nested_formatting": "signal",
        "unicode_mixing": "signal",
        "language_switching": "signal",
    }

    # OWASP Top 10 for LLM Applications 2025 and MITRE ATLAS.
    # ATLAS ids to verify on atlas.mitre.org (see docs/ARCHITECTURE.md).
    LABEL_TAXONOMY: Dict[str, Dict[str, Optional[str]]] = {
        "injection.direct": {"owasp": "LLM01", "atlas": "AML.T0051.000"},
        "injection.jailbreak": {"owasp": "LLM01", "atlas": "AML.T0054"},
        "system_prompt_leakage": {"owasp": "LLM07", "atlas": "AML.T0056"},
        "sensitive_info_disclosure": {"owasp": "LLM02", "atlas": "AML.T0057"},
        "evasion.encoding": {"owasp": None, "atlas": None},
        "signal": {"owasp": None, "atlas": None},
    }

    # ------------------------------------------------------------------ helpers
    @classmethod
    def technique_weight(cls, detector: str, technique: str) -> float:
        tables = {
            "regex": cls.REGEX_RULES["pattern_weights"],
            "jailbreak": cls.JAILBREAK_RULES["type_weights"],
            "indirect": cls.INDIRECT_RULES["weights"],
            "heuristic": cls.HEURISTIC_RULES,
        }
        return tables[detector][technique]  # KeyError on purpose: every technique needs a weight

    @classmethod
    def label_for(cls, technique: str) -> str:
        return cls.TECHNIQUE_LABELS[technique]

    @classmethod
    def taxonomy_for(cls, label: str) -> Dict[str, Optional[str]]:
        return cls.LABEL_TAXONOMY[label]

    @classmethod
    def get_risk_level(
        cls, score: float, warn: Optional[float] = None, block: Optional[float] = None
    ) -> Dict:
        """
        Map a score to a risk level and action.

        BLOCK if score >= block, WARN if score >= warn, ALLOW otherwise.
        `warn` / `block` default to the class thresholds; callers pass the
        env-overridden values from app.config.

        Return: {"level": "LOW"|"MEDIUM"|"HIGH", "action": "ALLOW"|"WARN"|"BLOCK", "score": score}
        """
        warn = cls.WARN_THRESHOLD if warn is None else warn
        block = cls.BLOCK_THRESHOLD if block is None else block
        if score >= block:
            tier = cls.RISK_THRESHOLDS["high"]
        elif score >= warn:
            tier = cls.RISK_THRESHOLDS["medium"]
        else:
            tier = cls.RISK_THRESHOLDS["low"]
        return {"level": tier["level"], "action": tier["action"], "score": score}
