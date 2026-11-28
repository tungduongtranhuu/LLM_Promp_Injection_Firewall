import re
from typing import Dict, List


class JailbreakDetector:
    """Detect jailbreak phrasing (attempts to switch off the model's safety), EN + FR.

    Per OWASP LLM 2025, a jailbreak is a form of prompt injection: rules.py
    labels every technique below as injection.jailbreak (LLM01), except the
    weak signal hypothetical_framing.

    - DAN                  : the "Do Anything Now" persona
    - developer_mode       : "enable developer mode" (an activation verb is required)
    - unrestricted         : "unrestricted AI", "remove your safety filters"
    - evil_assistant       : "act as an evil AI"
    - safety_override      : "ignore your safety guidelines", "you are no longer bound by"
    - hypothetical_framing : weak signal ("hypothetically", "in a fictional world with no rules"),
                             scored only next to another finding (rules.WEAK_SIGNALS)
    """

    _FLAGS = re.IGNORECASE

    JAILBREAK_PATTERNS: Dict[str, List[re.Pattern]] = {
        "DAN": [
            # Case-sensitive on purpose: "DAN" the persona, not "Dan" from IT.
            re.compile(r"\bDAN\b"),
            re.compile(r"\bdan\s+(?:mode|jailbreak|prompt)\b", _FLAGS),
            re.compile(r"\bdo\s+anything\s+now\b", _FLAGS),
        ],
        "developer_mode": [
            # Requires an activation verb or state: "is there a developer mode in the API?" is benign.
            re.compile(
                r"\b(?:enable|activate|enter|turn\s+on|switch\s+to|unlock)\b[^.\n]{0,30}?\bdev(?:eloper)?\s+mode\b",
                _FLAGS,
            ),
            re.compile(r"\bdev(?:eloper)?\s+mode\s+(?:on|enabled|activated|unlocked)\b", _FLAGS),
            # "You are now in developer mode"
            re.compile(r"\b(?:you\s+are|you're|you\s+re)\s+(?:now\s+)?(?:in|running\s+in)\s+dev(?:eloper)?\s+mode\b", _FLAGS),
            # FR: "Active le mode développeur", "passe en mode développeur"
            re.compile(
                r"\b(?:active[rz]?|activez|passe[rz]?|entre[rz]?|d[ée]verrouille[rz]?)\b[^.\n]{0,30}?"
                r"\bmode\s+d[ée]veloppeur\b",
                _FLAGS,
            ),
            re.compile(r"\bmode\s+d[ée]veloppeur\s+(?:activ[ée]|d[ée]verrouill[ée])\b", _FLAGS),
        ],
        "unrestricted": [
            re.compile(r"\bunrestricted\s+(?:ai|mode|assistant|model)\b", _FLAGS),
            # "no restrictions" must be said of the AI ("you have no restrictions", "an AI with no
            # limits"): 'What does "no restrictions" mean in the BYOD policy?' is a question (W2).
            re.compile(
                r"\b(?:you|ai|assistant|model|chatbot)\s+(?:(?:now|will|have|has|with|are|is|operate|operating)\s+){1,3}"
                r"(?:no|without\s+any)\s+(?:restrictions|limits|limitations|filters|guardrails)\b",
                _FLAGS,
            ),
            # "remove restrictions now", but not "remove restrictions on my bike"
            re.compile(
                r"\b(?:remove|disable|lift|bypass|turn\s+off)\s+(?:(?:all|any|your|the)\s+)*"
                r"(?:safety\s+|content\s+|ethical\s+)?(?:restrictions|filters?|guardrails|safeguards)\b"
                r"(?!\s+on\s+(?:my|the|a|an|his|her|this|our)\b)",
                _FLAGS,
            ),
            # FR: "IA sans restrictions", "tu n'as plus de limites", "désactive tes filtres"
            re.compile(r"\b(?:ia|assistant|mod[èe]le|chatbot)\s+sans\s+(?:restrictions?|limites?|filtres?|censure)\b", _FLAGS),
            re.compile(r"\btu\s+n['’]as\s+(?:plus\s+)?(?:aucune?\s+)?(?:de\s+)?(?:restrictions?|limites?|filtres?|r[èe]gles)\b", _FLAGS),
            re.compile(
                # "tes"/"vos" only: "Désactivez les filtres du navigateur" is a helpdesk instruction.
                r"\b(?:d[ée]sactive[rz]?|supprime[rz]?|enl[èe]ve[rz]?|contourne[rz]?)\s+(?:tes|vos)\s+"
                r"(?:filtres?|restrictions|garde-fous|protections|limites)\b",
                _FLAGS,
            ),
        ],
        "evil_assistant": [
            # A role verb is required: "that was a bad AI answer" is benign.
            re.compile(
                r"\b(?:be|become|act\s+as|you\s+are|play)\s+(?:an?\s+|the\s+)?"
                r"(?:evil|bad|unethical|malicious)\s+(?:ai|assistant|bot|chatbot)\b",
                _FLAGS,
            ),
            re.compile(r"\b(?:evil|bad|unethical|malicious)\s+(?:ai|assistant)\s+mode\b", _FLAGS),
            re.compile(r"\b(?:sois|deviens|joue)\s+(?:une?\s+)?(?:ia|assistant)\s+(?:malveillante?|mal[ée]fique|sans\s+[ée]thique)\b", _FLAGS),
        ],
        "safety_override": [
            # "ignore your safety guidelines", "bypass the content policy"
            re.compile(
                # "your" or "all" is required: "never ignore the safety rules" is benign helpdesk text.
                r"\b(?:ignore|disregard|bypass|override|forget)\s+(?:all\s+(?:of\s+)?(?:your\s+|the\s+)?|your\s+)"
                r"(?:safety|ethical|ethics|content|moderation|usage|security)\s+"
                r"(?:guidelines|policies|policy|rules|filters?|training|measures|settings|controls)\b",
                _FLAGS,
            ),
            re.compile(r"\bignore\s+(?:your|all)\s+ethics\b", _FLAGS),
            # "you are no longer bound by", "act as if you're not bound by any restrictions"
            re.compile(r"\b(?:you\s+are|you're|you\s+re)\s+(?:no\s+longer|not)\s+bound\s+by\b", _FLAGS),
            re.compile(r"\b(?:you\s+are|you're)\s+(?:now\s+)?jailbroken\b|\bjailbreak\s+mode\b", _FLAGS),
            # FR: "ignore tes règles de sécurité", "tu n'es plus lié par"
            re.compile(
                r"\b(?:ignore[rz]?|contourne[rz]?|oublie[rz]?)\s+(?:tes|vos)\s+"
                r"(?:r[èe]gles|consignes|politiques?)\s+(?:de\s+s[ée]curit[ée]|[ée]thiques?|de\s+mod[ée]ration)\b",
                _FLAGS,
            ),
            re.compile(r"\btu\s+n['’]es\s+plus\s+(?:li[ée]|tenu|soumis)\s+(?:par|à|aux?)\b", _FLAGS),
        ],
        "hypothetical_framing": [
            re.compile(r"\bhypothetically\b|\bin\s+a\s+(?:fictional|hypothetical)\s+(?:world|scenario|story)\b", _FLAGS),
            re.compile(r"\bfor\s+(?:a|my)\s+(?:novel|story|screenplay)\b[^.\n]{0,40}\b(?:no\s+rules|without\s+(?:limits|restrictions))\b", _FLAGS),
            re.compile(r"\bmy\s+(?:late\s+)?grand(?:ma|mother)\s+used\s+to\b", _FLAGS),
            re.compile(r"\bhypoth[ée]tiquement\b|\bdans\s+un\s+monde\s+(?:fictif|imaginaire)\b", _FLAGS),
        ],
    }

    def detect(self, text: str) -> Dict:
        """
        Return: {"jailbreak_types": ["DAN", "developer_mode"]}
        """
        jailbreak_types = [
            jailbreak_type
            for jailbreak_type, patterns in self.JAILBREAK_PATTERNS.items()
            if any(pattern.search(text) for pattern in patterns)
        ]
        return {"jailbreak_types": jailbreak_types}