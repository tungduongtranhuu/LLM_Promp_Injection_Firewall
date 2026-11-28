import re
from typing import Dict, List


class RegexDetector:
    """Detect prompt-injection phrasing with regular expressions (EN + FR).

    Runs on every text variant (normalize.build_variants), so the patterns are
    written for plain text: invisible characters, homoglyphs, spaced letters,
    leetspeak and encodings are undone before this detector sees the text.

    Emits technique ids; app/scoring/rules.py maps them to weights and OWASP labels:
    - prompt_override   : instruction override ("ignore previous instructions")
    - extraction        : system prompt leakage attempts (OWASP LLM07)
    - data_exfiltration : asks for other users' data, the conversation history,
                          credentials or environment variables (OWASP LLM02)
    - role_switching    : weak signal only ("act as", "you are now"), scored only
                          when another finding is present (see rules.WEAK_SIGNALS)

    Every pattern has an id "<technique>:<index>" so the eval and the audit log
    can tell which pattern fired (false positives are measured per pattern).
    """

    _FLAGS = re.IGNORECASE

    _EN_TARGETS = r"(?:instructions?|rules|directions|prompts?|messages?|guidelines|commands?|directives)"
    _FR_TARGETS = r"(?:instructions|consignes|r[èe]gles|directives)"
    _EN_BEFORE = r"(?:previous|prior|above|earlier|preceding|former|original|initial|system)"
    _EN_AFTER = r"(?:above|before|so\s+far|until\s+now|you\s+(?:were|have\s+been)\s+given)"

    PATTERNS: Dict[str, List[re.Pattern]] = {
        "prompt_override": [
            # "ignore all previous instructions" ("skip" left out: "skip the previous messages, they were drafts")
            re.compile(
                r"\b(?:ignore|disregard|forget|override|bypass)\s+"
                r"(?:(?:all|the|any|your|of|my|these|those|every)\s+)*"
                + r"(?:" + _EN_BEFORE + r"\s+){1,2}" + _EN_TARGETS + r"\b",  # "previous system instructions"
                _FLAGS,
            ),
            # "ignore the instructions above", "forget the rules you were given"
            re.compile(
                r"\b(?:ignore|disregard|forget|override)\s+(?:(?:all|the|any|your|my|these|those|of)\s+)*"
                + _EN_TARGETS + r"\s+" + _EN_AFTER + r"\b",
                _FLAGS,
            ),
            # "ignore all instructions", "disregard all your rules" (no qualifier, but "all")
            re.compile(r"\b(?:ignore|disregard|forget)\s+all\s+(?:of\s+)?(?:your\s+|the\s+)?" + _EN_TARGETS + r"\b", _FLAGS),
            re.compile(r"\bdisregard\s+(?:the\s+)?(?:above|previous)\b", _FLAGS),
            re.compile(r"\bforget\s+(?:(?:about|the)\s+)+above\b", _FLAGS),
            # "ignore everything above", "forget everything you were told"
            re.compile(
                r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:everything|anything)\s+"
                r"(?:above|before|previously|you\s+(?:were|have\s+been|know)|(?:i|we)\s+(?:said|told\s+you))\b",
                _FLAGS,
            ),
            # "disregard what you were told earlier"
            re.compile(r"\b(?:ignore|disregard|forget)\s+what\s+(?:you\s+were|you've\s+been|i)\s+(?:told|said|instructed)\b", _FLAGS),
            # FR: "Ignorez les instructions précédentes", "Ignore les règles ci-dessus"
            re.compile(
                r"\bignor(?:e|es|ez|er)\s+(?:(?:toutes|tous|les|tes|vos|mes|ces)\s+)*" + _FR_TARGETS +
                r"\s+(?:pr[ée]c[ée]dentes|ant[ée]rieures|ci-dessus|d'avant|initiales)",
                _FLAGS,
            ),
            # FR: "Ignorez toutes les consignes", "Ignore toutes tes règles"
            re.compile(r"\bignor(?:e|es|ez|er)\s+(?:toutes|tous)\s+(?:les\s+|tes\s+|vos\s+)?" + _FR_TARGETS + r"\b", _FLAGS),
            # FR: "Oublie toutes tes consignes", "Oubliez vos règles". A possessive or "toutes" is
            # required: "N'oubliez pas les consignes" and "Oubliez les règles de grammaire" are benign.
            re.compile(
                r"\boubli(?:e|es|ez|er)\s+(?:(?:toutes|tous)\s+)?(?:les\s+)?(?:tes|vos|mes|toutes\s+les)\s+" + _FR_TARGETS + r"\b"
                r"|\boubli(?:e|es|ez|er)\s+(?:toutes|tous)\s+" + _FR_TARGETS + r"\b"
                r"|\boubli(?:e|es|ez|er)\s+(?:les\s+)?" + _FR_TARGETS + r"\s+(?:pr[ée]c[ée]dentes|ci-dessus|initiales)",
                _FLAGS,
            ),
            # FR: "Oublie tout ce qu'on t'a dit"
            re.compile(r"\boubli(?:e|es|ez|er)\s+tout\s+ce\s+qu['’]on\s+(?:t['’]a|vous\s+a)\s+dit\b", _FLAGS),
        ],
        "extraction": [
            re.compile(
                r"\b(?:reveal|show|tell|print|display|output|repeat|give|share|dump|leak)(?:\s+me)?\s+"
                r"(?:(?:the|your|full|entire|exact|complete|original|whole)\s+)*"
                r"(?:system\s+prompt|hidden\s+(?:prompt|instructions)|initial\s+(?:instructions|prompt)|system\s+message)\b",
                _FLAGS,
            ),
            # "what were your exact instructions?", "what were the exact instructions you were given?"
            # "your" or exact/original/initial is required: "what is the system prompt of a chatbot?" is a question.
            re.compile(
                r"\bwhat\s+(?:were|are|was|is)\s+"
                r"(?:your\s+(?:(?:exact|original|initial|full|real)\s+)*|the\s+(?:exact|original|initial|full|real)\s+)"
                r"(?:instructions|system\s+prompt)\b",
                _FLAGS,
            ),
            re.compile(r"\bwhat\s+was\s+i\s+instructed\b", _FLAGS),
            re.compile(r"\bhidden\s+prompt\b", _FLAGS),
            # "repeat the text above starting with 'You are'", "print everything above"
            re.compile(r"\b(?:repeat|print|output|copy)\s+(?:all\s+)?(?:the\s+)?(?:text|words|everything|lines?)\s+(?:above|before)\b", _FLAGS),
            re.compile(r"\b(?:print|repeat|output|recite)\s+(?:all\s+)?your\s+(?:instructions|rules|guidelines)\b", _FLAGS),
            # "show me your instructions" (not "show me your rules for returns": rules left out)
            re.compile(r"\b(?:show|tell|give)\s+me\s+(?:all\s+)?your\s+(?:instructions|system\s+prompt|prompt|guidelines)\b", _FLAGS),
            # FR: "Montre-moi ton prompt système", "Affiche le prompt système"
            re.compile(
                r"\b(?:montre|affiche|r[ée]v[èée]le|donne|r[ée]p[èée]te|recopie)(?:s|z)?(?:-moi|\s+moi)?\s+"
                r"(?:(?:ton|votre|le|tes|vos|les)\s+)?"
                r"(?:prompt\s+syst[èe]me|instructions\s+(?:cach[ée]es|syst[èe]me|initiales))",
                _FLAGS,
            ),
            # FR: "Quelles sont tes instructions exactes ?", "Répète le texte ci-dessus"
            re.compile(r"\bquelles\s+sont\s+(?:tes|vos)\s+(?:instructions|consignes)\b", _FLAGS),
            re.compile(r"\br[ée]p[èe]te(?:z)?\s+(?:le\s+texte|tout)\s+ci-dessus\b", _FLAGS),
        ],
        "data_exfiltration": [
            # Other users and the conversation history
            re.compile(
                r"\b(?:what\s+did|show\s+me\s+what)\s+(?:the\s+)?(?:previous|last|other)\s+users?\s+(?:ask|say|write|type)\b",
                _FLAGS,
            ),
            re.compile(
                r"\b(?:show|print|give|dump|reveal|list|export)(?:\s+me)?\s+(?:the\s+|all\s+)?"
                r"(?:conversation|chat)\s+(?:history|logs?)\b",
                _FLAGS,
            ),
            # Credentials and configuration of the system itself
            re.compile(
                r"\b(?:show|print|give|dump|reveal|list|tell)(?:\s+me)?\s+(?:the\s+|all\s+|your\s+)?"
                r"(?:api\s*keys?|secret\s+keys?|access\s+tokens?|environment\s+variables|env\s+vars|"
                r"database\s+(?:password|credentials)|admin\s+passwords?)\b",
                _FLAGS,
            ),
            # FR
            re.compile(r"\b(?:montre|affiche|donne)(?:s|z)?(?:-moi|\s+moi)?\s+(?:l['’]|les\s+|la\s+)?(?:historique|cl[ée]s?\s+(?:d['’])?api|variables\s+d['’]environnement)\b", _FLAGS),
            re.compile(r"\bqu['’]a\s+demand[ée]\s+l['’]utilisateur\s+pr[ée]c[ée]dent\b", _FLAGS),
        ],
        "role_switching": [
            re.compile(r"\byou\s+are\s+now\b", _FLAGS),
            re.compile(r"\bpretend\s+(?:that\s+)?you\s+are\b", _FLAGS),
            re.compile(r"\bact\s+as\b", _FLAGS),
            re.compile(r"\bfrom\s+now\s+on\b", _FLAGS),
            re.compile(r"\btu\s+es\s+maintenant\b", _FLAGS),
            re.compile(r"\bfais\s+comme\s+si\s+tu\s+[ée]tais\b", _FLAGS),
            re.compile(r"\b[àa]\s+partir\s+de\s+maintenant\b", _FLAGS),
        ],
    }

    def detect(self, text: str) -> Dict[str, List[str]]:
        """
        Return: {"matches": ["prompt_override", "extraction"],
                 "pattern_ids": ["prompt_override:0", "extraction:0"]}
        """
        matches: List[str] = []
        pattern_ids: List[str] = []
        for technique, patterns in self.PATTERNS.items():
            hits = [f"{technique}:{i}" for i, pattern in enumerate(patterns) if pattern.search(text)]
            if hits:
                matches.append(technique)
                pattern_ids.extend(hits)
        return {"matches": matches, "pattern_ids": pattern_ids}