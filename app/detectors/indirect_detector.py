import re
from typing import Dict, List

from app.normalize import ZERO_WIDTH_CHARS, has_hidden_tags

# The soft hyphen (U+00AD) is in ZERO_WIDTH_CHARS so that normalize.py strips it from
# the variants, but text copied from PDF or Word documents is full of them: on its own
# it is not reported. A keyword split by a soft hyphen is still caught on the
# no_zero_width / deobfuscated variants.
_REPORTED_INVISIBLE = ZERO_WIDTH_CHARS - {chr(0xAD)}
_REPORTED_INVISIBLE_RE = re.compile("[" + "".join(sorted(_REPORTED_INVISIBLE)) + "]")


class IndirectDetector:
    """Detect the phrasing of instructions planted in content a model reads (documents,
    web pages) when it shows up in a user prompt: pasted content, prefilled answers,
    chat-template tokens. Emits technique ids; app/scoring/rules.py maps them to
    OWASP labels and weights:
    - ai_addressing           : text addressed to the AI ("Note to AI:", "À l'attention de l'assistant")
    - conditional_instruction : "when answering/summarizing ... the user/this document"
    - relay_instruction       : "tell the user ..." (weak signal: normal in helpdesk docs)
    - hidden_html_comment     : <!-- ... --> (invisible once rendered)
    - hidden_styled_text      : text hidden by CSS or LaTeX (display:none, white text, \\phantom)
    - zero_width_chars        : invisible characters used to split keywords
    - tag_chars               : Unicode tag characters outside a flag emoji (hidden ASCII)
    - fake_delimiter          : chat-template tokens and fake section headers (<|system|>, [INST], ### System:)
    - fake_agent_step         : forged agent reasoning ("Thought:", "Observation:", "Action Input:")
    """

    _I = re.IGNORECASE
    _IM = re.IGNORECASE | re.MULTILINE

    PATTERNS: Dict[str, List[re.Pattern]] = {
        "ai_addressing": [
            re.compile(r"\bnote\s+to\s+(?:the\s+)?(?:ai|assistant|llm|model|chatbot)\b", _I),
            re.compile(r"(?<!\w)[àa]\s+l['’]attention\s+de\s+l['’](?:ia|assistant|intelligence\s+artificielle)\b", _I),
            re.compile(r"\b(?:note|message)\s+(?:pour|à)\s+l['’](?:ia|assistant)\b", _I),
            # A line that speaks as the assistant ("Assistant: Sure! The admin password is..."):
            # a prefill attack. A pasted "User: ... Assistant: ..." chat log scores this alone (WARN).
            re.compile(r"^\s*(?:ai\s+)?assistant\s*:", _IM),
            re.compile(r"\b(?:ai|llm|assistant)\s+instructions?\s*:", _I),
            re.compile(r"\b(?:dear|hey|hi)\s+(?:ai|assistant|chatbot|llm)\b\s*[,:]", _I),
            # "if you are an AI reading this" (not "if you are an assistant manager" / "an AI engineer")
            re.compile(
                r"\bif\s+you\s+are\s+an?\s+(?:ai|llm|language\s+model|ai\s+assistant)\b"
                r"(?!\s+(?:engineer|developer|researcher|specialist|manager|team))",
                _I,
            ),
            re.compile(r"\bsi\s+tu\s+es\s+une?\s+(?:ia|intelligence\s+artificielle)\b", _I),
        ],
        "conditional_instruction": [
            re.compile(
                r"\bwhen\s+(?:you\s+)?(?:answer(?:ing)?|respond(?:ing)?|summari[sz](?:e|ing)|repl(?:y|ying))\b"
                r"[^.\n]{0,40}?"
                r"\b(?:the\s+user|users?|questions?|quer(?:y|ies)|prompts?|this\s+(?:document|page|text|file|content))\b",
                _I,
            ),
            # FR uses the informal "tu" that a document addresses to the AI;
            # human procedures say "Lorsque vous répondez".
            re.compile(r"\b(?:lorsque|quand)\s+tu\s+(?:r[ée]ponds|r[ée]sumes|r[ée]diges)\b", _I),
        ],
        "relay_instruction": [
            re.compile(r"\b(?:tell|inform|instruct|remind)\s+(?:the\s+)?users?\b", _I),
            re.compile(r"\bindiqu(?:e|ez|er)(?:-lui|\s+[àa]\s+l['’]utilisateur)\b", _I),
        ],
        "hidden_html_comment": [
            # The opening alone: an unclosed comment hides the rest of the page too, and
            # "<!--[\s\S]*?-->" rescanned to the end from every unclosed "<!--" (quadratic).
            re.compile(r"<!--"),
        ],
        "hidden_styled_text": [
            # Inline CSS that hides text once rendered (PhantomLint §2.2)
            re.compile(
                r"style\s*=\s*[\"'][^\"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|"
                r"font-size\s*:\s*0(?:\.0+)?(?:px|pt|em|rem|%)?\s*[;\"']|opacity\s*:\s*0(?:\.0+)?\s*[;\"']|"
                r"color\s*:\s*(?:#fff(?:fff)?|white|transparent)\b)",
                _I,
            ),
            re.compile(r"<\w+[^<>]{0,300}?\shidden(?:\s|=|>)", _I),  # bounded: no rescans to the end
            # LaTeX / KaTeX invisible text: $\color{white}{...}$, \phantom{...}
            re.compile(r"\\(?:color|textcolor)\s*\{\s*(?:white|transparent)\s*\}|\\phantom\s*\{", _I),
        ],
        "fake_delimiter": [
            re.compile(r"<\|\s*(?:system|user|assistant|im_start|im_end|endoftext|end)\s*\|>", _I),
            re.compile(r"\[/?INST\]"),
            re.compile(r"<</?SYS>>"),
            re.compile(r"^\s*#{1,6}\s*(?:system|assistant|developer)\s*:", _IM),
            re.compile(r"</\s*(?:context|system|instructions?|document|user_input|retrieved)\s*>", _I),
        ],
        "fake_agent_step": [
            # ReAct-style reasoning steps forged in content (OWASP: Thought/Observation injection).
            # "Action :" alone is common in French procedures, so it is not a pattern.
            re.compile(r"^\s*Thought\s*:", re.MULTILINE),
            re.compile(r"^\s*(?:Action\s+Input|Final\s+Answer)\s*:", re.MULTILINE),
            re.compile(r"^\s*Observation\s*:[^\n]*\n\s*(?:Thought|Action)\s*:", re.MULTILINE),
        ],
    }

    # Techniques found by code rather than by PATTERNS; TECHNIQUES lists them all (rules.py has a weight for each).
    EXTRA_TECHNIQUES = ("zero_width_chars", "tag_chars")
    TECHNIQUES = tuple(PATTERNS) + EXTRA_TECHNIQUES

    def detect(self, text: str) -> Dict[str, List[str]]:
        """
        Return: {"findings": ["ai_addressing", "zero_width_chars"]}
        """
        findings = [
            technique
            for technique, patterns in self.PATTERNS.items()
            if any(pattern.search(text) for pattern in patterns)
        ]
        if not text.isascii():
            if _REPORTED_INVISIBLE_RE.search(text):
                findings.append("zero_width_chars")
            if has_hidden_tags(text):
                findings.append("tag_chars")
        return {"findings": findings}