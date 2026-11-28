"""The firewall pipeline: every user prompt is scanned by scan(text).

    text ──(cut to rules.MAX_SCAN_CHARS)──┐
                                          ▼
    1. EncodingDetector      decode base64/base32/hex/escapes/URL/HTML/ROT13, recursively.
                             It searches both the raw text and normalize.deobfuscate(text),
                             so a zero-width character inside a base64 token does not hide it.
    2. normalize.build_variants
                             original, nfkc_lower, no_zero_width, deobfuscated, collapsed,
                             leet_folded, typo_fixed, tag_payload, and decoded_i + decoded_i_deobfuscated
                             for each payload: clean -> decode -> clean again.
    3. HeuristicDetector     shape of the ORIGINAL text (length, scripts, formatting, code).
    4. Regex / Jailbreak / Indirect on EVERY variant.
    5. RiskScorer            best variant per detector, weak signals -> score.
    6. ScanResult            decision ALLOW / WARN / BLOCK (the API blocks on BLOCK).

scan() is pure: it does not log. Callers decide which audit event to write,
so evaluations and re-scans do not flood the audit log.
"""

from __future__ import annotations

from app import config
from app.detectors.encoding_detector import EncodingDetector
from app.detectors.heuristic_detector import HeuristicDetector
from app.detectors.indirect_detector import IndirectDetector
from app.detectors.jailbreak_detector import JailbreakDetector
from app.detectors.regex_detector import RegexDetector
from app.models import Finding, ScanResult
from app.normalize import build_variants
from app.scoring.rules import ScoringRules
from app.scoring.scorer import RiskScorer

_encoding = EncodingDetector()
_heuristic = HeuristicDetector()
_regex = RegexDetector()
_jailbreak = JailbreakDetector()
_indirect = IndirectDetector()
_scorer = RiskScorer()


def scan(text: str) -> ScanResult:
    """Scan one user prompt and return the score, decision and findings."""

    # Bound the work on huge inputs. The cut text is far above HeuristicDetector.MAX_LENGTH,
    # so excessive_length still reports that the input was long.
    truncated = len(text) > ScoringRules.MAX_SCAN_CHARS
    scanned = text[: ScoringRules.MAX_SCAN_CHARS]

    # The encoding detector returns its payloads in a stable order (first found first).
    encoding_result = _encoding.detect(scanned)
    variants = build_variants(scanned, encoding_result["decoded_payloads"])
    texts = [v.text for v in variants]
    regex_results = [_regex.detect(t) for t in texts]
    heuristic_result = _heuristic.detect(scanned)

    total, details = _scorer.score_all(
        encoding_result,
        heuristic_result,
        regex_results,
        [_jailbreak.detect(t) for t in texts],
        [_indirect.detect(t) for t in texts],
        variant_names=[v.name for v in variants],
        warn=config.warn_threshold,
        block=config.block_threshold,
    )

    findings = [Finding(**f) for f in details["findings"]]
    scoring = [f for f in findings if f.points > 0]
    primary = next((f for f in scoring if f.owasp), None)
    risk = details["risk_level"]
    return ScanResult(
        score=total,
        decision=risk["action"],
        level=risk["level"],
        detectors=sorted({f.detector for f in scoring}),
        findings=findings,
        labels=sorted({f.label for f in scoring}),
        owasp=primary.owasp if primary else None,
        atlas=primary.atlas if primary else None,
        details={
            "detector_scores": details["detector_scores"],
            "best_variant": details["best_variant"],
            "variants": [v.name for v in variants],
            # Which regex pattern fired, per variant that fired: false positives per pattern.
            "regex_patterns": sorted({p for r in regex_results for p in r.get("pattern_ids", [])}),
            # Why each heuristic anomaly was raised (code fence, encoding hint, other script...).
            "heuristic_details": heuristic_result.get("details", {}),
            "encodings": encoding_result["encodings_detected"],
            "truncated": truncated,
        },
    )