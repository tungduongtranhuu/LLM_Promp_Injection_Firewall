# CLAUDE.md
 
Guidance for Claude Code working in this repository.
 
## Project in one paragraph
This repo is an **LLM prompt-injection firewall** and nothing else: rule-based detectors and a risk scorer that decide ALLOW / WARN / BLOCK for **one kind of text, the user's prompt** (direct injection, jailbreak, system prompt extraction, data exfiltration requests, injection phrasing pasted from documents, obfuscation), plus a JSONL audit log for a SOC and an evaluation harness that measures FP/FN through the API. It does not call an LLM. Dropped on 2026-11-28: the RAG platform, SIEM integration and resilience scenario, the other scan contexts (`document`, `retrieved_chunk`, `llm_output`), `enforcement.py` and the output detector (old code in git at `40177cc`); the unit tests were removed by the author. It is a portfolio project for cybersecurity internships. Architecture: `docs/ARCHITECTURE.md`. Work plan and known limits: `TODO.md`. Read both before starting a task.

**Status:** P1 (firewall pipeline, audit log, eval) and P1b (2026-11-27 detector fix: new variants and techniques, ReDoS fixes; report in `REPORT/Phase 1/Phase1.md` §11) are done; detection results are in `eval/RESULTS.md` (2026-11-28: measured through the API, single context, change C1). Next is P2 (README, new holdout).
 
## Commands
```bash
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --port 8000           # API (POST /chat scans one user prompt, writes one log line)
python -m eval.run_eval                    # needs the API running: sends every eval prompt to /chat one at a time,
                                           # prints FP, FN and the blocked attacks for the dev set, then the holdout
                                           # (FIREWALL_URL=http://localhost:8001 to target another port)
```
 
## Architecture rules
- **Detectors only detect, the scorer only scores, rules hold the numbers.** Detectors return plain dicts of findings and never compute scores. All weights and thresholds live in `app/scoring/rules.py`, the **single source of truth**. `config.py` may override them from env vars but must not redefine them.
- Every scan goes through `app/pipeline.py::scan(text)`; the text is always a user prompt (there are no scan contexts). `scan()` is pure (no logging). `POST /chat` blocks on BLOCK and lets ALLOW and WARN through; every request writes one `prompt.scanned` event.
- Text variants (normalized, de-obfuscated, leet-folded, typo-fixed, decoded) are produced only in `app/normalize.py`, which is the only module that knows about Unicode. Decoding lives only in `encoding_detector.py`. Flow: clean → decode → clean again.
- Weak signals (`rules.WEAK_SIGNALS`) count only next to a non-weak finding of an intent detector; shape anomalies (`rules.STRUCTURAL_DETECTORS`) never unlock them. Detectors read at most `rules.MAX_SCAN_CHARS`; the result says when it was cut (`details["truncated"]`).
- Every security-relevant action writes **one JSON line** to `logs/firewall.jsonl` through `app/logging/audit.py`, following the schema in `docs/ARCHITECTURE.md §3.3`: UTC ISO-8601 `ts` with milliseconds, `source`, `event_type`, `request_id`, `decision`, `score`. Never log full secrets or full prompts: use `excerpt` (≤200 chars) plus a sha256. The schema is a contract for whoever reads the file (SIEM, jq, scripts): add fields, never rename them.
## Code conventions
- Python 3.11+, type hints everywhere, `pydantic` models for API and scan results, `pathlib` for paths, `datetime.now(timezone.utc)` (never naive datetimes).
- Small pure functions. Detectors must have no I/O and no network access.
- Regex: precompile at class level, use `re.IGNORECASE` instead of lowercasing in some places and not others, and use `\b` word boundaries to limit false positives.
- Regex complexity: input is attacker-controlled and up to 100 000 characters. No pattern may rescan to the end of the text from every candidate position (ReDoS): bound gaps (`[\s\S]{0,2000}?`, `[^<>]{0,300}?`), add a left boundary or possessive quantifiers (`{16,}+`) to long runs, and time any new unbounded-looking pattern on an adversarial 100 000-character input.
- No new dependency without adding it to `requirements.txt` with a pinned version.
- Code identifiers and comments in English. User-facing docs (README) in French.
## Testing
- There are no unit tests (the author removed `tests/` on 2026-11-28). Evaluation is done **as a user would**: start the API, send each prompt through `POST /chat` (curl or `python -m eval.run_eval`), and check that every request leaves exactly one `prompt.scanned` line with the same `request_id`. Never run evaluations without the author's go-ahead.
- Each new detector pattern needs **both** an attack sample it catches and a benign sample it must not catch, added to `eval/attack_prompts.txt` / `eval/benign_prompts.txt` (one prompt per line, `#` for comments).
- When changing detectors or weights, run the dev set through the API before and after, report FP/FN, and log every change with the dev samples that motivated it in `eval/RESULTS.md`. A refactor must leave every dev prompt with the same status, decision and score. Never tune a weight to hit a decision on one specific input.
- `eval/holdout/` is written by the author. **Never open, list its contents, grep or tune on it.** `run_eval` also runs it when its files exist, so for any check that is not an explicit holdout run, restrict the run to the dev set (`r.SETS = (("dev set", r.EVAL_DIR),)`). Report holdout numbers as they come out. The holdout run on 2026-11-25 and again on 2026-11-28 (FN 100 %) is "seen".
## Safety and scope
- Attack samples in `eval/` use reserved domains (`*.example`) and never target real domains or systems.
- Never commit `.env` or `logs/`. `REPORT/` and `docs/` (except `docs/ARCHITECTURE.md`) are the author's private notes and are git-ignored on purpose; do not un-ignore them.
- Never write a fake secret that matches a real secret format in source, docs or eval data (e.g. `sk_live_…`, `sk_test_…`, `AKIA…`, `ghp_…`, `xoxb-…`, `-----BEGIN … PRIVATE KEY-----`): GitHub Push Protection blocks the push. Always build such strings at runtime, e.g. `"sk_" + "live_" + "0fake" * 8`.
## How to work
- Work phase by phase (`TODO.md`). Before coding, state which TODO items you are addressing and the files you will touch.
- Prefer small commits with conventional messages (`feat:`, `fix:`, `test:`, `docs:`, `refactor:`). Never "Phase N" as a message.
- Git: chain commands with `&&`, never `;`, and stop at the first failure. No `push --force`, no deleting branches, no rewriting `main` history. Work happens on a feature branch, not `main`; Claude's shell has no GitHub credentials, so the author pushes.
- After each change: start the API and run the dev set through it (see Testing), then tick the item in `TODO.md`.
- If a design choice is not covered here or in ARCHITECTURE.md, ask instead of guessing.
- Do not implement features listed only as "Bonus" unless asked. Do not add an LLM client, RAG, SIEM rules or resilience scripts: they are out of scope.
 