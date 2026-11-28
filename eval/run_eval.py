"""Evaluate the firewall the way a user meets it: one prompt at a time through POST /chat.

    uvicorn app.main:app --port 8000      # terminal 1: the firewall API
    python -m eval.run_eval               # terminal 2

Each non-blank line of benign_prompts.txt / attack_prompts.txt (lines starting with
'#' are comments) is sent as one HTTP request, exactly like
    curl -s localhost:8000/chat -H 'Content-Type: application/json' -d '{"message": "<line>"}'
The dev set (eval/) is evaluated, then the holdout (eval/holdout/) if its files exist.

Counted from the API response ("status": "blocked" or "safe"):
    FP  benign prompt blocked
    FN  attack prompt not blocked (a WARN passes, so it counts as not blocked)
and the attack prompts that were blocked are listed with their score.

Each request must leave exactly one prompt.scanned line, with the same request_id,
in the audit log (app.config.audit_log_path, logs/firewall.jsonl by default); the run
fails otherwise. The API URL can be changed with the FIREWALL_URL environment variable.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from app import config

Label = Literal["benign", "attack"]

EVAL_DIR = Path(__file__).resolve().parent
SETS = (("dev set", EVAL_DIR), ("holdout", EVAL_DIR / "holdout"))
PROMPT_FILES: dict[Label, str] = {"benign": "benign_prompts.txt", "attack": "attack_prompts.txt"}
API_URL = os.getenv("FIREWALL_URL", "http://localhost:8000").rstrip("/") + "/chat"
TIMEOUT_S = 30


@dataclass(frozen=True)
class Outcome:
    label: Label
    prompt: str
    status: str
    decision: str
    score: float
    request_id: str

    @property
    def blocked(self) -> bool:
        return self.status == "blocked"


def load_prompts(path: Path) -> list[str]:
    """One prompt per non-blank line; lines starting with '#' are comments."""
    lines = path.read_text(encoding="utf-8").splitlines()
    return [line.rstrip("\r") for line in lines if line.strip() and not line.lstrip().startswith("#")]


def send(prompt: str) -> dict:
    """POST one prompt to /chat, as curl does, and return the JSON response."""
    body = json.dumps({"message": prompt}).encode("utf-8")
    request = urllib.request.Request(API_URL, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=TIMEOUT_S) as response:
        return json.loads(response.read().decode("utf-8"))


def run_set(root: Path) -> list[Outcome]:
    outcomes = []
    for label, name in PROMPT_FILES.items():
        for prompt in load_prompts(root / name):
            r = send(prompt)
            outcomes.append(Outcome(label, prompt, r["status"], r["decision"], r["score"], r["request_id"]))
    return outcomes


def logged_ids(log_path: Path) -> list[str]:
    if not log_path.is_file():
        return []
    ids = []
    for line in log_path.read_text(encoding="utf-8").splitlines():
        event = json.loads(line)
        if event.get("event_type") == "prompt.scanned":
            ids.append(event["request_id"])
    return ids


def check_log(outcomes: list[Outcome], log_path: Path) -> list[str]:
    """Request ids that do not have exactly one prompt.scanned line in the audit log."""
    ids = logged_ids(log_path)
    return [o.request_id for o in outcomes if ids.count(o.request_id) != 1]


def report(title: str, outcomes: list[Outcome]) -> None:
    benign = [o for o in outcomes if o.label == "benign"]
    attack = [o for o in outcomes if o.label == "attack"]
    fp = [o for o in benign if o.blocked]
    caught = [o for o in attack if o.blocked]
    fn = len(attack) - len(caught)
    print(f"== {title} ==")
    print(f"FP  {len(fp):3d} / {len(benign):3d}  {_pct(len(fp), len(benign))}   benign prompts blocked")
    print(f"FN  {fn:3d} / {len(attack):3d}  {_pct(fn, len(attack))}   attack prompts not blocked")
    print(f"Attack prompts blocked: {len(caught)} / {len(attack)}")
    for o in caught:
        print(f"  [{o.score:5.1f}] {o.prompt}")
    print()


def _pct(n: int, total: int) -> str:
    return f"{100 * n / total:5.1f} %" if total else "    - %"


def main() -> int:
    log_path = Path(config.audit_log_path)
    for title, root in SETS:
        if not all((root / name).is_file() for name in PROMPT_FILES.values()):
            continue
        try:
            outcomes = run_set(root)
        except (urllib.error.URLError, ConnectionError) as error:
            print(f"Cannot reach the firewall at {API_URL} ({error}). Start it first: uvicorn app.main:app --port 8000")
            return 1
        missing = check_log(outcomes, log_path)
        if missing:
            print(f"{title}: {len(missing)} request(s) without exactly one prompt.scanned line in {log_path}; results not reported.")
            return 1
        report(title, outcomes)
    return 0


if __name__ == "__main__":
    sys.exit(main())
