"""
Configuration Management

Loads environment variables for threshold overrides and logging.
Uses python-dotenv for local development, environment variables otherwise.

Scoring numbers (weights, thresholds) are defined only in app/scoring/rules.py.
This module may override thresholds from the environment, but its defaults
always come from ScoringRules so there is never a second copy of the numbers.
"""

import os

from dotenv import load_dotenv

from app.scoring.rules import ScoringRules

# Load environment variables from .env file (if exists)
load_dotenv()

# ========== Security Thresholds (env overrides of ScoringRules) ==========
block_threshold = int(os.getenv("BLOCK_THRESHOLD", ScoringRules.BLOCK_THRESHOLD))
warn_threshold = int(os.getenv("WARN_THRESHOLD", ScoringRules.WARN_THRESHOLD))

# ========== Logging Configuration ==========
log_level = os.getenv("LOG_LEVEL", "INFO")
audit_log_path = os.getenv("AUDIT_LOG_PATH", "logs/firewall.jsonl")  # JSONL, ready for SIEM ingestion
