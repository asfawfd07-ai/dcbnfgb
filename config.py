"""
Central Configuration
---------------------
All bot settings in one place. Loaded from .env with sensible defaults.
"""

import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

# Paths
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
DATA_DIR.mkdir(exist_ok=True)

# Discord
DISCORD_TOKEN = os.getenv("DISCORD_TOKEN", "")
OWNER_ID = int(os.getenv("OWNER_ID", "0"))
GUILD_ID = os.getenv("GUILD_ID")  # Optional

# Detection
NSFW_THRESHOLD = float(os.getenv("NSFW_THRESHOLD", "0.85"))
SECONDARY_THRESHOLD = float(os.getenv("SECONDARY_THRESHOLD", "0.7"))
ANTI_EVASION_ENABLED = os.getenv("ANTI_EVASION", "true").lower() == "true"

# Scanning
SCAN_DELAY_SECONDS = float(os.getenv("SCAN_DELAY", "1.0"))
SCAN_CONCURRENCY = int(os.getenv("SCAN_CONCURRENCY", "1"))
PROGRESS_UPDATE_INTERVAL = int(os.getenv("PROGRESS_INTERVAL", "100"))

# Quarantine
QUARANTINE_ENABLED = os.getenv("QUARANTINE_ENABLED", "false").lower() == "true"
QUARANTINE_TIMEOUT_SECONDS = int(os.getenv("QUARANTINE_TIMEOUT", "300"))
AUTO_BAN_THRESHOLD = float(os.getenv("AUTO_BAN_THRESHOLD", "0.99"))

# Evidence
EVIDENCE_RETENTION_DAYS = int(os.getenv("EVIDENCE_RETENTION_DAYS", "30"))
EVIDENCE_ENCRYPTED = os.getenv("EVIDENCE_ENCRYPTED", "true").lower() == "true"

# Cache
HASH_SIMILARITY_THRESHOLD = int(os.getenv("HASH_SIMILARITY_THRESHOLD", "10"))
CACHE_ENABLED = os.getenv("CACHE_ENABLED", "true").lower() == "true"

# OCR
OCR_ENABLED = os.getenv("OCR_ENABLED", "false").lower() == "true"

# Security
MAX_FAILED_ATTEMPTS = int(os.getenv("MAX_FAILED_ATTEMPTS", "3"))
ATTEMPT_WINDOW_SECONDS = int(os.getenv("ATTEMPT_WINDOW", "60"))

# Dashboard
DASHBOARD_ENABLED = os.getenv("DASHBOARD_ENABLED", "false").lower() == "true"
DASHBOARD_PORT = int(os.getenv("DASHBOARD_PORT", "8080"))
DASHBOARD_SECRET = os.getenv("DASHBOARD_SECRET", "change-me-in-production")
