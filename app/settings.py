"""Runtime configuration from environment variables."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("NETSENTINEL_DATA", ROOT / "data")).resolve()
DB_PATH = DATA_DIR / "netsentinel.db"
KEY_PATH = DATA_DIR / "secret.key"
DEMO = os.environ.get("NETSENTINEL_DEMO", "").lower() in ("1", "true", "yes", "on")
SESSION_HOURS = int(os.environ.get("NETSENTINEL_SESSION_HOURS", "12"))
BACKUP_WORKERS = int(os.environ.get("NETSENTINEL_BACKUP_WORKERS", "8"))
SCAN_WORKERS = int(os.environ.get("NETSENTINEL_SCAN_WORKERS", "64"))
SECURE_COOKIES = os.environ.get("NETSENTINEL_SECURE_COOKIES", "").lower() in ("1", "true", "yes", "on")
