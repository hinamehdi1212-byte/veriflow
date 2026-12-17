"""
config.py  -  All the settings of the Veriflow website live here.

Secret keys are created automatically the first time you run the site and are
saved inside the "instance" folder (which must NEVER be shared or uploaded).
"""
import os
import secrets
from datetime import timedelta
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"          # database, keys and uploads live here
UPLOAD_DIR = INSTANCE_DIR / "uploads"
INSTANCE_DIR.mkdir(exist_ok=True)
UPLOAD_DIR.mkdir(exist_ok=True)


def _load_or_create_secret(file_name: str, env_name: str) -> str:
    """Use the environment variable if set, otherwise create a random key once."""
    from_env = os.environ.get(env_name)
    
    if from_env:
        return from_env
    key_file = INSTANCE_DIR / file_name
    if not key_file.exists():
        key_file.write_text(secrets.token_urlsafe(48))
        try:
            os.chmod(key_file, 0o600)         # only the owner can read it
        except OSError:
            pass
    return key_file.read_text().strip()


class Config:
    # ---- Keys (auto-generated) -------------------------------------------
    SECRET_KEY = _load_or_create_secret("secret.key", "VERIFLOW_SECRET_KEY")
    DATA_KEY_SOURCE = _load_or_create_secret("data.key", "VERIFLOW_DATA_KEY")

    # ---- Database --------------------------------------------------------
    DATABASE = str(INSTANCE_DIR / "veriflow.db")

    # ---- Sessions / cookies ---------------------------------------------
    # Set VERIFLOW_PRODUCTION=1 when the site is on the internet with HTTPS.
    PRODUCTION = os.environ.get("VERIFLOW_PRODUCTION") == "1"
    SESSION_COOKIE_NAME = "veriflow_session"
    SESSION_COOKIE_HTTPONLY = True            # JavaScript cannot read the cookie
    SESSION_COOKIE_SAMESITE = "Lax"           # helps block cross-site attacks
    SESSION_COOKIE_SECURE = PRODUCTION        # cookie only over HTTPS in production
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)   # auto logout when idle

    # ---- Uploads ---------------------------------------------------------
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024     # whole request max 16 MB
    MAX_IMAGE_BYTES = 5 * 1024 * 1024         # each photo max 5 MB
    ALLOWED_IMAGE_FORMATS = {"JPEG", "PNG", "WEBP"}

    # ---- Login protection -----------------------------------------------
    MAX_FAILED_LOGINS = 5                     # lock the account after 5 wrong passwords
    LOCK_MINUTES = 15
    MIN_PASSWORD_LENGTH = 10

    # ---- Demo risk rules (illustrative, like the video) -----------------
    # Fake "watchlist" for the demo. A real system would use official data.
    DEMO_WATCHLIST = {"00000-0000000-0", "11111-1111111-1"}
    LOAN_MEDIUM_PKR = 500_000
    LOAN_HIGH_PKR = 1_500_000

    PAGE_SIZE = 10                            # rows per page in the dashboard
