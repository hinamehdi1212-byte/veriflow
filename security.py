"""
security.py  -  All the protection of the website in one place:

  * CSRF protection (blocks fake forms from other websites)
  * Encryption of sensitive data (CNIC and photos) with Fernet (AES)
  * Safe photo upload (checks it is a real image, removes hidden data, resizes)
  * Rate limiting (slows down attackers who try thousands of requests)
  * Input validation (CNIC, phone, email, password strength)
  * Security headers
"""
import base64
import hashlib
import hmac
import io
import re
import secrets
import time
import uuid
from collections import defaultdict, deque
from functools import wraps

from cryptography.fernet import Fernet, InvalidToken
from flask import abort, current_app, flash, redirect, request, session, url_for
from PIL import Image, ImageOps, ImageStat, ImageFilter, UnidentifiedImageError

from config import UPLOAD_DIR

# ----------------------------------------------------------------------------
# Encryption
# ----------------------------------------------------------------------------

def _fernet() -> Fernet:
    """Turn our data key into a proper 32-byte Fernet key."""
    raw = current_app.config["DATA_KEY_SOURCE"].encode()
    key = base64.urlsafe_b64encode(hashlib.sha256(raw).digest())
    return Fernet(key)


def encrypt_text(text: str) -> str:
    return _fernet().encrypt(text.encode()).decode()


def decrypt_text(token: str) -> str:
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken:
        return ""


def hash_identity(value: str) -> str:
    """One-way fingerprint (HMAC) so we can find duplicate CNICs without storing them in plain text."""
    key = current_app.config["SECRET_KEY"].encode()
    return hmac.new(key, value.encode(), hashlib.sha256).hexdigest()


# ----------------------------------------------------------------------------
# CSRF protection
# ----------------------------------------------------------------------------

def csrf_token() -> str:
    """Give every visitor a secret token that must come back with every form."""
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]


def check_csrf():
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        sent = request.form.get("_csrf", "")
        real = session.get("_csrf", "")
        if not real or not hmac.compare_digest(sent, real):
            abort(400, "Your form expired. Please go back, refresh the page and try again.")


# ----------------------------------------------------------------------------
# Rate limiting (in memory - simple and effective for one server)
# ----------------------------------------------------------------------------
_hits = defaultdict(deque)


def rate_limit(name: str, limit: int, seconds: int):
    """Allow only `limit` requests every `seconds` seconds from one IP address."""
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if current_app.config.get("TESTING_NO_LIMIT"):
                return view(*args, **kwargs)
            key = (name, request.remote_addr)
            now = time.time()
            q = _hits[key]
            while q and now - q[0] > seconds:
                q.popleft()
            if len(q) >= limit:
                abort(429)
            q.append(now)
            return view(*args, **kwargs)
        return wrapper
    return decorator


# ----------------------------------------------------------------------------
# Validation
# ----------------------------------------------------------------------------
CNIC_RE = re.compile(r"^\d{5}-\d{7}-\d$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$")
PHONE_RE = re.compile(r"^(?:\+92|0)3\d{2}-?\d{7}$")


def clean(text: str, max_len: int = 200) -> str:
    """Trim spaces, remove control characters and cut to a safe length."""
    text = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", (text or "").strip())
    return text[:max_len]


def normalize_phone(phone: str) -> str:
    phone = phone.replace(" ", "").replace("-", "")
    if phone.startswith("+92"):
        phone = "0" + phone[3:]
    return phone


def password_problems(password: str, email: str = "") -> list:
    """Return a list of reasons why the password is weak (empty list = strong)."""
    problems = []
    if len(password) < current_app.config["MIN_PASSWORD_LENGTH"]:
        problems.append(f"Use at least {current_app.config['MIN_PASSWORD_LENGTH']} characters.")
    if not re.search(r"[a-z]", password) or not re.search(r"[A-Z]", password):
        problems.append("Mix upper-case and lower-case letters.")
    if not re.search(r"\d", password):
        problems.append("Add at least one number.")
    if not re.search(r"[^A-Za-z0-9]", password):
        problems.append("Add at least one symbol (for example ! @ # $).")
    if email and email.split("@")[0].lower() in password.lower():
        problems.append("Do not use your email name inside the password.")
    return problems


# ----------------------------------------------------------------------------
# Safe image upload
# ----------------------------------------------------------------------------

class ImageError(Exception):
    """Raised when an uploaded photo is not acceptable."""


def save_secure_image(file_storage, label: str, min_size=(400, 250)):
    """
    Check, clean, encrypt and save one uploaded photo.
    Returns (stored_file_name, quality_info).
    """
    if not file_storage or not file_storage.filename:
        raise ImageError(f"Please upload the {label}.")

    raw = file_storage.read(current_app.config["MAX_IMAGE_BYTES"] + 1)
    if len(raw) > current_app.config["MAX_IMAGE_BYTES"]:
        raise ImageError(f"The {label} is larger than 5 MB.")
    if len(raw) < 2000:
        raise ImageError(f"The {label} file looks empty or damaged.")

    try:
        img = Image.open(io.BytesIO(raw))
        img.verify()                                   # is it really an image?
        img = Image.open(io.BytesIO(raw))              # re-open after verify()
        if img.format not in current_app.config["ALLOWED_IMAGE_FORMATS"]:
            raise ImageError(f"The {label} must be a JPG, PNG or WEBP photo.")
        img = ImageOps.exif_transpose(img).convert("RGB")
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError, SyntaxError):
        raise ImageError(f"The {label} is not a valid photo.")

    if img.width < min_size[0] or img.height < min_size[1]:
        raise ImageError(f"The {label} is too small. Please upload a clearer, larger photo.")

    img.thumbnail((1600, 1600))                        # limit size
    gray = img.convert("L")
    brightness = ImageStat.Stat(gray).mean[0]                              # 0-255
    sharpness = ImageStat.Stat(gray.filter(ImageFilter.FIND_EDGES)).var[0]  # higher = sharper
    quality = {"brightness": round(brightness), "sharpness": round(sharpness),
               "width": img.width, "height": img.height}

    # Save as a brand-new JPEG: this removes EXIF/GPS data and any hidden code.
    out = io.BytesIO()
    img.save(out, format="JPEG", quality=88, optimize=True)

    name = uuid.uuid4().hex + ".enc"                   # random name, nobody can guess it
    (UPLOAD_DIR / name).write_bytes(_fernet().encrypt(out.getvalue()))   # encrypted on disk
    return name, quality


def read_secure_image(name: str) -> bytes:
    safe = re.fullmatch(r"[0-9a-f]{32}\.enc", name or "")
    if not safe:
        abort(404)
    path = UPLOAD_DIR / name
    if not path.exists():
        abort(404)
    return _fernet().decrypt(path.read_bytes())


def delete_secure_image(name: str):
    if re.fullmatch(r"[0-9a-f]{32}\.enc", name or ""):
        try:
            (UPLOAD_DIR / name).unlink()
        except FileNotFoundError:
            pass


# ----------------------------------------------------------------------------
# Login helpers
# ----------------------------------------------------------------------------

def login_required(role=None):
    """Protect a page. Optionally require the role 'borrower' or 'lender'."""
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if "user_id" not in session:
                flash("Please log in to continue.", "info")
                return redirect(url_for("login"))
            if role and session.get("role") != role:
                abort(403)
            return view(*args, **kwargs)
        return wrapper
    return decorator


def add_security_headers(response):
    """Tell the browser to apply extra protection."""
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data: blob:; style-src 'self'; "
        "script-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; "
        "form-action 'self'; frame-ancestors 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "camera=(self), microphone=(), geolocation=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    if current_app.config["PRODUCTION"]:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    # Private pages must never be stored in the browser cache.
    if request.endpoint not in ("static", "home", "privacy", "terms"):
        response.headers["Cache-Control"] = "no-store"
    return response
