"""Passwords, sessions and encryption of stored device credentials."""
import base64
import hashlib
import hmac
import os
import secrets
from datetime import datetime, timedelta, timezone

from cryptography.fernet import Fernet, InvalidToken

from . import db, settings

PBKDF2_ITERATIONS = 390_000


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


# ------------------------------------------------------------- passwords ---

def hash_password(password):
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)
    return "pbkdf2_sha256${}${}${}".format(PBKDF2_ITERATIONS, base64.b64encode(salt).decode(),
                                           base64.b64encode(dk).decode())


def verify_password(password, stored):
    try:
        algo, iters, salt, digest = stored.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), base64.b64decode(salt), int(iters))
        return algo == "pbkdf2_sha256" and hmac.compare_digest(dk, base64.b64decode(digest))
    except (ValueError, TypeError):
        return False


def check_password_policy(password):
    if len(password or "") < 10:
        raise ValueError("Password must be at least 10 characters")


# --------------------------------------------------------------- sessions ---

def _token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(user_id):
    token = secrets.token_urlsafe(32)
    expires = _now() + timedelta(hours=settings.SESSION_HOURS)
    db.run("DELETE FROM sessions WHERE expires < ?", (_now().isoformat(),))
    db.run("INSERT INTO sessions(token_hash, user_id, expires) VALUES(?, ?, ?)",
           (_token_hash(token), user_id, expires.isoformat()))
    return token


def session_user(token):
    if not token:
        return None
    row = db.one("SELECT u.id, u.username, s.expires FROM sessions s JOIN users u ON u.id = s.user_id "
                 "WHERE s.token_hash = ?", (_token_hash(token),))
    if not row or row["expires"] < _now().isoformat():
        return None
    # sliding expiry
    db.run("UPDATE sessions SET expires = ? WHERE token_hash = ?",
           ((_now() + timedelta(hours=settings.SESSION_HOURS)).isoformat(), _token_hash(token)))
    return {"id": row["id"], "username": row["username"]}


def end_session(token):
    if token:
        db.run("DELETE FROM sessions WHERE token_hash = ?", (_token_hash(token),))


def ensure_admin():
    """Create the first admin account. Returns the generated password, or None."""
    if db.one("SELECT id FROM users LIMIT 1"):
        return None
    password = os.environ.get("NETSENTINEL_ADMIN_PASSWORD") or secrets.token_urlsafe(12)
    db.run("INSERT INTO users(username, pw_hash, created) VALUES(?, ?, ?)",
           ("admin", hash_password(password), _now().isoformat()))
    if os.environ.get("NETSENTINEL_ADMIN_PASSWORD"):
        return None
    path = settings.DATA_DIR / "initial-admin-password.txt"
    path.write_text(f"username: admin\npassword: {password}\n"
                    "Delete this file after signing in and changing the password.\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return password


# ------------------------------------------------------------ encryption ---

_fernet = None


def _key():
    env = os.environ.get("NETSENTINEL_SECRET_KEY")
    if env:
        return env.encode()
    settings.DATA_DIR.mkdir(parents=True, exist_ok=True)
    if not settings.KEY_PATH.exists():
        settings.KEY_PATH.write_bytes(Fernet.generate_key())
        try:
            os.chmod(settings.KEY_PATH, 0o600)
        except OSError:
            pass
    return settings.KEY_PATH.read_bytes().strip()


def fernet():
    global _fernet
    if _fernet is None:
        _fernet = Fernet(_key())
    return _fernet


def encrypt(value):
    return fernet().encrypt(value.encode()).decode() if value else None


def decrypt(token):
    if not token:
        return ""
    try:
        return fernet().decrypt(token.encode()).decode()
    except InvalidToken:
        raise RuntimeError("Stored credential can't be decrypted: the secret key changed "
                           "(data/secret.key or NETSENTINEL_SECRET_KEY). Re-enter the credential.")
