"""Reset (or create) the 'admin' account's password.

    .venv/bin/python -m app.reset_admin            # real mode (data/)
    .venv/bin/python -m app.reset_admin --demo     # demo mode (data-demo/)
    .venv/bin/python -m app.reset_admin --password 'my new password'

Uses NETSENTINEL_DATA if set. Signs admin out everywhere. Safe to run while the app is running.
"""
import argparse
import os
import secrets
import sys


def main():
    ap = argparse.ArgumentParser(description="Reset the NetSentinel admin password.")
    ap.add_argument("--demo", action="store_true", help="reset the demo-mode admin (data-demo/ folder)")
    ap.add_argument("--password", help="new password (at least 10 characters); random if omitted")
    args = ap.parse_args()
    if args.demo and not os.environ.get("NETSENTINEL_DATA"):
        from pathlib import Path
        os.environ["NETSENTINEL_DATA"] = str(Path(__file__).resolve().parent.parent / "data-demo")

    from . import db, security, settings
    password = args.password or secrets.token_urlsafe(12)
    try:
        security.check_password_policy(password)
    except ValueError as e:
        sys.exit(str(e))
    settings.DATA_DIR.mkdir(parents=True, exist_ok=True)
    pw_hash = security.hash_password(password)
    with db.tx() as c:
        u = c.execute("SELECT id FROM users WHERE username = 'admin'").fetchone()
        if u:
            c.execute("UPDATE users SET pw_hash = ? WHERE id = ?", (pw_hash, u[0]))
            c.execute("DELETE FROM sessions WHERE user_id = ?", (u[0],))
        else:
            c.execute("INSERT INTO users(username, pw_hash, created) VALUES('admin', ?, datetime('now'))", (pw_hash,))
    print(f"Data folder: {settings.DATA_DIR}")
    print("username: admin")
    print(f"password: {password}" if not args.password else "password: (as given)")
    print("If sign-in is still refused after 10 failed attempts, wait 5 minutes or restart the app.")


if __name__ == "__main__":
    main()
