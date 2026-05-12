"""
SecureFlask - A security-hardened Flask web application
Demonstrates: password hashing, parameterized queries, XSS protection,
input validation, and login rate limiting.
"""

import sqlite3
import re
import time
from collections import defaultdict
from datetime import datetime, timedelta

import bcrypt
from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, g
)
from markupsafe import escape  # explicit XSS escaping (Jinja2 auto-escapes too)

# ---------------------------------------------------------------------------
# App configuration
# ---------------------------------------------------------------------------
app = Flask(__name__)

# SECURITY: A strong secret key is required to sign session cookies.
# In production, load this from an environment variable — never hard-code it.
app.secret_key = "change_me_in_production_use_os_urandom_32"

# Session cookie hardening
app.config["SESSION_COOKIE_HTTPONLY"] = True   # JS cannot read the cookie
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"  # mitigates CSRF
# app.config["SESSION_COOKIE_SECURE"] = True   # uncomment when using HTTPS

DATABASE = "users.db"

# ---------------------------------------------------------------------------
# Rate limiting — in-memory store {ip: [timestamp, ...]}
# ---------------------------------------------------------------------------
# SECURITY: Prevents brute-force attacks by tracking failed login attempts
# per IP address. A proper production app would use Redis or Flask-Limiter.
_login_attempts: dict[str, list[float]] = defaultdict(list)

RATE_LIMIT_MAX_ATTEMPTS = 5      # max failed attempts
RATE_LIMIT_WINDOW_SECONDS = 300  # within this rolling window (5 minutes)
LOCKOUT_SECONDS = 300            # lockout duration after too many failures


def is_rate_limited(ip: str) -> tuple[bool, int]:
    """
    Return (True, seconds_remaining) if the IP is locked out,
    or (False, 0) if the IP is allowed to attempt login.
    """
    now = time.time()
    window_start = now - RATE_LIMIT_WINDOW_SECONDS

    # Keep only timestamps within the rolling window
    _login_attempts[ip] = [t for t in _login_attempts[ip] if t > window_start]

    if len(_login_attempts[ip]) >= RATE_LIMIT_MAX_ATTEMPTS:
        oldest = _login_attempts[ip][0]
        remaining = int(LOCKOUT_SECONDS - (now - oldest))
        return True, max(remaining, 0)

    return False, 0


def record_failed_attempt(ip: str):
    """Log a failed login timestamp for the given IP."""
    _login_attempts[ip].append(time.time())


def clear_attempts(ip: str):
    """Reset the failed-attempt counter on successful login."""
    _login_attempts.pop(ip, None)


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------

def get_db() -> sqlite3.Connection:
    """
    Open a database connection tied to the current request context (g).
    Using g ensures we reuse the same connection within a single request
    and close it properly when the request ends.
    """
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row  # rows behave like dicts
    return g.db


@app.teardown_appcontext
def close_db(error=None):
    """Close the database connection at the end of every request."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """
    Create the users table if it does not exist.
    Called once at startup.
    """
    with sqlite3.connect(DATABASE) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id       INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT    NOT NULL UNIQUE,
                password TEXT    NOT NULL,         -- bcrypt hash, never plaintext
                created  TEXT    NOT NULL
            )
        """)
        conn.commit()


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

def validate_username(username: str) -> str | None:
    """
    Validate username rules. Returns an error message or None if valid.
    SECURITY: Server-side validation is mandatory; client-side can be bypassed.
    """
    if not username:
        return "Username is required."
    if len(username) < 3 or len(username) > 32:
        return "Username must be between 3 and 32 characters."
    # Only allow alphanumeric + underscore — prevents many injection vectors
    if not re.match(r"^[A-Za-z0-9_]+$", username):
        return "Username may only contain letters, numbers, and underscores."
    return None


def validate_password(password: str) -> str | None:
    """
    Validate password strength rules. Returns an error message or None if valid.
    """
    if not password:
        return "Password is required."
    if len(password) < 8:
        return "Password must be at least 8 characters long."
    if len(password) > 128:
        return "Password must not exceed 128 characters."
    # Require at least one digit and one letter for basic complexity
    if not re.search(r"[A-Za-z]", password):
        return "Password must contain at least one letter."
    if not re.search(r"[0-9]", password):
        return "Password must contain at least one digit."
    return None


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    """Redirect root to dashboard or login based on session state."""
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


# ── Registration ────────────────────────────────────────────────────────────

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("register.html")

    # --- Collect and sanitise inputs ---
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "").strip()

    # SECURITY: Explicitly escape before any reflection into error messages.
    # Jinja2 will auto-escape in templates, but we also escape here as defence-
    # in-depth before the value is used in Python strings that reach the template.
    safe_username = escape(username)

    # --- Server-side validation ---
    err = validate_username(username)
    if err:
        flash(err, "error")
        return render_template("register.html", username=safe_username)

    err = validate_password(password)
    if err:
        flash(err, "error")
        return render_template("register.html", username=safe_username)

    # --- Hash the password ---
    # SECURITY: bcrypt is a slow, adaptive hashing algorithm specifically
    # designed for passwords. The cost factor (12) makes brute-force expensive.
    # bcrypt.gensalt() automatically embeds a unique salt in every hash,
    # preventing rainbow-table attacks.
    hashed_pw = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12))

    # --- Insert with a parameterised query ---
    # SECURITY: Parameterised queries (? placeholders) never interpolate user
    # data into the SQL string, completely preventing SQL injection.
    db = get_db()
    try:
        db.execute(
            "INSERT INTO users (username, password, created) VALUES (?, ?, ?)",
            (username, hashed_pw.decode("utf-8"), datetime.utcnow().isoformat())
        )
        db.commit()
    except sqlite3.IntegrityError:
        # Username already exists (UNIQUE constraint violation)
        flash("That username is already taken. Please choose another.", "error")
        return render_template("register.html", username=safe_username)

    flash("Account created! You can now log in.", "success")
    return redirect(url_for("login"))


# ── Login ────────────────────────────────────────────────────────────────────

@app.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "GET":
        return render_template("login.html")

    # --- Rate-limit check ---
    client_ip = request.remote_addr
    limited, wait_secs = is_rate_limited(client_ip)
    if limited:
        flash(
            f"Too many failed attempts. Please wait {wait_secs} seconds before trying again.",
            "error"
        )
        return render_template("login.html"), 429  # HTTP 429 Too Many Requests

    # --- Collect inputs ---
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "").strip()

    # --- Basic validation (deny obviously bad input early) ---
    if not username or not password:
        record_failed_attempt(client_ip)
        flash("Please enter both username and password.", "error")
        return render_template("login.html")

    # --- Look up user with a parameterised query ---
    # SECURITY: User input goes into the parameter tuple, NEVER into the
    # SQL string itself, so injections like  ' OR '1'='1  have no effect.
    db = get_db()
    user = db.execute(
        "SELECT id, username, password FROM users WHERE username = ?",
        (username,)
    ).fetchone()

    # SECURITY: Use bcrypt.checkpw for constant-time comparison.
    # We intentionally give the same vague error message whether the username
    # doesn't exist or the password is wrong — this prevents user enumeration.
    if user is None or not bcrypt.checkpw(
        password.encode("utf-8"), user["password"].encode("utf-8")
    ):
        record_failed_attempt(client_ip)
        flash("Invalid username or password.", "error")
        return render_template("login.html")

    # --- Successful login ---
    clear_attempts(client_ip)

    # SECURITY: Regenerate the session to prevent session fixation attacks.
    session.clear()
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session.permanent = False  # session expires when browser closes

    return redirect(url_for("dashboard"))


# ── Dashboard (protected) ────────────────────────────────────────────────────

@app.route("/dashboard")
def dashboard():
    # SECURITY: Require an authenticated session to access this page.
    # If there is no session, redirect to login — never trust client-side state.
    if "user_id" not in session:
        flash("Please log in to access the dashboard.", "warning")
        return redirect(url_for("login"))

    db = get_db()
    user = db.execute(
        "SELECT username, created FROM users WHERE id = ?",
        (session["user_id"],)
    ).fetchone()

    if user is None:
        # Session references a deleted user — clean up and redirect
        session.clear()
        return redirect(url_for("login"))

    return render_template("dashboard.html", user=user)


# ── Logout ───────────────────────────────────────────────────────────────────

@app.route("/logout")
def logout():
    # SECURITY: Clear the entire session — do not just pop one key.
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    init_db()   # create table on first run
    # SECURITY: debug=False in production — debug mode exposes a remote shell!
    app.run(debug=True, host="127.0.0.1", port=5000)
