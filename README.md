# 🔒 SecureFlask — Security-Hardened Web Application

A **Flask + SQLite** web application demonstrating five core web-security concepts:
password hashing, SQL-injection prevention, XSS protection, input validation,
and login rate limiting.

> **Course:** Introduction to Security — Final Project

---

## Features

| Feature | Implementation |
|---|---|
| User registration & login | Flask routes + SQLite |
| Password hashing | **bcrypt** (cost factor 12, automatic salting) |
| SQL injection prevention | **Parameterised queries** (`?` placeholders) |
| XSS protection | **Jinja2 auto-escaping** + `markupsafe.escape()` |
| Input validation | Server-side regex (username format, password complexity) |
| Brute-force protection | In-memory **rate limiter** (5 attempts / 5 min) |
| Session security | `HttpOnly`, `SameSite=Lax`, session regeneration on login |

---

## Project Structure

```
project_cyber/
├── app.py                  # Flask backend (all routes + security logic)
├── requirements.txt        # Python dependencies
├── users.db                # SQLite database (auto-created on first run)
├── brute_force_sim.py      # Simulates a brute-force attack (demo)
├── security_payloads.py    # SQL injection & XSS test payloads (reference)
└── templates/
    ├── base.html           # Shared layout with CSP meta tag
    ├── login.html          # Login form
    ├── register.html       # Registration form + password strength meter
    └── dashboard.html      # Protected page (requires active session)
```

---

## Quick Start

### 1. Prerequisites

- Python 3.11 or newer
- pip

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Run the application

```bash
python app.py
```

Open your browser at **http://127.0.0.1:5000**

> The SQLite database (`users.db`) is created automatically on first run —
> no database setup required.

---

## Security Deep Dive

### 🔑 Password Hashing — bcrypt

```python
# Hashing on registration
hashed_pw = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12))

# Verification on login (constant-time comparison)
bcrypt.checkpw(password.encode("utf-8"), stored_hash.encode("utf-8"))
```

- **Never** stores plain-text passwords.
- Each hash contains a unique 22-character salt (rainbow-table resistant).
- Cost factor 12 ≈ 250 ms/hash, making brute-force impractical.

---

### 💉 SQL Injection Prevention — Parameterised Queries

**Vulnerable (DON'T do this):**
```python
# An attacker enters: ' OR '1'='1
query = f"SELECT * FROM users WHERE username = '{username}'"  # ❌
```

**Safe (what this app does):**
```python
user = db.execute(
    "SELECT id, username, password FROM users WHERE username = ?",
    (username,)   # user input goes here, never into the SQL string
)
```

The `?` placeholder tells SQLite to treat the value as data, not SQL code.

---

### 🛡️ XSS Protection — Jinja2 Auto-Escaping

Jinja2 escapes every `{{ variable }}` by default:

| User input | Rendered output |
|---|---|
| `<script>alert(1)</script>` | `&lt;script&gt;alert(1)&lt;/script&gt;` |
| `<img src=x onerror=alert(1)>` | `&lt;img src=x onerror=alert(1)&gt;` |

The browser displays these as text, never executes them.

---

### 🚦 Rate Limiting

After **5 failed attempts** within a 5-minute window, the IP receives HTTP **429**
and is locked out for 5 minutes. The failed-attempt counter resets on successful login.

---

### ✅ Input Validation Rules

| Field | Rule |
|---|---|
| Username | 3–32 chars, `[A-Za-z0-9_]` only |
| Password | 8–128 chars, at least 1 letter + 1 digit |

Validation is **server-side** — client-side HTML5 attributes are convenience only.

---

## Testing the Security Controls

### SQL Injection (try in Username field on /login)

```
' OR '1'='1
admin'--
' UNION SELECT 1,username,password FROM users--
```

**Expected:** Login fails. No crash. No data leak.

### XSS (try in Username field on /register)

```
<script>alert('XSS')</script>
<img src=x onerror=alert('XSS')>
<a href="javascript:alert('XSS')">click me</a>
```

**Expected:** Displayed as plain text. No alert popup.

### Brute-Force Simulation

```bash
# Make sure app.py is running first
python brute_force_sim.py
```

**Expected:** HTTP 429 returned after the 5th failed attempt.

---

## Dependencies

| Package | Version | Purpose |
|---|---|---|
| Flask | ≥ 3.0.0 | Web framework |
| bcrypt | ≥ 4.1.0 | Password hashing |
| markupsafe | ≥ 2.1.0 | Safe HTML escaping |

---

## ⚠️ Production Checklist

Before deploying to a real server:

- [ ] Replace `app.secret_key` with `os.urandom(32)` loaded from an env variable
- [ ] Enable `SESSION_COOKIE_SECURE = True` (requires HTTPS)
- [ ] Set `debug=False` (debug mode exposes a remote Python shell)
- [ ] Use a proper WSGI server (Gunicorn / uWSGI)
- [ ] Replace in-memory rate limiter with Redis-backed Flask-Limiter
- [ ] Add CSRF protection (Flask-WTF)
- [ ] Set `Content-Security-Policy` as an HTTP response header (not just meta tag)
