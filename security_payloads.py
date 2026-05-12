# ============================================================
#  SECURITY TEST PAYLOADS
#  Use ONLY against your own SecureFlask instance.
# ============================================================

# ────────────────────────────────────────────────────────────
# 1. SQL INJECTION TEST PAYLOADS
# ────────────────────────────────────────────────────────────
# How to test: paste these into the Username field on /login
# Expected result: login fails with "Invalid username or password."
#                  The app must NOT log you in or crash.
#
# WHY THEY FAIL in our app:
#   The query is:  SELECT ... WHERE username = ?
#   SQLite receives the payload as a *literal string value*,
#   not as SQL code, so the single-quotes and OR logic are
#   never interpreted by the SQL engine.

SQL_INJECTION_PAYLOADS = [
    # Classic tautology — tries to make WHERE always true
    "' OR '1'='1",

    # Comment injection — tries to truncate the WHERE clause
    "admin'--",

    # UNION-based — tries to read data from another table
    "' UNION SELECT 1,username,password FROM users--",
]

print("=" * 60)
print("SQL INJECTION PAYLOADS (enter as Username on /login)")
print("=" * 60)
for i, p in enumerate(SQL_INJECTION_PAYLOADS, 1):
    print(f"  [{i}] {p}")

print()

# ────────────────────────────────────────────────────────────
# 2. XSS TEST PAYLOADS
# ────────────────────────────────────────────────────────────
# How to test: paste these into the Username field on /register
# Expected result: the value is displayed as PLAIN TEXT, no popup.
#
# WHY THEY FAIL in our app:
#   Jinja2 auto-escapes < > " ' & into HTML entities.
#   {{ username }} becomes &lt;script&gt;alert(1)&lt;/script&gt;
#   which the browser renders as text, not executable code.

XSS_PAYLOADS = [
    # Basic script tag
    "<script>alert('XSS')</script>",

    # Event attribute injection
    "<img src=x onerror=alert('XSS')>",

    # JavaScript URL in anchor
    "<a href=\"javascript:alert('XSS')\">click me</a>",
]

print("=" * 60)
print("XSS PAYLOADS (enter as Username on /register)")
print("=" * 60)
for i, p in enumerate(XSS_PAYLOADS, 1):
    print(f"  [{i}] {p}")

print()
print("All payloads should be BLOCKED/escaped by the application.")
print("If you see an alert() popup, the app is vulnerable.")
