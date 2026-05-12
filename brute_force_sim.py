"""
brute_force_sim.py
==================
Simulates a dictionary-based brute-force attack against the SecureFlask
login endpoint.  Run this ONLY against your own local instance.

Usage:
    python brute_force_sim.py

The script deliberately hammers the /login endpoint and demonstrates
that the rate-limiter kicks in after 5 failed attempts.
"""

import requests

TARGET = "http://127.0.0.1:5000/login"

# A tiny mock password list — real attackers use lists with millions of entries
PASSWORD_LIST = [
    "password",
    "123456",
    "admin",
    "letmein",
    "qwerty",
    "secret",      # <-- rate-limiter should trigger before reaching here
    "password1",
    "iloveyou",
]

TARGET_USERNAME = "admin"   # username to attack

session = requests.Session()

print(f"[*] Targeting: {TARGET}")
print(f"[*] Username : {TARGET_USERNAME}")
print(f"[*] Starting brute-force with {len(PASSWORD_LIST)} passwords...\n")

for i, pw in enumerate(PASSWORD_LIST, start=1):
    resp = session.post(
        TARGET,
        data={"username": TARGET_USERNAME, "password": pw},
        allow_redirects=False,  # check the raw status code
    )

    if resp.status_code == 429:
        print(f"[!] Attempt {i} → HTTP 429 RATE LIMITED — brute force blocked! ✅")
        print("    The server returned Too Many Requests.")
        break
    elif resp.status_code in (301, 302):
        location = resp.headers.get("Location", "")
        if "/dashboard" in location:
            print(f"[!!!] Attempt {i} → PASSWORD FOUND: '{pw}'  ← This would be bad!")
        else:
            print(f"[x] Attempt {i} → '{pw}' — wrong, redirected to {location}")
    else:
        print(f"[x] Attempt {i} → '{pw}' — wrong (HTTP {resp.status_code})")

print("\n[*] Simulation complete.")
