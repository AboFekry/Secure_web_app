<div align="center">

# 🔒 SecureVault

### A Secure Web Application with Authentication & Encrypted Notes Management

*Final Project — ENG Security*

[![Node.js](https://img.shields.io/badge/Node.js-18%2B-339933?style=flat-square&logo=nodedotjs&logoColor=white)](https://nodejs.org/)
[![Express](https://img.shields.io/badge/Express-4.x-000000?style=flat-square&logo=express&logoColor=white)](https://expressjs.com/)
[![SQLite](https://img.shields.io/badge/SQLite-3-003B57?style=flat-square&logo=sqlite&logoColor=white)](https://www.sqlite.org/)
[![License](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)](LICENSE)

</div>

---

## 📖 Overview

SecureVault is a security-focused web application demonstrating best practices in authentication and data protection. It features a complete user registration and login system alongside an encrypted personal notes management interface. This project was developed as the final capstone for the ENG Security course, implementing defense-in-depth strategies against common web vulnerabilities.

---

## 📁 Project Architecture

```
secure-app/
├── server.js           # Application entry point & Express configuration
├── package.json        # Project metadata & dependencies
├── db/
│   └── database.js     # SQLite initialization & query helpers
├── routes/
│   ├── auth.js         # Authentication endpoints (register, login, logout)
│   └── notes.js        # Notes CRUD operations (protected routes)
├── middleware/
│   └── auth.js         # Session-based authentication middleware
└── public/
    └── index.html      # Client-side single-page application
```

---

## 🚀 Getting Started

### Prerequisites

- **Node.js** `v18.0.0` or higher
- **npm** `v9.0.0` or higher

### Installation

```bash
# Clone the repository
git clone <repository-url>
cd secure-app

# Install dependencies
npm install

# Start the production server
npm start

# Or launch in development mode with auto-reload
npm run dev
```

### Accessing the Application

Navigate to `http://localhost:3000` in your browser.

---

## 🔐 Security Implementation

### Core Security Features

| Feature | Implementation | Mitigation |
|---|---|---|
| Password Hashing | bcryptjs with cost factor 12 | Protects credentials at rest; computationally resistant to brute-force attacks |
| SQL Injection Prevention | Parameterized queries via better-sqlite3 | Eliminates injection vectors by separating query logic from user input |
| XSS Protection | xss library + helmet CSP headers | Sanitizes malicious scripts server-side; blocks inline script execution |
| Brute Force Defense | Account lockout (5 attempts → 15 min) + rate limiting (10 req/15 min per IP) | Prevents credential enumeration and automated attacks |
| Session Security | httpOnly & sameSite: strict cookies with session regeneration | Mitigates XSS cookie theft, CSRF, and session fixation attacks |

### Additional Security Measures

- **IDOR Protection** — Users can only access their own notes via ownership verification
- **Input Validation** — Server-side validation using express-validator on all endpoints
- **Security Headers** — Comprehensive HTTP headers set via helmet (HSTS, X-Frame-Options, etc.)
- **Generic Error Responses** — Prevents user enumeration through ambiguous error messaging
- **CORS Configuration** — Restrictive cross-origin resource sharing policy

---

## 🧪 Security Testing

### Penetration Testing Scenarios

<details>
<summary><strong>SQL Injection</strong></summary>

**Attack Vectors:**

```sql
' OR '1'='1
admin'--
' UNION SELECT * FROM users--
```

**Expected Result:** ❌ All injection attempts fail — parameterized queries neutralize the attack surface.

</details>

<details>
<summary><strong>Cross-Site Scripting (XSS)</strong></summary>

**Attack Vectors:**

```html
<script>alert('XSS')</script>
<img src=x onerror=alert('xss')>
javascript:alert(1)
```

**Expected Result:** ❌ Malicious code is sanitized — xss library strips dangerous tags and attributes.

</details>

<details>
<summary><strong>Brute Force Attack</strong></summary>

**Scenario:** Rapid consecutive login attempts with incorrect credentials on a single account.

**Expected Result:** ⚠️ Account locks after 5 failed attempts; 15-minute cooldown enforced.

</details>

<details>
<summary><strong>Dictionary Attack</strong></summary>

**Scenario:** Automated script cycling through common passwords (e.g., `password123`, `admin`, `123456`).

**Expected Result:** ⚠️ IP-based rate limiter blocks requests after 10 attempts within 15 minutes.

</details>

---

## ⚖️ Ethical Statement

All security testing and vulnerability assessments documented in this project were conducted exclusively on a locally hosted, self-contained instance of the application. No external systems, networks, or third-party services were targeted, scanned, or affected. This work adheres to responsible disclosure principles and applicable ethical guidelines.

---

## 📦 Dependencies

| Package | Version | Purpose |
|---|---|---|
| express | ^4.x | HTTP server framework & routing |
| bcryptjs | ^2.x | Adaptive password hashing algorithm |
| better-sqlite3 | ^9.x | Synchronous SQLite3 driver with parameterized query support |
| express-session | ^1.x | Server-side session management middleware |
| express-rate-limit | ^7.x | Rate limiting for brute force mitigation |
| helmet | ^7.x | Security header configuration |
| xss | ^1.x | Input sanitization to prevent XSS |
| express-validator | ^7.x | Server-side request validation |
| cors | ^2.x | Cross-Origin Resource Sharing management |

---

## 📄 License

This project is created for educational purposes as part of the ENG Security curriculum.

<div align="center">

Built with security-first principles 🔐

</div>
