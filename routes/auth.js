const express = require('express');
const router = express.Router();
const bcrypt = require('bcryptjs');
const xss = require('xss');
const { body, validationResult } = require('express-validator');
const { dbGet, dbRun } = require('../db/database');

const STRONG_PASSWORD_REGEX = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&#^()_+\-=])[A-Za-z\d@$!%*?&#^()_+\-=]{8,}$/;

// ── Register ──────────────────────────────────────────────────────
router.post('/register', [
  body('username').trim().isLength({ min: 3, max: 30 }).matches(/^[a-zA-Z0-9_]+$/).withMessage('Username must be 3-30 chars, letters/numbers/underscore only'),
  body('email').isEmail().normalizeEmail().withMessage('Invalid email address'),
  body('password').matches(STRONG_PASSWORD_REGEX).withMessage('Password needs uppercase, lowercase, number, and special character (min 8 chars)'),
  body('confirmPassword').custom((v, { req }) => { if (v !== req.body.password) throw new Error('Passwords do not match'); return true; })
], async (req, res) => {
  try {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ success: false, message: errors.array()[0].msg });

    const username = xss(req.body.username.trim());
    const email = xss(req.body.email.trim().toLowerCase());
    const password = req.body.password;

    const existing = await dbGet('SELECT id FROM users WHERE username = ? OR email = ?', [username, email]);
    if (existing) return res.status(409).json({ success: false, message: 'Username or email already exists' });

    const hashedPassword = await bcrypt.hash(password, 12);
    const result = await dbRun('INSERT INTO users (username, email, password) VALUES (?, ?, ?)', [username, email, hashedPassword]);

    res.status(201).json({ success: true, message: 'Account created successfully! Please log in.', userId: result.lastID });
  } catch (err) {
    console.error('Register error:', err);
    res.status(500).json({ success: false, message: 'Server error during registration' });
  }
});

// ── Login ─────────────────────────────────────────────────────────
router.post('/login', [
  body('username').trim().notEmpty().withMessage('Username is required'),
  body('password').notEmpty().withMessage('Password is required')
], async (req, res) => {
  try {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ success: false, message: errors.array()[0].msg });

    const username = xss(req.body.username.trim());
    const password = req.body.password;
    const ip = req.ip || req.connection.remoteAddress;

    await dbRun('INSERT INTO login_log (username, ip_address, success) VALUES (?, ?, 0)', [username, ip]);

    const user = await dbGet('SELECT * FROM users WHERE username = ? OR email = ?', [username, username]);

    if (!user) return res.status(401).json({ success: false, message: 'Invalid username or password' });

    if (user.locked_until && new Date(user.locked_until) > new Date()) {
      const unlockTime = new Date(user.locked_until).toLocaleTimeString();
      return res.status(429).json({ success: false, message: `Account locked. Try again after ${unlockTime}.` });
    }

    const isMatch = await bcrypt.compare(password, user.password);

    if (!isMatch) {
      const attempts = (user.login_attempts || 0) + 1;
      if (attempts >= 5) {
        const lockedUntil = new Date(Date.now() + 15 * 60 * 1000).toISOString();
        await dbRun('UPDATE users SET login_attempts = ?, locked_until = ? WHERE id = ?', [attempts, lockedUntil, user.id]);
        return res.status(429).json({ success: false, message: '🔒 Account locked for 15 minutes due to too many failed attempts.' });
      }
      await dbRun('UPDATE users SET login_attempts = ? WHERE id = ?', [attempts, user.id]);
      return res.status(401).json({ success: false, message: `Invalid username or password. ${5 - attempts} attempts remaining before lockout.` });
    }

    await dbRun('UPDATE users SET login_attempts = 0, locked_until = NULL WHERE id = ?', [user.id]);

    req.session.regenerate((err) => {
      if (err) return res.status(500).json({ success: false, message: 'Session error' });
      req.session.userId = user.id;
      req.session.username = user.username;
      res.json({ success: true, message: 'Login successful!', user: { id: user.id, username: user.username, email: user.email } });
    });

  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ success: false, message: 'Server error during login' });
  }
});

// ── Logout ────────────────────────────────────────────────────────
router.post('/logout', (req, res) => {
  req.session.destroy((err) => {
    if (err) return res.status(500).json({ success: false, message: 'Logout error' });
    res.clearCookie('connect.sid');
    res.json({ success: true, message: 'Logged out successfully' });
  });
});

// ── Me ────────────────────────────────────────────────────────────
router.get('/me', (req, res) => {
  if (!req.session.userId) return res.status(401).json({ success: false, message: 'Not authenticated' });
  res.json({ success: true, user: { id: req.session.userId, username: req.session.username } });
});

module.exports = router;
