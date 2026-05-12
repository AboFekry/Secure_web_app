const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const cors = require('cors');
const path = require('path');
const rateLimit = require('express-rate-limit');

const authRoutes = require('./routes/auth');
const notesRoutes = require('./routes/notes');
const { initDB } = require('./db/database');

const app = express();
const PORT = process.env.PORT || 3000;

// ─── Initialize Database ───────────────────────────────────────────
initDB();

// ─── Security Headers via Helmet ──────────────────────────────────
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com", "https://cdnjs.cloudflare.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com", "https://cdnjs.cloudflare.com"],
      scriptSrc: ["'self'", "'unsafe-inline'", "'unsafe-hashes'"],
      scriptSrcAttr: ["'unsafe-inline'"],
      imgSrc: ["'self'", "data:"],
    },
  },
  crossOriginEmbedderPolicy: false
}));

// ─── CORS ─────────────────────────────────────────────────────────
app.use(cors({ origin: 'http://localhost:3000', credentials: true }));

// ─── Body Parsing ─────────────────────────────────────────────────
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// ─── Session Configuration ────────────────────────────────────────
app.use(session({
  secret: 'supersecret_key_change_in_production_env',
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,       // Prevent XSS via JS document.cookie
    secure: false,        // Set to true with HTTPS in production
    sameSite: 'strict',   // CSRF protection
    maxAge: 1000 * 60 * 30 // 30 minutes
  }
}));

// ─── Global Login Rate Limiter (Brute Force Protection) ───────────
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 10, // Max 10 login attempts per window
  message: { success: false, message: 'Too many login attempts. Please try again in 15 minutes.' },
  standardHeaders: true,
  legacyHeaders: false,
  skip: (req) => false
});
app.use('/api/auth/login', loginLimiter);

// ─── Static Files ─────────────────────────────────────────────────
app.use(express.static(path.join(__dirname, 'public')));

// ─── Routes ───────────────────────────────────────────────────────
app.use('/api/auth', authRoutes);
app.use('/api/notes', notesRoutes);

// ─── Serve Frontend ───────────────────────────────────────────────
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ─── Global Error Handler ─────────────────────────────────────────
app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).json({ success: false, message: 'Internal server error' });
});

app.listen(PORT, () => {
  console.log(`✅ Secure App running at http://localhost:${PORT}`);
  console.log(`🔒 Security features: Helmet, Rate Limiting, bcrypt, Parameterized Queries, XSS Protection`);
});

module.exports = app;
