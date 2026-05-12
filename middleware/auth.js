// Middleware: Check if user is authenticated
function requireAuth(req, res, next) {
  if (req.session && req.session.userId) {
    return next();
  }
  return res.status(401).json({ success: false, message: 'Unauthorized. Please log in.' });
}

// Middleware: Redirect to app if already logged in
function redirectIfAuth(req, res, next) {
  if (req.session && req.session.userId) {
    return res.redirect('/app');
  }
  next();
}

module.exports = { requireAuth, redirectIfAuth };
