// ============================================================
// ThreatVault web dashboard
// Start: npm start   then open http://localhost:3000
// ============================================================
const path = require('path');
const { randomBytes, timingSafeEqual } = require('node:crypto');
require('dotenv').config({ path: path.join(__dirname, '..', '.env') });

const express = require('express');
const session = require('express-session');
const db = require('./db');
const country = require('./country');
const presentation = require('./presentation');
const { url: routeUrl } = require('./query');
const { requireLogin } = require('./routes/middleware');

const app = express();
const PORT = process.env.PORT || 3000;

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.static(path.join(__dirname, 'public')));
const dependencies = path.join(__dirname, '..', 'node_modules');
app.use('/assets/icons', express.static(path.join(dependencies, 'lucide-static', 'icons')));
app.use('/assets/flags', express.static(path.join(dependencies, 'flag-icons', 'flags', '4x3')));
for (const family of ['space-grotesk', 'ibm-plex-sans', 'ibm-plex-mono']) {
  app.use('/assets/fonts', express.static(path.join(dependencies, '@fontsource', family, 'files')));
}
app.use(express.urlencoded({ extended: false }));
app.use((req, res, next) => {
  if (req.method === 'POST') {
    const origin = req.get('Origin');
    if (req.get('Sec-Fetch-Site') === 'cross-site') return res.sendStatus(403);
    if (origin && origin !== req.protocol + '://' + req.get('host')) return res.sendStatus(403);
  }
  next();
});
app.use(session({
  secret: process.env.SESSION_SECRET || randomBytes(32).toString('hex'),
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 8 * 60 * 60 * 1000, sameSite: 'lax', httpOnly: true,
    secure: process.env.COOKIE_SECURE === 'true' },
}));

app.use((req, res, next) => {
  if (req.method === 'POST') {
    const submitted = req.get('X-CSRF-Token') || req.body?._csrf;
    const expected = req.session.csrfToken;
    if (!expected || typeof submitted !== 'string' || !/^[a-f0-9]{64}$/.test(submitted) ||
        !timingSafeEqual(Buffer.from(submitted), Buffer.from(expected))) return res.sendStatus(403);
  }
  res.locals.csrfToken = req.session.csrfToken ||= randomBytes(32).toString('hex');
  next();
});

// Values every page can use
const pad = (n) => String(n).padStart(2, '0');
app.use((req, res, next) => {
  res.locals.user = req.session.user || null;
  res.locals.flash = req.session.flash || null;
  delete req.session.flash;
  res.locals.path = req.path;
  Object.assign(res.locals, presentation, { country, routeUrl });
  res.locals.fmt = (d) => (d instanceof Date
    ? `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`
    : (d == null ? '' : String(d)));
  res.locals.fmtDay = (d) => (d instanceof Date
    ? `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}` : (d == null ? '' : String(d)));
  res.locals.num = (n) => (n == null ? '0' : Number(n).toLocaleString('en-US'));
  next();
});

app.use(require('./routes/auth'));
app.use(requireLogin);
app.use(require('./routes/overview'));
app.use(require('./routes/database'));
app.use(require('./routes/database-jobs'));
app.use(require('./routes/security'));
app.use(require('./routes/reports'));
app.use(require('./routes/audit'));
app.use(require('./routes/incidents'));
app.use(require('./routes/admin'));

app.use((req, res) => res.status(404).render('error', { title: 'Not found', message: 'This page does not exist.' }));

// Any error (for example Oracle not running) shows a friendly page
app.use((err, req, res, _next) => {
  if (res.headersSent) return _next(err);
  const msg = db.cleanError(err);
  console.error(req.method, req.path, err.code || err.name, msg);
  const publicMessage = /^ORA-\d{5}:/.test(msg) ? msg : 'The request could not be completed.';
  const hint = /NJS-|ORA-12541|ORA-12514|ORA-01017|ECONNREFUSED/.test(msg)
    ? 'Check that Oracle and its listener are running and that the existing connection configuration is correct.'
    : null;
  res.status(err.status === 413 ? 413 : 500).render('error', { title: 'Something went wrong', message: publicMessage, hint });
});

app.listen(PORT, () => {
  console.log(`ThreatVault running at http://localhost:${PORT}`);
  db.getPool()
    .then(() => console.log('Connected to Oracle as', process.env.DB_USER || 'tv_central'))
    .catch((e) => console.error('Oracle connection failed:', db.cleanError(e)));
});

process.on('SIGINT', async () => { await db.close(); process.exit(0); });
