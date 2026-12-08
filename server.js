const express = require('express'), Database = require('better-sqlite3'), bcrypt = require('bcryptjs');
const multer = require('multer'), crypto = require('crypto'), fs = require('fs'), path = require('path');

const UP = process.env.UPLOAD_DIR || path.join(__dirname, 'uploads');
fs.mkdirSync(UP, { recursive: true });
const db = new Database(process.env.DB_PATH || path.join(__dirname, 'trustvault.db'));
db.pragma('journal_mode = WAL'); db.pragma('foreign_keys = ON');

db.exec(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user');
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS documents(id TEXT PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), name TEXT NOT NULL,
  mime TEXT NOT NULL, size INTEGER NOT NULL, stored TEXT NOT NULL, created TEXT NOT NULL, deleted INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS shares(doc_id TEXT NOT NULL REFERENCES documents(id), user_id INTEGER NOT NULL REFERENCES users(id),
  level TEXT NOT NULL CHECK(level IN ('view','download')), granted TEXT NOT NULL, revoked_at TEXT, PRIMARY KEY(doc_id,user_id));
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor_id INTEGER, action TEXT NOT NULL,
  doc_id TEXT, detail TEXT, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT,'audit is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT,'audit is append-only'); END;
`);

const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const now = () => new Date().toISOString();
const AUDIT_KEY = process.env.AUDIT_KEY || (process.env.NODE_ENV === 'production' ? (()=>{throw new Error('AUDIT_KEY required in production')})() : 'dev-only-key');
const chain = s => crypto.createHmac('sha256', AUDIT_KEY).update(s).digest('hex');

// Hash-chained, append-only audit. Always called inside the same transaction as the action it records.
const audit = (actor, action, doc, detail = null) => db.transaction(() => {
  const last = db.prepare('SELECT hash FROM audit ORDER BY id DESC LIMIT 1').get();
  const prev = last ? last.hash : 'GENESIS', ts = now();
  const hash = chain([prev, ts, actor, action, doc, detail].join('|'));
  db.prepare('INSERT INTO audit(ts,actor_id,action,doc_id,detail,prev_hash,hash) VALUES(?,?,?,?,?,?,?)')
    .run(ts, actor, action, doc, detail, prev, hash);
})();

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '10kb' }));
app.use((req, res, next) => {
  res.set({ 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Cache-Control': 'no-store' });
  if (req.method !== 'GET' && req.headers.origin) {           // CSRF: same-origin only
    try { if (new URL(req.headers.origin).host !== req.headers.host) return res.status(403).json({ error: 'bad origin' }); }
    catch { return res.status(403).json({ error: 'bad origin' }); }
  }
  next();
});

// ---------- sessions ----------
const cookies = h => Object.fromEntries((h || '').split(';').map(c => c.trim().split('=')).filter(a => a[0]));
function loadUser(req, _res, next) {
  const tok = cookies(req.headers.cookie).sid;
  req.user = null;
  if (tok) {
    req.user = db.prepare(`SELECT u.id,u.email,u.role FROM sessions s JOIN users u ON u.id=s.user_id
      WHERE s.token_hash=? AND s.expires>?`).get(sha(tok), Date.now()) || null;
  }
  next();
}
const need = (req, res, next) => req.user ? next() : res.status(401).json({ error: 'login required' });
function startSession(res, userId) {
  const tok = crypto.randomBytes(32).toString('hex');
  db.prepare('INSERT INTO sessions VALUES(?,?,?)').run(sha(tok), userId, Date.now() + 8 * 3600e3);
  res.cookie('sid', tok, { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 8 * 3600e3 });
}
app.use(loadUser);

// ---------- accounts ----------
const fails = new Map();
app.post('/api/signup', (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase(), pw = String(req.body.password || '');
  if (!/^\S+@\S+\.\S+$/.test(email) || pw.length < 8) return res.status(400).json({ error: 'valid email and 8+ char password required' });
  if (db.prepare('SELECT 1 FROM users WHERE email=?').get(email)) return res.status(409).json({ error: 'email taken' });
  const role = process.env.ADMIN_EMAIL && process.env.ADMIN_EMAIL.toLowerCase() === email ? 'admin' : 'user';
  const id = db.transaction(() => {
    const r = db.prepare('INSERT INTO users(email,pw_hash,role) VALUES(?,?,?)').run(email, bcrypt.hashSync(pw, 12), role);
    audit(r.lastInsertRowid, 'signup', null); return r.lastInsertRowid;
  })();
  startSession(res, id); res.json({ id, email, role });
});
app.post('/api/login', (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase(), key = req.ip + '|' + email;
  const f = fails.get(key) || { n: 0, t: Date.now() };
  if (Date.now() - f.t > 15 * 60e3) { f.n = 0; f.t = Date.now(); }
  if (f.n >= 5) return res.status(429).json({ error: 'too many attempts' });
  const u = db.prepare('SELECT * FROM users WHERE email=?').get(email);
  if (!u || !bcrypt.compareSync(String(req.body.password || ''), u.pw_hash)) {
    f.n++; fails.set(key, f); audit(u ? u.id : null, 'login_failed', null, email);
    return res.status(401).json({ error: 'invalid credentials' });
  }
  fails.delete(key); audit(u.id, 'login', null); startSession(res, u.id);
  res.json({ id: u.id, email: u.email, role: u.role });
});
app.post('/api/logout', (req, res) => {
  const tok = cookies(req.headers.cookie).sid;
  if (tok) db.prepare('DELETE FROM sessions WHERE token_hash=?').run(sha(tok));
  res.clearCookie('sid'); res.json({ ok: true });
});
app.get('/api/me', need, (req, res) => res.json(req.user));

// ---------- authorisation: the ONE place that decides ----------
// Returns { doc, level } where level is 'owner' | 'download' | 'view' | null. Live DB lookup every call => revoke is instant.
function access(user, id) {
  const doc = db.prepare('SELECT * FROM documents WHERE id=? AND deleted=0').get(String(id));
  if (!doc) return { doc: null, level: null };
  if (doc.owner_id === user.id) return { doc, level: 'owner' };
  const s = db.prepare('SELECT level FROM shares WHERE doc_id=? AND user_id=? AND revoked_at IS NULL').get(doc.id, user.id);
  return { doc, level: s ? s.level : null };
}
const canManage = (user, a) => a.doc && (a.level === 'owner' || user.role === 'admin');
// Unknown id and "not yours" look identical (404) so ids can't be probed.
const guardManage = (req, res, next) => {
  const a = access(req.user, req.params.id);
  if (!canManage(req.user, a)) return res.status(404).json({ error: 'not found' });
  req.doc = a.doc; next();
};

// ---------- documents ----------
const SAFE = new Set(['application/pdf', 'image/png', 'image/jpeg', 'image/gif', 'text/plain']);
const upload = multer({ storage: multer.diskStorage({ destination: UP, filename: (_r, _f, cb) => cb(null, crypto.randomBytes(24).toString('hex')) }),
  limits: { fileSize: 10 * 1024 * 1024, files: 1 } });

app.post('/api/documents', need, upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'file required' });
  const id = crypto.randomUUID(), name = path.basename(req.file.originalname).slice(0, 200);
  const mime = SAFE.has(req.file.mimetype) ? req.file.mimetype : 'application/octet-stream';
  db.transaction(() => {
    db.prepare('INSERT INTO documents VALUES(?,?,?,?,?,?,?,0)').run(id, req.user.id, name, mime, req.file.size, req.file.filename, now());
    audit(req.user.id, 'upload', id, name);
  })();
  res.status(201).json({ id, name });
});

app.get('/api/documents', need, (req, res) => {
  const owned = db.prepare('SELECT id,name,mime,size,created FROM documents WHERE owner_id=? AND deleted=0 ORDER BY created DESC').all(req.user.id);
  const shared = db.prepare(`SELECT d.id,d.name,d.mime,d.size,s.level,u.email AS owner FROM shares s
    JOIN documents d ON d.id=s.doc_id JOIN users u ON u.id=d.owner_id
    WHERE s.user_id=? AND s.revoked_at IS NULL AND d.deleted=0 ORDER BY s.granted DESC`).all(req.user.id);
  res.json({ owned, shared });
});

function serve(disposition, allowed) {
  return (req, res) => {
    const a = access(req.user, req.params.id);
    if (!a.doc || !a.level) return res.status(404).json({ error: 'not found' });
    if (!allowed.includes(a.level)) return res.status(403).json({ error: 'permission level does not allow this' });
    const file = path.join(UP, a.doc.stored);
    if (!fs.existsSync(file)) return res.status(404).json({ error: 'not found' });
    audit(req.user.id, disposition === 'inline' ? 'view' : 'download', a.doc.id, a.level);
    res.set({ 'Content-Type': a.doc.mime, 'Content-Security-Policy': 'sandbox; default-src \'none\'; img-src \'self\'; style-src \'unsafe-inline\'',
      'Content-Disposition': `${disposition}; filename*=UTF-8''${encodeURIComponent(a.doc.name)}` });
    fs.createReadStream(file).pipe(res);
  };
}
app.get('/api/documents/:id/view', need, serve('inline', ['owner', 'view', 'download']));
app.get('/api/documents/:id/download', need, serve('attachment', ['owner', 'download']));

app.delete('/api/documents/:id', need, guardManage, (req, res) => {
  db.transaction(() => {
    db.prepare('UPDATE documents SET deleted=1 WHERE id=?').run(req.doc.id);
    db.prepare('UPDATE shares SET revoked_at=? WHERE doc_id=? AND revoked_at IS NULL').run(now(), req.doc.id);
    audit(req.user.id, 'delete', req.doc.id);
  })();
  fs.rm(path.join(UP, req.doc.stored), { force: true }, () => {});
  res.json({ ok: true });
});

// ---------- sharing ----------
app.get('/api/documents/:id/shares', need, guardManage, (req, res) =>
  res.json(db.prepare(`SELECT u.id AS user_id,u.email,s.level FROM shares s JOIN users u ON u.id=s.user_id
    WHERE s.doc_id=? AND s.revoked_at IS NULL`).all(req.doc.id)));

app.post('/api/documents/:id/shares', need, guardManage, (req, res) => {
  const level = req.body.level, target = db.prepare('SELECT id FROM users WHERE email=?').get(String(req.body.email || '').trim().toLowerCase());
  if (!['view', 'download'].includes(level)) return res.status(400).json({ error: 'level must be view or download' });
  if (!target) return res.status(404).json({ error: 'no such user' });
  if (target.id === req.doc.owner_id) return res.status(400).json({ error: 'owner already has access' });
  db.transaction(() => {
    db.prepare(`INSERT INTO shares(doc_id,user_id,level,granted,revoked_at) VALUES(?,?,?,?,NULL)
      ON CONFLICT(doc_id,user_id) DO UPDATE SET level=excluded.level, granted=excluded.granted, revoked_at=NULL`)
      .run(req.doc.id, target.id, level, now());
    audit(req.user.id, 'share', req.doc.id, `user=${target.id};level=${level}`);
  })();
  res.status(201).json({ ok: true });
});

app.delete('/api/documents/:id/shares/:userId', need, guardManage, (req, res) => {
  const r = db.transaction(() => {
    const u = db.prepare('UPDATE shares SET revoked_at=? WHERE doc_id=? AND user_id=? AND revoked_at IS NULL')
      .run(now(), req.doc.id, Number(req.params.userId));
    if (u.changes) audit(req.user.id, 'revoke', req.doc.id, `user=${Number(req.params.userId)}`);
    return u.changes;
  })();
  r ? res.json({ ok: true }) : res.status(404).json({ error: 'no active share' });
});

// ---------- audit trail (read-only; there is deliberately no write/delete route) ----------
const ROWS = 'SELECT a.id,a.ts,a.actor_id,u.email AS actor,a.action,a.doc_id,a.detail,a.hash FROM audit a LEFT JOIN users u ON u.id=a.actor_id';
app.get('/api/documents/:id/audit', need, (req, res) => {
  const d = db.prepare('SELECT id,owner_id FROM documents WHERE id=?').get(String(req.params.id)); // includes deleted docs
  if (!d || (d.owner_id !== req.user.id && req.user.role !== 'admin')) return res.status(404).json({ error: 'not found' });
  res.json(db.prepare(ROWS + ' WHERE a.doc_id=? ORDER BY a.id').all(d.id));
});
app.get('/api/audit', need, (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'admin only' });
  res.json(db.prepare(ROWS + ' ORDER BY a.id DESC LIMIT 500').all());
});
app.get('/api/audit/verify', need, (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'admin only' });
  let prev = 'GENESIS';
  for (const r of db.prepare('SELECT * FROM audit ORDER BY id').iterate()) {
    const h = chain([prev, r.ts, r.actor_id, r.action, r.doc_id, r.detail].join('|'));
    if (r.prev_hash !== prev || r.hash !== h) return res.json({ ok: false, broken_at: r.id });
    prev = r.hash;
  }
  res.json({ ok: true });
});

app.use(express.static(path.join(__dirname, 'public')));
app.use('/api', (_req, res) => res.status(404).json({ error: 'not found' }));
app.use((err, _req, res, _next) => res.status(err.code === 'LIMIT_FILE_SIZE' ? 413 : 500).json({ error: 'request failed' }));

module.exports = { app, db };
if (require.main === module) app.listen(process.env.PORT || 3000, () => console.log('TrustVault up'));
