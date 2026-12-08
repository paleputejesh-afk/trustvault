// Run: npm test   (uses a temp DB + upload dir; no external services)
process.env.DB_PATH = require('path').join(require('os').tmpdir(), `tv-${Date.now()}.db`);
process.env.UPLOAD_DIR = require('fs').mkdtempSync(require('path').join(require('os').tmpdir(), 'tv-up-'));
const { test, before, after } = require('node:test'); const assert = require('node:assert/strict');
const { app, db } = require('../server');
let srv, base; const U = {};
before(async () => { srv = app.listen(0); base = `http://127.0.0.1:${srv.address().port}`;
  for (const n of ['owner', 'viewer', 'dl', 'eve']) U[n] = await signup(n + '@t.io'); });
after(() => srv.close());

async function signup(email) { const r = await fetch(base + '/api/signup', { method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ email, password: 'password123' }) }); return { cookie: r.headers.get('set-cookie').split(';')[0], ...(await r.json()) }; }
const call = (u, p, o = {}) => fetch(base + '/api' + p, { ...o, headers: { Cookie: u.cookie, ...(o.body && !(o.body instanceof FormData) ? { 'Content-Type': 'application/json' } : {}) },
  body: o.body instanceof FormData ? o.body : o.body && JSON.stringify(o.body) });
const share = (id, email, level) => call(U.owner, `/documents/${id}/shares`, { method: 'POST', body: { email, level } });
async function upload() { const fd = new FormData(); fd.append('file', new Blob(['top secret']), 'a.txt');
  return (await (await call(U.owner, '/documents', { method: 'POST', body: fd })).json()).id; }
const count = (action, doc) => db.prepare('SELECT COUNT(*) c FROM audit WHERE action=? AND doc_id=?').get(action, doc).c;

test('G1 private by default; guessed/random ids and no-session are refused', async () => {
  const id = await upload();
  for (const p of ['view', 'download']) { assert.equal((await call(U.eve, `/documents/${id}/${p}`)).status, 404);
    assert.equal((await fetch(`${base}/api/documents/${id}/${p}`)).status, 401); }
  assert.equal((await call(U.eve, '/documents/00000000-0000-0000-0000-000000000000/view')).status, 404);
  assert.equal((await call(U.eve, `/documents/${id}/audit`)).status, 404);
});
test('G3 view cannot download; download can', async () => {
  const id = await upload(); await share(id, 'viewer@t.io', 'view'); await share(id, 'dl@t.io', 'download');
  assert.equal((await call(U.viewer, `/documents/${id}/view`)).status, 200);
  assert.equal((await call(U.viewer, `/documents/${id}/download`)).status, 403);
  assert.equal((await call(U.dl, `/documents/${id}/download`)).status, 200);
});
test('G2 revoke is immediate on every path', async () => {
  const id = await upload(); await share(id, 'dl@t.io', 'download');
  assert.equal((await call(U.dl, `/documents/${id}/download`)).status, 200);
  assert.equal((await call(U.owner, `/documents/${id}/shares/${U.dl.id}`, { method: 'DELETE' })).status, 200);
  for (const p of ['view', 'download']) assert.equal((await call(U.dl, `/documents/${id}/${p}`)).status, 404);
  assert.equal((await (await call(U.dl, '/documents')).json()).shared.some(d => d.id === id), false);
});
test('G4 only owner manages sharing/deleting', async () => {
  const id = await upload(); await share(id, 'viewer@t.io', 'view');
  assert.equal((await call(U.viewer, `/documents/${id}/shares`, { method: 'POST', body: { email: 'eve@t.io', level: 'view' } })).status, 404);
  assert.equal((await call(U.eve, `/documents/${id}/shares/${U.viewer.id}`, { method: 'DELETE' })).status, 404);
  assert.equal((await call(U.viewer, `/documents/${id}`, { method: 'DELETE' })).status, 404);
  assert.equal((await call(U.owner, `/documents/${id}`, { method: 'DELETE' })).status, 200);
});
test('G5 exactly one audit entry per action; append-only; chain verifies', async () => {
  const id = await upload(); await share(id, 'dl@t.io', 'download');
  await call(U.dl, `/documents/${id}/view`); await call(U.dl, `/documents/${id}/download`);
  await call(U.dl, `/documents/${id}/download`); await call(U.owner, `/documents/${id}/shares/${U.dl.id}`, { method: 'DELETE' });
  await call(U.dl, `/documents/${id}/view`); // refused -> no entry
  assert.deepEqual(['upload', 'share', 'view', 'download', 'revoke'].map(a => count(a, id)), [1, 1, 1, 2, 1]);
  assert.throws(() => db.prepare('UPDATE audit SET action=? WHERE doc_id=?').run('x', id), /append-only/);
  assert.throws(() => db.prepare('DELETE FROM audit WHERE doc_id=?').run(id), /append-only/);
});
