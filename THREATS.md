# THREATS.md

| # | Attack | Defence (where) | Proof |
|---|--------|-----------------|-------|
| 1 | Guess/enumerate document IDs | UUIDv4 ids; every route calls `access()` (server.js); unknown and not-yours both return identical 404 | tests/security.test.js G1 |
| 2 | Call API directly, skipping the UI | No client trust: all checks are server-side; UI only mirrors them | G1, G3 |
| 3 | No session / forged cookie | Session token is 32 random bytes; only its SHA-256 is stored; HttpOnly + SameSite=Lax (+Secure in prod) | G1 (401 without cookie) |
| 4 | Use an old link/id after revoke | No bearer links or cached grants exist; `access()` reads the shares table live on each request; `Cache-Control: no-store` | G2 |
| 5 | View-only user downloads | `/download` requires owner or `download` level, else 403 | G3 |
| 6 | Non-owner shares/revokes/deletes by naming an id | `guardManage` allows only owner or admin; others get 404 | G4 |
| 7 | Edit/delete audit entries | SQLite triggers abort UPDATE/DELETE on `audit`; no API route writes it; each row is hash-chained to the previous, `/api/audit/verify` detects tampering | G5 |
| 8 | Missing/duplicate audit rows | Audit insert is in the same DB transaction as the action; refused requests write nothing | G5 |
| 9 | Stored XSS via uploaded HTML/SVG | Non-allowlisted MIME stored as octet-stream; `nosniff`; `Content-Security-Policy: sandbox` on every file response; UI escapes all text | manual: upload .html, open /view |
| 10 | Path traversal via filename | Files saved under random server-chosen names; original name only used in a header (URL-encoded) | code review |
| 11 | Brute-force login | 5 failures / 15 min per IP+email; bcrypt cost 12; every failure audited as `login_failed` | manual |
| 12 | CSRF | SameSite=Lax cookie, JSON bodies, Origin must match Host on non-GET | manual |
| 13 | SQL injection | Prepared statements only | code review |

## Known limits (honest)
- A `view` user can still screenshot or save what the browser renders; we block the download *endpoint*, not the eyes.
- Login rate limit is per IP+email and kept in memory (resets on restart, per instance). An attacker can temporarily lock a user out by failing logins for their email; a server restart clears it.
- The audit chain uses an HMAC keyed by `AUDIT_KEY`. Someone with both database write access and that key could rewrite the whole chain; for stronger guarantees, publish the latest hash externally.

## Tested on the live deployment
- After revoke, a previously working /view URL returned 404 for the revoked user.
- Share, view and revoke each wrote exactly one audit entry.
- After a redeploy, users, files and the audit log were still present (Railway volume).
- /api/audit/verify returned {"ok":true} for the full chain.