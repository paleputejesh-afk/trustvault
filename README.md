# TrustVault
Secure document sharing: server-side authorisation, instant revocation, hash-chained audit log.

## Run locally
    npm install
    npm test
    npm start        # http://localhost:3000

## Configure (see .env.example)
ADMIN_EMAIL (that email becomes admin on signup), AUDIT_KEY (HMAC secret for the audit chain, required in production),
DB_PATH and UPLOAD_DIR (point both at a persistent disk).

## Deploy (Render + persistent disk)
1. New Web Service from this repo, build `npm install`, start `npm start`.
2. Add a disk mounted at `/data`; set env vars from `.env.example`.
3. Sign up with ADMIN_EMAIL straight away to claim the admin role.

## Design
See THREATS.md (attacks, defences, tests). Every access decision goes through `access()` in server.js.
