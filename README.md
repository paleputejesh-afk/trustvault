# TrustVault
Secure document sharing: server-side authorisation, instant revocation, hash-chained audit log.

## Run locally
    npm install
    npm test
    npm start        # http://localhost:3000

## Configure (see .env.example)
ADMIN_EMAIL (that email becomes admin on signup), AUDIT_KEY (HMAC secret for the audit chain, required in production),
DB_PATH and UPLOAD_DIR (point both at a persistent disk).

## Deploy (Railway free plan + volume)
1. New Project -> Deploy from GitHub repo.
2. Add a Volume mounted at /data.
3. Variables: NODE_ENV=production, AUDIT_KEY, ADMIN_EMAIL, DB_PATH=/data/trustvault.db, UPLOAD_DIR=/data/uploads.
4. Settings -> Networking -> Generate Domain.
5. Sign up with ADMIN_EMAIL first to claim admin.

Live: https://trustvault-production-3c16a238.up.railway.app

## Design
See THREATS.md (attacks, defences, tests). Every access decision goes through `access()` in server.js.
