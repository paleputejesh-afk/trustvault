# PROMPTS.md

| # | What the AI did / what went wrong | What I did |
|---|---|---|
| 1 | The AI's `package.json` used `better-sqlite3`. `npm install` failed on my Node v26 because there was no prebuilt binary and it needed Visual Studio C++ build tools. | I installed Node 22 LTS, reinstalled, and it worked. I also pinned `"node": "22.x"` in `package.json` so the deployment uses the same version. |
| 2 | The AI wrote the test script as `node --test tests/`. On Node 22 this failed with "Cannot find module". | I changed it to `node --test tests/security.test.js`. All 5 tests then passed. |
| 3 | Windows PowerShell blocked `npm` because script execution was disabled by the execution policy. | I changed the execution policy for my user (`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`) and re-ran `npm install`. |
| 4 | The AI claimed that revoking access takes effect immediately. I did not just trust that. | I tested it by hand with two accounts (normal window and incognito): share, view, revoke, then re-open the old view URL. It returned "not found", and the audit log showed one entry for each action. |
| 5 | The AI's first deployment plan used Render with a persistent disk. When I said I could not pay, the AI pointed out that Render's free tier has no persistent disk, so the database and uploads would reset on restart. | I deployed on Railway's free plan instead, with a volume mounted at `/data`. I redeployed and confirmed that users, files and the audit log were still there. |
| 6 | The AI's first audit chain used a plain SHA-256 hash, so anyone with database access could edit rows and recompute the hashes. | The AI found this itself when it reviewed its own code and changed it to an HMAC keyed by a secret AUDIT_KEY. I did not find it myself. I checked the final version by running /api/audit/verify on the live site, which returned {"ok":true}. |
| 7 | The AI's login rate limit (5 failed attempts, then a 15-minute block) locked me out of my own admin account on the live site. | I restarted the service to clear it, and recorded the limitation in THREATS.md. |
| 8 | In its first version the audit route used the same lookup as live documents, so an owner could not read the audit log of a document after deleting it. | The AI found this itself in its review and fixed it by looking up the owner including deleted documents. I did not find it myself. |

## What I learned
- AI-generated code needs testing in the real environment. Several problems (Node version, test script, hosting) only showed up when I ran it.
- I checked the security claims (instant revoke, tamper-evident audit log) myself instead of trusting the AI.