# PROMPTS.md

| # | What happened | What I did |
|---|---|---|
| 1 | AI gave package.json with better-sqlite3. npm install failed on my Node v26 (no prebuilt binary, needed Visual Studio C++ tools). | Installed Node 22 LTS, reinstalled, it worked. |
| 2 | AI wrote the test script as `node --test tests/`. On Node 22 it failed with "Cannot find module". | Changed it to `node --test tests/security.test.js`. |
| 3 | Windows PowerShell blocked npm scripts (execution policy). | Used a different terminal / fixed the policy and re-ran npm. |
| 4 | I tested share and revoke manually in two browsers (normal + incognito) to confirm the AI's claim that access stops immediately. It did. | Kept the design as is. |