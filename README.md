# TrustVault

Secure document sharing. Python 3.8+ standard library only: no pip install, no build step.

## Run
    python3 server.py        # http://localhost:8000
    python3 test_guarantees.py   # attacks a throwaway copy and checks G1-G5

When `ADMIN_EMAIL` is set, only that address becomes admin. If it is unset, the first account becomes admin.

## Deploy
- Docker: `docker build -t trustvault . && docker run -p 8000:8000 -v tv-data:/data trustvault`
- Render: push this project to GitHub, open the repository in Render as a Blueprint, and Render will apply `render.yaml`.
- Render/Railway/Fly/VPS: start command `python3 server.py`. Mount a persistent disk and set DATA_DIR to it.
- Put it behind HTTPS (any host does this). Cookies become Secure automatically.
- Behind a proxy set TRUST_PROXY=1 so the audit log records real client IPs.

## Environment variables
PORT (8000), HOST, DATA_DIR, MAX_UPLOAD_MB (200), SESSION_HOURS (12), ADMIN_EMAIL, TRUST_PROXY,
APP_URL (for email links), SMTP_HOST/SMTP_PORT/SMTP_USER/SMTP_PASS/SMTP_FROM (optional email alerts).

## How the guarantees work
- Every document route calls `access()` which reads the database on each request. There are no cached permissions or signed tokens, so revoke and expiry take effect on the next request.
- Share links are `/#/d/<random id>`. The id is not a credential: the server still requires a signed-in user with an active grant.
- Time-limited sharing: each grant has an expiry (1 hour to 5 years, or none).
- Unauthorised attempt: refused with 403, logged as `access_denied`, and the owner gets a notification (and email if SMTP is set) with name, email, IP, device and time. The visitor can click "Request access"; the owner approves from the notification.
- Audit: every action is written in the same database transaction as the action, including each authorized file/range request. SQLite triggers reject UPDATE and DELETE on the log and its per-entry checkpoints; each log row hashes the previous one. "Check log integrity" re-verifies the chain and checkpoints, detecting edits, gaps, and tail deletion.
- Audit visibility: owners can read the trail for their documents; admins can read the system-wide trail. Other users see only their own account-level events, not activity or metadata for documents they do not own.

## Known limits
- A view-only user's browser still receives the bytes in order to display them, so they could save them. "View only" blocks the download route, not screenshots.
- These SQLite protections are designed to prevent changes through the application and detect accidental or partial database tampering. Anyone with unrestricted database and filesystem access can remove triggers and rewrite both audit rows and checkpoints; production deployments needing protection from that threat should export signed checkpoints to separately controlled storage.
- Single server process with SQLite suits small and medium teams. For multiple servers, move to Postgres and object storage.
