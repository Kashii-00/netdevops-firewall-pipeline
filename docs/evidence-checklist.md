# Evidence checklist (screenshots and exports)

Capture with **UTC timestamps and request ids visible**. Redact: API keys, session cookies, SSH key material, anything from `.env`, the `Authorization` header, GitHub tokens. The portal and the evidence/audit exports already redact known patterns, but review before sharing.

| # | Evidence | Where | Real / only if real |
|---|---|---|---|
| 1 | Login and dashboard (real counts, environment health with last-checked time) | `/login`, `/` | always |
| 2 | New Change form with the pre-filled existing HTTP rule (not auto-submitted) and the canonical JSON preview + hash | `/new` | always |
| 3 | Validation rejection (malformed IP / any-any / duplicate) incl. the audit entry | `/new`, `/audit` | always |
| 4 | The actual Git commit: `git log --stat -1 <sha>` showing only `changes/<uuid>/1.json`, and the file | terminal | always |
| 5 | Actual CI run logs (workflow run page + the pipeline log in `/pipelines/<id>`) | GitHub + portal | **only if `PIPELINE_MODE=github` was used**; local runs must be captioned "local worker run" |
| 6 | Staging pfSense rule before/after (UI or API read-back) and the portal diff | pfSense UI, `/requests/<id>` | always |
| 7 | Client output: `curl -I` HTTP 200 and `nc -zv` SSH denied (portal test table with stdout/stderr, exit status, duration, UTC) | `/requests/<id>` | always |
| 8 | Failure → automatic rollback → baseline verification (`post_rollback` results, deployments table `rollback:success`) | `/requests/<id>` | always (T5) |
| 9 | Approval step (exact hash, comment) and refused self-approval | `/requests/<id>` | always (T6) |
| 10 | Revocation: persistent client output, states removed, zero remaining, management SSH preserved | `/requests/<id>` | always (T9) |
| 11 | Target rule and verification | pfSense UI (target), `/requests/<id>` | **only if a separate target environment is configured**; otherwise include the screenshot of "Target promotion unavailable" |
| 12 | Audit history, hash-chain verification, evaluation page, acceptance evidence table | `/audit`, `/evaluation` | always |
| 13 | Exports: audit JSON/CSV, per-request evidence bundle | portal buttons | always |

Distinguish in the report: **manual baseline evidence** (taken by hand before the application existed – baseline denial, API observations in the lab brief) versus **application-generated evidence** (everything the pipeline recorded).
