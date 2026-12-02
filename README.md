# NetDevOps firewall change pipeline

Design and implementation of a NetDevOps firewall change pipeline with lab-based validation and safe deployment (COMP1682 final-year project).

A requester submits a firewall change in a web portal → the backend validates it, writes an **immutable canonical JSON request into Git** → a pipeline (GitHub Actions self-hosted runner, or the equivalent local worker running the *same* CLI) re-validates the committed file, deploys the delta to the **staging pfSense** through its REST API, proves the result with **real client/server traffic tests over SSH**, and **rolls back automatically (verified)** if anything fails or is inconclusive → an independent approver approves the **exact tested revision** → a separate, explicitly configured **target pfSense** is promoted. Everything is audited.

> **Honest status.** This repository was generated and tested on macOS without access to the lab, GitHub or Windows. All 100+ automated tests run offline against in-memory fakes and a local stub HTTPS server; they prove the *logic*, **not** the lab. Nothing has been verified against the real pfSense, VirtualBox VMs, Windows OpenSSH or GitHub Actions until **you** run the acceptance matrix ([docs/test-matrix.md](docs/test-matrix.md)). The application never fabricates results: if the lab is unreachable the request is *rejected without mutation* with the real error. Target promotion is **visibly unavailable** until a separate target environment is configured – nothing is simulated.

## Contents

1. [What is implemented](#what-is-implemented)
2. [Lab facts and assumptions](#lab-facts-and-assumptions)
3. [Tested versions](#tested-versions)
4. [Install on the Windows management host](#install-on-the-windows-management-host)
5. [Configure](#configure)
6. [Database, users, build, start](#database-users-build-start)
7. [Trusted TLS for the pfSense API](#trusted-tls-for-the-pfsense-api)
8. [SSH: ssh-agent, host keys](#ssh-ssh-agent-host-keys)
9. [Git and CI setup](#git-and-ci-setup)
10. [First run and demo walkthrough](#first-run-and-demo-walkthrough)
11. [Tests](#tests)
12. [Troubleshooting](#troubleshooting)
13. [Unavailable, unverified and manual items](#unavailable-unverified-and-manual-items)
14. [Repository layout and commands](#repository-layout-and-commands)

## What is implemented

| Objective | Implementation |
|---|---|
| O1 Request portal | `frontend/` React + TypeScript + Vite: Dashboard, New Change (canonical JSON preview + validation messages, existing HTTP rule pre-filled but never auto-submitted), Requests, request detail (timeline, before/after diff, commit, run, tests, approvals, rollback), Pipelines, Firewall Environments (config state vs active-connection state), Audit Log (JSON/CSV export), Evaluation, Settings, Users. |
| O2 Validation + structured rules | `pipeline/src/schema.ts` (schema v1, unknown fields rejected), `policy.ts` (allow-list lab networks, no any-any/WAN/management/protected rules, port allow-list, expectations derived independently of the candidate rule, duplicate/conflict analysis). |
| O3 Git | `backend/src/services/git.ts`: writes `changes/<uuid>/<rev>.json`, commits only that path under a service identity, pushes to the dedicated branch, stores the SHA. Push failure ⇒ request `git_failed`, pipeline not started. |
| O4 CI/CD | `.github/workflows/pipeline.yml` (self-hosted Windows runner, concurrency group, change-only push guard), `deploy-target.yml` (protected `target` environment), `ci.yml` (hosted build/test). Same CLI locally: `PIPELINE_MODE=local`. |
| O5 Staging deployment | `pipeline/src/pfsense/*`: REST adapter (TLS verify, timeouts, envelope + shape validation, no mutation retries, redaction), existing-rule enable/disable first, create/delete behind OpenAPI capability discovery + opt-in, apply + read-back, full rule-set diff, targeted state removal. |
| O6 Real traffic tests | `pipeline/src/ssh/probes.ts`, `engine/suites.ts`: `curl -I`, `nc -zv`, server `systemctl`/local curl, management SSH, pfSense HTTPS; ssh exit 255 ⇒ *inconclusive*; deny proofs need a healthy server and (when available) firewall-log corroboration; persistent-connection revocation test (`assets/persistent_http.py`). |
| O7 Rollback | `engine/rollback.ts`: reconcile actual config first, restore exact snapshot, apply, clear states, verify read-back + baseline traffic; `rolled_back` only when everything verified, otherwise `rollback_failed` + frozen environment + manual-recovery instructions. |
| O8 Manual approval | Approver ≠ requester, exact payload hash + comment, drift re-check, separate deploy confirmation, administrators cannot bypass gates. |
| O9 Evaluation | `/evaluation`: counts, per-stage durations (n/avg/min/max), success ratios, rollback recovery, traceability and T1–T10 evidence status – computed only from recorded data. Evidence bundles and audit exports (JSON/CSV, redacted). |

Cross-cutting: local accounts with bcrypt, HttpOnly/SameSite=Strict sessions, CSRF + Origin checks, login lockout, append-only audit with hash chain, SQLite with migrations and triggers, per-environment lock, optimistic state machine, idempotent runner callbacks, watchdog for abandoned runs, no shell anywhere. Details: [docs/architecture.md](docs/architecture.md), [docs/security.md](docs/security.md), [docs/api.md](docs/api.md).

## Lab facts and assumptions

Used as given in the brief (defaults in `.env.example`):

* Windows management host `192.168.56.1`; staging pfSense CE 2.9.2 at `https://192.168.56.10`, REST API package `pfSense-pkg-RESTAPI-2.11_1`, base `/api/v2`, header `X-API-Key`.
* CLIENT_NET `opt1` `10.10.10.0/24` (stag-client `10.10.10.10`, user `kashika`), SERVER_NET `opt2` `10.10.20.0/24` (stag-server `10.10.20.10`, user `server`, nginx :80, sshd :22). Windows routes to both subnets via `192.168.56.10` already work.
* Managed baseline rule `NETDEVOPS - REQ-STAG-001 - Allow HTTP` (disabled at baseline). Rule id/tracker are **never hard-coded**.
* SSH identity `$HOME\.ssh\netdevops_staging` is passphrase-protected: the app uses **ssh-agent**; the key is never copied or stripped of its passphrase.
* Target environment: **not established** – promotion is unavailable until `TARGET_*` is configured with a separate firewall identity/topology.

Assumptions that are **not** verified: the OpenAPI document path (`/schema/openapi`), create/delete rule endpoints and field names, the firewall-log endpoint/format, and the exact `DELETE /firewall/state` response body. Each fails closed (see [Unavailable…](#unavailable-unverified-and-manual-items)).

## Tested versions

| Component | Version | Where tested |
|---|---|---|
| Node.js | **22.14.0** (Node 22 LTS; `engines` ≥ 22.12) | macOS 26 (Darwin 25.5, arm64) |
| npm | 10.9.2 | macOS |
| git | 2.50.1 | macOS |
| Dependencies | exact versions pinned by `package-lock.json` (React 19, Vite 8, Express 5, better-sqlite3 13, zod 4, bcryptjs 3, vitest 5, TypeScript 5.9) | macOS |
| **Windows 10/11 + Windows OpenSSH + GitHub runner + pfSense lab** | **not tested** | – |

`better-sqlite3` ships prebuilt Windows binaries for current Node LTS. If `npm ci` tries to compile it, install *Visual Studio Build Tools (Desktop development with C++)* or use Node 22 LTS.

## Install on the Windows management host

Prerequisites (PowerShell 5.1 or 7): Node.js 22 LTS, Git for Windows, the optional Windows feature *OpenSSH Client*, Python is **not** needed on Windows (the VMs already have `python3`).

```powershell
# 1. Get the source (or unzip the exported archive) and open a PowerShell in the folder
cd C:\netdevops\app

# 2. Install, build, create .env with generated random secrets
.\scripts\setup.ps1
#   equivalent manual steps:  npm ci ; npm run build ; Copy-Item .env.example .env
```

If script execution is blocked: `powershell -ExecutionPolicy Bypass -File .\scripts\setup.ps1`.

## Configure

Edit `.env` (created by `setup.ps1`; **never commit it**; all keys documented inline in `.env.example`). Minimum:

| Key | What to set |
|---|---|
| `PFSENSE_API_KEY` | Staging API key. Server-side only. Prefer a dedicated least-privilege API user; the existing admin key is a lab limitation. |
| `STAGING_CA_PATH` / `STAGING_TLS_SERVERNAME` / `STAGING_ALLOW_INSECURE_TLS` | TLS trust, see [Trusted TLS](#trusted-tls-for-the-pfsense-api). |
| `STAGING_SSH_KEY_PATH`, `STAGING_SSH_KNOWN_HOSTS` | Paths (use forward slashes) to your identity and the dedicated known_hosts file. |
| `GIT_REPO_PATH`, `GIT_REMOTE`, `GIT_BRANCH` | Repository the backend commits to (see [Git and CI](#git-and-ci-setup)). `GIT_REMOTE=` (empty) = local commits only. |
| `PIPELINE_MODE` | `local` (default, offline development) or `github`. |

`SESSION_SECRET` and `RUNNER_CALLBACK_SECRET` must be ≥ 32 characters; the placeholders are deliberately too short so the server refuses to start until they are replaced. The server binds to `127.0.0.1` by default.

Validate the configuration without touching anything:

```powershell
npm run preflight        # read-only: API, rules, ssh-agent, SSH to both VMs, server health, baseline traffic
npm run capabilities     # prints what the INSTALLED API package documents (create/delete/logs/backup) – review before opting in
```

## Database, users, build, start

```powershell
npm run db:migrate       # creates data\netdevops.sqlite (also runs automatically at start)
npm run user:create      # interactive; run three times: a requester, an approver, an administrator
npm run build            # pipeline + backend + frontend
npm start                # http://127.0.0.1:3000  (serves the built UI from the same origin)
```

There are **no default credentials**. Passwords (≥ 12 chars, three character classes) are only accepted interactively, never from arguments, variables or pipes. Roles:

* **requester** – submits changes, sees own requests.
* **approver** – approves/rejects/deploys other people's requests; cannot approve their own; cannot alter a tested payload (payloads are immutable).
* **administrator** – manages users and environments (reconcile frozen environments); **cannot approve or bypass any gate**.

Development with hot reload: `npm run dev:backend` and `npm run dev:frontend` (Vite proxies `/api`).

## Trusted TLS for the pfSense API

TLS verification is **on**. Pick one:

1. **Recommended – lab CA / certificate with an IP SAN.** In pfSense: *System ▸ Certificates ▸ Authorities* create an internal CA, *Certificates* create a server certificate with *Alternative Names: IP 192.168.56.10*, assign it in *System ▸ Advanced ▸ Admin Access ▸ SSL/TLS Certificate*. Export the CA certificate as PEM to `secrets\staging-ca.pem` and set `STAGING_CA_PATH=secrets/staging-ca.pem`.
2. **Pin the existing self-signed certificate.** `.\scripts\trust-staging-cert.ps1` saves the certificate presented by `192.168.56.10` and prints its SHA-256 – compare it with the pfSense UI before trusting. If the certificate has no IP SAN, set `STAGING_TLS_SERVERNAME` to a name that *is* in the certificate.
3. **Explicit staging-only override** `STAGING_ALLOW_INSECURE_TLS=true` for the current self-signed lab. The server prints a startup warning, the UI shows a banner, and it is visible in settings. **Target TLS can never be disabled.**

## SSH: ssh-agent, host keys

The key is passphrase-protected; the pipeline runs `ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes` with fixed commands and fails clearly if the agent/key is unavailable.

```powershell
# as the SAME Windows account that runs the portal / the GitHub runner:
.\scripts\ssh-agent.ps1 -Key "$HOME\.ssh\netdevops_staging"     # starts ssh-agent, ssh-add (asks the passphrase once)
.\scripts\known-hosts.ps1                                       # fingerprint-confirmed known_hosts for both VMs
ssh -o BatchMode=yes -i $HOME\.ssh\netdevops_staging kashika@10.10.10.10 echo ok    # must print "ok" non-interactively
```

Re-run `ssh-agent.ps1` after a reboot. A GitHub runner installed as a service under `NETWORK SERVICE` cannot see your agent; run it as your user ([docs/runner-setup.md](docs/runner-setup.md)). Alternative: a dedicated restricted test identity (separate key, restricted to the needed commands) loaded the same way.

## Git and CI setup

* **Simple setup:** make the application folder itself a clone of your **private** repository checked out on `netdevops-changes`; `GIT_REPO_PATH=.`
* **Dedicated clone:** `.\scripts\init-changes-repo.ps1 -RemoteUrl git@github.com:YOU/REPO.git -Path C:\netdevops\changes-repo`

Authentication to GitHub is a deploy key or Git Credential Manager of the portal's account; the app stores no token. Never commit `.env`, the SQLite database, raw `config.xml`, SSH keys, API keys, tokens or unredacted logs (all are in `.gitignore`).

GitHub Actions (self-hosted Windows runner, secrets, protected branch and `target` environment): **[docs/runner-setup.md](docs/runner-setup.md)**. Set `PIPELINE_MODE=github`, `GITHUB_REPOSITORY=YOU/REPO`. For offline development keep `PIPELINE_MODE=local`: the backend runs the same CLI itself and records `mode = local`; the UI never calls those runs "GitHub Actions".

## First run and demo walkthrough

1. `npm run preflight` – everything green? (Fix agent/known_hosts/TLS first; see [Troubleshooting](#troubleshooting).)
2. Open `http://127.0.0.1:3000`, sign in as a **requester**, *Firewall Environments* (approver/administrator: *Check now*) to see config state vs active connection state of the baseline rule.
3. **T3/T4:** *New Change* → submit invalid / duplicate requests and capture the rejections.
4. **T1:** submit the pre-filled *enable HTTP* request. Watch *Requests ▸ detail*: validating → deploying_staging → testing → **awaiting_approval**.
5. **T6:** as an **approver** (different user) approve with a comment; try approving as the requester/administrator (refused). *Deploy* answers `target_unavailable` – expected.
6. *Release staging ▸ retain* (keeps HTTP enabled) → submit **disable** with *revocation test* (**T9**) → approve → *release ▸ retain* (baseline disabled again).
7. **T5:** submit an enable request with *HTTP expected: deny* and scenario label `T5 controlled failure…` → automatic rollback; compare `post_rollback` results.
8. **T2:** `npm run capabilities`; only if create is documented, set `STAGING_ALLOW_RULE_CREATE=true` and submit *create block SSH*; otherwise label T2 *implementation pending* (baseline default-deny).
9. Export audit/evidence; fill [docs/test-matrix.md](docs/test-matrix.md); screenshots per [docs/evidence-checklist.md](docs/evidence-checklist.md).

Restoring the lab baseline after a demo is an explicit, audited action: *reject/cancel* (verified restore) or a *disable* request.

## Tests

```powershell
npm test               # pipeline + backend unit/integration tests; no lab needed (65 + 38 tests at the last run)
npm run test:lab       # lab integration tests: SKIPPED (reported as skipped) unless $env:LAB_TESTS='1'; read-only
$env:LAB_TESTS='1'; npm run test:lab
npm run typecheck
```

Offline tests use clearly labelled fakes (`pipeline/test/fakes.ts`). A fake adapter reports `isMock` and the engine refuses to use any mock for target promotion. Lab tests are read-only and never change the firewall.

## Troubleshooting

| Symptom | Likely cause / action |
|---|---|
| Server exits: `Invalid application configuration` | `SESSION_SECRET` / `RUNNER_CALLBACK_SECRET` still `CHANGE_ME` (<32 chars) – run `setup.ps1` or generate your own. |
| Request `rejected`: `API check failed … TLS verification failed` | Trust the CA/certificate or set `STAGING_TLS_SERVERNAME` ([TLS](#trusted-tls-for-the-pfsense-api)). |
| `…HTTP 401 – API key missing, invalid or not authorised` | Wrong `PFSENSE_API_KEY` or the API user lacks privileges. |
| `ssh … Permission denied (publickey)` / `identity … is not loaded in the ssh-agent` | Run `ssh-agent.ps1` as the account that runs the portal/runner. |
| `Host key verification failed` | Run `known-hosts.ps1`, check `STAGING_SSH_KNOWN_HOSTS`. |
| `Rule … exists but its … do not match` | The managed rule on the firewall differs from the request (drift) – fix the request or the rule. |
| `NO_OP`: rule already enabled/disabled | The rule is already in the requested state; nothing to deploy. |
| `DRIFT: rule is enabled but baseline HTTP is denied` | Rule state and observed traffic disagree – investigate the firewall/server before proceeding. |
| Inconclusive deny results | Server not healthy, SSH transport failure, or firewall-log corroboration missing. Check the log endpoint (`npm run capabilities`); `LOG_CORROBORATION=off` is an explicit, recorded opt-out. |
| Environment frozen (`rollback_failed` / `needs_reconciliation`) | Read the run log and the manual-recovery text; recover via pfSense console/encrypted backup if needed, then administrator ▸ *Reconcile* (re-verifies and restores). |
| Request stays `queued` in github mode | Runner offline, wrong labels, or staging locked: see [docs/runner-setup.md](docs/runner-setup.md). |
| `npm ci` fails building `better-sqlite3` | Use Node 22 LTS or install VS Build Tools. |

## Unavailable, unverified and manual items

Listed in the UI under *Settings ▸ Unavailable / not implemented* as well:

* **Target promotion – unavailable** until `TARGET_*` describes a separate firewall/topology; the code path (mapping, separation checks, protected workflow, rollback) exists but has **never been run**.
* **Rule create/delete (T2 explicit block) – unverified**; opt-in (`STAGING_ALLOW_RULE_CREATE=true`) after reviewing `npm run capabilities`. If unsupported, T2 is *baseline default-deny only* and must be reported as "implementation pending".
* **Firewall-log corroboration** uses an assumed endpoint (`/status/logs/firewall`) discovered from the installed OpenAPI; format unverified.
* **Configuration backup/restore through the API – not implemented.** Keep encrypted pfSense backups outside the repository; full XML restore is a manual recovery that may reboot the firewall.
* **Several simultaneous requests:** one active request holds staging until approved/released/rejected (documented design choice). The alternative (restore and re-test the exact revision before promotion) is not implemented.
* **Revisions > 1** are not created by the portal.
* **Windows specifics** (ssh-agent named pipe, runner service account, PowerShell scripts) were written but not executed here.
* Never request or embed real credentials: all examples use placeholders.

## Repository layout and commands

```
frontend/   React + TS + Vite portal               backend/    Express API, SQLite, Git, state machine, audit
pipeline/   shared library + CLI (validation, pfSense adapter, SSH probes, engine, rollback)
changes/    immutable request JSON written by the app  tests/  read-only lab integration tests (skip unless LAB_TESTS=1)
.github/workflows/  pipeline.yml · deploy-target.yml · ci.yml      docs/  architecture, api, security, test matrix, evidence, runner
scripts/    PowerShell helpers (setup, TLS, ssh-agent, known_hosts, changes repo)
```

| Command | Purpose |
|---|---|
| `npm run build` / `npm run typecheck` | Build everything / type-check |
| `npm test` / `npm run test:lab` | Offline tests / read-only lab tests (skipped unless `LAB_TESTS=1`) |
| `npm run db:migrate`, `npm run user:create`, `npm start` | Database, accounts, run |
| `npm run preflight`, `npm run capabilities` | Read-only lab checks |
| `node pipeline/dist/cli.js validate --file changes/<id>/1.json` | Offline schema + policy check of a change file |
| `node pipeline/dist/cli.js run-staging …` | What the runner/local worker executes (needs the backend callback) |
