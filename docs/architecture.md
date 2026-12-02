# Architecture

```mermaid
flowchart LR
  subgraph Browser
    UI["React + TS portal<br/>(same-origin, no pfSense access)"]
  end
  subgraph Host["Windows management host 192.168.56.1"]
    API["Express backend<br/>auth · validation · Git · state machine · audit"]
    DB[("SQLite<br/>requests · runs · tests<br/>approvals · deployments · audit")]
    GIT[("Git work tree<br/>changes/&lt;uuid&gt;/&lt;rev&gt;.json")]
    CLI["Shared pipeline CLI<br/>pipeline/dist/cli.js"]
    RUNNER["GitHub Actions self-hosted runner<br/>(optional, PIPELINE_MODE=github)"]
    AGENT["ssh-agent<br/>(passphrase-protected key)"]
  end
  GH[("Private GitHub repo<br/>branch netdevops-changes")]
  subgraph Lab["VirtualBox lab"]
    STG["Staging pfSense CE 2.9.2<br/>REST API v2"]
    CL["stag-client 10.10.10.10"]
    SV["stag-server 10.10.20.10<br/>nginx :80 · sshd :22"]
    TGT["Target pfSense<br/>NOT CONFIGURED"]
  end
  UI -->|"/api (cookie + CSRF)"| API
  API --> DB
  API -->|"commit + push one file"| GIT
  GIT -->|push| GH
  GH -->|"push event"| RUNNER
  RUNNER --> CLI
  API -->|"local worker (labelled local)"| CLI
  CLI -->|"events (runner secret, loopback)"| API
  CLI -->|"HTTPS X-API-Key"| STG
  CLI -->|"ssh BatchMode (fixed commands)"| CL
  CLI -->|"ssh BatchMode (fixed commands)"| SV
  CLI -.->|"only after approval + deploy confirmation"| TGT
  CL ---|"traffic under test"| STG
  STG --- SV
  AGENT -. key .-> CLI
```

## Components

| Component | Responsibility | Never does |
|---|---|---|
| `frontend/` | Request portal, review, approvals, audit, evaluation | Call pfSense, hold secrets, write the target |
| `backend/` | Auth/RBAC/CSRF, canonical request + policy validation, Git commit, per-environment lock, state machine, audit, runner callback API, evidence export | Trust client-supplied status, accept runner events without the credential, run arbitrary commands |
| `pipeline/` | Independent re-validation of the committed file, pfSense REST adapter, SSH traffic probes, preflight, deploy, tests, verified rollback, revocation, CLI | Mutate without first persisting the before-snapshot via the backend, use a shell, touch non-managed rules |
| `changes/` | Immutable, canonical request JSON (one file per revision) | Hold secrets or raw configuration |
| `.github/workflows/` | `pipeline.yml` (staging), `deploy-target.yml` (protected target), `ci.yml` (build/unit tests on hosted runners) | Run on pull requests with lab access |

## Happy path

```mermaid
sequenceDiagram
  autonumber
  participant U as Requester
  participant B as Backend
  participant G as Git
  participant R as Runner / local worker (same CLI)
  participant F as Staging pfSense
  participant V as Client + Server VMs
  participant A as Approver
  U->>B: POST /api/requests (draft)
  B->>B: schema + policy + duplicate/conflict analysis
  B->>G: write changes/<id>/1.json, commit, push
  B-->>U: 201 queued (commit sha)
  G-->>R: push event (github) / local worker picks it up
  R->>B: POST /internal/runs/start (hash + commit verified, lock taken)
  R->>R: re-validate committed bytes independently
  R->>F: read-only preflight (API, rules, drift, apply state)
  R->>V: SSH preflight + baseline traffic
  R->>B: mutation_begin (before-snapshot persisted)
  R->>F: PATCH rule, POST apply, GET apply, read-back diff
  R->>V: curl / nc / server health / management SSH
  alt every test passes
    R->>B: finish staging_passed -> awaiting_approval (lock held)
    A->>B: approve (exact hash, comment, drift re-check)
    A->>B: deploy confirmation (separate step)
    B-->>A: 409 target_unavailable (until a target is configured)
  else any test fails or is inconclusive
    R->>F: reconcile actual config, restore exact snapshot, apply, clear states
    R->>V: baseline traffic + management health
    R->>B: finish rolled_back (only if everything verified) / rollback_failed (frozen)
  end
```

## Concurrency and recovery

* `environment_locks` has one row per environment. A run start inserts it; a second start gets `409 environment_locked`. A rollback failure or an abandoned run *freezes* the lock until an administrator triggers a verified reconcile.
* Every runner event carries a sequence number; replays are idempotent, conflicting replays are refused, and events for a run the backend has given up on are refused (`run_not_active`) so a stale runner stops mutating.
* On backend restart, local-mode runs that were in flight are marked `needs_reconciliation` (never success); a watchdog does the same for silent runners (`RUN_STALE_SECONDS`).
* Staging policy for the first slice: **one active request holds staging from run start until it is rejected/cancelled (verified restore), released (`retain` after a drift check) or promoted**. With several requests the alternative (restore and re-test the exact revision before promotion) would be required; it is not implemented.

## Request state machine

See [api.md](api.md#state-machine). The same table is enforced in code (`backend/src/services/stateMachine.ts`) and in unit tests.

## Rule identity and drift

Rule ids are dynamic. The adapter identifies a managed rule by *description + interface + protocol + source/destination + ports (+ tracker)*, refuses ambiguity, re-reads immediately before each write, and after every change compares the **entire** rule set by tracker so that any unintended change (for example a management rule) is detected and reverted.
