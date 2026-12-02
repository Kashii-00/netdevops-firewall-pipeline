# Application API

All endpoints are JSON, served by the Express backend under `/api`. The browser never talks to pfSense; every action below is a real backend call.

**Conventions**

- Session cookie `nd_sid` (HttpOnly, SameSite=Strict, `Secure` when `COOKIE_SECURE=true`).
- Every `POST/PATCH/PUT/DELETE` (except `POST /auth/login`) requires header `X-CSRF-Token: <csrf_token>` returned by `/auth/login` or `/auth/me`.
- Errors: `{ "error": "<code>", "message": "<human text>", "details"?: ..., "correlation_id": "<uuid>" }`. Validation failures are `422` with `{ error:"validation_failed", messages:[{severity,code,message,path?}] }`.
- Roles: `requester`, `approver`, `administrator`. Roles are enforced server-side on every endpoint. Requesters only see their own requests/runs.
- All timestamps are UTC ISO-8601.
- `X-Correlation-Id` response header on every request; audit events for a request use the request UUID as `correlation_id`.

## Auth and users

| Method | Path | Role | Notes |
|---|---|---|---|
| POST | `/auth/login` | – | `{username,password}` → `{user:{id,username,role}, csrf_token, expires_at}`. `401` generic message; `429` + `Retry-After` after repeated failures. |
| POST | `/auth/logout` | any | Destroys the session. |
| GET | `/auth/me` | – | `{authenticated:false, needs_setup:boolean}` or `{authenticated:true, user, csrf_token}`. |
| GET | `/users` | administrator | `{items:[{id,username,role,disabled,created_at,last_login_at}]}` |
| POST | `/users` | administrator | `{username,password,role}` → `201` user. Password policy: ≥12 chars, ≥3 character classes. |
| PATCH | `/users/:id` | administrator | any of `{role, disabled, password}`. Cannot disable/demote self. Administrators cannot approve or bypass any gate. |

## Metadata, dashboard, settings

| Method | Path | Role | Response |
|---|---|---|---|
| GET | `/health` | – | `{status:"ok", time_utc, pipeline_mode}` |
| GET | `/meta` | any | `{staging_configured, staging_errors[], pipeline_mode, operations:[{id,label,available,reason?}], environments_scope:[{id,available,reason?}], prefill:{operation,managed_rule,rule}|null, insecure_tls_staging, target:{ready}}` — `prefill` populates the New Change form (no automatic submission). |
| GET | `/dashboard` | any | `{generated_at, counts:{total,pending_approval,in_progress,passed_staging,rejected,rolled_back,approved,deployed,needs_attention,git_failed}, recent_activity:[audit event], environments:[{name,configured,ready,lock,health:{checked_at,status}|null}]}` — all values come from the database. |
| GET | `/settings` | any | Non-secret configuration only (app, git, pipeline, environments, unavailable_features[]). |

## Requests

Request object (`RequestDto`):

```json
{
  "id": "uuid", "revision": 1, "requested_by": "alice", "environment": "staging",
  "operation": "enable_rule|disable_rule|create_rule",
  "status": "committing|git_failed|queued|validating|deploying_staging|testing|awaiting_approval|approved|deploying_target|deployed|rejected|rollback_running|rolled_back|rollback_failed|needs_reconciliation|cancelled",
  "status_reason": "string|null",
  "summary": {"rule":"…","action":"pass|block","flow":"src -> dst:port/proto","interface":"opt1","reason":"…","scenario_label":"…|null"},
  "payload_hash": "sha256 hex",
  "git": {"path":"changes/<uuid>/1.json","commit_sha":"…|null","pushed":true,"error":null,"commit_url":"…|null"},
  "pipeline": {"run_id":"…","mode":"local|github","run_url":"…|null","status":"…","outcome":"…|null"} | null,
  "staging_lock_released_at": "…|null", "created_at": "…", "updated_at": "…"
}
```

| Method | Path | Role | Notes |
|---|---|---|---|
| GET | `/requests?status=a,b&q=&mine=true&limit=&offset=` | any | `{items:RequestDto[], total}` |
| POST | `/requests/preview` | requester, approver | Body = draft (below). → `{valid, messages[], canonical_json, payload_hash, policy_defaults, note}`. No side effects. |
| POST | `/requests` | requester, approver | Body = draft. `201` RequestDto (queued), `422` validation, `502` if Git commit/push failed (RequestDto with `status:"git_failed"`). |
| GET | `/requests/:id` | any (own for requester) | `{request, payload, canonical_json, runs[], stages[], tests[], approvals[], deployments[], audit[], locks[], permissions}`; `deployments[].before_rule/after_rule` give the managed-rule before/after; test results use the field names of the `test_results` table (`test_key`, `phase`, `expected`, `observed`, `status`, `exit_status`, `stdout`, `stderr`, `duration_ms`, `started_at`, `detail`); `before_rule`/`after_rule` are `{present, captured_at, rule_count, descr, tracker, type, interfaces, protocol, source, sourcePort, destination, destinationPort, log, disabled}` (`present:false` when the snapshot had no target rule); `dashboard.counts.approved` and `passed_staging` are cumulative, the others current-status counts; `GET /runs` returns at most 100 rows; `permissions` = `{approve,reject,cancel,deploy,release_staging,reconcile,reasons{}}` for the current user (buttons only; the server re-checks). |
| POST | `/requests/:id/approve` | approver | `{comment (≥10 chars), payload_hash}`. Fails for own request, wrong hash, unsuccessful tests, lost lock, or staging drift/unknown (`409`/`503`). |
| POST | `/requests/:id/reject` | approver | `{comment}`. Starts a **verified staging restore**, then ends `rejected`. |
| POST | `/requests/:id/cancel` | requester(own)/approver/admin | `{comment}`. `queued` → cancelled immediately (no mutation); `awaiting_approval`/`approved` → verified staging restore → `cancelled`. |
| POST | `/requests/:id/deploy` | approver (not the requester) | `{confirm:true, comment, payload_hash}`. `409 target_unavailable` while the target environment is not configured – nothing is simulated. |
| POST | `/requests/:id/release-staging` | approver, administrator | `{mode:"retain"|"restore", comment}`. `retain` frees the staging lock keeping the tested change (drift is re-checked); `restore` is a verified restore. |
| POST | `/requests/:id/reconcile` | administrator | `{comment}`. Re-runs the verified rollback from the stored snapshot for `rollback_failed`/`needs_reconciliation`. |
| GET | `/requests/:id/evidence` | any (own for requester) | Redacted JSON evidence bundle (download). |

**Draft** (`POST /requests`, `/requests/preview`) – unknown fields are rejected:

```json
{
  "operation": "enable_rule",
  "managed_rule": {"description": "NETDEVOPS - REQ-STAG-001 - Allow HTTP", "tracker": null},
  "rule": {"interface":"opt1","ip_version":"ipv4","protocol":"tcp",
           "source":{"address":"10.10.10.10","port":null},
           "destination":{"address":"10.10.20.10","port":"80"},
           "action":"pass","log":true},
  "reason": "…", "justification": "…",
  "expected": {"http":"allow|deny|unchanged","ssh":"allow|deny|unchanged","revocation_test":false},
  "scenario_label": null
}
```

For `create_rule` send `managed_rule.description: null` (generated by the server).

## Runs, environments, audit, evaluation

| Method | Path | Role | Response |
|---|---|---|---|
| GET | `/runs` | any | `{items:[{id,request_id,kind,environment,mode,status,stage,outcome,error,run_url,commit_sha,started_at,finished_at,mutation_started,request_status,rule}]}` |
| GET | `/runs/:id?after_log_id=` | any | `{run, label, stages[], tests[], logs[{id,ts,stream,text}]}`; `label` states whether it was a local worker run or GitHub Actions. |
| GET | `/environments` | any | `{items:[{name,configured,ready,errors?,apiBase?,tls?,network?,ssh?,policy?,ruleCreate?,promotion?,lock,health:{checked_at,status,detail}|null}]}` |
| POST | `/environments/:env/check` | approver, administrator | Live read-only check (API, apply status, managed rules = **config state**, matching states = **active connection state**, capabilities, SSH). `{status:"healthy|degraded|unavailable|unconfigured", api:{status,…}, managed_rules:[{description,tracker,config_state,active_connections|null,…}], capabilities, ssh}` |
| GET | `/audit?object_type=&object_id=&action=&correlation_id=&before_id=&limit=` | approver, administrator | `{items:[{id,timestamp_utc,actor,actor_role,action,object_type,object_id,correlation_id,metadata,hash}], next_before_id}` (`next_before_id` is `null` on the last page) |
| GET | `/audit/export?format=json|csv` | approver, administrator | Download (redacted, formula-safe CSV). |
| GET | `/audit/verify` | approver, administrator | Hash-chain check (tamper-*evident* for casual edits only). |
| GET | `/evaluation` | approver, administrator | Metrics computed only from recorded rows (`n=0` ⇒ nothing measured) + acceptance evidence T1–T10 with `status: evidence_present|not_demonstrated|manual_only|pending_target`. |

## Internal runner API (not for browsers)

Loopback only, `Authorization: Bearer <RUNNER_CALLBACK_SECRET>`, requests carrying `Origin` or cookies are refused.

| Method | Path | Purpose |
|---|---|---|
| POST | `/internal/runs/start` | `{kind: staging|rollback|target, request_id, revision, payload_hash, commit_sha, mode: local|github, external_run_id?, external_attempt?, run_url?, runner_name?, reason?}` → `201 {run_id, duplicate:false}` / `200 {duplicate:true}`. The backend verifies the hash **and** commit against its own record, the request state, and acquires the per-environment lock (`409 environment_locked`). Idempotent by `(kind, request, commit, mode, external_run_id, attempt)`. |
| POST | `/internal/runs/:id/events` | Sequence-numbered idempotent events: `stage`, `mutation_begin` (carries the before-snapshot, persisted **before** any firewall write), `test_result`, `deployment`, `log`, `heartbeat`, `finish`. Replays with the same `seq` and content → `200 duplicate`; different content → `409`; run no longer active → `409 run_not_active` (the runner must stop). Invalid state transitions → `409`. |
| GET | `/internal/runs/:id/rollback-context` | Snapshot-before, baseline observations and created-rule tracker for an active rollback run. |

## State machine

```
committing → queued | git_failed
queued → validating | cancelled
validating → deploying_staging | rejected | needs_reconciliation
deploying_staging → testing | rejected | rollback_running | needs_reconciliation
testing → awaiting_approval | rollback_running | needs_reconciliation
awaiting_approval → approved | rollback_running | needs_reconciliation
approved → deploying_target | rollback_running | needs_reconciliation
deploying_target → deployed | approved | rollback_running | needs_reconciliation | rollback_failed
rollback_running → rolled_back | rejected | cancelled | approved | rollback_failed | needs_reconciliation
rollback_failed | needs_reconciliation → rollback_running   (administrator "reconcile")
terminal: git_failed, deployed, rejected, rolled_back, cancelled
```

`approved` after a failed target deployment means: the target was restored and verified, staging still holds the approved change, retry or cancel is possible (the failure is in `status_reason` and the deployments table).
