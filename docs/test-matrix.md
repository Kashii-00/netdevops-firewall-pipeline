# Test matrix and result log

Two different kinds of evidence exist and must never be mixed in the report:

* **Automated unit/integration tests (offline)** – run on any machine with `npm test`. They exercise the code against in-memory fakes and a local stub HTTPS server. They prove the *logic*, not the lab. The fakes live in `pipeline/test/fakes.ts` (never importable from `src/`).
* **Lab evidence** – produced only by running the application on the Windows management host against the real lab. The columns "Observed in lab" below are intentionally **empty**: fill them with the request id, UTC time and what you actually saw. Mark manual baseline observations (done by hand before the application existed) separately from application-generated evidence.

## Automated coverage (offline) – results of the last run on the development machine

Command: `npm test` (pipeline + backend). Lab tests: `npm run test:lab` (skipped unless `LAB_TESTS=1`).

| ID | Requirement | Offline automated coverage (what it proves) | Lab evidence (to be filled in) |
|---|---|---|---|
| T1 | Valid HTTP allow → staging HTTP 200, SSH denied | `backend/test/flow.test.ts` "T1/T6…" drives the real engine through the backend callback API; `pipeline/test/engine.test.ts` "enable existing rule" | Request id: ____ Run: local / GitHub (circle) Observed `curl -I` output: ____ `nc` output: ____ |
| T2 | SSH block → explicit block rule if the API supports create, otherwise baseline denied labelled "T2 implementation pending" | `engine.test.ts` "create_rule" (capability gated, rollback of created rule); `rules-states.test.ts` capability discovery fails closed | Capability result (`npm run capabilities`): ____ Explicit block deployed? yes / **no (baseline-denied only – label as pending)** |
| T3 | Malformed input rejected | `pipeline/test/policy.test.ts` "schema", `backend/test/flow.test.ts` "T3…" (9 rejection classes, nothing committed, audited) | Screenshot of validation rejection + audit entries |
| T4 | Duplicate/conflicting rule rejected | `policy.test.ts` "duplicate and conflict analysis", `flow.test.ts` duplicate pending request, `engine.test.ts` preflight conflict | Request id of rejected duplicate: ____ |
| T5 | Controlled required-connectivity failure → real verified rollback | `engine.test.ts` "automatic rollback" (verified restore, partial failure reconciliation, collateral change reverted, rollback failure never reported as rolled_back) | Scenario label used: ____ Request id: ____ rollback verification results: ____ |
| T6 | Success → awaiting approval; unauthorised/self approval rejected | `flow.test.ts` "T6…" (requester/administrator/self/stale hash/drift/unknown-state refusals, approval of exact hash) | Request ids; audit `approval.denied_self_approval` |
| T7 | Failed request → zero target mutations | `flow.test.ts` T5/reject tests assert no `target` deployment rows, forged target start refused; mock adapters cannot promote (`engine.test.ts` guards) | Target readback: **pending until a target is configured** |
| T8 | API auth missing → 401 | `adapter-http.test.ts` maps 401 to an auth error against a local stub (not the lab) | `LAB_TESTS=1 npm run test:lab` (first test) or `curl.exe -k -i https://192.168.56.10/api/v2/firewall/rules` → status ____ |
| T9 | Revocation: existing state removed, new HTTP blocked, management preserved | `engine.test.ts` "disable + revocation", `flow.test.ts` "T9" (persistent-flow termination, only matching states removed, unrelated SSH state preserved) | Request id: ____ persistent client output (`revocation_*` tests): ____ states before/after: ____ |
| T10 | Approved exact revision → real separate target deploy and test | `flow.test.ts` "target promotion is visibly unavailable"; `rules-states.test.ts` target mapping/separation/insecure-TLS rules | **PENDING – no target environment is configured. Nothing is simulated.** |

## Lab test procedure (operator)

Run once the lab is up and `npm run preflight` passes. Keep UTC timestamps and request ids with every observation.

1. **Baseline (manual evidence, before using the app):** record `curl -I` and `nc -zv` from stag-client (HTTP and SSH denied), management SSH to both VMs, rule state in the pfSense UI, `GET /firewall/states` (zero matching). Mark as *manual baseline*.
2. **T8:** `LAB_TESTS=1 npm run test:lab` – first test, plus the `curl.exe` command above.
3. **T3/T4:** submit malformed and duplicate requests from the portal; screenshot the rejections; confirm `git log` shows no commits for them.
4. **T1:** submit the pre-filled enable-HTTP request as a requester → pipeline (local or GitHub) → `awaiting_approval`. Capture Git commit, CI run link (if `PIPELINE_MODE=github`), staging rule, client output.
5. **T6:** try to approve as the requester and as an administrator (refused), then as a different approver (accepted). Try *Deploy* → expect `target_unavailable`.
6. **Keep or restore:** use *Release staging → retain* (keeps HTTP enabled so T9 can run) or *restore*.
7. **T9:** with HTTP enabled, submit the disable request with *revocation test* ticked. Capture `revocation_*` results, the persistent client output and the zero-state verification.
8. **T5:** submit an enable request whose expectation deviates (e.g. *HTTP expected: deny*) with scenario label "T5 controlled failure". Expect `rolled_back`; capture the rollback verification results and baseline checks.
9. **T2:** run `npm run capabilities`. If create is documented by the installed package and you opt in (`STAGING_ALLOW_RULE_CREATE=true`), submit a *create block SSH* request; otherwise document T2 as **implementation pending** (baseline default-deny only).
10. **T10:** pending until a separate target environment exists.
11. Export the audit log (JSON/CSV) and per-request evidence bundles; fill the table above.

## Per-run metrics

The *Evaluation* page computes, from recorded data only: per-stage duration (n/avg/min/max, separated by run kind and local-vs-GitHub mode), deployment success ratio, test pass ratio, verified rollback recovery time, and traceability (requests with commit SHA / run / CI link / tests / audit events). With no data it shows `n = 0`. No performance claims are made anywhere.
