# Security notes and limitations

## Controls implemented

| Area | Control |
|---|---|
| Secrets | Only in `.env`/GitHub secrets (gitignored). API keys, session secret, runner secret never reach the browser, Git, the database or audit metadata (redaction applied to errors, logs, test output and exports). No default credentials; users are created through an interactive CLI. |
| Passwords | bcrypt (cost 12), 12–72 char policy, constant-time-ish login (dummy hash), per user+IP lockout and per-IP throttle (in memory, reset on restart). |
| Sessions | Random 256-bit token in an `HttpOnly; SameSite=Strict` cookie (`Secure` when `COOKIE_SECURE=true`); only an HMAC of the token is stored; absolute and idle timeouts; disabling a user or resetting a password kills their sessions. |
| CSRF / origin | Synchroniser token (`X-CSRF-Token`) on every state-changing call + `Origin` check. |
| Authorisation | Server-side role checks on every route and again inside the service layer (self-approval, exact revision/hash, approver ≠ requester for deploy, administrators cannot approve or bypass gates). Requesters only see their own requests. |
| SQL | Parameterised queries only. Triggers make `audit_events` append-only and `requests` payload/hash/owner immutable (commit SHA write-once). |
| Runner API | Loopback only, bearer secret compared in constant time, requests with `Origin`/cookies refused, idempotent sequence-numbered events, hash **and** commit re-verified against the backend's own record. A forged browser status update is impossible. |
| Commands | No shell anywhere. Git and ssh are invoked with argument arrays; remote commands must match a fixed allowlist of shapes; hosts must be RFC1918 literals; URLs must be https + private IPv4 (no SSRF); paths derive from a UUID regex (no traversal). |
| pfSense | TLS verification on by default; explicit staging-only override with startup warning and audit evidence; target TLS can never be disabled. Every response is checked for HTTP status **and** `{code,status:"ok"}` envelope **and** data shape; mutations are never retried; errors are redacted. |
| Firewall safety | Only rules whose description starts with `NETDEVOPS - ` and which match the full tuple can be changed; post-change full read-back diff proves nothing else changed; protected/management patterns are refused; no global state reset – targeted state removal only. |
| Git | Service identity; exactly one new file is staged/committed (`git commit -- <path>`), the commit is verified to contain only that path, hooks disabled, `--no-verify`, no secrets or raw config are ever written. |
| CI | `pipeline.yml` triggers only on pushes to the protected branch touching `changes/**` and refuses pushes that modify anything else; no `pull_request` trigger with lab access; `npm ci --ignore-scripts` on the runner. |

## Known limitations (read before relying on this)

* **Not verified in the real lab.** The code was developed and unit/integration-tested on macOS against in-memory fakes and a local stub HTTPS server. Behaviour against the real pfSense, VirtualBox VMs, Windows OpenSSH and GitHub Actions is **unverified** until you run the acceptance matrix (`docs/test-matrix.md`).
* **Unverified pfSense endpoints:** rule create (`POST /firewall/rule`), rule delete, the OpenAPI document location (`/schema/openapi`), the firewall log endpoint (`/status/logs/firewall`) and its format, and any backup endpoint. They fail closed and are opt-in. Configuration backup/restore via the API is **not implemented**; full XML restore is a manual procedure and may reboot the firewall.
* **Static policy analysis cannot see** aliases, NAT, floating rules, schedules or rule ordering across interfaces; it is a guard rail, the real traffic tests are the arbiter.
* **Deny proofs** (timeout/refusal) are only accepted when the destination service is verified healthy and – when the installed API offers firewall logs – a new matching block entry appears. If logs are available but cannot corroborate, the result is *inconclusive* and the change is rolled back.
* **Audit log** is append-only through the application (DB triggers + hash chain), which detects casual edits. It is **not tamper-proof**: whoever can rewrite the SQLite file can rebuild the chain. Export and archive it for evidence.
* **Login throttling** is in memory (resets on restart). Run the portal bound to localhost; put TLS in front of it (reverse proxy) before exposing it, and set `COOKIE_SECURE=true` and `TRUST_PROXY`.
* **Local HTTP development exception:** with `COOKIE_SECURE=false` the session cookie is sent over plain HTTP. This is acceptable only for `127.0.0.1`.
* **Existing admin API key is a lab limitation.** Create a dedicated least-privilege API user when possible.
* **One revision per request.** `changes/<uuid>/<revision>.json` supports revisions but the portal always creates revision 1; a changed request is a new UUID.
* **SSH key handling.** The passphrase-protected key is used through ssh-agent for the *same Windows account that runs the portal/runner*. A runner installed as a service under `NETWORK SERVICE` cannot see your agent.
* **Persistent-connection semantics** (existing sessions surviving a rule disable) and the exact pfSense state record format are taken from the lab brief; the state parser tolerates `ip:port` forms only and refuses anything it cannot read.
* **Evidence JSON is redacted by pattern**; review bundles before sharing them.
* **No automatic target promotion; no real production firewall.** Target mapping is by role (client host → target client host, server host → target server host) and only works when both environments are fully configured.
