# GitHub Actions: self-hosted runner, secrets and branch protection

> Unverified in the lab: these steps were written but not executed (the generating environment had no access to GitHub or the lab). Run them in order and record any deviation.

## 1. Repository and branch

1. Create a **private** GitHub repository and push this project to `main`.
2. Create the changes branch from `main`: `git checkout -b netdevops-changes && git push -u origin netdevops-changes`. The branch must contain the pipeline code because the runner checks out and builds **the pushed commit**.
3. Protect `netdevops-changes` (Settings → Branches → rule): require that only trusted maintainers and the service identity can push, block force pushes and deletions. Protect `main` the same way and require PR review. Add CODEOWNERS for `.github/` and `pipeline/` if you work with others.
4. Create a **deploy key** (write access) for the service clone, *or* use Git Credential Manager under the account that runs the portal. The application never stores a Git token.
5. Dedicated clone used by the backend (Windows):
   ```powershell
   .\scripts\init-changes-repo.ps1 -RemoteUrl git@github.com:YOU/REPO.git -Path C:\netdevops\changes-repo
   ```
   In `.env`: `GIT_REPO_PATH=C:/netdevops/changes-repo`, `GIT_REMOTE=origin`, `GIT_BRANCH=netdevops-changes`, `PIPELINE_MODE=github`, `GITHUB_REPOSITORY=YOU/REPO`.
   (Single-checkout alternative for simple setups: check out `netdevops-changes` in the same folder that runs the portal and set `GIT_REPO_PATH=.`.)

## 2. Self-hosted Windows runner (trusted, private repo only)

1. Repo → Settings → Actions → Runners → *New self-hosted runner* → Windows x64. Download/extract to e.g. `C:\actions-runner` and run `config.cmd` with labels **`self-hosted,windows,netdevops`** (the workflows use `runs-on: [self-hosted, windows, netdevops]`).
2. **Run the runner as the same Windows account that owns the SSH identity and ssh-agent**, otherwise preflight fails with "identity not loaded":
   * interactive: `run.cmd` in a PowerShell window of that user, or
   * service: `config.cmd` → "run as service" → choose *that user* account (not NETWORK SERVICE) and supply its password.
   Load the key as that user: `.\scripts\ssh-agent.ps1 -Key $HOME\.ssh\netdevops_staging`. Test under the same account: `ssh -o BatchMode=yes -i <key> kashika@10.10.10.10 echo ok`.
3. Make sure `node` (≥ 22.12), `git`, `ssh`, `ssh-add`, `ssh-keygen` are on the runner account's PATH.
4. Settings → Actions → General: *Fork pull request workflows*: disabled / require approval; the workflows have no `pull_request` trigger with lab access.

## 3. Secrets and variables

Repository **secrets** (Settings → Secrets and variables → Actions):

| Secret | Value |
|---|---|
| `PFSENSE_API_KEY` | the staging API key (same as in `.env`) |
| `RUNNER_CALLBACK_SECRET` | the same ≥32-char value as in `.env` |
| `TARGET_PFSENSE_API_KEY` | only when a separate target exists (use an *Environment* secret on `target`) |

Repository **variables**: `PIPELINE_CALLBACK_URL` (default `http://127.0.0.1:3000`), `NETDEVOPS_ENV_FILE` = path of a **non-secret-or-protected** env file on the runner host, e.g. `C:/netdevops/runner.env`. It should contain everything from `.env` *except* secrets that you prefer to keep in GitHub secrets (hosts, networks, SSH key path, known_hosts, TLS CA path, policy…). Real environment variables set by the workflow win over the file.

`GITHUB_DISPATCH_TOKEN` (only for the protected target workflow): fine-grained token, this repository only, permission *Actions: Read and write*, nothing else, kept in `.env` on the backend host.

## 4. Protected target job

Settings → Environments → **New environment `target`** → *Required reviewers* (yourself/another maintainer) and deployment branch restriction to `netdevops-changes`. `deploy-target.yml` uses `environment: target`, so GitHub pauses for review in addition to the portal's approval + deploy confirmation. Nothing is dispatched while `TARGET_ENABLED` is not `true`.

## 5. First run and re-runs

* Submit a request in the portal (`PIPELINE_MODE=github`): the backend commits/pushes `changes/<uuid>/1.json`; the push triggers **netdevops-staging-pipeline**; the job calls `node pipeline/dist/cli.js run-staging --commit $GITHUB_SHA --before <before> …` which authenticates to the backend with the runner secret.
* If the job could not start because staging was busy (`environment_locked`), the request stays `queued`: re-run the job from the Actions page after the lock is released, or use *Run workflow* with the request id and revision (workflow dispatch). Only requests still `queued` with the same hash and commit are accepted.
* The GitHub run link appears in the portal only when the runner supplied a link that matches `https://<GITHUB_SERVER_URL host>/<GITHUB_REPOSITORY>/actions/runs/<n>`.
* Restores after reject/cancel/reconcile are executed by the backend's local executor and are recorded as `mode = local` even in github mode.

## 6. Local fallback (offline development)

`PIPELINE_MODE=local` makes the backend spawn the **same CLI** itself (`node pipeline/dist/cli.js run-staging …`). Runs are stored with `mode = local`; the UI says "Local worker run (not GitHub Actions)" and no CI link is ever shown. Evidence from local runs must be captioned as such in the report.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Job fails at "Refuse pushes that touch anything except changes/" | The push included other files (for example merging `main` into the branch together with a change). Push code updates separately from change files. |
| `Backend refused to start the run (403 hash_mismatch/commit_mismatch)` | The pushed file does not match what the backend recorded: someone pushed outside the app. The run is refused and audited. |
| `SSH identity … not loaded in the ssh-agent` | Runner account differs from the account that ran `ssh-add`. See §2. |
| `ECONNREFUSED 127.0.0.1:3000` in the job | The portal is not running, or `PIPELINE_CALLBACK_URL` is wrong. |
