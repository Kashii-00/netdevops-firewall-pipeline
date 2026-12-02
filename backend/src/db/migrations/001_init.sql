-- NetDevOps pipeline schema, version 1. All timestamps are UTC ISO-8601 strings.

CREATE TABLE users (
  id            TEXT PRIMARY KEY,
  username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  role          TEXT NOT NULL CHECK (role IN ('requester', 'approver', 'administrator')),
  disabled      INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL,
  last_login_at TEXT
);

-- The cookie value is never stored; only its HMAC.
CREATE TABLE sessions (
  id_hash      TEXT PRIMARY KEY,
  user_id      TEXT NOT NULL REFERENCES users (id),
  csrf_token   TEXT NOT NULL,
  created_at   TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  expires_at   TEXT NOT NULL,
  ip           TEXT,
  user_agent   TEXT
);
CREATE INDEX idx_sessions_user ON sessions (user_id);

CREATE TABLE requests (
  id                       TEXT PRIMARY KEY,
  revision                 INTEGER NOT NULL DEFAULT 1,
  actor_id                 TEXT NOT NULL REFERENCES users (id),
  environment              TEXT NOT NULL,
  operation                TEXT NOT NULL,
  status                   TEXT NOT NULL,
  status_reason            TEXT,
  payload_json             TEXT NOT NULL,
  payload_hash             TEXT NOT NULL,
  git_path                 TEXT NOT NULL,
  commit_sha               TEXT,
  git_pushed               INTEGER NOT NULL DEFAULT 0,
  git_error                TEXT,
  pending_rollback_reason  TEXT,
  pending_rollback_env     TEXT,
  staging_lock_released_at TEXT,
  created_at               TEXT NOT NULL,
  updated_at               TEXT NOT NULL
);
CREATE INDEX idx_requests_status ON requests (status);
CREATE INDEX idx_requests_actor ON requests (actor_id);

-- A request revision is immutable once written: payload, hash, identity and owner can never change.
CREATE TRIGGER requests_immutable
BEFORE UPDATE OF id, revision, actor_id, environment, operation, payload_json, payload_hash, git_path, created_at ON requests
BEGIN
  SELECT RAISE(ABORT, 'request revision is immutable');
END;
CREATE TRIGGER requests_no_delete BEFORE DELETE ON requests BEGIN SELECT RAISE(ABORT, 'requests cannot be deleted'); END;
-- The commit SHA may be set once.
CREATE TRIGGER requests_commit_once
BEFORE UPDATE OF commit_sha ON requests
WHEN OLD.commit_sha IS NOT NULL AND NEW.commit_sha IS NOT OLD.commit_sha
BEGIN
  SELECT RAISE(ABORT, 'commit sha is write-once');
END;

CREATE TABLE pipeline_runs (
  id               TEXT PRIMARY KEY,
  request_id       TEXT NOT NULL REFERENCES requests (id),
  kind             TEXT NOT NULL CHECK (kind IN ('staging', 'rollback', 'target')),
  environment      TEXT NOT NULL CHECK (environment IN ('staging', 'target')),
  mode             TEXT NOT NULL CHECK (mode IN ('local', 'github')),
  commit_sha       TEXT NOT NULL,
  payload_hash     TEXT NOT NULL,
  external_run_id  TEXT,
  external_attempt INTEGER,
  run_url          TEXT,
  runner_name      TEXT,
  status           TEXT NOT NULL CHECK (status IN ('running', 'succeeded', 'failed', 'needs_reconciliation')),
  stage            TEXT NOT NULL,
  outcome          TEXT,
  error            TEXT,
  reason           TEXT,
  mutation_started INTEGER NOT NULL DEFAULT 0,
  idempotency_key  TEXT NOT NULL UNIQUE,
  last_seq         INTEGER NOT NULL DEFAULT 0,
  last_event_at    TEXT NOT NULL,
  started_at       TEXT NOT NULL,
  finished_at      TEXT
);
CREATE INDEX idx_runs_request ON pipeline_runs (request_id);
CREATE INDEX idx_runs_status ON pipeline_runs (status);

CREATE TABLE pipeline_stages (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id      TEXT NOT NULL REFERENCES pipeline_runs (id),
  stage       TEXT NOT NULL,
  status      TEXT NOT NULL CHECK (status IN ('running', 'passed', 'failed', 'skipped')),
  detail      TEXT,
  error       TEXT,
  started_at  TEXT NOT NULL,
  finished_at TEXT,
  duration_ms INTEGER
);
CREATE INDEX idx_stages_run ON pipeline_stages (run_id);

-- Idempotency ledger for runner callbacks.
CREATE TABLE run_events (
  run_id       TEXT NOT NULL REFERENCES pipeline_runs (id),
  seq          INTEGER NOT NULL,
  type         TEXT NOT NULL,
  payload_hash TEXT NOT NULL,
  received_at  TEXT NOT NULL,
  PRIMARY KEY (run_id, seq)
);

CREATE TABLE run_logs (
  id     INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL REFERENCES pipeline_runs (id),
  ts     TEXT NOT NULL,
  stream TEXT NOT NULL,
  text   TEXT NOT NULL
);
CREATE INDEX idx_logs_run ON run_logs (run_id, id);

CREATE TABLE test_results (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id      TEXT NOT NULL REFERENCES pipeline_runs (id),
  request_id  TEXT NOT NULL REFERENCES requests (id),
  environment TEXT NOT NULL,
  phase       TEXT NOT NULL,
  test_key    TEXT NOT NULL,
  title       TEXT NOT NULL,
  command     TEXT NOT NULL,
  expected    TEXT NOT NULL,
  observed    TEXT NOT NULL,
  status      TEXT NOT NULL CHECK (status IN ('pass', 'fail', 'inconclusive')),
  exit_status INTEGER,
  stdout      TEXT NOT NULL,
  stderr      TEXT NOT NULL,
  duration_ms INTEGER NOT NULL,
  started_at  TEXT NOT NULL,
  detail_json TEXT,
  recorded_at TEXT NOT NULL
);
CREATE INDEX idx_tests_run ON test_results (run_id);
CREATE INDEX idx_tests_request ON test_results (request_id);

CREATE TABLE approvals (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  request_id   TEXT NOT NULL REFERENCES requests (id),
  payload_hash TEXT NOT NULL,
  run_id       TEXT REFERENCES pipeline_runs (id),
  actor_id     TEXT NOT NULL REFERENCES users (id),
  decision     TEXT NOT NULL CHECK (decision IN ('approve', 'reject', 'cancel', 'deploy_confirm', 'release_staging', 'reconcile')),
  comment      TEXT NOT NULL,
  created_at   TEXT NOT NULL
);
CREATE INDEX idx_approvals_request ON approvals (request_id);

CREATE TABLE deployments (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  request_id  TEXT NOT NULL REFERENCES requests (id),
  run_id      TEXT NOT NULL REFERENCES pipeline_runs (id),
  environment TEXT NOT NULL,
  action      TEXT NOT NULL CHECK (action IN ('apply', 'rollback', 'target_apply')),
  before_json TEXT,
  after_json  TEXT,
  result      TEXT NOT NULL CHECK (result IN ('success', 'failed', 'unknown')),
  error       TEXT,
  detail_json TEXT,
  created_at  TEXT NOT NULL,
  updated_at  TEXT NOT NULL
);
CREATE INDEX idx_deployments_request ON deployments (request_id);

-- Append-only through the application. Each row carries a hash chain link: this makes casual edits detectable,
-- it is NOT tamper-proof against someone who can rewrite the whole database file.
CREATE TABLE audit_events (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  ts             TEXT NOT NULL,
  actor_id       TEXT,
  actor_name     TEXT NOT NULL,
  actor_role     TEXT,
  action         TEXT NOT NULL,
  object_type    TEXT NOT NULL,
  object_id      TEXT,
  correlation_id TEXT NOT NULL,
  metadata_json  TEXT NOT NULL,
  prev_hash      TEXT NOT NULL,
  hash           TEXT NOT NULL
);
CREATE INDEX idx_audit_object ON audit_events (object_type, object_id);
CREATE INDEX idx_audit_corr ON audit_events (correlation_id);
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;

-- One row per environment: a held lock serialises changes; a frozen lock blocks everything until reconciled.
CREATE TABLE environment_locks (
  environment TEXT PRIMARY KEY,
  request_id  TEXT NOT NULL REFERENCES requests (id),
  run_id      TEXT,
  state       TEXT NOT NULL CHECK (state IN ('held', 'frozen')),
  reason      TEXT,
  acquired_at TEXT NOT NULL
);

CREATE TABLE environment_health (
  environment TEXT PRIMARY KEY,
  checked_at  TEXT NOT NULL,
  status      TEXT NOT NULL,
  detail_json TEXT NOT NULL
);
