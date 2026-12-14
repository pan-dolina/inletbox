-- 0.8.0: unfinished uploads expire by inactivity, and a case can be fetched as a whole.

-- When data last arrived for an upload. The TTL used to count from its start, which cut off
-- uploads that were slow but alive. Uploads in progress during the upgrade get a fresh window.
ALTER TABLE files ADD COLUMN last_activity_at TEXT;
UPDATE files SET last_activity_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE status = 'uploading';

-- Download keys: a short-lived, read-only credential for every file of one case.
-- It works only as long as the account that created it could open the case itself.
CREATE TABLE download_keys (
  id           TEXT PRIMARY KEY,
  case_id      TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  admin_id     TEXT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  token_hash   TEXT NOT NULL UNIQUE,
  created_at   TEXT NOT NULL,
  expires_at   TEXT NOT NULL,
  revoked_at   TEXT,
  last_used_at TEXT
);
CREATE INDEX download_keys_case_idx ON download_keys(case_id);
