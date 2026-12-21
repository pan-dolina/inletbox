-- Files an administrator moved to the external archive (S3). With archive_key set, the bytes
-- live only there, encrypted by inletbox; the local copy has been removed.
ALTER TABLE files ADD COLUMN archive_key TEXT;
ALTER TABLE files ADD COLUMN archived_at TEXT;

-- One archiving run per case. 'running' outlives a restart and is picked up again at startup;
-- 'failed' keeps the reason until somebody starts it again.
ALTER TABLE cases ADD COLUMN archive_state TEXT;
ALTER TABLE cases ADD COLUMN archive_error TEXT;
ALTER TABLE cases ADD COLUMN archive_by TEXT;
ALTER TABLE cases ADD COLUMN archive_started_at TEXT;
