-- A download key works only from the address of the browser session that created it.
-- Keys from before this rule have no address to hold them to, so they end here.
ALTER TABLE download_keys ADD COLUMN ip TEXT;
UPDATE download_keys SET revoked_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE revoked_at IS NULL;

-- A key may open only chosen files. The flag, not the absence of rows, says so: a key whose
-- files are all gone must open nothing rather than the whole case.
ALTER TABLE download_keys ADD COLUMN selected INTEGER NOT NULL DEFAULT 0;
CREATE TABLE download_key_files (
  key_id  TEXT NOT NULL REFERENCES download_keys(id) ON DELETE CASCADE,
  file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
  PRIMARY KEY (key_id, file_id)
) WITHOUT ROWID;
