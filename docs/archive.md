# Archiving cases to external S3

[← back to the README](../README.md)

A closed case can be moved to a bucket outside the server: an S3 provider, or any
S3-compatible store. Its files are encrypted by inletbox, uploaded, checked, and only then
removed from local storage. They stay in the panel and can still be downloaded, by the
panel and by download keys, ranges and resumed downloads included. The bytes are fetched
from the archive and decrypted on the way.

Nothing is archived on its own. An administrator starts it per case.

## Setting it up

1. Create a bucket at the provider, and credentials that may read, write and delete objects
   in it (on AWS: `s3:PutObject`, `s3:GetObject`, `s3:DeleteObject`, `s3:AbortMultipartUpload`,
   and `s3:ListBucket` for the startup check). Keep the bucket private.
2. Generate the encryption key and keep a copy **outside the server**, as you would any
   backup key:

   ```bash
   docker compose exec app node dist/cli.js archive-key
   ```

3. Add to `.env` and restart:

   ```bash
   ARCHIVE_S3_BUCKET=my-inletbox-archive
   ARCHIVE_S3_REGION=eu-central-1
   ARCHIVE_S3_ACCESS_KEY_ID=...
   ARCHIVE_S3_SECRET_ACCESS_KEY=...
   ARCHIVE_ENCRYPTION_KEY=...           # what archive-key printed
   #ARCHIVE_S3_ENDPOINT=https://...     # anything but AWS
   #ARCHIVE_S3_FORCE_PATH_STYLE=true    # MinIO and some others
   #ARCHIVE_S3_PREFIX=inletbox/         # default
   #ARCHIVE_VERIFY=full                 # default; or size
   ```

The log says `archive reachable` at startup, or `archive bucket not reachable` with the
reason. A wrong setting does not stop the server: uploads and local files keep working.

> **Lose `ARCHIVE_ENCRYPTION_KEY` and the archive is lost.** Nobody can decrypt it, the
> provider included. Changing the key makes every file archived with the old one
> unreadable (the download fails with "archived with a different ARCHIVE_ENCRYPTION_KEY").

## Archiving a case

Close the case. Its page then shows **Archive (external S3)** with the number of files and
bytes to move. An administrator ticks the box that the files will be deleted from the
server and clicks **Move to archive** (with a recent confirmation, like other sensitive
actions). Users assigned to the case see the progress but cannot start it.

Files are moved one at a time, oldest first. For each file:

1. It is read from local storage, hashed (SHA-256), encrypted and uploaded.
2. The read size must equal the recorded size, and the hash the one recorded at upload, if
   there was one.
3. The stored object must have the expected size. With `ARCHIVE_VERIFY=full` (the
   default) the whole object is also downloaded again, decrypted and hashed, and must match.
4. Only then is the file switched to the archive and its local copy deleted.

If any step fails, the run stops, the case shows the reason, the half-done object is
removed, and the local copy stays. **Try again** carries on with the files still left.
A restart in the middle of a run resumes it. While it runs, the case cannot be reopened.

The audit log records `case.archive` (who started it, files and bytes), then
`case.archived` or `case.archive_failed`. Downloads of archived files are logged like any
other.

Files whose uploads had no hash yet (resumable uploads) get one while being archived. It is
shown in the panel and included in the aria2 list, so aria2 checks the files it downloads.

### Time and cost

Each file is uploaded once and, with `ARCHIVE_VERIFY=full`, downloaded once more. At
100 MB/s, 1 TB takes about 3 hours to send and the same again to check. Providers that
charge for outgoing traffic (AWS: roughly $0.09 per GB) charge for the check too, and for
every later download of an archived file. `ARCHIVE_VERIFY=size` skips the read-back: each
part is still checked by the provider as it arrives (the AWS SDK sends a checksum with
every part), and `node dist/cli.js archive-verify <case id>` checks a case in full later.

## What is stored at the provider

One object per file, `<prefix><case id>/<file id>`, for example
`inletbox/c_NwX2d2Kd42E_R3zA/f_MKXrSIvrAI7nDgaa`. No file names, no case names, no
database: those stay on the server. The object is the file encrypted with AES-256-GCM in
1 MiB chunks, under a key derived for that file from `ARCHIVE_ENCRYPTION_KEY` (HKDF-SHA256
with a random salt and the file id). Each chunk is authenticated with its position and
whether it is the last one, so a changed, reordered, cut off or swapped object is
detected. The download then stops, rather than delivering wrong bytes, and the log says
`archived file failed its integrity check`. The provider sees the size of each file
(plus 16 bytes per MiB) and when it was archived.

Deleting a file in the panel deletes its object. To restore a whole case from the archive
without inletbox, keep the database backups: the object key and size are in the `files`
table, and the format is documented in `src/archive/format.ts`.

## Checking an archived case

```bash
docker compose exec app node dist/cli.js archive-verify c_NwX2d2Kd42E_R3zA
```

Downloads and decrypts every archived file of the case, and compares its SHA-256 with the
recorded one. Exit code 1 if any file fails.

## Limits

- One case is archived at a time, one file at a time. Further cases wait in line.
- Nothing is moved back to local storage. A reopened case receives new uploads locally,
  and archiving it again moves only those.
- The local copy of a file is deleted only after it was switched to the archive. If the
  process dies in between, the copy is no longer referenced and the regular cleanup removes
  it (after `INCOMPLETE_UPLOAD_TTL_HOURS`).
- With `RSYNC_EXPORT`, archived files leave the rsync tree. Use a download key for them.
- Set a lifecycle rule at the provider to abort incomplete multipart uploads after a day or
  two. inletbox aborts its own, but a killed process cannot.
