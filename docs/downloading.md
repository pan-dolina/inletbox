# Fetching whole cases

[← back to the README](../README.md)

The panel downloads one file at a time, and an interrupted download resumes where it
stopped. For a case with many files, or terabytes, there are two ways to fetch everything
and later only what is new:

| | Download key (HTTP) | rsync over SSH |
|---|---|---|
| Set up by | anyone working on the case, in the panel | the operator, on the server |
| Scope | one case, 1–14 days | every case the account sees, until the key is removed |
| Goes through | the reverse proxy, like the panel | its own port, meant for a VPN or internal network |
| Recorded in | the audit log | the container's log |
| Storage | local and S3 | local only |

Neither is stopped by the panel's second factor once set up. That is the point of them, and
the reason to hand them out sparingly.

Files keep their original names, with characters Windows does not accept replaced by `_`.
When two files of a case share a name, the later one gets its id appended.

## Download key

On the case page, under **Fetch the whole case**, choose how long the key should work and
create it. The page then shows two commands, once:

```bash
curl --fail -H "Authorization: Bearer <key>" -o inletbox.aria2 https://inletbox.example.com/api/sync/aria2
aria2c --input-file=inletbox.aria2 --continue=true --auto-file-renaming=false \
  --max-concurrent-downloads=2 --split=4 --max-connection-per-server=4
```

Run them in the folder the files should go to. [aria2](https://aria2.github.io/) exists for
Windows, macOS and Linux; in Windows PowerShell 5 write `curl.exe` instead of `curl`. Running both again resumes what was interrupted, skips what is
complete and fetches what has arrived since. `inletbox.aria2` contains the key: delete it
when you are done.

A key stops working when it expires or is revoked, when the account that made it is
disabled, is taken off the case or changes its password.

`GET /api/sync/files/<id>` accepts `Range` and `If-Range`. SHA-256 is in the list only for
files sent in a single request (`curl -T`); resumable uploads are not hashed as a whole.

## rsync

A separate container, `rsync` in `docker-compose.yml`, serves the files read-only. The
application keeps a directory of hard links for it, `$DATA_DIR/export/<account>/<case>/`,
which takes no extra disk space. That directory is all the container can see: it has no
access to the database or the configuration.

Requirements: `STORAGE_BACKEND=local`, files and `export/` on the same file system (the
default), Docker Engine 26 and Compose 2.26 or newer.

1. In `.env`, enable the export and choose the address to listen on:

   ```
   RSYNC_EXPORT=true
   RSYNC_BIND=10.0.0.5
   RSYNC_PORT=2222
   ```

   Docker publishes ports past most host firewalls, so bind to the VPN or internal address
   rather than filtering afterwards. The default is `127.0.0.1`.
2. Copy `rsync/config/keys.example` to `rsync/config/keys` and add a line per person: the
   account name from the panel and their SSH public key.

   ```
   jane ssh-ed25519 AAAAC3Nz... jane@laptop
   ```
3. Start it, and give people the host key fingerprint it prints:

   ```bash
   docker compose --profile rsync up -d
   docker compose logs rsync
   ```

On their side:

```bash
rsync -rtP -e "ssh -p 2222" inletbox@10.0.0.5::cases/ ./cases/
```

The user is always `inletbox`; the key decides whose files appear. Note the double colon.
Run it again to resume and to fetch new files. `inletbox@10.0.0.5::cases/<case folder>/`
fetches one case. It works with the rsync that ships with macOS; on Windows use WSL.

Access follows the panel: assign someone to a case and it appears in their directory within
30 seconds; unassign them, disable the account or delete a file and it disappears as fast.
Changes to `rsync/config/keys` are picked up within 10 seconds. A transfer that is already
running may finish the file it has open. Renaming a case renames its folder, so the next run
fetches that case again.

`docker compose logs rsync` shows who connected, with which key, and every file sent.
