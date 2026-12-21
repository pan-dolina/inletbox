# Changelog

Notable changes per release, written for whoever runs this — so entries say what
changes for an operator or a link holder, not which files moved. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

The section for a version is what ends up in its
[GitHub Release](https://github.com/pan-dolina/inletbox/releases): `.github/workflows/release.yml`
reads it from this file, refuses to publish a tag that has no section here, and rewrites
a published release's notes whenever its section changes on `main`.

## [0.9.1] - 2026-12-21

### Fixed

- A form sent when the confirmation for sensitive actions had run out (after `REAUTH_WINDOW_MINUTES`) was
  lost: after entering the code, passkey or password you were back on the case page and, for example, the
  link you had just filled in was not created. The form is now kept for a quarter of an hour, in memory
  and only for that session, and sent again by itself once you have confirmed. A form left waiting is
  dropped when you confirm for something else. This covers new links, download keys, archiving and
  account management.
- Archive: an upload stopped in the middle (the server shutting down during a run) could leave its parts
  behind in the bucket. They are now removed before the run stops.

## [0.9.0] - 2026-12-21

### Added

- Closed cases can be moved to an external S3 bucket (any S3-compatible store), off unless
  `ARCHIVE_S3_BUCKET` and `ARCHIVE_ENCRYPTION_KEY` are set. An administrator starts it per case,
  after ticking a box that the files will be deleted from the server. Each file is encrypted by
  inletbox (AES-256-GCM, a key derived per file from `ARCHIVE_ENCRYPTION_KEY`), uploaded, checked,
  by default read back in full, and only then deleted locally. A failure keeps the local copy and
  shows the reason on the case, with a button to try again. A restart resumes a run. Archived files
  stay in the panel and are still downloaded through it and through download keys, byte ranges and
  resumed downloads included. The provider never sees file or case names. See
  [docs/archive.md](docs/archive.md). **Keep a copy of `ARCHIVE_ENCRYPTION_KEY` off the server:
  without it the archive cannot be read.**
- `node dist/cli.js archive-key` prints a new key, `node dist/cli.js archive-verify <case id>` reads
  every archived file of a case back and checks it.
- Files sent by resumable upload get their SHA-256 when they are archived, so the aria2 list carries
  a checksum for them too.

### Changed

- Migration `008_archive` adds the archive columns to `files` and `cases`. It runs at startup and
  changes nothing for existing data.
- A case cannot be reopened while it is being archived.

## [0.8.2] - 2026-12-18

### Security

- The container image now takes Alpine's current security fixes when it is built instead of waiting
  for a new base image. On amd64 this release brings busybox 1.38.0-r13, which closes
  CVE-2026-38753, CVE-2026-38755 and CVE-2026-124747 (rated high) present in the 0.8.1 image. For
  arm64, Alpine had not published that package when the fix was made.

### Changed

- Dependency updates: `helmet` 9.0.0, which sets the security headers, and the AWS SDK used for S3
  storage to 3.1193. The headers the application sends were compared before and after and are the
  same. Nothing changes for operators or link holders, and there is no migration.

## [0.8.1] - 2026-12-15

### Security

- A download key works only from the IP address (IPv6: the /64 network) of the browser session
  that created it. Use from elsewhere is refused and recorded in the audit log.
- A new download key is handed over as a file to save (`inletbox-key.txt`) instead of inside a
  command to paste. The commands on the case page no longer contain the key, which keeps it out of
  the shell history and the process list.
- Migration `007_download_key_limits` revokes the keys made with 0.8.0: create new ones.

### Added

- A download key can be limited to chosen files of a case; it then opens those and nothing else.

## [0.8.0] - 2026-12-14

### Added

- Fetching a whole case at once. Anyone working on a case can create a **download key** on its
  page (valid 1 to 14 days, revocable) and gets two commands that fetch every completed file
  with aria2, resume what was interrupted and, run again, fetch only what is new.
- **rsync over SSH**, as an optional read-only container for a VPN or internal network. The
  operator lists people's SSH keys in `rsync/config/keys`; each key opens the cases its account
  sees in the panel. Enable with `RSYNC_EXPORT=true` and `docker compose --profile rsync up -d`.
  Local storage only. Both are described in docs/downloading.md.
- Downloads from the panel can be resumed (`Range`, `If-Range`).

### Changed

- `INCOMPLETE_UPLOAD_TTL_HOURS` now counts from the last data received. Until now it counted from
  the start of the upload, so a large file that needed more than 24 hours was deleted while it
  was still being sent.
- Migration `006_sync` runs at start. Uploads in progress at that moment get a full new window.

## [0.7.8] - 2026-12-11

### Security

- The container image is rebuilt on the current `node:26-alpine`: Node.js 26.15.0 (a security
  release of 2026-12-07; 0.7.7 shipped 26.13.1), OpenSSL 3.5.10 and zlib 1.4. The 0.7.7 image
  carried fixable high and critical advisories in OpenSSL (`libssl3`/`libcrypto3` 3.5.9) and zlib
  1.3.2; the new one has none that an update would fix. Operators running the published image
  get this by pulling 0.7.8; nothing else needs to change.

### Changed

- Dependency updates: the AWS SDK used for S3 storage to 3.1189, `express-rate-limit`
  8.7.6, `helmet` 8.3.1. `npm audit` reported nothing against 0.7.7's dependencies; these are
  routine. Nothing changes for operators or link holders.

## [0.7.7] - 2026-11-28

### Security

Fixes from an external security review of 0.7.6. None of them lets anyone in without the
password; they close gaps for someone who has already stolen a signed-in session cookie, and
one data-safety gap in the S3 backend.

- Finishing TOTP setup now needs a recent confirmation, like starting it already did. Before,
  a stolen session cookie whose confirmation window had run out could still complete a setup
  that had been started earlier and receive the recovery codes.
- The secret of a TOTP setup in progress (QR code and key) is shown only on the page that
  starts the setup, or again after a wrong code — no longer on every later visit to
  **Security**. Reloading the page during setup means starting it again with a new secret.
  Before, someone holding only the cookie could read a secret the owner was about to enrol.
- Enabling TOTP marks only the session that entered the code as having passed the second
  step. Before, every session of the account was marked, including ones still waiting for
  their second step; the panel ended those right afterwards, so this was not reachable
  through it, but the service no longer relies on that.
- The S3 storage cleanup only ever removes objects in the application's own key format
  (`f_<id>` and its tus `.info`/`.part` objects), as the local disk cleanup always did. Before,
  in a bucket shared with anything else, it removed every object older than the incomplete
  upload TTL that it did not recognise.

## [0.7.6] - 2026-11-26

### Changed

- Dependency updates: the AWS SDK used for S3 storage to 3.1173, `express-rate-limit` 8.7.5,
  `content-disposition` 3.1.0 (download file names). Nothing changes for operators or link holders.

## [0.7.5] - 2026-11-22

### Changed

- Dependency updates: the AWS SDK used for S3 storage to 3.1168, `express-rate-limit` 8.7.4.
  Nothing changes for operators or link holders.

## [0.7.4] - 2026-11-22

### Fixed

- Dropping many files on the upload page no longer starts them all at once: at most three
  upload at a time and the rest wait as "queued". A dozen simultaneous uploads of tens of MB
  over one connection could be cut off by a proxy in front of the server before any data
  arrived; the browser then showed a server error and stored nothing.
- A request whose connection closes before the response is complete is now logged as
  `request aborted` (level warn) instead of leaving no trace in the log.

## [0.7.3] - 2026-11-12

### Changed

- Dependency updates: the tus upload server and its storage modules (`@tus/server` 2.4.7,
  `@tus/file-store` 2.1.2, `@tus/s3-store` 2.1.0), the AWS SDK used for S3 storage to 3.1163,
  `express-rate-limit` 8.7.3. Nothing changes for operators or link holders.

## [0.7.2] - 2026-11-02

### Changed

- Dependency updates: `express-rate-limit` 8.7.2, the AWS SDK used for S3 storage to 3.1160,
  `@tus/s3-store` 2.0.9, plus `@types/node`. Nothing changes for operators or link holders.

## [0.7.1] - 2026-10-26

### Security

- `body-parser` 2.4.0 ([GHSA-27r3-jxmh-p828](https://github.com/advisories/GHSA-27r3-jxmh-p828),
  high): a compressed request body followed by trailing bytes could tie up the server. It
  parses every form the panel receives, through Express.
- `ip-address` 10.7.5 ([GHSA-rxp7-6hxx-x8q5](https://github.com/advisories/GHSA-rxp7-6hxx-x8q5),
  moderate): a long crafted IPv6 address could stall the process. It is used by the rate
  limiter on every request.

### Changed

- Dependency updates: the AWS SDK to 3.1156 and tus (`@tus/server` 2.4.6, `@tus/s3-store`
  2.0.8). Nothing changes for operators, link holders or their clients.

## [0.7.0] - 2026-10-23

### Added

- **Passkeys as a second factor.** Under **Security** an account can add passkeys (kept by
  the device, a password manager or a security key; up to 10). After the password, a passkey
  completes the login just like a code from an authenticator app, and the two can be used
  side by side. The first second factor an account adds comes with 8 recovery codes, which
  now also stand in for a lost passkey. Passkeys are verified on `node:crypto` alone, with no
  new dependency. `ADMIN_REQUIRE_TOTP` is now satisfied by a passkey too. The passkey does not
  replace the password.
- **Re-confirmation before sensitive actions.** Downloading a file, issuing an upload link, managing accounts, and adding or removing a
  second factor need a sign-in or a confirmation
  from the last `REAUTH_WINDOW_MINUTES` (default 10). The panel then asks for a passkey or a
  code (from the app, or a recovery code); an account with no second factor confirms with its
  password. A stolen session cookie alone can look around but can no longer take data out or
  give itself a factor of its own.
- **Your sessions.** **Security** lists every session of the account — device, IP address,
  when it started and was last active, how its second step was passed — including sessions
  that got past the password but not the second step. Any of them can be logged out, or all
  but the current one.
- **Device-bound sessions** in browsers that support
  [DBSC](https://w3c.github.io/webappsec-dbsc/) (Chrome on Windows and macOS). Over HTTPS the
  session is bound to a key the device keeps in its TPM or Secure Enclave, and a second,
  10-minute cookie is renewed by proving that key. A copied session cookie stops working
  within minutes. Other browsers keep ordinary sessions. `DEVICE_BOUND_SESSIONS=false` turns
  it off.

### Changed

- `disable-totp` (CLI) and **Users → Reset 2FA** now remove every second factor of
  the account: the authenticator app, passkeys and recovery codes.

### Upgrading

- Migration `005_session_security.sql` adds the passkey and session-binding tables and new session
  columns. It runs on start-up. Sessions from before the upgrade keep working, but
  their first sensitive action asks for a confirmation.
- New settings, both optional: `REAUTH_WINDOW_MINUTES` and `DEVICE_BOUND_SESSIONS`.
- Passkeys are bound to the host name in `PUBLIC_URL`: if you change it later, the
  passkeys registered under the old name stop working and have to be added again.

## [0.6.3] - 2026-10-19

### Changed

- Dependency updates: Express 5.3.0 and `express-rate-limit` 8.7.1, the AWS SDK used for
  S3 storage to 3.1152, plus `@types/node` and the test tooling (Vitest 5.0.5). Nothing
  changes for operators or link holders.

## [0.6.2] - 2026-10-06

### Changed

- Dependency updates: the AWS SDK used for S3 storage to 3.1146, plus `@types/node` and
  the test tooling (Vitest 5.0.3). Nothing changes for operators or link holders.

## [0.6.1] - 2026-10-06

### Changed

- **Times are shown in the reader's own time zone.** Every date in the panel and on the
  upload page now reads in the browser's time zone, with the zone named
  (`20.10.2026, 18:30 CEST`); hovering over it shows the same moment in UTC, the time the
  logs and the audit trail use. Without JavaScript the page shows UTC, as before. The file
  list on the upload page uses the same format as the rest of the page.

### Fixed

- `source-map-js` 1.2.2 (GHSA-68fv-2mgg-jv7q). It is only used by the test tooling and was
  never part of the image; the update clears the dependency audit.

## [0.6.0] - 2026-10-06

### Added

- **Users assign colleagues to their cases.** Anyone who works on a case can now assign
  another active user to it, or unassign one, on the case page under **Assigned users**;
  until now only administrators could. Nobody can unassign themselves — that would lock
  them out of the page they are on — so someone else on the case, or an administrator,
  does it. A case you cannot see still answers as if it did not exist, so nobody can be
  added to a case from outside it. Each change is in the audit log under the name of
  whoever made it. The list to choose from shows the names of all active user accounts.

## [0.5.1] - 2026-10-03

### Added

- **Released images on the GitHub Container Registry**: `ghcr.io/pan-dolina/inletbox`, tagged
  `0.5.1`, `0.5` and `latest`, for `linux/amd64` and `linux/arm64`. Each one is built by
  GitHub Actions from its release tag, scanned with Trivy before it is published, and
  carries an SBOM and a signed build provenance attestation
  (`gh attestation verify oci://ghcr.io/pan-dolina/inletbox:0.5.1 --owner pan-dolina`).
- Installing no longer needs a clone or a local build: `docker-compose.yml` and `.env` are
  enough, and `docker compose up -d` pulls the image.

### Changed

- `docker-compose.yml` runs `ghcr.io/pan-dolina/inletbox:${INLETBOX_VERSION}` instead of a locally
  built `inletbox:local`. Set `INLETBOX_VERSION` in `.env` (the example pins `0.5.1`); without it,
  `latest` is used. **If you build on the host today**, `docker compose up -d --build`
  still works and now tags the build with the new name; to switch to the published image,
  add `INLETBOX_VERSION` to `.env` and run `docker compose pull && docker compose up -d`.
- The runtime image no longer contains npm or npx. Nothing in it used them; the CLI is
  `node dist/cli.js`.
- The MinIO test profile in `docker-compose.yml` uses `cgr.dev/chainguard/minio`:
  `quay.io/minio/*` no longer allows anonymous pulls.
- Dependency updates: AWS SDK 3.1141, `@tus/s3-store` 2.0.7.

## [0.5.0] - 2026-09-30

### Added

- **Accounts with roles, and cases assigned to people.** An administrator creates
  accounts under **Users** and gives each one a role. An *administrator* sees every case,
  manages accounts and reads the audit log. A *user* sees only the cases they are
  assigned to, and inside those can do everything an administrator can do with the case
  itself — links, files, closing it. Any other case answers exactly as if it did not exist. Users can open new
  cases, and are assigned to the ones they open. Assignments are made on the case page,
  under **Assigned users**.
- A new account gets a generated temporary password, shown to the administrator once; its
  owner has to replace it before they can do anything else. From the same list an
  administrator can change a role, issue a new password, remove a lost second factor,
  disable an account (it is signed out at once and keeps its history) or delete it. A
  change applies on the account's next request, not at its next sign-in. Nobody changes
  their own account there, and the instance always keeps one active administrator.
- The audit log names the account behind each entry, not only its id.

### Changed

- **Every existing account becomes an administrator** (migration `004_users`), so an
  instance behaves as before until someone creates a user. `ADMIN_REQUIRE_TOTP` now
  applies to every account, users included.
- Changing your own password refuses the current one as the new one.
- There is no 0.4.0: the version follows outletbox, whose panel this one shares.
  **Take a copy of the database before upgrading**, as for any release with a migration —
  `VACUUM INTO` while it runs, since the database is in WAL mode.

## [0.3.1] - 2026-09-28

### Fixed

- The footer names the product next to its release: "inletbox v0.3.1" rather than a
  bare "v0.3.1" after the operator's own footer text, which made the version read as
  the brand's.
- Without `BRAND_FOOTER_TEXT`, the footer used to show a hard-coded Polish tagline in
  every language. It is now written in the page's language, and the instance name is
  left out when it would only repeat "inletbox".

## [0.3.0] - 2026-09-22

### Added

- **The interface speaks all 24 official languages of the European Union.** Every page —
  the admin panel, the upload page, error pages — and every API error message is
  translated. English and Polish are maintained by people who read them; the other 22
  have not yet been reviewed by native speakers, and corrections are welcome.
- The footer language switcher is now a menu listing each language by its own name
  (Deutsch, Français, Ελληνικά…). It works without JavaScript, like the rest of the page.
- The project mark appears in the top bar, opposite the operator's own branding.

### Changed

- **Visitors may see a different language than before.** The page used to be Polish only
  for browsers set to Polish first and English for everyone else; it now follows the
  browser's first language whenever it is one of the 24, so a German browser gets German
  instead of English. A language the browser only lists further down is still ignored in
  favour of English. A choice made in the footer menu overrides this, as before.
- Dates are written the way the chosen language writes them.
- Static files referenced with a content hash are cached by browsers for a year; the
  unhashed ones, such as the downloadable upload script, for an hour, so a new release
  reaches people who fetched the script before.

### Fixed

- The Caddy example in the README did not parse, and its access-log filter did not
  redact upload tokens — it replaced every logged path, including admin ones, with the
  literal pattern. **If you copied it, your access log recorded no paths at all.** The
  corrected example uses `regexp` and has been checked with `caddy validate`.
- The README now documents running behind Cloudflare, where the client address has to
  be taken from `CF-Connecting-IP` at the edge; otherwise the audit log records
  Cloudflare's addresses instead of the uploader's.

## [0.2.0] - 2026-09-21

### Changed

- **Node 26 is now the minimum.** `engines`, `@types/node` and CI all say 26, matching
  the `node:26-alpine` the Docker image already shipped. Operators using Docker are
  unaffected. **Anyone running this outside Docker on Node 24 has to upgrade** — Node 24
  is in maintenance until 2028-04-30, but the types have to describe the oldest supported
  runtime, so keeping 24 meant staying on `@types/node@24` indefinitely.

### Added

- Pushing a `vX.Y.Z` tag now publishes a GitHub Release automatically, with its notes
  taken from this file.

## [0.1.1] - 2026-09-21

### Added

- **Automatic dark theme.** Follows the operating system / browser preference
  (`prefers-color-scheme`). No toggle, no cookie and no JavaScript, so the strict CSP is
  untouched. `BRAND_COLOR_*` values are left alone in dark mode, so an instance keeps its
  own colours — pick ones legible on a light *and* a dark card.
- **The running version is shown in the footer**, read from `package.json` at startup. It
  appends to `BRAND_FOOTER_TEXT` rather than replacing it. Note this makes the version
  visible to anyone holding an upload link, not only to admins.
- Tests for the failure paths — log redaction, storage-key escapes, error pages that must
  not leak internal messages, migrations re-running, a logo file that disappeared (75 →
  101 tests), with coverage thresholds enforced in CI.
- Security scanning on every push: `npm audit`, CodeQL, gitleaks over the working tree and
  the full history, Trivy filesystem and image scans, plus Dependabot for npm, GitHub
  Actions and Docker.

### Changed

- **Upload page**: the terminal snippets are collapsed by default and the drop target is
  larger. The snippets embed the bearer token, so they should not be on screen unless
  someone asks for them.
- Dependencies: TypeScript 7, Vitest 5, content-disposition 3. The last one changes the
  `Content-Disposition` ASCII fallback for non-ASCII file names — every non-ASCII byte now
  becomes `?` where Latin-1 characters used to survive. The `filename*=UTF-8''…` form
  still carries the real name and is what clients actually use.

### Fixed

- **The upload progress bar no longer sits full while the server is still working.** tus
  reports the last chunk as sent before the server has accepted it and written the row, so
  a frozen full bar was indistinguishable from a stalled upload. It now goes indeterminate
  with "all bytes sent, the server is finishing…" and returns to a solid 100% on success.
- The audit log no longer overflows its card. Opaque ids break anywhere and the JSON
  details column is width-capped, so nothing is cut off at the window edge.

## [0.1.0] - 2026-09-18

First release.

### Added

- Cases and per-recipient upload links (Bearer token in the URL path, never a query
  string). A link holder can upload and list only their own files, and can never download
  anything back.
- Resumable uploads over **tus**, from the browser and from a CLI helper script, on local
  disk or S3/MinIO.
- Per-link limits (file size, file count, total size) with quota reserved inside a
  transaction, so concurrent uploads cannot overshoot.
- Admin panel with TOTP 2FA (RFC 6238) and recovery codes, optionally required for every
  admin, plus self-service password change.
- Bilingual UI (English/Polish). Polish only when it is the browser's primary language; a
  footer switcher stores an explicit choice in a cookie.
- Branding without code changes: name, logo, colours and footer text, served same-origin
  so the CSP stays free of `unsafe-inline`.
- A placeholder on the public root instead of a redirect to the admin panel.
- Audit log, retention cleanup for unfinished uploads and orphaned storage objects, and a
  Docker Compose deployment.
- Apache-2.0.

[0.7.8]: https://github.com/pan-dolina/inletbox/compare/v0.7.7...v0.7.8
[0.7.7]: https://github.com/pan-dolina/inletbox/compare/v0.7.6...v0.7.7
[0.7.6]: https://github.com/pan-dolina/inletbox/compare/v0.7.5...v0.7.6
[0.7.5]: https://github.com/pan-dolina/inletbox/compare/v0.7.4...v0.7.5
[0.7.4]: https://github.com/pan-dolina/inletbox/compare/v0.7.3...v0.7.4
[0.7.3]: https://github.com/pan-dolina/inletbox/compare/v0.7.2...v0.7.3
[0.7.2]: https://github.com/pan-dolina/inletbox/compare/v0.7.1...v0.7.2
[0.7.1]: https://github.com/pan-dolina/inletbox/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/pan-dolina/inletbox/compare/v0.6.3...v0.7.0
[0.6.3]: https://github.com/pan-dolina/inletbox/compare/v0.6.2...v0.6.3
[0.6.2]: https://github.com/pan-dolina/inletbox/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/pan-dolina/inletbox/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/pan-dolina/inletbox/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/pan-dolina/inletbox/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/pan-dolina/inletbox/compare/v0.3.1...v0.5.0
[0.3.1]: https://github.com/pan-dolina/inletbox/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/pan-dolina/inletbox/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/pan-dolina/inletbox/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/pan-dolina/inletbox/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/pan-dolina/inletbox/releases/tag/v0.1.0
