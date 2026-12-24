# Gravity updater: design, threat model and requirements

The image has no shell, so upstream's `gravity.sh` cannot run in it. `gravity/` is a Go port of the part that builds the
blocklist database. This file is the contract the code and its reviews are checked against.

- Ported from pi-hole/pi-hole `v6.7` (`f961c0b318cbfdb2e3e628e2f60c35952a915968`), which upstream releases for use with FTL `v6.9.1`.
- Go standard library only. All SQL and all list parsing run in the image's own `pihole-FTL`.
- "Break" is the deliberate wrong edit that must turn the named test red, with a message that names the mechanism. It is reverted.

## 1. Commands

`/usr/local/bin/pihole`, static, owned by root, mode 0755.

- **`pihole -g`** (`updateGravity`; optional `-f`, `--force`): one update. Exit 0 on success, 1 on failure or if another run holds the lock.
- **`pihole start`**: the image's ENTRYPOINT. Prepares the database, then execs FTL.
- **`pihole scheduler`** and **`pihole scheduler-health`**: the optional second container.
- **`pihole prepare`**, **`pihole first-run`**: internal, started by `start`.
- Anything else: one line saying this image does not support it, exit 1.

## 2. Packages

- `internal/fetch`: downloads one list. No knowledge of the database. The address policy and resolver are injected, so tests can use loopback servers. Only `cmd` builds the production policy.
- `internal/cache`: `listsCache` files and their metadata.
- `internal/ftl`: runs `pihole-FTL` children: allow-listed environment, lock descriptor passed on, bounded output, deadlines.
- `internal/gravdb`: create, migrate, copy, restore, index, check, swap, backups.
- `internal/run`: one update, using the four above.
- `cmd` (package main): commands, `start`, scheduler, signals, output.
- `sql/`: upstream's `gravity.db.sql`, `gravity_copy.sql`, `gravity_resync.sql` and 20 migrations, copied from the pinned core clone during the image build and embedded. They are not committed here.

## 3. Requirements: one update

**R01 Lock.** Open `/etc/pihole/gravity.lock` with `O_NOFOLLOW|O_CLOEXEC`, create 0640; if it cannot be opened for writing, open it read-only. `flock(LOCK_EX|LOCK_NB)`. Busy: print upstream's message, exit 1. Children get the descriptor explicitly (Go does not pass it by default). The file is never deleted.
- Test `TestLockHeldByOrphanChild`: kill the parent, child still runs, a second run is refused. Break: drop the descriptor from the child.

**R02 Recover first, then clean.** Under the lock, before deleting anything: open the live file read-write in SQLite and read a real table, so a hot journal is rolled back. Only then delete `gravity.db_temp*` and unfinished downloads. Never delete `gravity.db-journal` or `gravity.db-wal`.
- Use `.timeout 30000`. BUSY or an I/O error aborts the run. SQLITE_CORRUPT or SQLITE_NOTADB here, or in R03 or R04, marks the live file as *suspect*. It counts as damaged only if every byte of the file can be read (otherwise it is an I/O error: abort, because a failing disk looks like corruption to SQLite) and a full `integrity_check` does not say ok. Damaged: skip R03 and R04 and go to the backups in R05. A suspect file that passes both aborts the run.
- Decide in this order. (1) Size 0, tested before SQLite opens the file, because merely reading an empty database deletes the journal beside it: damaged, and with no usable backup treated as missing (R20). (2) No `info` table, or no version in it, asked of `sqlite_schema` and not taken from an error text: damaged. (3) The two checks above.
- **Any other live database that passes `integrity_check` is never replaced from a backup.**
- Why: `gravity_copy.sql` can write to the live file, and SQLite then commits both files through a super-journal named after the temporary one. Deleting that first makes SQLite skip the rollback. Reproduced: 140 of 3,001 orphan rows left and a damaged index.
- Test `TestKillInsideCopyCommitThenRecover`: strace kills `pihole-FTL` inside the commit of upstream's copy script with orphan rows present, then the start of a new run must leave the live file passing `integrity_check` with either all or none of the orphans. It skips R04 on purpose, because an import can create new orphans after R04. Trace once with `strace -f -P <live file> -e trace=pwrite64,pwritev2` to count the N writes to the live file; N must be at least 3. Kill at each of 1 to N. As a control in the same test, repeat every point with `gravity.db_temp*` deleted first, and require at least one of those to fail `integrity_check`. If the control never fails, the test fails, because it no longer reaches the dangerous window. Break: delete `gravity.db_temp*` before the recovery read.

**R03 Migrate.** Versions 1 to 20 go up one upstream script at a time. Feed `.bail on` before each script, because upstream's scripts continue after an error and still raise the version. A non-zero exit or a wrong version aborts. Newer than 21: abort with a clear message, touch nothing.
- Test `TestMigrateEveryVersion`, `TestNewerSchemaRefused`. A database with a missing view must fail, not end up half migrated. Break: remove `.bail on`.

**R04 Orphans.** Delete group rows whose domain, list or client is gone, in one transaction on the live file alone. The same transaction fills empty `client.date_added` and `date_modified`, which the migration to version 11 leaves empty and the resync script rejects. Then `gravity_copy.sql` has nothing to delete there. Rows whose *group* is missing are kept on purpose: deleting them could make a dormant entry apply to everyone. Such a database takes the resync route in R05 on every run.
- Test `TestCopyDoesNotWriteLiveFile` (strace: no writes to the live file, no `gravity.db-journal`; an empty super-journal is normal). Break: skip this step.

**R05 Temporary database.** `gravity.db_temp` from the template, then `gravity_copy.sql`.
- If the copy fails and the full `integrity_check` of the live file is clean, start again from the template and use `gravity_resync.sql`, which runs without foreign keys and gave the same result as the copy script. No backup is needed. (`quick_check` is not enough: it passed on damaged indexes.) If that route fails too, abort and keep the live file: its lists still block, and a backup would silently undo the user's edits.
- If the live file is damaged, try backups 1 to 10, each into a fresh template. Work on a private copy of the backup, migrated first if its version is below 21. The path in the script is replaced, and the run fails unless it occurs exactly once. Record the backup's time in `info.gravity_restored`, as upstream does, and say so in the output.
- A backup that cannot be read is reported and the next one is tried. Only a full disk or a write error ends the search.
- An edit through the API can make the copy fail with BUSY at once: repeat it a few times from a fresh template.
- Nothing works: exit 1, live file kept.
- Tests `TestForeignKeyViolationKeepsLiveData`, `TestDamagedLiveRestoresNewestGoodBackup`, `TestNoBackupKeepsLive`. Break: use the backup although the live file is readable.

**R06 Backup.** After R05 copy the temporary database to `gravity_backups/gravity.db.new` and fsync it. It holds the user's groups, clients, domains and lists as they were at the start of the run. After a successful swap, rotate to `gravity.db.1` ... `.10`. A backup that a restore had to skip is moved to `gravity.db.skipped.1` (the newest two are kept) and named in the output, so that later runs do not rotate it away. The live file is never emptied or vacuumed.
- Test `TestBackupRotation`. Break: rotate before the swap (with a failing swap, a backup slot is lost).

**R07 Lists.** Read `id`, `type`, `hex(address)` from `vw_adlist` of the temporary database. Accept ids 1 to 2147483647 (FTL's parser uses `atoi`), type 0 (block) or 1 (allow), address up to 4096 bytes without control characters or spaces. Others are reported and skipped. More than 1,000 enabled lists: the rest count as failed.
- Test `TestListRowValidation` with 4294967297, newlines, quotes, `.shell` and SQL text. Break: accept 64-bit ids.

**R08 Parse, then keep.** Download to a temporary file, parse it into the temporary database, and only then replace the cached copy.
- Status as upstream: 1 updated, 2 unchanged, 3 failed and cached copy used, 4 failed with nothing cached (`number` and `invalid_domains` 0).
- A body starting (after BOM and white space) with `<!doctype`, `<html`, `<head`, `<body`, `<meta`, `<script`, `<!--` or `<?xml` is a failure. So is a body with no usable domain while a good copy exists. `Content-Type` is not used: real lists are served as `text/html`.
- The parser gets the constant `https://list` as its source argument, never the real address. For a list fetched from a private address it gets `file:list`, which stops FTL echoing rejected lines.
- Before parsing, run `pihole-FTL gravity|antigravity checkList <file>`: the same parser without a database. It gives the number of usable names. A crash, non-zero exit or timeout (1 minute for each check) makes that download failed. A cached copy passed this check when it was stored, so if the parser crashes or exits non-zero on it, it is tried once more. If that fails too, the copy is deleted and the run is aborted with the old database kept: a passing fault such as a lack of memory must not drop a good list. The next run downloads the list afresh and, if that fails, goes on without it, so one list cannot stop updates for good. Any other failure says nothing about the copy (a size or name limit that all lists share, a timeout, a read error): only that list fails, its copy is kept, the output says so, and the scheduler and the first run try again as after a failure. Otherwise one list that grows could get the copies of others deleted. A failure of `parseList` after that aborts the run (it runs without a journal).
- `checkList` prints a line per rejected name, so its output is drained and only the counts are kept.
- Tests `TestStatusCodes`, `TestCaptivePortalKeepsCache`, `TestEmptyReplyKeepsCache`, `TestAbpAndAllowlists` (checks `info.abp_domains`), `TestParserCrashFailsOnlyThatList`. Break: replace the cache before parsing; abort the run when `checkList` fails.

**R09 Finish.** `info.updated`, both indexes with upstream's definitions, `gravity_count` and `antigravity_count`, `PRAGMA analysis_limit=1000; ANALYZE`, full `integrity_check`, version is 21. If at least one block list is enabled, the new `gravity` table is empty and the live one is not, abort. An allowlist that still works does not count. A live database that cannot be read counts as having some.
- Test `TestAllFailedNeverEmptiesBlocking`, `TestCorruptTempNeverSwapped`, `TestAllListsDisabledIsNotAnError`. Break: remove each guard.

**R10 Swap.**
1. fsync the temporary database, so that later syncs are short.
2. A second SQLite session runs `BEGIN IMMEDIATE` on the live file and writes nothing. Wait for its marker.
3. Run `gravity_resync.sql`. Any error aborts and keeps the old database (upstream swaps anyway).
4. fsync the temporary database. Abort if `gravity.db-journal`, `gravity.db-wal` or `gravity.db_temp-journal` exists, or if the live path is no longer the file the session opened.
5. `rename` over the live file, fsync the directory, end the session.
- A `gravity.db-journal` that is empty or starts with a zero byte is one SQLite has already finished with. With the lock held (never on the path without it) it may be removed, if it is a regular file; any other journal aborts. A WAL file aborts with a message naming the cause.
- FTL waits 1 s for the lock, then the API returns an error. Print how long the lock was held.
- An API write waiting for the lock fails with "attempt to write a readonly database" (SQLite's moved-file check) and is not lost silently.
- After a restore from backup the damaged file cannot be resynced: hard-link it to `gravity.db.damaged` (copy and fsync if hard links are unsupported), move its journal alongside, then rename. Replace an older `gravity.db.damaged` only then. Take the lock here too; continue without it only on SQLITE_NOTADB or SQLITE_CORRUPT (a truncated file), when FTL cannot write either, and for a zero-byte file never open the session: it would create and delete a journal under the live name. Say that edits made since the backup are lost.
- Tests `TestEditDuringRunSurvives`, `TestWriterWaitingOnSwapFailsLoudly`, `TestTeleporterStyleReplaceDuringRun`, `TestResyncFailureKeepsOld`, `TestTruncatedLiveIsRestored`, `TestWriterBeforeLock`, `TestSyncOrder` (strace), `TestKillAtEachStep` (kills each child separately, because strace counts per process). Break: remove the lock session; ignore the resync status; run the resync before taking the lock.

**R11 Leave no mess.** After success remove cache files of lists that are no longer enabled, and unfinished files. After failure remove only unfinished files.

**R12 Output.** Children's output is read through a limit (64 KiB per child, 200 characters per line, printable text only). The text `Done.` is removed from everything that is not ours, addresses included, because the web page takes it as success. `  [✓] Done.` is written once, in one write, last, only on success. URL user info and query strings are never printed. For private targets every fetch error prints the same generic text. Go's global logger is silenced: `net/http` prints a server's bytes through it when the server speaks first (seen), and FTL sends stderr to the web page.
- Test `TestNoFakeSuccess`, `TestServerSpeaksFirst`, `TestCredentialsNeverPrinted`, `TestPrivateErrorsAreUniform`. Break: print the raw address.

**R13 Space and size.** `SQLITE_TMPDIR` is a directory on the volume (`/tmp` is too small to index 3 million domains; seen). Reserve 100 MiB: checked before each list, every 8 MiB while downloading, and before indexing with twice the temporary database on top (peaks of 1.65 times were measured). At most 5 million names per list. A list that would take the indexed database above 1 GiB counts as failed and the run continues. The estimate before parsing must be an upper bound of what the real parser stores, for any content. Text is the file's size plus 261 bytes for each word with a non-ASCII byte (the parser stores international names as punycode, which can be many times longer), but at most 261 bytes per accepted name, the longest the parser takes; each name adds a fixed cost for its row. All of it counts twice, for the index. One function computes it for every check and every reservation, and the result is recorded with the cached copy. Newly downloaded content must also leave room for the cached copies of all enabled lists still to come, so that the list that grew is the one that fails and falls back on its own copy, never another list. That room is the estimate recorded when the copy was stored; without a record it is computed from the file and `adlist.number`, or 5 million names. A cached copy only has to fit beside what is already in the database; the room kept for others never applies to it. The same holds for space on the volume: a list whose database and index would not leave the reserve free fails alone, and a download that runs into the reserve is deleted and fails alone. The run stops for lack of space, keeping the old database, if the reserve is not free without any new content, or if a cached copy does not fit: the volume is then too full for lists that fitted before, and dropping one would silently reduce blocking. New content that is not used is deleted before the copy is checked. New content is accepted only if the next run, with the grown database as the live file and the same lists, would also find enough space; otherwise a list could grow once and block every later run. Known limit: a run built only from cached copies beside a much smaller live database (an import, a restore) is not held to this, so on a nearly full volume the runs after it can stop until space is freed. The same happens on a small volume from the official image while its `gravity_old.db`, a full copy that nothing here uses, is still there. Blocking continues. Creating a new database (R20) is exempt from the reserve, because it needs only a few hundred kilobytes.
- Test with the real parser and small limits that no content of one list costs another its domains (`TestNoListCostsAnotherItsDomains`); a fake that charges the estimate cannot show this.
- Test `TestOversizedListFailsOnlyThatList`, `TestReserveStopsDownload`, `TestCreateOnSmallVolume` (16 MB). Break: check only at the start.

**R14 Time.** A child that hangs while the live file is locked is killed after 1 minute, so that writers are not blocked for longer. Schema migrations and reads of the live file, such as its integrity check, get 10 minutes each: the first read may have to undo an interrupted write, a migration runs once, and killing a slow one would repeat it on every run. `-g`: downloads stop after 8 minutes, the run after 10. Scheduler and first run: 25 and 30. One list may take 5 minutes to download, or 2 for `-g`, so that a few dead hosts do not use up the button's time. Lists not reached count as failed. Once the swap's lock is taken it is finished.

## 4. Requirements: downloads

**R30 Schemes.** `https` only. `http` only if the host is in `PIHOLE_GRAVITY_ALLOW_HTTP_HOSTS` (comma-separated host names, exact match, port ignored, environment only). The refusal names that variable. All other schemes are refused.

**R31 TLS.** 1.2 or newer, system roots or `SSL_CERT_FILE`, no way to skip verification. HTTP/1.1. Proxy variables are ignored.

**R32 Addresses.** Checked on the address being connected to, in the dialer, for every hop.
- Always refused: loopback, unspecified, link-local, multicast, broadcast, reserved, any address of the container itself, and cloud metadata (`169.254.0.0/16`, `fd00:ec2::254`, `168.63.129.16`, `100.100.100.200`, `192.0.0.0/24`, `fd20:ce::254`).
- IPv4-mapped, NAT64 (`64:ff9b::/96`) and 6to4 addresses are judged by the IPv4 address inside. Teredo, `64:ff9b:1::/48` and `::/96` are refused.
- Private (`10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `fc00::/7`): allowed, unless an earlier hop was public.
- Tests: a table for the policy, plus a redirect chain through an injected dialer. Smoke covers the shipped binary (section 7). Break: check the host name instead of the connected address.

**R33 Redirects.** At most 5, handled by our own loop. Never `https` to `http`. No `Referer`. Credentials from the URL are sent only to the same scheme, host and port.

**R34 Limits.** 64 MiB on the wire, 128 MiB unpacked, 1 MiB per line, 64 KiB of headers, 10 s to connect per hop, shared between the host's addresses, 30 s to headers, 5 min per list. Gzip is requested and unpacked by us, so both sizes are counted. Only status 200 and, for a conditional request, 304 are accepted.
- Tests: compression bomb, endless body, slow body, huge headers, 206, 304 without a request for it, truncated body.

**R35 Cache.** `listsCache/list.<id>.domains` and `list.<id>.json` (SHA-256 of the address, ETag, Last-Modified, SHA-256 of the content). Used only if both hashes match, because an import can give an id to another address. `--force` ignores ETag and Last-Modified but keeps the copy as a fallback.
- Upstream's `list.<id>.<host>.domains` is accepted as a fallback when we have no copy and the host matches the address. It is removed after the first good download. Many lists share one host, so after an import a wrong list could be served until then; accepted, because the alternative is losing blocking on migration.
- Files are opened with `O_NOFOLLOW` and must be regular files.
- Test `TestReusedIdDoesNotServeOldList`, `TestUpstreamCacheImported`. Break: skip the address hash.

**R36 DNS.** System resolver first. If the name does not resolve, resolves only to refused addresses, or fails before an HTTP answer, ask the first server of `dns.upstreams` once and retry. The address policy applies to its answer, not to the server itself, which is the operator's setting. The retry keeps the hop's state, including whether an earlier hop was public. Read the value with `pihole-FTL --config -q dns.upstreams`, passing `FTLCONF_dns_upstreams` through; on a volume without `pihole.toml` FTL ignores its environment there, so then parse the variable.
- Test `TestBlockedHostUsesUpstream` (null, NXDOMAIN and own-address blocking). Break: trust `0.0.0.0`.

## 5. Requirements: start, first run, scheduler

**R20 Create.** If no database exists, build it under a temporary name (template plus the official image's default StevenBlack list), fsync, rename. Before the rename move any `gravity.db-journal`, `-wal` or `-shm` to `gravity.db.orphan-*` and fsync the directory: SQLite would play an old journal into the new file (seen). This and R10's damaged path are the only places that move a live journal. Used by `prepare`, `-g` and the scheduler, always under the lock. An existing file that is empty, or is a sound database without any table, is replaced in the same way, but only if no backup exists or every backup is itself damaged. A backup that could not be read, or has a newer schema, stops the run and is named: later runs would otherwise rotate it away.
- Test `TestCreateIsAtomic` (kill between schema and list row), `TestCreateRace`, `TestCreateBesideStaleJournal`. Break: create in place; leave the journal.

**R37 Never as root.** With uid 0, `prepare`, `-g`, `first-run` and `scheduler` refuse and name the supported user, 65532. The volume is writable by the FTL process, so a symlink planted there would make root write or change files elsewhere (seen with `chmod`). `start` still starts FTL. The updater changes no owner and never follows a symlink when it sets a mode.
- Test `TestRefusesRoot`, `TestModeDoesNotFollowSymlink`. Break: drop the check; use a chmod that follows links.

**R21 `start`.** Run `pihole prepare` as a child and wait up to 60 s. On timeout do not kill it: exec FTL and let it finish. It waits at most 5 s for the lock, and not at all if the lock is held, no journal lies beside the database and its version reads as 21: DNS must not come up late because the scheduler is updating. Whatever happens (failure, panic, timeout) exec `/usr/bin/pihole-FTL` with argv `/usr/bin/pihole-FTL no-daemon` and the unchanged environment. FTL re-executes `argv[0]`, so the full path matters. Start `pihole first-run` just before.
- One exception: a SIGTERM that arrives during preparation ends the container instead, because the exec would swallow the stop.
- Test `TestStartAlwaysExecsFTL` for each failure. Break: return on a prepare error.

**R22 First run.** Exits at once if `info.updated` exists, the schema version is 21, and blocking is not empty: `gravity` has a row or no block list is enabled. So a container whose network came up too late tries again at its next start (FTL cannot use a database older than 20, so an unfinished migration must be completed here). Otherwise updates, retrying from 10 s to 5 min apart for an hour. The lock is free between attempts.
- Test `TestFirstRunReleasesLockBetweenAttempts`. Break: hold it.

**R23 Scheduler.** Update at start unless the last success is under an hour old. `info.updated` counts as a success only if it is not in the future, and either no list is enabled or an enabled list has status 1 or 2: a run that used only cached copies also writes it. After that, update every 7 days plus up to 1 hour. After a failure retry from 5 min up to 6 h apart. A busy lock is a retry, not a failure. A run in which no list could be downloaded is a failure and is retried, also for the first run. SIGTERM or SIGINT: stop children and exit within 5 s, but finish a swap that has begun.
- `scheduler-health`: healthy if the last success, by the same rule, is under 8 days old, or the scheduler started under an hour ago.
- `start` records FTL's `files.gravity` in `/etc/pihole/gravity.path`. If that or the caller's own setting is not `/etc/pihole/gravity.db`, `-g` and the scheduler fail and say so.
- Test with an injected clock. Break: reset the backoff on every attempt.

**R24 `-g` and signals.** Ignore SIGTERM explicitly: Go cancels the inherited ignore. The run must survive SIGKILL at any point (R02, R10).

## 6. Threat model

- **Protected:** DNS answers, the user's lists and settings, the query history on the same volume, the admin session, the LAN.
- **Hostile list or list host:** R08, R12, R13, R30 to R35. Left over: it can block or unblock names of its choice, and FTL's C parser reads its text with FTL's rights.
- **Network attacker:** R31, R33. Left over: hosts the operator allowed over plain HTTP.
- **Web admin, stolen session or imported configuration:** R07, R12, R32. No shell, no SQL built from input: only checked integers and fixed paths. Left over: they can make the container request LAN addresses, a public name may point to a LAN address, names parsed from a LAN reply can be searched through the API, and timing still tells an open LAN port from a closed or filtered one. A LAN device's global IPv6 address counts as public.
- **Parser exploit in the scheduler container:** it shares the volume, so `pihole.toml`, `cli_pw` and the TLS key are in reach. The second container limits crashes and memory, not access.
- **Someone who can write to the volume** already has the updater's rights. SQL in a hostile database cannot use the shell's file functions (seen for `writefile` and `edit`).
- **Supply chain:** pinned commits, no Go modules, tests run without network. The build checks the SHA-256 of `gravity.sh` and `gravity-db.sh`, so a core update fails until someone compares the port again.

## 7. Tests on the finished image (`tests/smoke.sh`)

A list server and a small DNS server run on the runner, reached at the Docker bridge address, with a throwaway CA. No test depends on the internet. The central smoke container and the 16 MB `-pw` container may try the default list in the background; no assertion depends on it, and existing checks stay as they are.

- **S1** A listed name is blocked, an unlisted name gets the upstream answer, an allowlist entry wins, an ABP rule blocks a subdomain.
- **S2** The list changes; after an update from the scheduler container the running FTL's answers change without a restart.
- **S3** The list host fails: the old list still blocks, status 3.
- **S4** The shipped binary refuses `127.0.0.1`, `169.254.169.254`, plain HTTP, and a wrong certificate.
- **S5** Button and scheduler at the same time: one runs, the other says so, the database is intact.
- **S6** `docker stop -t 10` during a button run, then start: database intact, still blocking.
- **S7** One million domains through the button beside a live FTL with 1 GB: peak memory is printed and DNS answers throughout.
- **S8** With the volume empty and the network gone, FTL starts, answers `pi.hole`, and lists can be edited through the API.

Not covered here: a real Pi, SD cards, NFS, and the web pages in a browser (checked by hand, recorded in the PR).

## 8. Differences from the official image

Measured on 2026-12-23 against `pihole/pihole:2026.12.0` (core v6.7, FTL v6.9.1) with 22 lists and 1.73 million rows, and by reading the code. Apart from an HTML page and an empty file served as lists, both images wrote the same rows in the same order, the same schema and the same settings.

**Which lists are accepted**
- Plain `http` needs an opt-in. `file:`, `ftp:`, `ftps:`, `sftp:`, refused addresses, redirects from `https` to `http`, more than 5 redirects and answers other than 200 or 304 count as failed downloads.
- An HTML or XML page is a failed download. Upstream reads names out of it.
- A reply without a single usable name (empty, only comments, or a page) never replaces a good copy: the list keeps blocking with status 3, even if its maintainer emptied it on purpose. Without a copy an empty reply is a failure (status 4). A list that merely shrinks is accepted, as upstream does.
- Limits: 1,000 enabled lists, 128 MiB and 5 million names per list, 1 MiB per line, 1 GiB for the estimated database (about twice the real size of ordinary lists, so some 7 million names in all), 2 minutes per list from the button and 5 from the scheduler, 10 and 30 minutes per run. A list over a limit fails alone; upstream only skips an overlong line.
- URLs are checked by a URL parser, not by upstream's character list: `#`, `!` and `HTTPS://` work. A row with a space or line break in its address, an address over 4096 bytes, a type other than 0 and 1, or an id outside 1 to 2147483647 gets status 4. Upstream treats every other type as an allowlist, and can file names under the wrong list for the others.
- Proxy variables are ignored.

**Status, dates and cache**
- New content is recognised by its hash. Upstream compares dates and keeps an old list if the new one carries an older date than the last download.
- A changed list address starts afresh: status 1, or 4 if the new address fails. Upstream goes on with the old address's copy if the host is the same.
- `--force` downloads everything but keeps the copies as a fallback, and unchanged lists stay at status 2 with their old date. Upstream deletes the copies first, so a forced update without a network empties the blocking.
- A cached copy that crashes the parser twice is deleted and ends that run.
- Cache files have other names (`list.<id>.domains`, `list.<id>.json`). DHCP-era `list.*` files outside `listsCache` are ignored.
- After any failure to reach a list host, not only for a blocked one, the configured upstream DNS server is asked directly.

**When a run stops or fails**
- A run that would leave no blocked domain, although a block list is enabled and there were some before, is refused: the old database stays, and with it the old statuses, dates and allowlist entries. Upstream installs the empty one.
- A failed resync or integrity check keeps the old database. Upstream swaps regardless.
- For lack of space, new content fails alone; the run stops if even the lists that fitted before do not fit. Upstream only skips `gravity_old.db`.
- A backup is used only if the live database is damaged. Upstream uses one whenever copying the live database fails, for example because of a row that points to a missing group; that row is kept as it is here. The damaged file is kept as `gravity.db.damaged`, and `gravity_restored` is in UTC.
- An empty or missing database without a usable backup is replaced by a new one with the default list.
- A database from before v5.0 (schema 1 to 3) with the same domain in both the allow and the deny table is refused on every run. Upstream loses all its deny entries.

**Start, schedule and stopping**
- FTL starts at once and the first update follows in the background, repeated for up to an hour and at each later start. Upstream waits for DNS first (over 7 minutes measured without a network) and does not try again.
- Weekly timing counts from the scheduler's start, not early on Sunday.
- `docker stop` during a button run can still end in a kill after the grace period. The database survives; FTL can lose up to a minute of query history.
- Updates refuse to run as root.

**Files**
- No `gravity_old.db`. Backups are taken before the run instead of after it, so edits made during a run are in the live database but not in that run's backup. They hold no counts, and a backup that a restore passed over is kept as `gravity.db.skipped.1` or `.2`.
- Files belong to 65532. Backups, cache and lock are mode 0640, their directories 0750. `gravity.path` and `gravity_tmp/` are new; `versions` is not written.
- A new default list has an empty `date_updated` as NULL, not as an empty text. SQLite's internal change counters differ.

**Not supported:** every `pihole` command except the update; `-g -r recover`, `-r recreate`, `-t`, `-u`, `-n`, `-a`; other values of `files.gravity` and `files.gravity_tmp`.

## 9. Changes outside `gravity/` that belong to this work

- Go's BSD-3-Clause notice in `/usr/share/doc/pihole/licenses/`, `BSD-3-Clause` in the image's licence label, core in `SOURCE.txt` and `docs/LICENSING.md`.
- The statement that no source patch is carried changes: the port is a derived work of `gravity.sh` under EUPL-1.2, and the web tree has DataTables replaced.
- Core is a third pinned source, never automerged. FTL and core must be bumped together; the SHA-256 check in the build enforces the comparison.
- README, `docs/known-defects.md` KD-004 and KD-008.
