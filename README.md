# pihole-hardened

- **Mode:** S (source build)
- **SLSA claim:** Designed for L3, not observed: no image has been published and verified yet.
- **Image:** `ghcr.io/d10scot/pihole`

**Unofficial.** Not affiliated with or endorsed by Pi-hole LLC. "Pi-hole" and "FTLDNS" are trademarks of Pi-hole LLC.

> **It blocks ads from the first start, but only after you name an upstream DNS server.** Without one it refuses internet
> names and cannot download its lists. For weekly list updates, run the second container described below.

Hardened, rebuilt-from-source packaging of [Pi-hole](https://pi-hole.net) FTL (v6.9.1, static musl build) and the v6.6.2 web
interface, built by the central pipeline in [D10Scot/hardened-images](https://github.com/D10Scot/hardened-images). Runs as
`65532:65532` on a read-only root filesystem with all capabilities dropped, on the Docker Hardened Images `static` base (no
shell, no package manager). amd64 and arm64 are both built natively. Nothing has been published yet.

## Compared with the official `pihole/pihole` image

Read from upstream's container scripts at `2026.12.0` and from this repository. "Smoke" means that `tests/smoke.sh` checks it on
the finished image, on both architectures, before anything can be published.

| | Official image | This image |
| --- | --- | --- |
| Ad and tracker blocking | On from first start, with the StevenBlack list | The same list, downloaded in the background after DNS has started (smoke, with a test list) |
| Weekly list updates | Yes (cron) | With the optional scheduler container (smoke) |
| Allow/deny lists, regex, groups, clients, adlists in the web UI or API | Work | Work |
| "Update gravity" button and API | Work | Work (smoke) |
| Plain `http://` lists | Accepted | Refused unless you name the host. `file:`, `ftp:` and `sftp:` are always refused |
| Upstream DNS when you set none | Google `8.8.8.8`, `8.8.4.4` | **None: internet names are refused**. Set `FTLCONF_dns_upstreams` |
| Admin password when you set none | Random, printed to the log | Locked: every login is refused |
| Local DNS records, CNAMEs, query log, statistics | Yes | Yes |
| Built-in special names (Firefox DoH canary and similar) | Blocked | Blocked |
| `pihole` CLI (other than the list update), `macvendor.db`, update checker, log rotation | Yes | No |
| DHCP server | With `NET_ADMIN` | Unsupported |
| NTP server and client | On by default | Off |
| Process | Starts as root, has a shell, curl, git, apk | Non-root, read-only, no capabilities, no shell |

**Set a password.** Without `FTLCONF_webserver_api_password` every login is refused and the API answers 401 (KD-014). The
locked default is an environment setting, so a password stored in `pihole.toml` (for example on a migrated volume) is ignored.

## Run

DNS listens on 1053 and the web interface on 8080/8443 inside the container, so no capability is needed. Map the host's port 53
to 1053 (bridge networking).

```bash
docker run -d --name pihole \
  --read-only \
  -v pihole-etc:/etc/pihole \
  --tmpfs /var/log/pihole:size=32m,mode=1777 \
  --tmpfs /run:size=4m,mode=1777 \
  --tmpfs /tmp:size=64m,mode=1777 \
  --cap-drop ALL \
  --security-opt no-new-privileges=true \
  --user 65532:65532 \
  -p 53:1053/tcp -p 53:1053/udp -p 127.0.0.1:8080:8080 -p 127.0.0.1:8443:8443 \
  -e FTLCONF_dns_listeningMode=ALL \
  -e 'FTLCONF_dns_upstreams=9.9.9.9;149.112.112.112' \
  -e FTLCONF_webserver_api_password=change-me \
  ghcr.io/d10scot/pihole:latest
```

`FTLCONF_dns_listeningMode=ALL` is needed because queries arrive through the Docker bridge; only publish port 53 to networks you
trust. Compose equivalent:

```yaml
services:
  pihole:
    image: ghcr.io/d10scot/pihole:latest   # pin by digest
    read_only: true
    user: "65532:65532"
    cap_drop: [ALL]
    security_opt: ["no-new-privileges=true"]
    tmpfs:
      - /var/log/pihole:size=32m,mode=1777
      - /run:size=4m,mode=1777
      - /tmp:size=64m,mode=1777
    volumes:
      - pihole-etc:/etc/pihole
    ports:
      - "53:1053/tcp"
      - "53:1053/udp"
      - "127.0.0.1:8080:8080"
      - "127.0.0.1:8443:8443"
    environment:
      FTLCONF_dns_listeningMode: "ALL"
      FTLCONF_dns_upstreams: "9.9.9.9;149.112.112.112"
      FTLCONF_webserver_api_password: "change-me"
volumes:
  pihole-etc:
```

The upstream servers above (Quad9) are an example; choose your own.

## Block lists

On an empty volume the container creates the database, starts DNS and then downloads the default list in the background. If
the network is not up yet it keeps trying for an hour, and again at each later start until blocking works. Manage lists in
the web interface as usual and press "Update gravity" to apply a change.

**Weekly updates.** Add a second container from the same image on the same volume. It opens no port and has no web interface.
It updates when it starts, unless that has just happened, then every 7 days, and retries failures. If it and the button run at the same time,
one does the work and the other says that it is busy.

```yaml
  pihole-scheduler:
    image: ghcr.io/d10scot/pihole:latest   # the same digest as above
    entrypoint: ["/usr/local/bin/pihole", "scheduler"]
    read_only: true
    user: "65532:65532"
    cap_drop: [ALL]
    security_opt: ["no-new-privileges=true"]
    tmpfs:
      - /tmp:size=64m,mode=1777
    volumes:
      - pihole-etc:/etc/pihole
    environment:
      FTLCONF_dns_upstreams: "9.9.9.9;149.112.112.112"   # as above; also finds list hosts that Pi-hole itself blocks
    healthcheck:                           # the image's own check is for the DNS container
      test: ["CMD", "/usr/local/bin/pihole", "scheduler-health"]
      interval: 5m
      timeout: 10s
    restart: unless-stopped
```

It shares the volume, so it can read Pi-hole's settings and keys: it separates load and crashes, not access. With plain
`docker run`, use the same options and `FTLCONF_dns_upstreams`, no published ports, `--entrypoint /usr/local/bin/pihole IMAGE scheduler`
and `--no-healthcheck`: `--health-cmd` needs a shell,
which this image does not have.

**Lists over plain HTTP.** Anyone on the path can change such a list. To accept one, name its host in both containers:
`PIHOLE_GRAVITY_ALLOW_HTTP_HOSTS=lists.example.org` (comma-separated). A list on a server with a private certificate authority
needs that authority mounted read-only and named in `SSL_CERT_FILE`; the variable replaces the built-in authorities, so
include those too.

**Stopping during an update.** A button update cannot be interrupted, so `docker stop` may end in a kill. The database survives
that, but FTL can lose up to a minute of query history. `stop_grace_period: 2m` on the `pihole` service avoids most of it.

**Disk space.** A database takes about 76 MB per million names, and an update needs several times that for a while. 100 MB always
stays free. Give the volume more than 1 GB for over 2 million names. A list that does not fit keeps its last good copy, and the log says so. The limit is
about 7 million ordinary names in all.

**Moving from the official image.** Give the volume to 65532 first (below), and delete `gravity_old.db` from it: it is a full copy that
upstream leaves behind, nothing here uses it, and on a small volume it can stop every update for lack of space.

What differs from the official updater is listed in [docs/gravity-design.md](docs/gravity-design.md), section 8.

## Port 53 without root

No capability is needed or added. Tested in CI on 2026-12-22:

- **Bridge networking (supported):** publish host port 53 to container port 1053, as above. Binding port 53 inside the
  container also worked with all capabilities dropped, because Docker lowers the unprivileged port limit in the container's
  own network namespace; other runtimes may not.
- **Host networking:** a non-root process cannot bind a port below 1024, and `--cap-add NET_BIND_SERVICE` does **not** help
  (`failed to create listening socket ... Permission denied`, with and without it). Only an unprivileged port such as the
  default 1053 can work, or the host would have to lower `net.ipv4.ip_unprivileged_port_start` (not tested).

Settings baked in as `ENV` (override by setting the same variable; settings given by environment are read-only in the UI):
`FTLCONF_dns_port=1053`, `FTLCONF_webserver_port=8080o,[::]:8080o,8443os,[::]:8443os`, NTP server and client off, `misc_nice=0`,
per-query log to stderr (`FTLCONF_files_log_dnsmasq=-`). Capabilities added: none.

Verify before running: [docs/VERIFY.md](docs/VERIFY.md).

## How patches arrive

**No update pull request has been observed on this repository.** Central Renovate is self-hosted and no longer runs in dry
run, but it takes on a repository only once `hardening.yaml` is on its default branch, which this one does not have until the
first pull request merges. From then, under the preset at `v0.3.0`, base image, GitHub Actions, FTL, web interface and core
(build-time only) updates are configured to arrive as pull requests. FTL, web and core bumps always wait for a person
(`renovate.json`). They arrive separately, so whoever reviews one checks that upstream released those FTL, web and core versions to run together (KD-009). Upstream
security fixes have to be watched manually (UD-003). Once published, a weekly rebuild picks up DHI base and library
patches and a weekly rescan reports fixable HIGH or CRITICAL findings, but neither can see code compiled into FTL or the web's
JavaScript (KD-003). The web interface's DataTables library is replaced at build time with 1.13.11, because the 1.10.21 that upstream
vendors has a known HIGH advisory; its Bootstrap 3.4.1 is shipped as upstream ships it, with two medium advisories (UD-002).

## Differences from the upstream image

- Built from source at pinned commits; FTL is a static musl binary with libraries from DHI's signed apk repo, readline and
  conntrack/nftset/DBus support off.
- No root, no `capsh`, no bash, curl, git or apk; no cron or logrotate (logs go to stderr or a bounded tmpfs).
- `gravity.sh` is replaced by a Go port (`gravity/`) that needs no shell. No other `pihole` command, no PADD, no `macvendor.db`.
- The web interface's DataTables JavaScript is 1.13.11 instead of the vulnerable 1.10.21 (UD-002).
- Runs as `65532:65532`; a `/etc/pihole` volume created by the upstream image (UID 1000 or root) must be chowned first.

## Licence

This packaging is licensed under EUPL-1.2 ([LICENSE](LICENSE)), matching upstream. Upstream
[pi-hole/FTL](https://github.com/pi-hole/FTL), [pi-hole/web](https://github.com/pi-hole/web) and
[pi-hole/pi-hole](https://github.com/pi-hole/pi-hole), which `gravity/` is derived from, are EUPL-1.2; the image also
contains GPL (dnsmasq fork), LGPL-or-GPL (static Alpine libraries), MIT, BSD (Go) and public-domain code. Licence texts and notices are in the
image at `/usr/share/doc/pihole/`; the source is the public upstream trees at the commits pinned in the
`Dockerfile`, plus this repository (including `vendor-overrides/`). Details and
the obligation-by-obligation record: [docs/LICENSING.md](docs/LICENSING.md).
