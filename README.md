# pihole-hardened

- **Mode:** S (source build)
- **SLSA claim:** Designed for L3, not observed: no image has been published and verified yet.
- **Image:** `ghcr.io/d10scot/pihole`

**Unofficial.** Not affiliated with or endorsed by Pi-hole LLC. "Pi-hole" and "FTLDNS" are trademarks of Pi-hole LLC.

Hardened, rebuilt-from-source packaging of [Pi-hole](https://pi-hole.net) FTL (v6.9, static musl build) and the v6.6.1 web
interface, built by the central pipeline in [D10Scot/hardened-images](https://github.com/D10Scot/hardened-images). Runs as
`65532:65532` on a read-only root filesystem with all capabilities dropped, on the Docker Hardened Images `static` base (no
shell, no package manager). amd64 and arm64 are both built natively.

**Set a password.** Unlike upstream's image, nothing generates one. Instead the default is locked: without
`FTLCONF_webserver_api_password` every login is refused and the API answers 401 (known-defects KD-014). The examples below set
it and bind the web ports to 127.0.0.1. The locked default is an environment setting, so a password stored in `pihole.toml`
(for example on a migrated volume) is ignored: set the variable.

**What is not in the image:** gravity (blocklist building) needs bash and is not included, so there is no ad blocking until a
`gravity.db` exists in `/etc/pihole`; DHCP server mode is unsupported; the `pihole` CLI is absent. See
[docs/known-defects.md](docs/known-defects.md) KD-004, KD-007, KD-008.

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
      FTLCONF_webserver_api_password: "change-me"
volumes:
  pihole-etc:
```

Settings baked in as `ENV` (override by setting the same variable; settings given by environment are read-only in the UI):
`FTLCONF_dns_port=1053`, `FTLCONF_webserver_port=8080o,[::]:8080o,8443os,[::]:8443os`, NTP server and client off, `misc_nice=0`,
per-query log to stderr (`FTLCONF_files_log_dnsmasq=-`). Capabilities added: none.

Verify before running: [docs/VERIFY.md](docs/VERIFY.md).

## How patches arrive

Renovate (shared preset `renovate/image.json`) opens pull requests for base digests, FTL, web and GitHub Actions after a 7-day
minimum release age. Base digest bumps automerge once the required checks are green. FTL and web release together and are bumped
in one grouped PR that always waits for review, because upstream ships security fixes in minor releases (known-defects UD-003,
KD-009). A weekly rebuild (Mondays 03:00 UTC) picks up current DHI base and apk library patches, and a weekly rescan opens an
issue for any fixable HIGH or CRITICAL finding.

## Differences from the upstream image

- Built from source at pinned commits; FTL is a static musl binary with libraries from DHI's signed apk repo, readline and
  conntrack/nftset/DBus support off.
- No root, no `capsh`, no bash, curl, git or apk; no cron or logrotate (logs go to stderr or a bounded tmpfs).
- No gravity, no `pihole` CLI, no PADD, no `macvendor.db` (see known-defects).
- Runs as `65532:65532`; a `/etc/pihole` volume created by the upstream image (UID 1000 or root) must be chowned first.

## Licence

This packaging is licensed under EUPL-1.2 ([LICENSE](LICENSE)), matching upstream. Upstream
[pi-hole/FTL](https://github.com/pi-hole/FTL) and [pi-hole/web](https://github.com/pi-hole/web) are EUPL-1.2; the image also
contains GPL (dnsmasq fork), LGPL-or-GPL (static Alpine libraries), MIT and public-domain code. Licence texts and notices are in the
image at `/usr/share/doc/pihole/`; the source is the public upstream tree at the commits pinned in the `Dockerfile`. Details and
the obligation-by-obligation record: [docs/LICENSING.md](docs/LICENSING.md).
