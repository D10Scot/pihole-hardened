# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# renovate: datasource=github-tags depName=pi-hole/FTL versioning=loose
ARG APP_VERSION=v6.9.1
ARG APP_COMMIT=c7990ff1a8668670d64315e00875e6111fb554fa
# renovate: component datasource=github-tags depName=pi-hole/web versioning=loose
ARG WEB_VERSION=v6.6.2
ARG WEB_COMMIT=4680a252bcc1a7be4eb3de66069e8dac3eccc2f3
# renovate: component datasource=github-tags depName=pi-hole/pi-hole versioning=loose
ARG CORE_VERSION=v6.7
ARG CORE_COMMIT=f961c0b318cbfdb2e3e628e2f60c35952a915968

# Build stage: DHI Alpine 3.24 dev image (apk repo https://dhi.io/apk/alpine/v3.24/main, DHI signing keys). Everything FTL links
# statically (gmp, nettle, idn2, unistring, mbedtls, musl) comes from that signed repo, instead of the unhashed tarballs
# upstream's ftl-build image downloads.
FROM dhi.io/alpine-base:3.24-dev@sha256:365f091b7e35dbbb30e9c4c4c88a19994ad1d35a6235442053bb765aa343d5a7 AS build
ARG APP_VERSION
ARG APP_COMMIT
ARG WEB_VERSION
ARG WEB_COMMIT
# The CORE_ arguments are declared further down, just before their use, so that a core bump does not recompile FTL.
# Deviation KD-001: package versions are whatever the signed DHI index holds today; the exact set used is recorded in the image
# at /usr/share/doc/pihole/build-apk-packages.txt.
# hadolint ignore=DL3018
RUN set -eux \
 && apk add --no-cache \
      gcc musl-dev make cmake linux-headers git perl bash \
      gmp-dev gmp-static nettle-dev nettle-static \
      libidn2-dev libidn2-static libunistring-dev libunistring-static \
      mbedtls-dev mbedtls-static \
      golang-1.26 strace
# The DHI apk index ships neither xxd nor vim. FTL's build uses xxd -i / -iC -n NAME - / -r -p; this stand-in implements
# exactly those and fails on anything else (tests/xxd-compat.sh compares it with vim's xxd).
# Every later RUN runs under bash with pipefail (bash is installed by the RUN above).
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
COPY --chmod=0755 scripts/xxd.pl /usr/local/bin/xxd
COPY scripts/collect-notices.sh /usr/local/bin/collect-notices
# Fetch the pinned sources; fail unless each tag still resolves to its pinned commit.
WORKDIR /src
RUN set -eux \
 && git clone --depth 1 --branch "${APP_VERSION}" https://github.com/pi-hole/FTL.git ftl \
 && { test "$(git -C ftl rev-parse HEAD)" = "${APP_COMMIT}" || { echo "pin check: FTL tag ${APP_VERSION} resolves to $(git -C ftl rev-parse HEAD), expected APP_COMMIT ${APP_COMMIT}" >&2; false; }; } \
 && git clone --depth 1 --branch "${WEB_VERSION}" https://github.com/pi-hole/web.git web \
 && { test "$(git -C web rev-parse HEAD)" = "${WEB_COMMIT}" || { echo "pin check: web tag ${WEB_VERSION} resolves to $(git -C web rev-parse HEAD), expected WEB_COMMIT ${WEB_COMMIT}" >&2; false; }; }
# Static FTL. Optional dnsmasq features that would link extra libraries are turned off explicitly (readline also drops
# GPL-3.0 code and only served the interactive pihole-FTL lua/sqlite3 shells). The configure output is checked so that a
# missing mbedtls cannot silently produce a build without TLS. (A missing gmp, nettle or idn2 already makes CMake fail
# with NOTFOUND at generate time, observed with idn2 in the no-idn break-check.)
WORKDIR /src/ftl
RUN set -eux \
 && GIT_HASH="$(git rev-parse --short=8 HEAD)" \
 && GIT_DATE="$(git show -s --date=short --format=%ai HEAD)" \
 && CI_ARCH="$(uname -m)" \
 && export STATIC=true GIT_BRANCH=master GIT_TAG="${APP_VERSION}" GIT_VERSION="${APP_VERSION}" GIT_HASH GIT_DATE CI_ARCH \
 && cmake -S . -B /build -DSTATIC=true -DUSE_READLINE=OFF -DUSE_CONNTRACK=OFF -DUSE_NFTSET=OFF -DUSE_DBUS=OFF 2>&1 | tee /tmp/cmake.log \
 && { grep -q 'Compiling statically linked executable' /tmp/cmake.log || { echo "configure check: FTL is not configured as a static executable" >&2; false; }; } \
 && { grep -q 'Building FTL with TLS support: YES' /tmp/cmake.log || { echo "configure check: FTL configured without TLS (mbedtls not found)" >&2; false; }; } \
 && cmake --build /build -- -j"$(nproc)" \
 && /build/pihole-FTL verify \
 && /build/pihole-FTL version \
 && readelf -lW /build/pihole-FTL > /tmp/program-headers.txt \
 && grep -q 'LOAD' /tmp/program-headers.txt \
 && { ! grep -q 'INTERP' /tmp/program-headers.txt || { echo "link check: pihole-FTL has a dynamic interpreter (not static)" >&2; false; }; }
# Root filesystem pieces for the final stage. The web interface is copied, not built: upstream's web tree has no build step,
# and package.json / package-lock.json there are lint tooling that is deliberately not shipped.
RUN set -eux \
 && mkdir -p /out/ro/usr/bin /out/ro/etc /out/ro/var/www/html/admin /out/rw/etc/pihole /out/rw/var/log/pihole /out/doc \
 && install -m 0755 /build/pihole-FTL /out/ro/usr/bin/pihole-FTL \
 && cp -a /src/web/*.lp /src/web/img /src/web/scripts /src/web/style /src/web/vendor /out/ro/var/www/html/admin/ \
 && printf 'root:x:0:0:root:/nonexistent:/sbin/nologin\npihole:x:65532:65532:pihole:/nonexistent:/sbin/nologin\n' > /out/ro/etc/passwd \
 && printf 'root:x:0:\npihole:x:65532:\n' > /out/ro/etc/group \
 && test -f /out/ro/var/www/html/admin/index.lp && test -d /out/ro/var/www/html/admin/vendor \
 && { test -z "$(find /out/ro/var/www/html/admin -name 'package*.json')" || { echo "web check: lint tooling package*.json would ship in the image" >&2; false; }; }
# UD-002: replace upstream's vendored DataTables 1.10.21 JavaScript with 1.13.11. This is the one change made to the web tree.
COPY scripts/replace-datatables.sh /usr/local/bin/replace-datatables
COPY vendor-overrides/datatables/ /src/vendor-overrides/datatables/
RUN set -eux \
 && sh /usr/local/bin/replace-datatables /src/vendor-overrides/datatables /out/ro/var/www/html/admin /out/doc/licenses
# pi-hole core: the SQL scripts that gravity/ embeds, and its licence. Nothing else of it is used. gravity/ is a port of
# two of its shell scripts, so a change in either stops the build until someone has compared the port again.
ARG CORE_VERSION
ARG CORE_COMMIT
WORKDIR /src
RUN set -eux \
 && git clone --depth 1 --branch "${CORE_VERSION}" https://github.com/pi-hole/pi-hole.git core \
 && { test "$(git -C core rev-parse HEAD)" = "${CORE_COMMIT}" || { echo "pin check: core tag ${CORE_VERSION} resolves to $(git -C core rev-parse HEAD), expected CORE_COMMIT ${CORE_COMMIT}" >&2; false; }; } \
 && { printf '%s  %s\n' \
        642a2a29a98dc7aa5027280bc42b5111154054d37e234a10bcf86ff04daa2f1c core/gravity.sh \
        a1736eb095518a5e7812a2b16028c8f24b46ac3969ecb95bd0e68075bb7a1197 core/advanced/Scripts/database_migration/gravity-db.sh \
      | sha256sum -c - || { echo "port check: core ${CORE_VERSION} changed gravity.sh or gravity-db.sh. Compare gravity/ (the Go port) with the new scripts, then record their SHA-256 here and the version in docs/gravity-design.md" >&2; false; }; }
# Licence notices (STANDARD 9.1): upstream licence files, notices kept only in source headers, the build-time apk set and
# component versions. LICENSE texts for the GPL-2.0, LGPL-3.0 and Apache-2.0 alternatives of the apk libraries come from the repo.
COPY notices/ /out/doc/licenses/
RUN set -eux \
 && sh /usr/local/bin/collect-notices /src/ftl /src/web /out/doc/licenses /src/core "$(go env GOROOT)" \
 && printf 'Corresponding source for this image (EUPL-1.2 Art. 5, GPL, LGPL):\n\npi-hole/FTL  %s  commit %s  https://github.com/pi-hole/FTL\npi-hole/web  %s  commit %s  https://github.com/pi-hole/web\npi-hole/pi-hole  %s  commit %s  https://github.com/pi-hole/pi-hole\nBuild recipe: https://github.com/D10Scot/pihole-hardened (Dockerfile, scripts/, gravity/)\nNo source patch to FTL is applied. In pi-hole/web, one file is replaced (modified 2026-12-23): vendor/datatables/datatables.min.js is DataTables 1.13.11\n(datatables.net and datatables.net-bs, MIT licence, unmodified minified files) plus pihole-compat.js from the build recipe\n(EUPL-1.2, one line restoring the processing text), instead of 1.10.21. The stylesheet beside it\nis upstream 1.10.21, unchanged, because the Pi-hole themes are written for it. The main visible difference: the arrow on the\nsorted column is dimmer. Files and provenance: vendor-overrides/datatables/ in the build recipe.\n/usr/local/bin/pihole is built from gravity/, a Go port of pi-hole gravity.sh (EUPL-1.2).\nSource of the statically linked libraries (versions in build-apk-packages.txt) is not bundled; it is offered in writing below.\n\n' \
      "${APP_VERSION}" "${APP_COMMIT}" "${WEB_VERSION}" "${WEB_COMMIT}" "${CORE_VERSION}" "${CORE_COMMIT}" > /out/doc/SOURCE.txt \
 && cat /out/doc/licenses/WRITTEN-OFFER.txt >> /out/doc/SOURCE.txt \
 && apk list -I 2>/dev/null | sort > /out/doc/build-apk-packages.txt \
 && { test -s /out/doc/build-apk-packages.txt || { echo "apk list check: build-apk-packages.txt is empty" >&2; false; }; } \
 && { grep -q '^mbedtls-static-' /out/doc/build-apk-packages.txt || { echo "apk list check: mbedtls-static is not in the recorded package set" >&2; false; }; }
# gravity/: the pihole command. Vet and all tests run without network against the FTL built above, then the static
# build. Kept last in this stage so that a change under gravity/ does not invalidate the FTL compile layer.
COPY scripts/gravity-sql.sh /usr/local/bin/gravity-sql
WORKDIR /src/gravity
COPY gravity/ ./
# The SQL scripts come from the pinned clone only: gravity-sql removes whatever the context carried in sql/.
RUN --network=none set -eux \
 && sh /usr/local/bin/gravity-sql /src/core /src/gravity/sql \
 && export CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off GOFLAGS=-mod=readonly PIHOLE_FTL=/build/pihole-FTL GRAVITY_SQL=/src/gravity/sql \
 && go version \
 && go vet ./... \
 && go test -count=1 ./... \
 && go build -trimpath -buildvcs=false -o /build/gravity . \
 && install -D -m 0755 /build/gravity /out/ro/usr/local/bin/pihole

FROM dhi.io/static:20261020-musl-alpine3.24@sha256:1fedb2a0c3f6cc63916c42a94447ee936bfb73f877ce8904cb7acf76ae2466de
ARG APP_VERSION
ARG APP_COMMIT
ARG WEB_VERSION
ARG WEB_COMMIT
LABEL org.opencontainers.image.source="https://github.com/D10Scot/pihole-hardened" \
      org.opencontainers.image.title="pihole" \
      org.opencontainers.image.description="Unofficial hardened Pi-hole FTL and web interface. Not affiliated with Pi-hole LLC." \
      org.opencontainers.image.licenses="EUPL-1.2 AND (GPL-2.0-only OR GPL-3.0-only) AND GPL-2.0-or-later AND LGPL-3.0-or-later AND Apache-2.0 AND MIT AND BSD-3-Clause" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.revision="${APP_COMMIT}" \
      io.github.d10scot.pihole.web.version="${WEB_VERSION}" \
      io.github.d10scot.pihole.web.revision="${WEB_COMMIT}"
COPY --from=build /out/ro/ /
# Named one by one: copying the tree at / would hand /etc, /var and /var/log to the image's user as well.
COPY --from=build --chown=65532:65532 /out/rw/etc/pihole/ /etc/pihole/
COPY --from=build --chown=65532:65532 /out/rw/var/log/pihole/ /var/log/pihole/
COPY --from=build /out/doc/ /usr/share/doc/pihole/
USER 65532:65532
# Hardened defaults, baked in so the published image behaves as smoke-tested. DNS and the web interface listen on
# unprivileged ports (map host 53 to 1053), so no capability is needed. NTP server/client and nice are off: they would
# need NET_BIND_SERVICE, SYS_TIME and SYS_NICE. Per-query log lines go to stderr (docker log rotation applies).
# Fail closed (KD-014): upstream's image generates a random web password when none is set; this image does not.
# A non-empty pwhash that is not a valid hash can never match a password, so the web interface and API refuse every login
# until the operator sets FTLCONF_webserver_api_password (FTL then computes the hash and replaces this value; tests/smoke.sh).
ENV TZ=UTC \
    FTLCONF_dns_port=1053 \
    FTLCONF_webserver_port=8080o,[::]:8080o,8443os,[::]:8443os \
    FTLCONF_ntp_ipv4_active=false \
    FTLCONF_ntp_ipv6_active=false \
    FTLCONF_ntp_sync_active=false \
    FTLCONF_misc_nice=0 \
    FTLCONF_files_log_dnsmasq=- \
    FTLCONF_webserver_api_pwhash=locked-set-FTLCONF_webserver_api_password
EXPOSE 1053/tcp 1053/udp 8080/tcp 8443/tcp
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
  CMD ["/usr/bin/pihole-FTL", "wait-for", "FTL started on", "/var/log/pihole/FTL.log", "1", "0"]
# Prepares the gravity database, leaves a first update running and then becomes "pihole-FTL no-daemon" (gravity/).
ENTRYPOINT ["/usr/local/bin/pihole", "start"]
