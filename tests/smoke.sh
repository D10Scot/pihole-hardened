#!/bin/bash
# Extra probes, run by the central smoke job against the already-running hardened container (read-only rootfs, all caps
# dropped, UID 65532, ports 1053/8080/8443 mapped on 127.0.0.1). The image has no shell or dig, so DNS and TLS are probed
# from the runner, and the binary's own checks are run with `docker exec`.
set -eu

# 1. The binary's embedded self-checksum still verifies in the final image, and the version matches the pinned tag.
docker exec "${CONTAINER}" /usr/bin/pihole-FTL verify
want=$(docker inspect -f '{{index .Config.Labels "org.opencontainers.image.version"}}' "${CONTAINER}")
got=$(docker exec "${CONTAINER}" /usr/bin/pihole-FTL version)
[ "${got}" = "${want}" ] || { echo "FTL version '${got}' != image label '${want}'" >&2; exit 1; }

# 2. The healthcheck command works under the hardened flags (a log probe, no shell involved).
docker exec "${CONTAINER}" /usr/bin/pihole-FTL wait-for "FTL started on" /var/log/pihole/FTL.log 5 0 \
  || { echo "healthcheck probe: wait-for did not find the FTL started line within 5s" >&2; exit 1; }

# 3. DNS over TCP on the mapped high port: the built-in name pi.hole must resolve without any upstream.
python3 -I - <<'PY'
import socket, struct
q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"\x02pi\x04hole\x00" + b"\x00\x01\x00\x01"
s = socket.create_connection(("127.0.0.1", 1053), timeout=5)
s.sendall(struct.pack(">H", len(q)) + q)
n = struct.unpack(">H", s.recv(2))[0]
r = b""
while len(r) < n:
    c = s.recv(n - len(r))
    if not c:
        raise SystemExit("DNS: connection closed early")
    r += c
rcode = r[3] & 0x0F
ancount = struct.unpack(">H", r[6:8])[0]
print("DNS pi.hole: rcode", rcode, "answers", ancount)
if r[:2] != b"\x12\x34" or rcode != 0 or ancount < 1:
    raise SystemExit("DNS: pi.hole did not resolve (rcode %d, answers %d)" % (rcode, ancount))
PY

# 4. TLS: FTL generated its self-signed certificate at start (mbedtls linked in) and serves it on 8443.
python3 -I - <<'PY'
import socket, ssl
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
with socket.create_connection(("127.0.0.1", 8443), timeout=5) as raw:
    with ctx.wrap_socket(raw) as s:
        print("TLS ok:", s.version())
PY

# 5. The API answers (unauthenticated login-info endpoint) with JSON.
python3 -I - <<'PY'
import json, urllib.request
with urllib.request.urlopen("http://127.0.0.1:8080/api/info/login", timeout=5) as r:
    body = json.load(r)
print("api/info/login:", sorted(body))
PY

# 6. Fail closed (KD-014): with no password configured, nothing can log in and the API refuses unauthenticated calls.
here=$(dirname "$0")
python3 -I "${here}/api_auth.py" 8080 refuse smoke-pw-1

# 7. Setting FTLCONF_webserver_api_password overrides the locked default: a second container, same hardened flags.
other="${CONTAINER}-pw"
trap 'docker rm -f -v "${other}" >/dev/null 2>&1 || true' EXIT
docker rm -f -v "${other}" >/dev/null 2>&1 || true
docker run -d --name "${other}" --read-only --tmpfs /etc/pihole:size=16m,uid=65532,gid=65532 \
  --tmpfs /var/log/pihole:size=32m,mode=1777 --tmpfs /run:size=4m,mode=1777 --tmpfs /tmp:size=64m,mode=1777 \
  --cap-drop ALL --security-opt no-new-privileges=true --user 65532:65532 --pids-limit 512 --memory 1g \
  -e FTLCONF_webserver_api_password=smoke-pw-1 -p 127.0.0.1:18080:8080 "${IMAGE}" >/dev/null
for _ in $(seq 1 60); do
  python3 -I -c 'import urllib.request,sys; urllib.request.urlopen("http://127.0.0.1:18080/admin/login", timeout=2)' 2>/dev/null && break
  sleep 1
done
python3 -I "${here}/api_auth.py" 18080 accept smoke-pw-1 || { docker logs --tail 30 "${other}" >&2; exit 1; }

# 8. Licence material ships: the written source offer and the musl notice (docker cp works on the stopped-shell-less image).
docker cp "${CONTAINER}:/usr/share/doc/pihole/SOURCE.txt" - | grep -aq 'WRITTEN OFFER FOR SOURCE CODE' \
  || { echo "licence check: SOURCE.txt lacks the written source offer" >&2; exit 1; }
docker cp "${CONTAINER}:/usr/share/doc/pihole/licenses/musl-COPYRIGHT.txt" - | grep -aq 'Rich Felker' \
  || { echo "licence check: musl COPYRIGHT notice missing from the image" >&2; exit 1; }

# 9. The gravity updater on the finished image (docs/gravity-design.md section 7): its own network, list and DNS
# servers, and containers, all removed again.
python3 -I "${here}/gravity_smoke.py"
