import json, socket, struct, subprocess, sys, time, urllib.request, urllib.error
IMAGE = sys.argv[1]
OFFICIAL = "pihole/pihole:2026.12.0@sha256:dfc42061ef48df869b8ac128ff7a5d4af021d113419ac1458995f100f870d026"
LIST = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
def sh(*a, show=True):
    r = subprocess.run(a, capture_output=True, text=True)
    if show: print("$", " ".join(a)[:300], "-> rc", r.returncode, "\n", (r.stdout + r.stderr)[-2500:])
    return r
def q(port, name, proto="udp", qtype=1):
    m = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">HH", qtype, 1)
    try:
        if proto == "udp":
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5); s.sendto(m, ("127.0.0.1", port)); r = s.recv(4096)
        else:
            s = socket.create_connection(("127.0.0.1", port), timeout=5); s.sendall(struct.pack(">H", len(m)) + m); r = s.recv(4096)[2:]
        ans = struct.unpack(">H", r[6:8])[0]
        last = socket.inet_ntoa(r[-4:]) if ans and qtype == 1 else "-"
        return "rcode=%d answers=%d last=%s" % (r[3] & 15, ans, last)
    except Exception as e:
        return "ERR %r" % e
def queries(label, port):
    for n in ["pi.hole", "example.com", "doubleclick.net", "use-application-dns.net", "example.org", "printer.lan"]:
        print("PROBE", label, n, "udp", q(port, n))
    print("PROBE", label, "pi.hole tcp", q(port, "pi.hole", "tcp"))
HARD = ["--read-only", "--tmpfs", "/var/log/pihole:size=32m,mode=1777", "--tmpfs", "/run:size=4m,mode=1777", "--tmpfs", "/tmp:size=64m,mode=1777",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges=true", "--user", "65532:65532"]
def run(name, extra, vol=None, image=IMAGE):
    name = "pr-" + name
    v = ["-v", vol + ":/etc/pihole"] if vol else ["--tmpfs", "/etc/pihole:size=64m,uid=65532,gid=65532"]
    sh("docker", "rm", "-f", name, show=False)
    sh("docker", "run", "-d", "--name", name, *HARD, *v, *extra, image)
    time.sleep(8)
    sh("docker", "inspect", "-f", "PROBE running={{.State.Running}}", name)
def logs(name, pat="WARNING|ERR|gravity|Permission|listen|port|blocking"):
    name = "pr-" + name
    sh("sh", "-c", "docker logs %s 2>&1 | grep -E '%s' | head -30; docker exec %s /usr/bin/pihole-FTL wait-for 'zzz-never' /var/log/pihole/FTL.log 1 0 >/dev/null 2>&1; docker cp %s:/var/log/pihole/FTL.log - 2>/dev/null | grep -aE '%s' | head -30" % (name, pat, name, name, pat))
def api(port, method, path, body=None, sid=None):
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path), method=method, data=None if body is None else json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    if sid: req.add_header("sid", sid)
    try:
        with urllib.request.urlopen(req, timeout=60) as r: return r.status, r.read().decode()[:900]
    except urllib.error.HTTPError as e: return e.code, e.read().decode()[:900]
    except Exception as e: return "ERR", repr(e)


def ip(name): return sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", "pr-" + name, show=False).stdout.strip()
for srv in ["1.1.1.1", "8.8.8.8"]:
    m = struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00\x00\x01\x00\x01"
    try:
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(5); c.sendto(m, (srv, 53)); r = c.recv(4096); print("PROBE runner->", srv, "rcode", r[3] & 15)
    except Exception as e: print("PROBE runner->", srv, "ERR", repr(e))
run("up", ["-e", "FTLCONF_dns_listeningMode=ALL", "-e", "FTLCONF_dns_hosts=10.1.2.3 upstream-test.example"])
run("fw", ["-e", "FTLCONF_dns_listeningMode=ALL", "-e", "FTLCONF_dns_upstreams=%s#1053" % ip("up"), "-p", "127.0.0.1:2060:1053/udp", "-p", "127.0.0.1:2060:1053/tcp"])
print("PROBE hermetic-forward udp", q(2060, "upstream-test.example")); print("PROBE hermetic-forward tcp", q(2060, "upstream-test.example", "tcp"))
for n, srv in enumerate(["1.1.1.1", "8.8.8.8"]):
    run("pub%d" % n, ["-e", "FTLCONF_dns_listeningMode=ALL", "-e", "FTLCONF_dns_upstreams=" + srv, "-p", "127.0.0.1:%d:1053/udp" % (2070 + n)])
    for i in range(3): print("PROBE public-forward", srv, q(2070 + n, "example.com"))
    logs("pub%d" % n, "WARNING|ERR|example.com|upstream|forward")
# repeat gravity job: seed once, then update an existing database
sh("docker", "volume", "rm", "-f", "pv2", show=False)
run("g", ["-e", "FTLCONF_dns_listeningMode=ALL", "-p", "127.0.0.1:2080:1053/udp"], vol="pv2")
seed = "/opt/pihole/gravity.sh --newdb && /opt/pihole/gravity.sh --addadlist '%s' && pihole -g; rc=$?; chown -R 65532:65532 /etc/pihole; exit $rc" % LIST
update = "pihole -g; rc=$?; chown -R 65532:65532 /etc/pihole; ls -ln /etc/pihole; exit $rc"
for label, job in [("seed", seed), ("update", update)]:
    r = sh("docker", "run", "--rm", "-v", "pv2:/etc/pihole", "--entrypoint", "bash", OFFICIAL, "-c", job)
    time.sleep(10); print("PROBE job", label, "rc", r.returncode, "doubleclick", q(2080, "doubleclick.net"), "pi.hole", q(2080, "pi.hole"))
logs("g", "WARNING|ERR|gravity")
