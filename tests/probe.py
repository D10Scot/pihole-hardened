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

sh("sysctl", "net.ipv4.ip_unprivileged_port_start")
print("=== A: defaults only")
run("a", ["-p", "127.0.0.1:2053:1053/udp", "-p", "127.0.0.1:2053:1053/tcp"]); queries("A-defaults", 2053); logs("a")
print("=== A2: listeningMode ALL, no upstream")
run("a2", ["-e", "FTLCONF_dns_listeningMode=ALL", "-p", "127.0.0.1:2057:1053/udp", "-p", "127.0.0.1:2057:1053/tcp"]); queries("A2-noupstream", 2057)
print("=== B: upstream + password, named volume, no gravity")
sh("docker", "volume", "rm", "-f", "pv", show=False)
# a named volume takes the ownership of the image directory on first mount
B = ["-e", "FTLCONF_dns_listeningMode=ALL", "-e", "FTLCONF_dns_upstreams=1.1.1.1", "-e", "FTLCONF_webserver_api_password=pw",
     "-e", 'FTLCONF_dns_hosts=10.9.8.7 printer.lan', "-p", "127.0.0.1:2058:1053/udp", "-p", "127.0.0.1:2058:1053/tcp", "-p", "127.0.0.1:18090:8080"]
run("b", B, vol="pv"); queries("B-nogravity", 2058); logs("b")
def session():
    st, body = api(18090, "POST", "/api/auth", {"password": "pw"}); return json.loads(body)["session"]["sid"]
def apiprobe(label):
    s = session()
    for m, p, body in [("GET", "/api/lists", None), ("GET", "/api/domains", None), ("GET", "/api/groups", None), ("GET", "/api/clients", None),
                       ("POST", "/api/domains/deny/exact", {"domain": "example.org"}), ("GET", "/api/dns/blocking", None), ("GET", "/api/stats/summary", None)]:
        print("PROBE", label, m, p, api(18090, m, p, body, s))
    time.sleep(4)
    print("PROBE", label, "after deny example.org udp", q(2058, "example.org"))
    print("PROBE", label, "POST /api/action/gravity", api(18090, "POST", "/api/action/gravity", None, s))
apiprobe("B-nogravity")
print("=== C: external gravity job with the official image on the same volume")
job = ("set -x; /opt/pihole/gravity.sh --newdb && /opt/pihole/gravity.sh --addadlist '%s' && pihole -g; rc=$?; "
       "chown -R 65532:65532 /etc/pihole; ls -ln /etc/pihole; exit $rc") % LIST
sh("docker", "run", "--rm", "-v", "pv:/etc/pihole", "-e", "FTLCONF_dns_upstreams=1.1.1.1", "--entrypoint", "bash", OFFICIAL, "-c", job)
time.sleep(10); queries("C-afterjob", 2058); apiprobe("C-afterjob"); logs("b", "WARNING|ERR|gravity")
sh("docker", "restart", "pr-b"); time.sleep(8); queries("C-restarted", 2058)
print("=== D: privileged ports")
run("d1", ["-e", "FTLCONF_dns_listeningMode=ALL", "-e", "FTLCONF_dns_port=53", "-p", "127.0.0.1:2059:53/udp", "-p", "127.0.0.1:2059:53/tcp"])
print("PROBE bridge-53-nocap", q(2059, "pi.hole")); logs("d1")
for name, extra in [("d2", []), ("d3", ["--cap-add", "NET_BIND_SERVICE"])]:
    sh("docker", "rm", "-f", "pr-a", "pr-a2", "pr-b", "pr-d1", "pr-d2", show=False)
    run(name, ["--network", "host", "-e", "FTLCONF_dns_listeningMode=ALL", "-e", "FTLCONF_dns_port=54", "-e", "FTLCONF_webserver_port=18091o", *extra])
    print("PROBE host-54", "cap" if extra else "nocap", q(54, "pi.hole")); logs(name)
sh("docker", "rm", "-f", "pr-d2", "pr-d3", show=False)
