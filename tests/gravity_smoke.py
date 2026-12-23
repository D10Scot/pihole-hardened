"""Tests of the finished image's gravity updater: docs/gravity-design.md section 7 (S1 to S8).

Run by tests/smoke.sh with IMAGE set. Arguments, if any, name the scenarios to run (for work on the tests; smoke.sh
passes none). Exit 0: everything ran and passed. 1: a test failed. 3: nothing failed, but this platform cannot run
some part (never on a Linux Docker host), which is named.
"""
import concurrent.futures
import json
import os
import re
import secrets
import signal
import sys
import threading
import time
import traceback
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True

from gravity_lib import PIHOLE, TMPFS, Failure, Host, Scenario, docker, engine_create, wait  # noqa: E402
from gravity_servers import (BLOCKED_A, UPSTREAM_A, DnsServer, Listener, Route, dns_query,  # noqa: E402
                             make_certs)

BLOCK, ALLOW = 0, 1
BUSY = "Another gravity run is in progress"
REFUSED = "the list's host has only addresses that are not allowed"
PLAIN_HTTP = "plain http is refused unless the host is named in PIHOLE_GRAVITY_ALLOW_HTTP_HOSTS"


def names(*short):
    return ["%s.up.smoketest" % s for s in short]


def hosts_list(*entries):
    return ("".join("%s\n" % e for e in entries)).encode()


def generated(count, label):
    return "".join("d%07d.%s.up.smoketest\n" % (i, label) for i in range(count)).encode()


class Suite:
    def __init__(self, image):
        self.host = Host(image, secrets.token_hex(3))
        self.not_run = []
        self.listeners = []

    def setup(self):
        self.host.setup()
        self.certs = make_certs(self.host.tmp.name, sorted({self.host.reach, "127.0.0.1"}))
        self.routes = {}
        self.https = self.listener(tls=self.certs["good"])
        self.http = self.listener()
        self.wrong_cert = self.listener(tls=self.certs["bad"])
        self.named = (("HTTPS", self.https), ("plain HTTP", self.http), ("untrusted certificate", self.wrong_cert))
        self.dns = DnsServer(self.host.listen)

    def listener(self, tls=None, address=None):
        listener = Listener(self.routes, address or self.host.listen, tls)
        self.listeners.append(listener)
        return listener

    def server_report(self):
        """What the list servers saw, to tell a fault in the test's surroundings from one in the updater."""
        lines = ["list server, %s, port %d: %d connections, %d requests, %d TLS handshake errors%s" % (
            what, x.port, x.connections, len(x.requests), len(x.handshake_errors),
            "".join("\n    " + e for e in x.handshake_errors[-3:])) for what, x in self.named]
        lines.append("0 connections to a server that should have been asked: the container did not reach the runner "
                     "(network or firewall). Handshake errors on the HTTPS server: it does not trust the test CA "
                     "(SSL_CERT_FILE or its mount). The untrusted-certificate server is meant to have them.")
        return "\n".join(lines)

    def url(self, path, listener=None, scheme="https", userinfo="", query=""):
        listener = listener or self.https
        return "%s://%s%s:%d%s%s" % (scheme, userinfo, self.host.reach, listener.port, path, query)

    def serve(self, path, body, **kw):
        self.routes[path] = Route(body, **kw)
        return self.url(path)

    def scenario(self, key):
        return Scenario(self.host, key, self.certs["ca"], "%s#%d" % (self.host.reach, self.dns.port))

    def close(self):
        for listener in self.listeners:
            listener.close()
        if hasattr(self, "dns"):
            self.dns.close()
        self.host.cleanup()


# S1: block, unlisted, allowlist wins, ABP. Also the files this work added to the image.
def s1(suite, s, log):
    block = suite.serve("/s1/block", hosts_list(
        "0.0.0.0 %s" % names("blocked")[0], names("by-domain-allow")[0], names("by-list-allow")[0],
        "||%s^" % names("abp")[0]))
    allow = suite.serve("/s1/allow", hosts_list(*names("by-list-allow")))
    s.seed([(block, BLOCK), (allow, ALLOW)])
    p = s.start()
    p.expect(blocked=names("blocked", "by-domain-allow"))
    p.api("POST", "/api/domains/allow/exact", {"domain": names("by-domain-allow")[0]})
    p.wait_answer(names("by-domain-allow")[0], UPSTREAM_A)
    p.expect(blocked=names("blocked", "abp", "sub.abp", "deep.sub.abp"),
             upstream=names("unlisted", "notabp", "by-domain-allow", "by-list-allow"))
    shipped_files(p)


def shipped_files(p):
    status, body = p.request("GET", "/admin/vendor/datatables/datatables.min.js")
    if status != 200:
        raise Failure("GET datatables.min.js returned %d" % status)
    versions = set(re.findall(rb"DataTables (\d+\.\d+\.\d+)", body))
    if b"1.13.11" not in versions or any(v.startswith(b"1.10.") for v in versions):
        raise Failure("the served datatables.min.js names DataTables %s, expected 1.13.11" % sorted(versions))
    doc = "/usr/share/doc/pihole"
    for path, needle in ((doc + "/licenses/Go-BSD-3-Clause.txt", "Copyright 2009 The Go Authors"),
                         (doc + "/licenses/core-EUPL-1.2.txt", "European Union Public Licence"),
                         (doc + "/SOURCE.txt", "https://github.com/pi-hole/pi-hole"),
                         (doc + "/SOURCE.txt", "/usr/local/bin/pihole is built from gravity/")):
        content = p.host.read_file(p.name, path).decode("utf-8", "replace")
        if needle.lower() not in content.lower():
            raise Failure("licence check: %s does not contain %r" % (path, needle))
    line = re.search(r"^pi-hole/pi-hole\s+v\S+\s+commit [0-9a-f]{40}\s",
                     p.host.read_file(p.name, doc + "/SOURCE.txt").decode("utf-8", "replace"), re.M)
    if not line:
        raise Failure("licence check: SOURCE.txt has no core line with a version and a commit")


def backdate(p):
    """Makes the last update two hours old: the scheduler skips its first run if it is under an hour old."""
    p.sql("UPDATE info SET value = value - 7200 WHERE property = 'updated';")


def start_scheduler(suite, s):
    """The second container, with `pihole scheduler-health` as its health check."""
    name = s.container("scheduler")
    env = s.env()[1::2]
    engine_create(name, {
        "Image": suite.host.image, "User": "65532:65532", "Env": env,
        "Entrypoint": [PIHOLE], "Cmd": ["scheduler"],
        "Healthcheck": {"Test": ["CMD", PIHOLE, "scheduler-health"], "Interval": 10**9, "Timeout": 5 * 10**9,
                        "StartPeriod": 0, "Retries": 3},
        "HostConfig": {"ReadonlyRootfs": True, "Binds": [s.volume + ":/etc/pihole", s.ca + ":/smoke-ca.pem:ro"],
                       "Tmpfs": TMPFS, "CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges=true"],
                       "PidsLimit": 512, "Memory": 1 << 30, "MemorySwap": 1 << 30, "NetworkMode": suite.host.net},
    })
    docker("start", name)
    return name


def health(name):
    state = json.loads(docker("inspect", "-f", "{{json .State}}", name).stdout)
    log = (state.get("Health") or {}).get("Log") or [{}]
    return (state.get("Health") or {}).get("Status"), log[-1].get("Output", "").strip()


# S2: a changed list reaches the running FTL through the scheduler container.
def s2(suite, s, log):
    url = suite.serve("/s2/list", hosts_list(*names("v1", "kept")))
    s.seed([(url, BLOCK)])
    p = s.start()
    p.expect(blocked=names("v1", "kept"), upstream=names("v2"))
    started = p.inspect("{{.State.StartedAt}} {{.State.Pid}} {{.RestartCount}}")
    suite.serve("/s2/list", hosts_list(*names("v2", "kept")))
    backdate(p)
    before = len(suite.https.requests_for("/s2/list"))
    time.sleep(1.5)
    p.expect(blocked=names("v1", "kept"), upstream=names("v2"))
    if len(suite.https.requests_for("/s2/list")) != before:
        raise Failure("the list was fetched before the scheduler was started, so the test proves nothing")

    scheduler = start_scheduler(suite, s)
    p.wait_answer(names("v2")[0], BLOCKED_A, timeout=60)
    p.wait_answer(names("v1")[0], UPSTREAM_A)
    p.expect(blocked=names("v2", "kept"), upstream=names("v1"))
    if p.inspect("{{.State.StartedAt}} {{.State.Pid}} {{.RestartCount}}") != started:
        raise Failure("FTL was restarted; the change must reach the running process")
    last = []

    def healthy():
        last[:] = health(scheduler)
        return last[0] == "healthy" and "last successful update" in last[1]

    try:
        wait("healthy scheduler container that records its update", 30, healthy, interval=0.5)
    except Failure as e:
        raise Failure("%s; health is %s" % (e, last)) from None
    log("scheduler-health: %s" % last[1])
    # And it is a check, not a constant: beside no scheduler the same command says unhealthy.
    r = docker("exec", p.name, PIHOLE, "scheduler-health", check=False)
    if r.returncode == 0:
        raise Failure("scheduler-health succeeded in a container that runs no scheduler: %s" % r.stdout)


# S3: the list host fails.
def s3(suite, s, log):
    old = suite.serve("/s3/old", hosts_list(*names("old")))
    s.seed([(old, BLOCK)])
    p = s.start()
    p.expect(blocked=names("old"), upstream=names("new"))
    suite.routes["/s3/old"] = Route(status=503)
    # A second list that works, so that the answers show that the run's database is the one in use.
    new = suite.serve("/s3/new", hosts_list(*names("new")))
    p.api("POST", "/api/lists?type=block", {"address": new})
    before = len(suite.https.requests_for("/s3/old"))
    out = p.button().finish(90)
    if len(suite.https.requests_for("/s3/old")) == before:
        raise Failure("the run never asked for the failing list")
    p.wait_answer(names("new")[0], BLOCKED_A)
    p.expect(blocked=names("old", "new"))
    got = {a: (x["status"], x["number"]) for a, x in p.lists().items()}
    if got[old] != (3, 1) or got[new][0] != 1:
        raise Failure("list (status, number): failing list %s, expected (3, 1); working list %s, expected status 1\n%s"
                      % (got[old], got[new], out))


def target_blocks(output):
    """The button's or `pihole -g`'s output, cut at each "Target:" line: {address: text}."""
    blocks = {}
    for part in output.split("Target: ")[1:]:
        address, _, rest = part.partition(" (")
        blocks[address.strip()] = rest.split("Building tree")[0]
    return blocks


def expect_block(blocks, address, needle):
    if address not in blocks:
        raise Failure("the run's output has no section for %s: %s" % (address, sorted(blocks)))
    if needle not in blocks[address]:
        raise Failure("for %s the output should say %r, it says:\n%s" % (address, needle, blocks[address]))


def statuses(s):
    """{address: (status, number)} from a volume no FTL runs on."""
    out = s.sql_once("SELECT address, status, number FROM adlist ORDER BY id;")
    return {a: (int(st or 0), int(n or 0)) for a, st, n in (ln.split("|") for ln in out.split())}


# S4: what the shipped binary refuses. Every refusal has a control that proves the server would have answered.
def s4(suite, s, log):
    good = suite.serve("/s4/good", hosts_list(*names("good")))
    untrusted = suite.url("/s4/good", suite.wrong_cert)
    suite.serve("/s4/plain", hosts_list(*names("plain")))
    plain = suite.url("/s4/plain", suite.http, scheme="http")
    loop4 = "https://127.0.0.1:%d/s4/good" % suite.https.port
    meta = "https://169.254.169.254/latest/meta-data/"
    lists = [good, untrusted, plain, loop4, meta]
    s.once(["prepare"], network="none")
    s.sql_once("DELETE FROM adlist;" + "".join("INSERT INTO adlist (address) VALUES ('%s');" % u for u in lists))
    _, out = s.once(["-g"])
    if "Done." not in out:
        raise Failure("the run did not finish:\n" + out)
    got = statuses(s)
    blocks = target_blocks(out)

    if got[good] != (1, 1):
        raise Failure("control failed: the trusted HTTPS list has (status, number) %s, expected (1, 1)\n%s" % (got[good], out))
    bad = suite.wrong_cert
    bad.wait_for(lambda: bad.handshake_errors or bad.requests, 10)
    if bad.requests or got[untrusted] != (4, 0):
        raise Failure("untrusted certificate accepted: %d requests arrived, (status, number) %s" % (len(bad.requests), got[untrusted]))
    if not bad.handshake_errors:
        raise Failure("untrusted certificate: no TLS handshake reached that server (%d connections)" % bad.connections)
    expect_block(blocks, plain, PLAIN_HTTP)
    if suite.http.connections or got[plain] != (4, 0):
        raise Failure("plain http was not refused: %d connections, (status, number) %s" % (suite.http.connections, got[plain]))
    for url in (loop4, meta):
        expect_block(blocks, url, REFUSED)
        if got[url] != (4, 0):
            raise Failure("%s: (status, number) %s, expected (4, 0)" % (url, got[url]))

    # Control for plain http: the same address works once its host is allowed.
    _, out = s.once(["-g"], extra_env={"PIHOLE_GRAVITY_ALLOW_HTTP_HOSTS": suite.host.reach})
    if statuses(s)[plain][0] != 1 or not suite.http.requests_for("/s4/plain"):
        raise Failure("control failed: with the host allowed, the plain http list did not load\n" + out)

    s4_loopback(suite, s, log)


def s4_loopback(suite, s, log):
    """A server on the loopback side proves that nothing arrives. Host networking makes the runner's loopback the
    container's, which only a Linux Docker host does."""
    if not suite.host.linux:
        suite.not_run.append("S4: the proof that no request reaches a loopback server (needs a Linux Docker host; "
                             "only the refusal message was checked)")
        return
    secure = suite.listener(tls=suite.certs["good"], address="127.0.0.1")
    insecure = suite.listener(address="127.0.0.1")
    urllib.request.urlopen("http://127.0.0.1:%d/s4/good" % insecure.port, timeout=5).close()
    if insecure.connections != 1:
        raise Failure("control failed: the loopback server does not count its connections")
    lists = ["https://127.0.0.1:%d/s4/good" % secure.port, "https://inside.test:%d/s4/good" % secure.port,
             "http://127.0.0.1:%d/s4/good" % insecure.port, "http://inside.test:%d/s4/good" % insecure.port]
    outer, s = s, suite.scenario("s4-loopback")
    # A volume of its own; its containers are the outer scenario's, to have their logs printed and be removed with it.
    s.containers = outer.containers
    s.once(["prepare"], network="none")
    s.sql_once("DELETE FROM adlist;" + "".join("INSERT INTO adlist (address) VALUES ('%s');" % u for u in lists))
    # Plain http is allowed for both hosts, so that only the rule about the address can refuse.
    _, out = s.once(["-g"], network="host", run_flags=("--add-host", "inside.test:127.0.0.1"),
                    extra_env={"PIHOLE_GRAVITY_ALLOW_HTTP_HOSTS": "127.0.0.1,inside.test"})
    arrived = secure.connections + insecure.connections - 1
    if arrived:
        raise Failure("%d connections reached a loopback server:\n%s" % (arrived, out))
    blocks = target_blocks(out)
    for url in lists:
        expect_block(blocks, url, REFUSED)


# S5: the button and the scheduler at once. Also: URL credentials stay out of the output, and an edit made during the
# run survives it.
def s5(suite, s, log):
    secret_password, secret_token = "pw-" + secrets.token_hex(6), "token-" + secrets.token_hex(6)
    suite.serve("/s5/list", hosts_list(*names("first", "v1")))
    url = suite.url("/s5/list", userinfo="reader:%s@" % secret_password, query="?key=" + secret_token)
    s.seed([(url, BLOCK)])
    p = s.start()
    gate = threading.Event()
    suite.serve("/s5/list", hosts_list(*names("first", "v2")), gate=gate)
    backdate(p)
    seen = len(suite.https.requests_for("/s5/list"))
    try:
        button = p.button()
        if not suite.https.wait_for(lambda: len(suite.https.requests_for("/s5/list")) > seen, 60):
            raise Failure("the button's run never asked for the list:\n" + button.text)
        scheduler = start_scheduler(suite, s)

        def refused():
            if len(suite.https.requests_for("/s5/list")) > seen + 1:
                raise Failure("two runs downloaded at once: the scheduler was not kept out\n" + s.host.logs(scheduler))
            return BUSY in s.host.logs(scheduler, 200)

        wait("line %r from the scheduler while the button's run downloads" % BUSY, 45, refused)
        if button.ended:
            raise Failure("the button's run ended before the two could overlap:\n" + button.text)
        # An edit while the run holds its copy of the old database.
        p.api("POST", "/api/domains/deny/exact", {"domain": names("edited")[0]})
        p.wait_answer(names("edited")[0], BLOCKED_A)
    finally:
        gate.set()
    out = button.finish(90)
    if docker("inspect", "-f", "{{.State.Running}}", scheduler).stdout.strip() != "true":
        raise Failure("the scheduler stopped after finding the lock busy:\n" + s.host.logs(scheduler))
    p.wait_answer(names("v2")[0], BLOCKED_A)
    p.expect(blocked=names("v2", "first", "edited"), upstream=names("v1"))
    p.check_integrity()
    domains = [d["domain"] for d in p.api("GET", "/api/domains/deny/exact")["domains"]]
    if names("edited")[0] not in domains:
        raise Failure("the edit made during the run is gone: deny list is %s" % domains)

    auth = [a for _, a in suite.https.requests_for("/s5/list")]
    if not all(a and a.startswith("Basic ") for a in auth):
        raise Failure("control failed: the server did not receive the credentials: %s" % auth)
    if "Target: " not in out or "/s5/list" not in out:
        raise Failure("control failed: the button's output does not name the list:\n" + out)
    for what, text in (("the button's output", out), ("the scheduler's log", s.host.logs(scheduler, 500)),
                       ("FTL's container log", s.host.logs(p.name, 2000))):
        for secret in (secret_password, secret_token):
            if secret in text:
                raise Failure("%s shows a secret from the list's URL:\n%s" % (
                    what, "\n".join(ln for ln in text.splitlines() if secret in ln)[:600]))


# S6: docker stop during a button run. The kill lands during a download; kills during the copy and the swap are covered
# by the unit tests in the image build.
def s6(suite, s, log):
    big = suite.serve("/s6/big", generated(150_000, "s6"))
    slow = suite.serve("/s6/slow", hosts_list(*names("slow-v1")))
    s.seed([(big, BLOCK), (slow, BLOCK)])
    p = s.start()
    checked = ["d0000000.s6.up.smoketest", "d0149999.s6.up.smoketest"] + names("slow-v1")
    p.expect(blocked=checked)
    gate = threading.Event()
    suite.serve("/s6/slow", hosts_list(*names("slow-v2")), gate=gate)
    seen = len(suite.https.requests_for("/s6/slow"))
    try:
        button = p.button()
        # The first list has been parsed into the new database, the second is still downloading.
        if not suite.https.wait_for(lambda: len(suite.https.requests_for("/s6/slow")) > seen, 90):
            raise Failure("the run never reached the second list:\n" + button.text)
        began = time.monotonic()
        docker("stop", "-t", "10", p.name)
        log("docker stop took %.1fs" % (time.monotonic() - began))
    finally:
        gate.set()
    with button.changed:
        button.changed.wait_for(lambda: button.ended, 30)
    if "Done." in button.text or not button.ended:
        raise Failure("the run was not interrupted, so the test proves nothing:\n" + button.text)
    docker("start", p.name)
    p.connect()
    p.wait_answer(checked[0], BLOCKED_A)
    p.expect(blocked=checked, upstream=names("slow-v2"))
    p.check_integrity()
    # Nothing is left locked or half done: the next run succeeds.
    p.button().finish(90)
    p.wait_answer(names("slow-v2")[0], BLOCKED_A)
    p.check_integrity()


# S7: a million names beside a live FTL in 1 GB.
def s7(suite, s, log):
    count = 1_000_000
    rule = "||%s^" % names("small")[0]
    url = suite.serve("/s7/list", hosts_list(rule))
    s.seed([(url, BLOCK)])
    p = s.start()
    p.expect(blocked=names("small"), upstream=names("open"))
    suite.serve("/s7/list", hosts_list(rule) + generated(count, "big"))
    probes, lost, wrong = [], [], []
    stop = threading.Event()

    def prober():
        wanted = [(names("small")[0], BLOCKED_A), (names("open")[0], UPSTREAM_A)]
        while not stop.is_set():
            for parent, want in wanted:
                # A name never asked before, so that FTL's cache cannot hide what the database says now.
                name = "p%d.%s" % (len(probes), parent)
                started = time.monotonic()
                try:
                    rcode, addresses = dns_query(*p.dns, name, timeout=5)
                    if rcode != 0 or not addresses:
                        lost.append("%s: rcode %d, no address" % (name, rcode))
                    elif addresses[0] != want:
                        wrong.append("%s: %s, expected %s" % (name, addresses[0], want))
                except OSError as e:
                    lost.append("%s: %s" % (name, e))
                probes.append((started, time.monotonic()))
            stop.wait(0.1)

    thread = threading.Thread(target=prober, daemon=True)
    thread.start()
    last = "d%07d.big.up.smoketest" % (count - 1)
    began = time.monotonic()
    peak, current = 0, 0
    try:
        button = p.button()
        while not button.ended and time.monotonic() - began < 300:
            current = int(p.cgroup("memory.current")[0])
            peak = max(peak, current)
            with button.changed:
                button.changed.wait_for(lambda: button.ended, 1)
        button.finish(1)
        p.wait_answer(last, BLOCKED_A, timeout=90)
        time.sleep(1)
    except (Failure, ValueError, IndexError) as e:
        state = p.inspect("running={{.State.Running}} oom={{.State.OOMKilled}} exit={{.State.ExitCode}}")
        try:
            events = " ".join(p.cgroup("memory.events"))
        except Failure as gone:
            events = "unreadable (%s)" % gone
        raise Failure("the million-name run failed; container: %s; memory.events: %s; %d lost DNS probes %s, "
                      "%d wrong answers %s\n%s" % (state, events, len(lost), lost[:3], len(wrong), wrong[:3], e)) from None
    finally:
        stop.set()
        thread.join(10)
    ended = time.monotonic()
    events = dict(ln.split() for ln in p.cgroup("memory.events") if ln)
    try:
        peak = max(peak, int(p.cgroup("memory.peak")[0]))
    except (ValueError, IndexError):
        log("note: this kernel has no memory.peak; the figure is the highest sample")
    gap = max((b[1] - a[1] for a, b in zip(probes, probes[1:])), default=999)
    log("peak memory %.0f MiB of 1024; run %.0fs; %d DNS probes, longest gap %.1fs; %d wrong answers"
        % (peak / 2**20, ended - began, len(probes), gap, len(wrong)))
    if events.get("oom_kill") != "0" or p.inspect("{{.State.OOMKilled}}") != "false":
        raise Failure("out-of-memory kill in the container: memory.events %s" % events)
    if lost:
        raise Failure("DNS was lost during the run: %d of %d probes, first: %s" % (len(lost), len(probes), lost[:3]))
    if wrong:
        raise Failure("wrong DNS answers during the run: %d of %d probes, first: %s" % (len(wrong), len(probes), wrong[:3]))
    if not probes or probes[0][0] > began + 2 or probes[-1][1] < ended - 2 or gap > 10:
        raise Failure("the DNS probes do not cover the run: %d probes, longest gap %.1fs" % (len(probes), gap))
    number = p.lists()[url]["number"]
    if number != count + 1:
        raise Failure("the list has %s names in the database, expected %d" % (number, count + 1))
    p.expect(blocked=["d0000000.big.up.smoketest", last] + names("small"))


# S8: an empty volume and no network.
def s8(suite, s, log):
    if not suite.host.linux:
        suite.not_run.append("S8: needs a Linux Docker host, which reaches a container on an internal network")
        return False
    net = suite.host.network("s8-internal", internal=True)
    # An upstream and lists that cannot be reached: this network has no route out.
    s.upstream = "192.0.2.1"
    p = s.start(network=net)
    if p.inspect("{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}") != net:
        raise Failure("the container is on another network too")
    wait("sign that the first update failed for lack of a network", 60,
         lambda: "No list could be downloaded. Trying again in" in s.host.logs(p.name, 500))
    url = "https://lists.example.smoketest/block"
    p.api("POST", "/api/lists?type=block", {"address": url})
    p.api("POST", "/api/domains/deny/exact", {"domain": names("denied")[0]})
    if url not in p.lists():
        raise Failure("the list added through the API is not listed: %s" % list(p.lists()))
    p.wait_answer(names("denied")[0], BLOCKED_A)
    p.api("PUT", "/api/lists/%s?type=block" % urllib.parse.quote(url, safe=""), {"enabled": False, "groups": [0]})
    if p.lists()[url]["enabled"]:
        raise Failure("the list could not be disabled through the API")
    p.api("DELETE", "/api/lists/%s?type=block" % urllib.parse.quote(url, safe=""))
    p.api("DELETE", "/api/domains/deny/exact/%s" % names("denied")[0])
    if url in p.lists():
        raise Failure("the list could not be deleted through the API")
    rcode, addresses = dns_query(*p.dns, "pi.hole")
    if rcode != 0 or not addresses:
        raise Failure("pi.hole stopped resolving: rcode %d" % rcode)


# The order is the order of starting: the slowest first.
SCENARIOS = [("s7", s7), ("s6", s6), ("s5", s5), ("s2", s2), ("s4", s4), ("s1", s1), ("s3", s3), ("s8", s8)]


def main(argv):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
    wanted = [a.lower() for a in argv] or [k for k, _ in SCENARIOS]
    unknown = set(wanted) - {k for k, _ in SCENARIOS}
    if unknown:
        raise SystemExit("unknown scenario: %s" % ", ".join(sorted(unknown)))
    suite = Suite(os.environ["IMAGE"])

    def interrupted(signum, frame):
        print("gravity: interrupted, cleaning up")
        suite.close()
        os._exit(130)

    signal.signal(signal.SIGINT, interrupted)
    signal.signal(signal.SIGTERM, interrupted)
    out = threading.Lock()
    failed = []
    began = time.monotonic()

    def run(key, function):
        s = suite.scenario(key)

        def log(message):
            with out:
                print("gravity %s: %s" % (key.upper(), message))

        started = time.monotonic()
        try:
            if function(suite, s, log) is not False:
                log("PASS in %.0fs" % (time.monotonic() - started))
        except Exception as e:  # noqa: BLE001
            failed.append(key.upper())
            message = str(e) if isinstance(e, Failure) else traceback.format_exc()
            with out:
                print("::error::gravity %s: %s" % (key.upper(), message.split("\n")[0]))
                print("gravity %s: FAIL in %.0fs: %s" % (key.upper(), time.monotonic() - started, message))
                print(suite.server_report())
                for c in s.containers:
                    text = suite.host.logs(c, queries=False)
                    if text:
                        print("----- log of %s -----\n%s" % (c, text))
        finally:
            # Frees the memory and the CPU for the scenarios that follow.
            for c in s.containers:
                docker("rm", "-f", "-v", c, check=False)

    try:
        suite.setup()
        print("gravity: servers at %s (containers reach them at %s), %s path" % (
            suite.host.listen, suite.host.reach, "Linux" if suite.host.linux else "Docker Desktop"))
        # Three at a time: at most three containers under load.
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            for job in [pool.submit(run, k, f) for k, f in SCENARIOS if k in wanted]:
                job.result()
    finally:
        suite.close()
    print("gravity: %d scenarios in %.0fs" % (len(wanted), time.monotonic() - began))
    for item in suite.not_run:
        print("gravity: NOT RUN: %s" % item)
    if failed:
        print("gravity: FAILED: %s" % " ".join(sorted(failed)))
        return 1
    return 3 if suite.not_run else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
