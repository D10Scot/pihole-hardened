"""Docker, FTL API and waiting helpers for tests/gravity_smoke.py.

Everything a test creates on the Docker host is registered here and removed by exact name, also on failure and Ctrl-C.
"""
import http.client
import json
import os
import platform
import socket
import subprocess
import tarfile
import tempfile
import threading
import time
import io

from gravity_servers import BLOCKED_A, UPSTREAM_A, dns_query

FTL = "/usr/bin/pihole-FTL"
PIHOLE = "/usr/local/bin/pihole"
PASSWORD = "smoke-gravity-pw"
TMPFS = {"/var/log/pihole": "size=32m,mode=1777", "/run": "size=4m,mode=1777", "/tmp": "size=64m,mode=1777"}


class Failure(Exception):
    pass


def docker(*args, check=True, timeout=120, binary=False):
    r = subprocess.run(["docker", *args], capture_output=True, timeout=timeout)
    if not binary:
        r.stdout, r.stderr = r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")
    if check and r.returncode != 0:
        err = r.stderr if isinstance(r.stderr, str) else r.stderr.decode("utf-8", "replace")
        raise Failure("docker %s: exit %d: %s" % (" ".join(args)[:200], r.returncode, err.strip()[-600:]))
    return r


def wait(what, timeout, probe, interval=0.2):
    """Calls probe until it returns something true. `what` names what was missing if it never does."""
    deadline = time.monotonic() + timeout
    last = None
    while True:
        try:
            value = probe()
            if value:
                return value
        except (OSError, http.client.HTTPException) as e:
            last = e
        if time.monotonic() >= deadline:
            raise Failure("no %s within %ds%s" % (what, timeout, " (last error: %s)" % last if last else ""))
        time.sleep(interval)


class Host:
    """The test network, where the runner's servers are reached from it, and what has to be removed again."""

    def __init__(self, image, run_id):
        self.image = image
        self.prefix = "grav-sm-" + run_id
        self.linux = platform.system() == "Linux"
        self.containers, self.volumes, self.networks = [], [], []
        self.lock = threading.Lock()
        self.tmp = tempfile.TemporaryDirectory(prefix=self.prefix + "-")
        self.closed = False

    def name(self, part):
        return "%s-%s" % (self.prefix, part)

    def register(self, kind, name):
        with self.lock:
            if self.closed:
                raise Failure("interrupted")
            kind.append(name)
        return name

    def network(self, part, internal=False):
        name = self.register(self.networks, self.name(part))
        docker("network", "create", *(["--internal"] if internal else []), name)
        return name

    def volume(self, part):
        name = self.register(self.volumes, self.name(part))
        docker("volume", "create", name)
        return name

    def setup(self):
        """Creates the network and works out the two addresses of the runner: where its servers listen, and where a
        container reaches them. On Linux both are the bridge gateway. Docker Desktop on a Mac puts the bridge inside a
        VM, so there the servers listen on loopback and containers reach them at host.docker.internal."""
        self.net = self.network("net")
        if self.linux:
            out = docker("network", "inspect", "-f", "{{range .IPAM.Config}}{{.Gateway}} {{end}}", self.net).stdout
            gateways = [g for g in out.split() if "." in g]
            if not gateways:
                raise Failure("the test network has no IPv4 gateway")
            self.listen = self.reach = gateways[0]
        else:
            self.listen = "127.0.0.1"
            name = self.register(self.containers, self.name("hostip"))
            docker("run", "-d", "--name", name, "--network", "none", "--add-host", "grav.host:host-gateway",
                   "--entrypoint", PIHOLE, self.image, "scheduler")
            hosts = self.read_file(name, "/etc/hosts").decode()
            found = [ln.split()[0] for ln in hosts.splitlines() if ln.split()[1:] == ["grav.host"]]
            found = [a for a in found if "." in a]
            if not found:
                raise Failure("Docker did not give host-gateway an IPv4 address")
            self.reach = found[0]

    def read_file(self, container, path):
        out = docker("cp", "%s:%s" % (container, path), "-", binary=True).stdout
        with tarfile.open(fileobj=io.BytesIO(out)) as tar:
            member = tar.getmembers()[0]
            return tar.extractfile(member).read()

    def logs(self, container, tail=60, queries=True):
        """The container's log. With queries=False, without the per-query DNS lines that FTL writes there."""
        r = docker("logs", "--tail", str(tail if queries else 20 * tail), container, check=False, timeout=30)
        lines = (r.stdout + r.stderr).splitlines()
        if not queries:
            lines = [ln for ln in lines if not ln.startswith("dnsmasq")][-tail:]
        return "\n".join(lines)

    def cleanup(self):
        with self.lock:
            if self.closed:
                return
            self.closed = True
        for c in self.containers:
            docker("rm", "-f", "-v", c, check=False)
        for v in self.volumes:
            docker("volume", "rm", "-f", v, check=False)
        for n in self.networks:
            docker("network", "rm", n, check=False)
        self.tmp.cleanup()


class Scenario:
    """One test's volume and containers."""

    def __init__(self, host, key, ca, upstream):
        self.host, self.key, self.ca, self.upstream = host, key, ca, upstream
        self.containers = []
        self.runs = 0
        self._volume = None

    @property
    def volume(self):
        if self._volume is None:
            self._volume = self.host.volume(self.key)
        return self._volume

    def env(self, extra=None):
        env = {"SSL_CERT_FILE": "/smoke-ca.pem", "FTLCONF_dns_upstreams": self.upstream,
               "FTLCONF_dns_listeningMode": "ALL", "FTLCONF_webserver_api_password": PASSWORD,
               # Every query comes from one address, far more often than FTL's default limit of 1000 a minute.
               "FTLCONF_dns_rateLimit_count": "0"}
        env.update(extra or {})
        return [x for k, v in env.items() if v is not None for x in ("-e", "%s=%s" % (k, v))]

    def flags(self, network, extra_env=None):
        """The README's hardening flags."""
        flags = ["--read-only", "-v", self.volume + ":/etc/pihole", "-v", self.ca + ":/smoke-ca.pem:ro",
                 "--cap-drop", "ALL", "--security-opt", "no-new-privileges=true", "--user", "65532:65532",
                 "--pids-limit", "512",
                 # No swap on top, or a host with swap would hide an updater that needs more than 1 GB.
                 "--memory", "1g", "--memory-swap", "1g", "--network", network]
        for path, options in TMPFS.items():
            flags += ["--tmpfs", "%s:%s" % (path, options)]
        return flags + self.env(extra_env)

    def container(self, part):
        name = self.host.register(self.host.containers, self.host.name("%s-%s" % (self.key, part)))
        self.containers.append(name)
        return name

    def once(self, args, entrypoint=PIHOLE, network=None, extra_env=None, check=True, timeout=120, run_flags=()):
        """Runs one command of the image in a container of its own on this volume and returns its output."""
        self.runs += 1
        name = self.container("once%d" % self.runs)
        r = docker("run", "--name", name, *self.flags(network or self.host.net, extra_env), *run_flags,
                   "--entrypoint", entrypoint, self.host.image, *args, check=False, timeout=timeout)
        if check and r.returncode != 0:
            raise Failure("'%s %s' exited %d:\n%s" % (entrypoint, " ".join(args), r.returncode, r.stdout + r.stderr))
        docker("rm", "-f", name, check=False)
        self.containers.remove(name)
        return r.returncode, r.stdout + r.stderr

    def sql_once(self, sql):
        return self.once(["sqlite3", "-ni", "/etc/pihole/gravity.db", sql], entrypoint=FTL)[1]

    def seed(self, lists, extra_env=None, network=None):
        """A volume that has been filled once, with these lists [(url, type)] instead of the default one, so that the
        first run at container start has nothing to do and nothing tries to reach the internet."""
        self.once(["prepare"], network="none")
        if self.once(["sqlite3", "-ni", "/etc/pihole/gravity.db", "SELECT count(*) FROM adlist;"], entrypoint=FTL,
                     check=False)[0] != 0:
            raise Failure("'pihole prepare' left no gravity database: does the image have the updater?")
        sql = "DELETE FROM adlist;" + "".join(
            "INSERT INTO adlist (address, enabled, type) VALUES ('%s', 1, %d);" % (url, kind) for url, kind in lists)
        self.sql_once(sql)
        _, out = self.once(["-g"], extra_env=extra_env, network=network)
        if "Done." not in out or "[✗]" in out:
            raise Failure("the seeding update did not load every list:\n" + out)
        return out

    def start(self, network=None, extra_env=None):
        """Starts FTL. A Linux host reaches a container at its address on the test network; Docker Desktop cannot, so
        there DNS and the API are published on loopback ports."""
        name = self.container("ftl")
        publish = not self.host.linux
        ports = []
        if publish:
            for p in ("1053/udp", "8080/tcp"):
                ports += ["-p", "127.0.0.1::" + p]
        docker("run", "-d", "--name", name, *self.flags(network or self.host.net, extra_env), *ports, self.host.image)
        return Pihole(self.host, name, publish, network or self.host.net)


class Pihole:
    """A running FTL container."""

    def __init__(self, host, name, published, network):
        self.host, self.name, self.published, self.network = host, name, published, network
        self.sid = None
        self.connect()

    def connect(self):
        """Finds where DNS and the API are reached (ephemeral ports change at every start) and waits for both."""
        if self.published:
            self.dns = ("127.0.0.1", self._port("1053/udp"))
            self.web = ("127.0.0.1", self._port("8080/tcp"))
        else:
            ip = docker("inspect", "-f", '{{(index .NetworkSettings.Networks "%s").IPAddress}}' % self.network,
                        self.name).stdout.strip()
            self.dns, self.web = (ip, 1053), (ip, 8080)
        self.sid = None

        def up():
            self.alive()
            rcode, addresses = dns_query(*self.dns, "pi.hole", timeout=1)
            return rcode == 0 and addresses and self.request("GET", "/api/info/login")[0] == 200

        wait("DNS answer for pi.hole and API from %s" % self.name, 60, up)

    def _port(self, port):
        out = docker("port", self.name, port).stdout.split()
        if not out:
            raise Failure("%s publishes no %s (did it exit?)" % (self.name, port))
        return int(out[0].rsplit(":", 1)[1])

    def alive(self):
        if docker("inspect", "-f", "{{.State.Running}}", self.name).stdout.strip() != "true":
            raise Failure("container %s is not running" % self.name)

    def inspect(self, template):
        return docker("inspect", "-f", template, self.name).stdout.strip()

    def resolve(self, name):
        for attempt in (1, 2):
            try:
                rcode, addresses = dns_query(*self.dns, name)
                break
            except OSError as e:
                if attempt == 2:
                    raise Failure("no DNS answer from %s for %s, asked twice: %s" % (self.name, name, e)) from None
        return addresses[0] if rcode == 0 and addresses else "rcode %d" % rcode

    def wait_answer(self, name, want, timeout=30):
        got = []

        def probe():
            got[:] = [self.resolve(name)]
            return got[0] == want

        try:
            wait("answer %s for %s" % (want, name), timeout, probe)
        except Failure as e:
            raise Failure("%s; the last answer was %s" % (e, got[0] if got else "none")) from None

    def expect(self, blocked=(), upstream=()):
        for name, want in [(n, BLOCKED_A) for n in blocked] + [(n, UPSTREAM_A) for n in upstream]:
            got = self.resolve(name)
            if got != want:
                raise Failure("%s resolved to %s, expected %s (%s)" %
                              (name, got, want, "blocked" if want == BLOCKED_A else "the upstream answer"))

    def request(self, method, path, body=None):
        c = http.client.HTTPConnection(*self.web, timeout=30)
        try:
            headers = {"sid": self.sid} if self.sid else {}
            c.request(method, path, None if body is None else json.dumps(body), headers)
            r = c.getresponse()
            return r.status, r.read()
        finally:
            c.close()

    def login(self):
        status, body = self.request("POST", "/api/auth", {"password": PASSWORD})
        if status != 200:
            raise Failure("login to the API returned %d" % status)
        self.sid = json.loads(body)["session"]["sid"]

    def api(self, method, path, body=None):
        if self.sid is None:
            self.login()
        status, raw = self.request(method, path, body)
        if status not in (200, 201, 204):
            raise Failure("%s %s returned %d: %s" % (method, path, status, raw[:300].decode("utf-8", "replace")))
        data = json.loads(raw) if raw else {}
        errors = (data.get("processed") or {}).get("errors")
        if errors:
            raise Failure("%s %s: %s" % (method, path, errors))
        return data

    def lists(self):
        return {x["address"]: x for x in self.api("GET", "/api/lists")["lists"]}

    def sql(self, sql):
        return docker("exec", self.name, FTL, "sqlite3", "-ni", "/etc/pihole/gravity.db", ".timeout 30000", sql).stdout.strip()

    def check_integrity(self):
        out = self.sql("PRAGMA integrity_check;")
        if out != "ok":
            raise Failure("gravity.db failed integrity_check: %s" % out[:600])

    def cgroup(self, filename):
        """A cgroup file of the container, read through the SQLite shell because the image has nothing else to read it."""
        out = docker("exec", self.name, FTL, "sqlite3", "-ni", ":memory:", "CREATE TABLE t(x);",
                     ".import /sys/fs/cgroup/%s t" % filename, "SELECT x FROM t;").stdout
        return out.split("\n")

    def button(self):
        """Presses the web page's update button: POST /api/action/gravity, streamed."""
        if self.sid is None:
            self.login()
        return Button(self)


class Button:
    def __init__(self, pihole):
        self.data = bytearray()
        self.status, self.error = None, None
        self.changed = threading.Condition()
        self.ended = False
        self.conn = http.client.HTTPConnection(*pihole.web, timeout=300)
        self.sid = pihole.sid
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        try:
            self.conn.request("POST", "/api/action/gravity", headers={"sid": self.sid})
            r = self.conn.getresponse()
            self.status = r.status
            while True:
                chunk = r.read1(4096)
                if not chunk:
                    break
                with self.changed:
                    self.data += chunk
                    self.changed.notify_all()
        except (OSError, http.client.HTTPException) as e:
            self.error = e
        finally:
            self.conn.close()
            with self.changed:
                self.ended = True
                self.changed.notify_all()

    @property
    def text(self):
        return self.data.decode("utf-8", "replace")

    def wait_text(self, needle, timeout):
        with self.changed:
            self.changed.wait_for(lambda: needle in self.text or self.ended, timeout)
        if needle not in self.text:
            raise Failure("the button's output never had %r (%s, HTTP %s, error %s):\n%s" % (
                needle, "it ended" if self.ended else "after %ds" % timeout, self.status, self.error, self.text[-2000:]))

    def finish(self, timeout):
        with self.changed:
            self.changed.wait_for(lambda: self.ended, timeout)
        if not self.ended:
            raise Failure("the button's run did not end within %ds:\n%s" % (timeout, self.text[-2000:]))
        if self.status != 200 or "Done." not in self.text or "Gravity failed" in self.text:
            raise Failure("the button's run did not succeed (HTTP %s, error %s):\n%s" % (
                self.status, self.error, self.text[-3000:]))
        return self.text


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=60)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def engine_create(name, config):
    """Creates a container through the Engine API: `docker run --health-cmd` can only make a CMD-SHELL health check,
    and the image has no shell."""
    endpoint = docker("context", "inspect", "-f", "{{.Endpoints.docker.Host}}").stdout.strip()
    endpoint = os.environ.get("DOCKER_HOST") or endpoint
    if not endpoint.startswith("unix://"):
        raise Failure("the Docker endpoint %s is not a unix socket" % endpoint)
    c = _UnixConnection(endpoint[len("unix://"):])
    try:
        c.request("POST", "/containers/create?name=" + name, json.dumps(config), {"Content-Type": "application/json"})
        r = c.getresponse()
        body = r.read()
        if r.status != 201:
            raise Failure("creating %s: %d %s" % (name, r.status, body[:400]))
    finally:
        c.close()
