"""The servers that tests/gravity_smoke.py runs on the runner: a list server (HTTPS and plain HTTP) with throwaway
certificates, and a DNS server with fixed answers. Standard library and openssl only."""
import http.server
import os
import socket
import socketserver
import ssl
import struct
import subprocess
import threading

# Every name under UPSTREAM_ZONE has this address upstream; every other name does not exist.
UPSTREAM_ZONE = "up.smoketest"
UPSTREAM_A = "192.0.2.55"
BLOCKED_A = "0.0.0.0"


def make_certs(directory, ips):
    """A CA with a server certificate for the given addresses, and a second, untrusted CA with one of its own.

    Returns {"ca": path, "good": (cert, key), "bad": (cert, key)}. Only "ca" is ever given to a container."""
    def openssl(*args):
        r = subprocess.run(["openssl", *args], cwd=directory, capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            raise RuntimeError("openssl %s failed: %s" % (args[0], r.stderr))

    san = ",".join("IP:%s" % ip for ip in ips)
    config = os.path.join(directory, "openssl.cnf")
    with open(config, "w") as f:
        f.write("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=unused\n"
                "[ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
                "subjectKeyIdentifier=hash\n"
                "[server]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                "extendedKeyUsage=serverAuth\nsubjectAltName=%s\n" % san)
    out = {}
    for name in ("good", "bad"):
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-config", config, "-extensions", "ca",
                "-subj", "/CN=smoke %s CA" % name, "-keyout", name + "-ca.key", "-out", name + "-ca.pem")
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-config", config, "-subj", "/CN=smoke list server",
                "-keyout", name + ".key", "-out", name + ".csr")
        openssl("x509", "-req", "-in", name + ".csr", "-CA", name + "-ca.pem", "-CAkey", name + "-ca.key",
                "-CAcreateserial", "-days", "2", "-extfile", config, "-extensions", "server", "-out", name + ".pem")
        out[name] = (os.path.join(directory, name + ".pem"), os.path.join(directory, name + ".key"))
    out["ca"] = os.path.join(directory, "good-ca.pem")
    os.chmod(out["ca"], 0o644)
    return out


class Route:
    """What one path answers with. `gate`, if set, holds back all but the body's first byte until it is set."""

    def __init__(self, body=b"", status=200, gate=None):
        self.body, self.status, self.gate = body, status, gate


class Listener:
    """One port of the list server. It records what arrived, so that a test can prove that nothing did."""

    def __init__(self, routes, address, tls=None):
        self.routes = routes
        self.connections = 0
        self.requests = []  # (path, Authorization header or None)
        self.handshake_errors = []
        self.arrived = threading.Condition()
        context = None
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(*tls)
        listener = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = 120

            def setup(self):
                if context:
                    # Here and not at accept, so that one slow handshake does not block the others.
                    try:
                        self.request = context.wrap_socket(self.request, server_side=True)
                    except OSError as e:
                        with listener.arrived:
                            listener.handshake_errors.append(str(e))
                            listener.arrived.notify_all()
                        raise
                super().setup()

            def log_message(self, *args):
                pass

            def do_GET(self):
                with listener.arrived:
                    listener.requests.append((self.path, self.headers.get("Authorization")))
                    listener.arrived.notify_all()
                route = listener.routes.get(self.path.split("?")[0], Route(status=404))
                body = route.body if route.status == 200 else b""
                self.send_response(route.status)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if route.gate is not None:
                    self.wfile.write(body[:1])
                    self.wfile.flush()
                    # A limit only so that no thread outlives a failed test; the tests release their gates.
                    route.gate.wait(150)
                    body = body[1:]
                self.wfile.write(body)

        class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

            def get_request(self):
                pair = super().get_request()
                with listener.arrived:
                    listener.connections += 1
                    listener.arrived.notify_all()
                return pair

            def handle_error(self, request, client_address):
                pass  # A client that refuses the certificate or is killed mid-download is what some tests are about.

        self.server = Server((address, 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def wait_for(self, predicate, timeout):
        with self.arrived:
            return self.arrived.wait_for(predicate, timeout)

    def requests_for(self, path):
        return [r for r in list(self.requests) if r[0].split("?")[0] == path]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def _skip_name(data, at):
    while data[at]:
        if data[at] >= 0xC0:
            return at + 2
        at += data[at] + 1
    return at + 1


def _answer(query):
    end = _skip_name(query, 12)
    labels, at = [], 12
    while query[at]:
        labels.append(query[at + 1:at + 1 + query[at]].decode("latin-1").lower())
        at += query[at] + 1
    name = ".".join(labels)
    qtype = struct.unpack(">H", query[end:end + 2])[0]
    known = name == UPSTREAM_ZONE or name.endswith("." + UPSTREAM_ZONE)
    answers = b""
    if known and qtype == 1:
        answers = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 5, 4) + socket.inet_aton(UPSTREAM_A)
    flags = 0x8580 if known else 0x8583
    head = query[:2] + struct.pack(">HHHHH", flags, 1, 1 if answers else 0, 0, 0)
    return head + query[12:end + 4] + answers


class DnsServer:
    """UDP and TCP on one port of `address`."""

    def __init__(self, address):
        class Udp(socketserver.BaseRequestHandler):
            def handle(self):
                data, sock = self.request
                sock.sendto(_answer(data), self.client_address)

        class Tcp(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.settimeout(10)
                f = self.request.makefile("rb")
                while True:
                    size = f.read(2)
                    if len(size) < 2:
                        return
                    reply = _answer(f.read(struct.unpack(">H", size)[0]))
                    self.request.sendall(struct.pack(">H", len(reply)) + reply)

        class U(socketserver.ThreadingUDPServer):
            daemon_threads = True

        class T(socketserver.ThreadingTCPServer):
            daemon_threads = True

        for attempt in range(20):
            tcp = T((address, 0), Tcp)
            try:
                udp = U((address, tcp.server_address[1]), Udp)
                break
            except OSError:
                tcp.server_close()
                if attempt == 19:
                    raise
        self.port = tcp.server_address[1]
        self.servers = (tcp, udp)
        for s in self.servers:
            threading.Thread(target=s.serve_forever, daemon=True).start()

    def close(self):
        for s in self.servers:
            s.shutdown()
            s.server_close()


def dns_query(server, port, name, timeout=2.0):
    """One A query over UDP: (rcode, [addresses]). Raises OSError if nothing answers in time."""
    ident = os.urandom(2)
    question = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00\x00\x01\x00\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.connect((server, port))
        s.send(ident + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + question)
        while True:
            reply = s.recv(4096)
            if reply[:2] == ident:
                break
    count = struct.unpack(">H", reply[6:8])[0]
    at = _skip_name(reply, 12) + 4
    addresses = []
    for _ in range(count):
        at = _skip_name(reply, at)
        rtype, _cls, _ttl, size = struct.unpack(">HHIH", reply[at:at + 10])
        at += 10
        if rtype == 1:
            addresses.append(socket.inet_ntoa(reply[at:at + size]))
        at += size
    return reply[3] & 0x0F, addresses
