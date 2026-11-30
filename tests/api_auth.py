"""Auth probes for tests/smoke.sh. Usage: api_auth.py <port> <expect> [password]

expect = refuse  : GET /api/dns/blocking without a session and POST /api/auth with the password must both be 401.
expect = accept  : POST /api/auth with the password must be 200 with session.valid true, a wrong password must be 401,
                   and the returned session id must open GET /api/dns/blocking (200).
"""
import json, sys, urllib.error, urllib.request

port, expect = sys.argv[1], sys.argv[2]
pw = sys.argv[3] if len(sys.argv) > 3 else ""
base = f"http://127.0.0.1:{port}"


def call(path, body=None, sid=None):
    req = urllib.request.Request(base + path, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"} if body is not None else {})
    if sid:
        req.add_header("sid", sid)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, None


def need(cond, msg):
    if not cond:
        raise SystemExit("auth probe (%s, port %s): %s" % (expect, port, msg))


if expect == "refuse":
    st, _ = call("/api/dns/blocking")
    need(st == 401, "unauthenticated GET /api/dns/blocking returned %s, expected 401 (admin API is open)" % st)
    st, _ = call("/api/auth", {"password": pw})
    need(st == 401, "POST /api/auth with %r returned %s, expected 401 (default must refuse every login)" % (pw, st))
elif expect == "accept":
    st, body = call("/api/auth", {"password": pw})
    need(st == 200 and body and body["session"]["valid"] is True, "correct password refused (status %s)" % st)
    st, _ = call("/api/auth", {"password": pw + "-wrong"})
    need(st == 401, "wrong password returned %s, expected 401" % st)
    st, _ = call("/api/dns/blocking", sid=body["session"]["sid"])
    need(st == 200, "session from a correct login did not open /api/dns/blocking (status %s)" % st)
else:
    raise SystemExit("usage")
print("auth probe", expect, "port", port, "ok")
