package fetch

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func gzipped(members ...string) []byte {
	var b bytes.Buffer
	for _, m := range members {
		w := gzip.NewWriter(&b)
		io.WriteString(w, m)
		w.Close()
	}
	return b.Bytes()
}

func encoded(encoding string, data []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", encoding)
		w.Write(data)
	}
}

func TestNewRequiresPolicyAndResolver(t *testing.T) {
	if _, err := New(Config{Resolver: &fakeResolver{}}); err == nil {
		t.Error("a missing policy was accepted")
	}
	if _, err := New(Config{Policy: testPolicy()}); err == nil {
		t.Error("a missing resolver was accepted")
	}
}

func TestDefaultLimits(t *testing.T) {
	want := Limits{64 << 20, 128 << 20, 1 << 20, 64 << 10, 10 * time.Second, 2 * time.Second, 30 * time.Second, 5 * time.Minute, 5, 8 << 20}
	if got := DefaultLimits(); got != want {
		t.Errorf("DefaultLimits() = %+v", got)
	}
	if got := (Limits{Bytes: -1}).withDefaults(); got != want {
		t.Errorf("unset limits = %+v, want the defaults", got)
	}
}

func TestDownload(t *testing.T) {
	e := newEnv(t)
	var request *http.Request
	e.serve(pubA, func(w http.ResponseWriter, r *http.Request) {
		request = r
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Last-Modified", "Mon, 02 Jan 2006 15:04:05 GMT")
		io.WriteString(w, "a.example\nb.example\n")
	})
	res, got, err := get(e.client(), "https://lists.example/hosts?x=1#frag")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(got))
	want := Result{Status: Modified, ETag: `"v1"`, LastModified: "Mon, 02 Jan 2006 15:04:05 GMT",
		SHA256: hex.EncodeToString(sum[:]), WireBytes: 20, Bytes: 20}
	if res != want || got != "a.example\nb.example\n" {
		t.Errorf("result %+v body %q", res, got)
	}
	if request.URL.RequestURI() != "/hosts?x=1" || request.Header.Get("Accept-Encoding") != "gzip" ||
		request.Header.Get("Referer") != "" || request.Header.Get("Authorization") != "" || !request.Close || request.UserAgent() != "pihole-gravity" {
		t.Errorf("request %s %v, connection closed after it: %v", request.URL, request.Header, request.Close)
	}
}

func TestGzipMembersAndSizes(t *testing.T) {
	e := newEnv(t)
	data := gzipped(strings.Repeat("a.example\n", 100), "b.example\n")
	e.serve(pubA, encoded("gzip", data))
	res, got, err := get(e.client(), "https://lists.example/")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(got, "a.example\nb.example\n") || res.Bytes != 1010 || res.WireBytes != int64(len(data)) {
		t.Errorf("wire %d (sent %d), unpacked %d", res.WireBytes, len(data), res.Bytes)
	}
}

func TestSchemes(t *testing.T) {
	e := newEnv(t)
	e.servePlain(pubA, body("a.example\n"))
	c := e.client(func(cfg *Config) { cfg.AllowHTTPHosts = []string{" lists.example ", "[fd00::1]"} })
	for _, u := range []string{"http://lists.example/l", "http://LISTS.example:8080/l"} {
		if _, _, err := get(c, u); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	for _, u := range []string{"http://other.example/l", "http://sub.lists.example/l", "http://lists.example./l"} {
		_, _, err := get(c, u)
		if err == nil || !strings.Contains(err.Error(), "PIHOLE_GRAVITY_ALLOW_HTTP_HOSTS") {
			t.Errorf("%s: plain http for an unnamed host was not refused by name of the variable: %v", u, err)
		}
	}
	if _, _, err := get(e.client(), "http://lists.example/l"); err == nil {
		t.Error("plain http accepted with an empty allow list")
	}
	for _, u := range []string{"ftp://lists.example/l", "file:///etc/passwd", "ftps://x/", "sftp://x/", "lists.example/l", "gopher://x", ""} {
		_, _, err := get(c, u)
		if err == nil || err.Error() != msgScheme {
			t.Errorf("%q: %v, want the scheme refusal", u, err)
		}
	}
	for _, u := range []string{"https:lists.example", "https:///l", "https://", "https://a b/", "https://[lists.example]/", "https://%00/", "https://a%2fb/", "https://:::/", "https://fe80::1/"} {
		if _, _, err := get(c, u); err == nil || err.Error() != msgBadURL {
			t.Errorf("%q: %v, want invalid URL", u, err)
		}
	}
}

func TestTLSRules(t *testing.T) {
	e := newEnv(t)
	var proto string
	s := e.start(pubA, true, &tls.Config{NextProtos: []string{"h2", "http/1.1"}}, func(w http.ResponseWriter, r *http.Request) {
		proto = r.Proto
	})
	_ = s
	if _, _, err := get(e.client(), "https://lists.example/"); err != nil || proto != "HTTP/1.1" {
		t.Errorf("protocol %q, error %v", proto, err)
	}
	_, _, err := get(e.client(func(c *Config) { c.RootCAs = nil }), "https://lists.example/")
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("an untrusted certificate was not refused: %v", err)
	}
	e.system.set("unnamed.example", pubA)
	if _, _, err := get(e.client(), "https://unnamed.example/"); err == nil {
		t.Error("a certificate for another name was accepted")
	}
	e.start(pubB, true, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}, body("a.example\n"))
	if _, _, err := get(e.client(), "https://other.example/"); err == nil {
		t.Error("TLS 1.1 was accepted")
	}
}

func TestProxyVariablesIgnored(t *testing.T) {
	for _, v := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY"} {
		t.Setenv(v, "http://proxy.example:3128")
	}
	t.Setenv("NO_PROXY", "")
	e := newEnv(t)
	e.system.set("proxy.example", pubB)
	e.serve(pubA, body("a.example\n"))
	_, _, err := get(e.client(), "https://lists.example/")
	if err != nil || e.dials(pubB) != 0 {
		t.Errorf("the proxy variables were used: %d dials to the proxy, error %v", e.dials(pubB), err)
	}
}

func TestRefusedAddresses(t *testing.T) {
	e := newEnv(t)
	// Spellings that are not IP literals to Go reach the resolver, which may
	// well read them the old way.
	for _, name := range []string{"127.1", "0x7f.1", "2130706433", "0177.0.0.1", "localhost"} {
		e.system.set(name, "127.0.0.1")
	}
	e.system.set("meta.example", "169.254.169.254")
	e.system.set("self.example", ownIP)
	e.system.set("mapped.example", "::ffff:127.0.0.1")
	for _, host := range []string{
		"127.0.0.1", "127.1", "0x7f.1", "2130706433", "0177.0.0.1", "localhost", "0.0.0.0", "[::1]", "[::]",
		"169.254.169.254", ownIP, "[::ffff:127.0.0.1]", "[fe80::1]", "[64:ff9b::7f00:1]", "[fd20:ce::254]",
		"meta.example", "self.example", "mapped.example",
	} {
		_, _, err := get(e.client(), "https://"+host+"/")
		if err == nil || !strings.Contains(err.Error(), "not allowed") {
			t.Errorf("%s: not refused by the address policy: %v", host, err)
		}
	}
	for _, host := range []string{"[fe80::1%25eth0]", "[::1%25lo]", "127.0.0.1%25lo"} {
		if _, _, err := get(e.client(), "https://"+host+"/"); err == nil || err.Error() != msgBadURL {
			t.Errorf("%s: zone id not refused: %v", host, err)
		}
	}
	if n := e.dials(""); n != 0 {
		t.Errorf("%d refused addresses were dialled: the policy did not judge the connected address", n)
	}
}

func TestOnlyAllowedAnswerIsDialled(t *testing.T) {
	e := newEnv(t)
	e.serve(pubA, body("a.example\n"))
	e.system.set("lists.example", "127.0.0.1", "169.254.169.254", pubA)
	if _, _, err := get(e.client(), "https://lists.example/"); err != nil {
		t.Fatal(err)
	}
	if e.dials("127.0.0.1")+e.dials("169.254.169.254") != 0 || e.dials(pubA) != 1 {
		t.Errorf("dialled %v: a refused answer was connected to", e.dialled)
	}
}

func TestEveryHopIsChecked(t *testing.T) {
	e := newEnv(t)
	e.system.set("evil.example", "127.0.0.1")
	for _, target := range []string{"https://evil.example/", "https://127.0.0.1/", "https://[::1]/"} {
		e.serve(pubA, to(target))
		_, _, err := get(e.client(), "https://lists.example/")
		if err == nil || !strings.Contains(err.Error(), "not allowed") {
			t.Errorf("redirect to %s: %v", target, err)
		}
	}
	if n := e.dials("127.0.0.1") + e.dials("::1"); n != 0 {
		t.Errorf("a redirect hop reached loopback %d times", n)
	}
}

func TestPublicThenPrivateRefused(t *testing.T) {
	e := newEnv(t)
	e.serve(privA, body("secret.example\n"))
	for _, target := range []string{"https://lan.example/", "https://" + privA + "/", "https://[::ffff:" + privA + "]/"} {
		e.serve(pubA, to(target))
		_, got, err := get(e.client(), "https://lists.example/")
		if err == nil || got != "" {
			t.Errorf("public hop, then %s: allowed", target)
		}
	}
	// Two public hops in front make no difference.
	e.serve(pubB, to("https://lan.example/"))
	e.serve(pubA, to("https://other.example/"))
	if _, _, err := get(e.client(), "https://lists.example/"); err == nil {
		t.Error("public, public, private: allowed")
	}
	if n := e.dials(privA); n != 0 {
		t.Errorf("the private address was dialled %d times after a public hop", n)
	}
}

func TestPrivateFirstAllowed(t *testing.T) {
	e := newEnv(t)
	e.serve(privA, body("a.example\n"))
	res, _, err := get(e.client(), "https://lan.example/")
	if err != nil || !res.Private {
		t.Fatalf("private first: %+v, %v", res, err)
	}
	e.serve(privA, to("https://lists.example/"))
	e.serve(pubA, body("a.example\n"))
	res, _, err = get(e.client(), "https://lan.example/")
	if err != nil || !res.Private {
		t.Fatalf("private, then public: %+v, %v", res, err)
	}
	res, _, err = get(e.client(), "https://lists.example/")
	if err != nil || res.Private {
		t.Fatalf("public only: %+v, %v", res, err)
	}
}

func TestPrivatePublicPrivateRefused(t *testing.T) {
	e := newEnv(t)
	e.serve(privA, to("https://lists.example/"))
	e.serve(pubA, to("https://"+privB+"/"))
	e.serve(privB, body("secret.example\n"))
	_, _, err := get(e.client(), "https://lan.example/")
	if err == nil || e.dials(privB) != 0 {
		t.Errorf("private, public, private: error %v, %d dials to the last", err, e.dials(privB))
	}
}

func TestRedirectLimit(t *testing.T) {
	e := newEnv(t)
	var hops int
	e.serve(pubA, func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
		if n == 0 {
			io.WriteString(w, "a.example\n")
			return
		}
		hops++
		status := []int{301, 302, 303, 307, 308}[n%5]
		// Relative, as many servers send it.
		w.Header().Set("Location", strconv.Itoa(n-1))
		w.WriteHeader(status)
	})
	if _, got, err := get(e.client(), "https://lists.example/5"); err != nil || got != "a.example\n" {
		t.Errorf("five redirects: %v", err)
	}
	hops = 0
	_, _, err := get(e.client(), "https://lists.example/6")
	wantError(t, err, "too many times")
	if hops != 6 {
		t.Errorf("%d requests made for a six-redirect chain", hops)
	}
}

func TestRedirectRules(t *testing.T) {
	e := newEnv(t)
	e.servePlain(pubB, body("a.example\n"))
	c := e.client(func(cfg *Config) { cfg.AllowHTTPHosts = []string{"other.example", "lists.example"} })
	for location, want := range map[string]string{
		"http://other.example/":        msgDowngrade,
		"https://u:p@other.example/":   msgBadRedirect,
		"//u@other.example/":           msgBadRedirect,
		"https:other.example":          msgBadRedirect,
		"ftp://other.example/":         msgBadRedirect,
		"file:///etc/passwd":           msgBadRedirect,
		"https:///nohost":              msgBadRedirect,
		"":                             msgBadRedirect,
		"https://[fe80::1%25eth0]/":    msgBadRedirect,
		"https://other.example:bad/x#": msgBadRedirect,
		"//:::":                        msgBadRedirect,
	} {
		e.serve(pubA, to(location))
		_, _, err := get(c, "https://lists.example/")
		if err == nil || err.Error() != want {
			t.Errorf("Location %q: %v, want %q", location, err, want)
		}
	}
	if e.dials(pubB) != 0 {
		t.Error("a forbidden redirect was followed")
	}
}

func TestHTTPRedirects(t *testing.T) {
	e := newEnv(t)
	e.servePlain(pubA, to("http://other.example/"))
	_, _, err := get(e.client(func(c *Config) { c.AllowHTTPHosts = []string{"lists.example"} }), "http://lists.example/")
	wantError(t, err, "PIHOLE_GRAVITY_ALLOW_HTTP_HOSTS")
	e.servePlain(pubA, to("https://other.example/"))
	e.serve(pubB, body("a.example\n"))
	if _, _, err := get(e.client(func(c *Config) { c.AllowHTTPHosts = []string{"lists.example"} }), "http://lists.example/"); err != nil {
		t.Errorf("http to https: %v", err)
	}
}

// seen records what each origin was sent.
type seen struct {
	mu      sync.Mutex
	headers []http.Header
}

func (s *seen) handler(next string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.headers = append(s.headers, r.Header.Clone())
		s.mu.Unlock()
		if next != "" && r.URL.Path != "/end" {
			w.Header().Set("Location", next)
			w.WriteHeader(http.StatusFound)
		}
	}
}

func TestCredentialsOnlyToSameOrigin(t *testing.T) {
	for _, tc := range []struct {
		name, from, location string
		sent                 bool
	}{
		{"same origin", "https://lists.example/", "/end", true},
		{"same origin with the port spelled out", "https://lists.example/", "https://LISTS.example:443/end", true},
		{"other host", "https://lists.example/", "https://other.example/end", false},
		{"other port", "https://lists.example/", "https://lists.example:8443/end", false},
		{"other scheme", "http://lists.example:443/", "https://lists.example:443/end", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			var first, second seen
			e.system.set("other.example", pubB)
			switch {
			case strings.HasPrefix(tc.from, "http:"):
				// Both schemes on one address: the dial hook picks by port only
				// in real life, so the second server takes over once asked.
				e.servePlain(pubA, func(w http.ResponseWriter, r *http.Request) {
					e.serve(pubA, second.handler(""))
					first.handler(tc.location)(w, r)
				})
			case strings.Contains(tc.location, "other.example"):
				e.serve(pubA, first.handler(tc.location))
				e.serve(pubB, second.handler(""))
			default:
				e.serve(pubA, func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/end" {
						second.handler("")(w, r)
						return
					}
					first.handler(tc.location)(w, r)
				})
			}
			c := e.client(func(cfg *Config) { cfg.AllowHTTPHosts = []string{"lists.example"} })
			if _, _, err := get(c, strings.Replace(tc.from, "://", "://user:s3cret@", 1)); err != nil {
				t.Fatal(err)
			}
			if len(first.headers) != 1 || first.headers[0].Get("Authorization") != "Basic dXNlcjpzM2NyZXQ=" {
				t.Errorf("the first request had no credentials: %v", first.headers)
			}
			if len(second.headers) != 1 {
				t.Fatalf("%d second requests", len(second.headers))
			}
			if got := second.headers[0].Get("Authorization") != ""; got != tc.sent {
				t.Errorf("credentials sent on: %v, want %v", got, tc.sent)
			}
			if r := second.headers[0].Get("Referer"); r != "" {
				t.Errorf("Referer %q was sent", r)
			}
		})
	}
}

func TestCredentialsNeverPrinted(t *testing.T) {
	e := newEnv(t)
	c := e.client(func(cfg *Config) { cfg.Limits.HeaderTimeout = 100 * time.Millisecond })
	handlers := []http.HandlerFunc{
		func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) },
		to("https://leakuser:leakpass@other.example/?leaktoken=1"),
		to("http://other.example/leakpath?leaktoken=1"),
		to(":leakpass"),
		func(w http.ResponseWriter, _ *http.Request) { time.Sleep(300 * time.Millisecond) },
		func(w http.ResponseWriter, r *http.Request) {
			conn, _, _ := w.(http.Hijacker).Hijack()
			io.WriteString(conn, "leakpass "+r.URL.String()+"\r\n\r\n")
			conn.Close()
		},
		encoded("leakpass", nil),
	}
	urls := []string{
		"https://leakuser:leakpass@lists.example/leakpath?token=leaktoken",
		"https://leakuser:leakpass@missing.example/?token=leaktoken",
		"https://leakuser:leakpass@127.0.0.1/?token=leaktoken",
		"https://leakuser:leak#pass@lists.example/?token=leaktoken",
		"https://leakuser:leakpass@lists.example:leakport/",
		"ftp://leakuser:leakpass@lists.example/?token=leaktoken",
		"http://leakuser:leakpass@other.example/?token=leaktoken",
	}
	check := func(u string) {
		_, _, err := get(c, u)
		if err == nil {
			t.Errorf("%s: succeeded", u)
			return
		}
		for err := err; err != nil; err = errors.Unwrap(err) {
			if strings.Contains(err.Error(), "leak") {
				t.Errorf("error text quotes the URL or the server: %q", err)
			}
		}
	}
	for _, h := range handlers {
		e.serve(pubA, h)
		check(urls[0])
	}
	for _, u := range urls[1:] {
		check(u)
	}
}

func privateFailures() map[string]func(*env, *Config) {
	serve := func(h http.HandlerFunc) func(*env, *Config) {
		return func(e *env, _ *Config) { e.serve(privA, h) }
	}
	return map[string]func(*env, *Config){
		"refused connection": func(*env, *Config) {},
		"connect timeout": func(_ *env, c *Config) {
			c.Limits.ConnectTimeout = 50 * time.Millisecond
			c.Dial = func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			}
		},
		"header timeout": func(e *env, c *Config) {
			c.Limits.HeaderTimeout = 50 * time.Millisecond
			e.serve(privA, func(http.ResponseWriter, *http.Request) { time.Sleep(200 * time.Millisecond) })
		},
		"list timeout": func(e *env, c *Config) {
			c.Limits.ListTimeout = 50 * time.Millisecond
			e.serve(privA, func(http.ResponseWriter, *http.Request) { time.Sleep(200 * time.Millisecond) })
		},
		"TLS": func(e *env, c *Config) {
			c.RootCAs = nil
			e.serve(privA, body("a\n"))
		},
		"not TLS":                func(e *env, _ *Config) { e.servePlain(privA, body("a\n")) },
		"404":                    serve(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) }),
		"500":                    serve(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }),
		"unrequested 304":        serve(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(304) }),
		"web page":               serve(body("<html>")),
		"bad gzip":               serve(encoded("gzip", []byte("not gzip"))),
		"encoding":               serve(encoded("br", nil)),
		"too large":              serve(body(strings.Repeat("a.example\n", 200))),
		"redirect to loopback":   serve(to("https://127.0.0.1/")),
		"redirect to plain http": serve(to("http://lan.example/")),
		"redirect loop":          serve(to("/again")),
		"redirect to unknown":    serve(to("https://missing.example/")),
		"redirect out and back": func(e *env, _ *Config) {
			e.serve(privA, to("https://lists.example/"))
			e.serve(pubA, to("https://lan.example/"))
		},
		"redirect out, then fail": serve(to("https://lists.example/")),
	}
}

func TestPrivateErrorsAreUniform(t *testing.T) {
	for name, setup := range privateFailures() {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			cfg := e.config()
			cfg.Limits.Bytes = 1000
			setup(e, &cfg)
			c, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = get(c, "https://lan.example/")
			if err == nil || err.Error() != PrivateErrorText {
				t.Errorf("a private target's error tells more than the generic text: %v", err)
			}
		})
	}
	// The same failures on a public address are told apart.
	e := newEnv(t)
	e.serve(pubA, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) })
	_, _, err := get(e.client(), "https://lists.example/")
	wantError(t, err, "HTTP status 404")
}

func TestOnlyStatus200And304(t *testing.T) {
	e := newEnv(t)
	for _, status := range []int{201, 204, 206, 300, 304, 305, 400, 403, 404, 503} {
		e.serve(pubA, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) })
		_, _, err := get(e.client(), "https://lists.example/")
		if err == nil || !strings.HasSuffix(err.Error(), "HTTP status "+strconv.Itoa(status)) {
			t.Errorf("status %d: %v", status, err)
		}
	}
}

func TestConditionalRequest(t *testing.T) {
	e := newEnv(t)
	var headers http.Header
	var reply http.Header
	e.serve(pubA, func(w http.ResponseWriter, r *http.Request) {
		headers = r.Header.Clone()
		for k, v := range reply {
			w.Header()[k] = v
		}
		w.WriteHeader(304)
	})
	c := e.client()
	var b strings.Builder
	res, err := c.Fetch(context.Background(), "https://lists.example/", Validators{ETag: `"v1"`, LastModified: "then"}, &b, nil)
	if err != nil || res.Status != NotModified || res.ETag != `"v1"` || res.LastModified != "then" || b.Len() != 0 || res.SHA256 != "" {
		t.Fatalf("%+v %v", res, err)
	}
	if headers.Get("If-None-Match") != `"v1"` || headers.Get("If-Modified-Since") != "then" {
		t.Errorf("validators not sent: %v", headers)
	}
	for _, only := range []Validators{{ETag: `"v1"`}, {LastModified: "then"}} {
		if res, err := c.Fetch(context.Background(), "https://lists.example/", only, &b, nil); err != nil || res.Status != NotModified {
			t.Errorf("%+v: %v", only, err)
		}
	}

	// Stored values that are hostile are not sent, and so make no 304 valid.
	bad := Validators{ETag: "a\r\nX-Injected: 1", LastModified: strings.Repeat("x", maxLastModified+1)}
	_, err = c.Fetch(context.Background(), "https://lists.example/", bad, &b, nil)
	wantError(t, err, "HTTP status 304")
	if headers.Get("If-None-Match") != "" || headers.Get("If-Modified-Since") != "" || headers.Get("X-Injected") != "" {
		t.Errorf("a hostile validator was sent: %v", headers)
	}
}

func TestHostileValidatorsFromServerDropped(t *testing.T) {
	e := newEnv(t)
	for _, v := range []string{strings.Repeat("x", maxETag+1), "caf\u00e9", "tab\there"} {
		e.serve(pubA, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("ETag", v)
			w.Header().Set("Last-Modified", v)
			io.WriteString(w, "a.example\n")
		})
		res, _, err := get(e.client(), "https://lists.example/")
		if err != nil || res.ETag != "" || res.LastModified != "" {
			t.Errorf("validator of %d bytes kept: %v %q", len(v), err, res.ETag)
		}
	}
}

func endless(chunk []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		for r.Context().Err() == nil {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}
}

func TestSizeLimits(t *testing.T) {
	line := strings.Repeat("a", 99) + "\n"
	for _, tc := range []struct {
		name    string
		limits  Limits
		handler http.HandlerFunc
		want    string
	}{
		{"compression bomb", Limits{Bytes: 1 << 20}, encoded("gzip", gzipped(strings.Repeat(line, 100000))), "once unpacked"},
		{"bomb in members", Limits{Bytes: 1000}, encoded("gzip", gzipped(strings.Repeat(line, 6), strings.Repeat(line, 6))), "once unpacked"},
		{"endless body", Limits{WireBytes: 1 << 20}, endless([]byte(strings.Repeat(line, 100))), "download limit"},
		{"compressed beyond the wire limit", Limits{WireBytes: 30}, encoded("gzip", gzipped("a.example\nb.example\nc.example\n")), "download limit"},
		{"long line", Limits{LineBytes: 100}, body("ok\n" + strings.Repeat("a", 101) + "\n"), "line that is too long"},
		{"long line without end", Limits{LineBytes: 1000}, endless([]byte("aaaaaaaaaa")), "line that is too long"},
		{"long line across chunks", Limits{LineBytes: 100000}, body(strings.Repeat("a", 100001)), "line that is too long"},
		{"huge headers", Limits{HeaderBytes: 8 << 10}, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Big", strings.Repeat("a", 32<<10))
		}, "HTTP answer"},
		{"truncated body", Limits{}, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "1000")
			io.WriteString(w, "a.example\n")
		}, "ended early"},
		{"truncated gzip", Limits{}, encoded("gzip", gzipped(line)[:20]), "ended early"},
		{"truncated second member", Limits{}, encoded("gzip", append(gzipped(line), gzipped(line)[:12]...)), "ended early"},
		{"junk after gzip", Limits{}, encoded("gzip", append(gzipped(line), "junkjunkjunk"...)), "ended early"},
		{"empty gzip", Limits{}, encoded("gzip", nil), "ended early"},
		{"unrequested encoding", Limits{}, encoded("br", []byte("a.example\n")), "content encoding"},
		{"stacked encodings", Limits{}, encoded("gzip, gzip", gzipped(line)), "content encoding"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.serve(pubA, tc.handler)
			c := e.client(func(cfg *Config) {
				l := tc.limits
				l.ListTimeout = 5 * time.Second
				cfg.Limits = l
			})
			res, got, err := get(c, "https://lists.example/")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error containing %q (%d bytes accepted)", err, tc.want, len(got))
			}
			if res != (Result{}) {
				t.Errorf("a failed download returned %+v", res)
			}
		})
	}
}

func TestAtTheLimitsIsAccepted(t *testing.T) {
	e := newEnv(t)
	data := strings.Repeat("a", 10) + "\n" + strings.Repeat("b", 10)
	e.serve(pubA, body(data))
	c := e.client(func(cfg *Config) { cfg.Limits = Limits{Bytes: 21, WireBytes: 21, LineBytes: 10} })
	if _, got, err := get(c, "https://lists.example/"); err != nil || got != data {
		t.Errorf("%q %v", got, err)
	}
}

func TestDeadlines(t *testing.T) {
	const short = 200 * time.Millisecond
	slow := func(w http.ResponseWriter, r *http.Request) {
		for range 100 {
			io.WriteString(w, "a.example\n")
			w.(http.Flusher).Flush()
			select {
			case <-time.After(30 * time.Millisecond):
			case <-r.Context().Done():
				return
			}
		}
	}
	hang := func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(3 * time.Second):
		case <-r.Context().Done():
		}
	}
	slowRedirect := func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(80 * time.Millisecond)
		to(r.URL.Path+"x")(w, r)
	}
	for _, tc := range []struct {
		name   string
		change func(*env, *Config)
		want   string
	}{
		{"slow body", func(e *env, c *Config) { c.Limits.ListTimeout = short; e.serve(pubA, slow) }, "took too long"},
		{"headers", func(e *env, c *Config) { c.Limits.HeaderTimeout = short; e.serve(pubA, hang) }, "timed out"},
		{"redirects share one deadline", func(e *env, c *Config) { c.Limits.ListTimeout = short; e.serve(pubA, slowRedirect) }, "took too long"},
		{"connect", func(_ *env, c *Config) {
			c.Limits.ConnectTimeout = short
			c.Dial = func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }
		}, "timed out"},
		{"DNS", func(_ *env, c *Config) {
			c.Limits.ListTimeout = short
			c.Resolver, c.FallbackResolver = hangingResolver{}, nil
		}, "took too long"},
		{"TLS handshake", func(e *env, c *Config) {
			c.Limits.ConnectTimeout = short
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				e.t.Fatal(err)
			}
			e.t.Cleanup(func() { l.Close() })
			e.backends[netip.MustParseAddr(pubA)] = l.Addr().String()
		}, "timed out"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			cfg := e.config()
			cfg.Limits = Limits{ConnectTimeout: 4 * time.Second, HeaderTimeout: 4 * time.Second, ListTimeout: 4 * time.Second, Redirects: 1000}
			tc.change(e, &cfg)
			c, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			// An outer bound, so a missing deadline fails instead of hanging.
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			start := time.Now()
			_, err = c.Fetch(ctx, "https://lists.example/", Validators{}, io.Discard, nil)
			if took := time.Since(start); took > 1500*time.Millisecond {
				t.Errorf("took %v: the deadline did not cover this phase", took)
			}
			wantError(t, err, tc.want)
		})
	}
}

type hangingResolver struct{}

func (hangingResolver) LookupNetIP(ctx context.Context, _, _ string) ([]netip.Addr, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestCallerStops(t *testing.T) {
	e := newEnv(t)
	e.serve(pubA, endless([]byte("a.example\n")))
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err := e.client().Fetch(ctx, "https://lists.example/", Validators{}, io.Discard, nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("%v does not carry the caller's deadline", err)
	}
}

func TestReserveStopsDownload(t *testing.T) {
	errFull := errors.New("the volume is nearly full")
	for _, host := range []struct{ name, ip string }{{"lists.example", pubA}, {"lan.example", privA}} {
		e := newEnv(t)
		e.serve(host.ip, endless([]byte(strings.Repeat("a.example\n", 100))))
		c := e.client(func(cfg *Config) { cfg.Limits.SpaceCheckEvery = 64 << 10 })
		var written, calls int
		var at []int
		_, err := c.Fetch(context.Background(), "https://"+host.name+"/", Validators{}, counter{&written}, func() error {
			calls++
			at = append(at, written)
			if calls == 3 {
				return errFull
			}
			return nil
		})
		if !errors.Is(err, errFull) {
			t.Fatalf("%s: the space check did not stop the download: %v after %d calls", host.name, err, calls)
		}
		for i, n := range at {
			if low := (i + 1) * 64 << 10; n < low || n >= low+32<<10 {
				t.Errorf("check %d ran after %d bytes, want about %d", i+1, n, low)
			}
		}
		if host.ip == privA && err.Error() != PrivateErrorText {
			t.Errorf("private: %v", err)
		}
	}
}

type counter struct{ n *int }

func (c counter) Write(p []byte) (int, error) { *c.n += len(p); return len(p), nil }

func TestDestinationFailure(t *testing.T) {
	e := newEnv(t)
	e.serve(pubA, body("a.example\n"))
	f, err := os.CreateTemp(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	_, err = e.client().Fetch(context.Background(), "https://lists.example/", Validators{}, f, nil)
	if !errors.Is(err, os.ErrClosed) || strings.Contains(err.Error(), f.Name()) {
		t.Errorf("%v", err)
	}
}

func TestHTMLBodyRefused(t *testing.T) {
	e := newEnv(t)
	refused := []string{
		"<!DOCTYPE html>", "<!doctype html>", "<html>", "<HTML lang=en>", "<head>", "<body>", "<?xml version=\"1.0\"?>",
		"<!-- x -->", "<!--\n-->\n<html>", "<script>", "  <SCRIPT src=x>", "<meta charset=utf-8>",
		"\xef\xbb\xbf<html>", "\r\n\t  <Html>", "\xef\xbb\xbf \n<!DocType x>", strings.Repeat(" \n", 100000) + "<html>",
	}
	for i, page := range refused {
		for name, h := range map[string]http.HandlerFunc{"plain": body(page), "gzip": encoded("gzip", gzipped(page))} {
			e.serve(pubA, h)
			_, _, err := get(e.client(), "https://lists.example/")
			if err == nil || !strings.Contains(err.Error(), "web page") {
				t.Errorf("page %d %s was accepted: %v", i, name, err)
			}
		}
	}
	for _, list := range []string{
		"", "a.example\n", "# <html>\n", "[Adblock Plus 2.0]\n<html>", "<!- x", "<scrip", "<met", "<htm", "< html>", "a<html>",
		"\xef\xbb<html>", "\xef\xbb\xbf\xef\xbb\xbf<html>", "||a.example^\n",
	} {
		e.serve(pubA, func(w http.ResponseWriter, _ *http.Request) {
			// Real lists are served as text/html; the header decides nothing.
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, list)
		})
		if _, got, err := get(e.client(), "https://lists.example/"); err != nil || got != list {
			t.Errorf("list %q refused: %v", list, err)
		}
	}
}

func TestSnifferAcrossReads(t *testing.T) {
	s := &htmlSniffer{}
	found := false
	for _, c := range []byte("\xef\xbb\xbf  <!doctype") {
		found = s.feed([]byte{c}) || found
	}
	if !found {
		t.Error("a page arriving one byte at a time was missed")
	}
}

func TestBlockedHostUsesUpstream(t *testing.T) {
	for name, system := range map[string][]string{
		"null":           {"0.0.0.0", "::"},
		"NXDOMAIN":       nil,
		"own address":    {ownIP},
		"loopback":       {"127.0.0.1"},
		"no HTTP answer": {pubB},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			delete(e.system.names, "lists.example")
			if system != nil {
				e.system.set("lists.example", system...)
			}
			e.upstream.set("lists.example", pubA)
			e.serve(pubA, body("a.example\n"))
			// Connecting to the null, loopback or own address reaches this
			// machine's web server, which does answer.
			for _, ip := range []string{"0.0.0.0", "::", "127.0.0.1", ownIP} {
				e.serve(ip, body("not.the.list\n"))
			}
			res, got, err := get(e.client(), "https://lists.example/")
			if err != nil || res.Private || got != "a.example\n" {
				t.Fatalf("the upstream server was not used, or a blocking answer was trusted: %q %v", got, err)
			}
			if e.system.asked() != 1 || e.upstream.asked() != 1 {
				t.Errorf("asked system %d times, upstream %d times", e.system.asked(), e.upstream.asked())
			}
			_, _, err = get(e.client(func(c *Config) { c.FallbackResolver = nil }), "https://lists.example/")
			if err == nil {
				t.Error("succeeded without a fallback, so the case proves nothing")
			}
		})
	}
}

func TestUpstreamAnswerIsJudged(t *testing.T) {
	for _, answer := range []string{"127.0.0.1", "0.0.0.0", "169.254.169.254", ownIP} {
		e := newEnv(t)
		e.upstream.set("blocked.example", answer)
		_, _, err := get(e.client(), "https://blocked.example/")
		if err == nil || e.dials("") != 0 || e.upstream.asked() != 1 {
			t.Errorf("answer %s: error %v, %d dials", answer, err, e.dials(""))
		}
	}
}

func TestUpstreamNotAsked(t *testing.T) {
	e := newEnv(t)
	e.serve(pubA, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) })
	for _, u := range []string{"https://lists.example/", "https://" + pubB + "/", "https://127.0.0.1/"} {
		if _, _, err := get(e.client(), u); err == nil {
			t.Errorf("%s succeeded", u)
		}
	}
	if n := e.upstream.asked(); n != 0 {
		t.Errorf("asked %d times after an HTTP answer or for an IP literal", n)
	}
	// There is no name to ask about, so no second attempt either.
	if n := e.dials(pubB); n != 1 {
		t.Errorf("an IP literal that failed was dialled %d times", n)
	}
}

func TestFallbackKeepsHopHistory(t *testing.T) {
	for name, system := range map[string][]string{"NXDOMAIN": nil, "refused": {"0.0.0.0"}, "no answer": {pubB}} {
		e := newEnv(t)
		if system != nil {
			e.system.set("moved.example", system...)
		}
		e.upstream.set("moved.example", privA)
		e.serve(pubA, to("https://moved.example/"))
		e.serve(privA, body("secret.example\n"))
		_, got, err := get(e.client(), "https://lists.example/")
		if err == nil || got != "" || e.dials(privA) != 0 {
			t.Errorf("%s: a public hop, then a private fallback answer: error %v, %d private dials", name, err, e.dials(privA))
		}
		if e.upstream.asked() != 1 {
			t.Errorf("%s: upstream asked %d times", name, e.upstream.asked())
		}
	}
}

func TestPublicFailureThenPrivateOnTheSameHop(t *testing.T) {
	// A public address that never answered is not a hop.
	e := newEnv(t)
	e.system.set("lan.example", pubB, privA)
	e.serve(privA, body("a.example\n"))
	res, _, err := get(e.client(), "https://lan.example/")
	if err != nil || !res.Private || e.dials(pubB) != 1 {
		t.Errorf("%+v %v, %d dials to the dead public address", res, err, e.dials(pubB))
	}
}

func TestDefaultDialer(t *testing.T) {
	e := newEnv(t)
	s := e.start(pubA, true, nil, body("a.example\n"))
	_, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	e.system.set("lists.example", "127.0.0.1")
	c := e.client(func(cfg *Config) {
		cfg.Dial = nil
		cfg.Policy = func(netip.Addr) Class { return Public }
	})
	if _, _, err := get(c, fmt.Sprintf("https://lists.example:%s/", port)); err != nil {
		t.Error(err)
	}
}
