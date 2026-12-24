package fetch

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

// speakFirst sends bytes on every connection before being asked anything.
func speakFirst(e *env, ip string, secure bool) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { l.Close() })
	e.backends[netip.MustParseAddr(ip)] = l.Addr().String()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				var out net.Conn = conn
				if secure {
					// TLS 1.2 lets the server's data follow its last handshake
					// message without waiting for the client.
					s := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{testCert}, MaxVersion: tls.VersionTLS12})
					if s.Handshake() != nil {
						return
					}
					out = s
				}
				io.WriteString(out, "  [\u2713] Done. SSH-2.0-banner\r\n")
				io.Copy(io.Discard, out)
			}()
		}
	}()
}

func fetchFromTalkers(t *testing.T) {
	e := newEnv(t)
	speakFirst(e, pubA, false)
	speakFirst(e, pubB, true)
	c := e.client(func(cfg *Config) {
		cfg.AllowHTTPHosts = []string{"lists.example"}
		cfg.FallbackResolver = nil
	})
	// The transport logs only if it reads the server's bytes before the request
	// is registered. GotConn runs between the two, on the requesting goroutine,
	// so a pause here decides the race; a pause in the dial hook does not.
	ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { time.Sleep(100 * time.Millisecond) },
	})
	for range 5 {
		for _, u := range []string{"http://lists.example/", "https://other.example/"} {
			if _, err := c.Fetch(ctx, u, Validators{}, io.Discard, nil); err == nil {
				t.Fatalf("%s: a server that speaks first was believed", u)
			}
		}
	}
}

func TestServerSpeaksFirst(t *testing.T) {
	const child = "GRAVITY_TEST_SPEAK_FIRST"
	if os.Getenv(child) != "" {
		// A fresh process, with the global logger still on stderr.
		fetchFromTalkers(t)
		return
	}
	t.Run("global logger", func(t *testing.T) {
		var logged bytes.Buffer
		previous := log.Writer()
		defer log.SetOutput(previous)
		log.SetOutput(&logged)
		fetchFromTalkers(t)
		log.SetOutput(previous)
		if logged.Len() != 0 {
			t.Errorf("server bytes reached the global logger %d times, first: %.200s",
				strings.Count(logged.String(), "Unsolicited"), logged.String())
		}
	})
	t.Run("stderr", func(t *testing.T) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestServerSpeaksFirst$", "-test.count=1")
		cmd.Env = append(os.Environ(), child+"=1")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		if stderr.Len() != 0 {
			t.Errorf("server bytes reached stderr %d times, first: %.200s",
				strings.Count(stderr.String(), "Unsolicited"), stderr.String())
		}
	})
}

// blackHoles makes the dial to every address without a backend hang, and
// records how long each attempt was given.
func blackHoles(e *env, cfg *Config, given *[]time.Duration) {
	cfg.Dial = func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
		deadline, _ := ctx.Deadline()
		*given = append(*given, time.Until(deadline))
		if _, ok := e.backends[a.Addr()]; ok {
			return e.dial(ctx, a)
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
}

var dead = []string{"8.8.8.1", "8.8.8.2", "8.8.8.3", "8.8.8.4"}

// shares returns what each attempt was given when every dial fails at once.
func shares(t *testing.T, budget, floor time.Duration) []time.Duration {
	e := newEnv(t)
	e.system.set("lists.example", dead...)
	var given []time.Duration
	cfg := e.config()
	cfg.FallbackResolver = nil
	cfg.Limits.ConnectTimeout, cfg.Limits.MinConnectShare = budget, floor
	cfg.Limits.ListTimeout = 100 * budget
	cfg.Dial = func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
		deadline, _ := ctx.Deadline()
		given = append(given, time.Until(deadline))
		return nil, errors.New("connection refused")
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	get(c, "https://lists.example/")
	return given
}

// near allows for the time a slow machine takes between setting a deadline and
// reading it: minutes, against shares of an hour.
func near(got []time.Duration, want ...time.Duration) bool {
	return slices.EqualFunc(got, want, func(g, w time.Duration) bool { return g <= w && g > w-2*time.Minute })
}

func TestDeadAddressesShareOneConnectBudget(t *testing.T) {
	got := shares(t, time.Hour, time.Second)
	if !near(got, 15*time.Minute, 20*time.Minute, 30*time.Minute, time.Hour) {
		t.Errorf("attempts were given %v, want the hour divided among the addresses still to try", got)
	}

	// And the budget ends the hop: hanging addresses do not each get their own.
	e := newEnv(t)
	e.system.set("lists.example", dead...)
	var given []time.Duration
	cfg := e.config()
	cfg.FallbackResolver = nil
	cfg.Limits.ConnectTimeout, cfg.Limits.MinConnectShare = 200*time.Millisecond, time.Hour
	blackHoles(e, &cfg, &given)
	c, _ := New(cfg)
	_, _, err := get(c, "https://lists.example/")
	wantError(t, err, "timed out")
	if len(given) != 1 {
		t.Errorf("%d attempts after the budget was spent: %v", len(given), given)
	}
}

func TestConnectShareHasAFloor(t *testing.T) {
	got := shares(t, time.Hour, 40*time.Minute)
	if !near(got, 40*time.Minute, 40*time.Minute, 40*time.Minute, time.Hour) {
		t.Errorf("attempts were given %v, want at least 40m each", got)
	}
	// The floor never stretches the budget.
	if got := shares(t, time.Hour, 2*time.Hour); !near(got, time.Hour, time.Hour, time.Hour, time.Hour) {
		t.Errorf("attempts were given %v, more than the budget", got)
	}
}

func TestDeadIPv6DoesNotHideIPv4(t *testing.T) {
	e := newEnv(t)
	e.serve(pubA, body("a.example\n"))
	var addresses []string
	for i := range 8 {
		addresses = append(addresses, fmt.Sprintf("2606:4700::%d", i+1))
	}
	e.system.set("lists.example", append(addresses, pubA)...)
	var given []time.Duration
	cfg := e.config()
	cfg.FallbackResolver = nil
	// The budget has room for three attempts, far fewer than the dead ones, and
	// the live address has two seconds in which to connect.
	cfg.Limits.ConnectTimeout, cfg.Limits.MinConnectShare = 5*time.Second, 2*time.Second
	blackHoles(e, &cfg, &given)
	c, _ := New(cfg)
	if _, _, err := get(c, "https://lists.example/"); err != nil {
		t.Errorf("eight dead IPv6 addresses kept the live IPv4 one from being tried: %v after %d attempts", err, len(given))
	}
}

func dialOrder(e *env) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []string
	for _, a := range e.dialled {
		out = append(out, a.Addr().String())
	}
	return strings.Join(out, " ")
}

func TestAddressFamiliesAlternate(t *testing.T) {
	const a, b, c = "2606:4700::a", "2606:4700::b", "2606:4700::c"
	const x, y, z = "8.8.8.1", "8.8.8.2", "8.8.8.3"
	for name, tc := range map[string]struct{ answer, want []string }{
		"IPv6 first":         {[]string{a, b, c, x}, []string{a, x, b, c}},
		"IPv4 first":         {[]string{x, y, a, b}, []string{x, a, y, b}},
		"IPv4 only":          {[]string{x, y, z}, []string{x, y, z}},
		"IPv6 only":          {[]string{c, a, b}, []string{c, a, b}},
		"mapped first":       {[]string{"::ffff:" + x, "::ffff:" + y, a}, []string{"::ffff:" + x, a, "::ffff:" + y}},
		"mapped is IPv4":     {[]string{a, b, "::ffff:" + x}, []string{a, "::ffff:" + x, b}},
		"mapped beside IPv4": {[]string{x, "::ffff:" + y, a}, []string{x, a, "::ffff:" + y}},
		"refused left out":   {[]string{"::1", x, "127.0.0.1", a, "fe80::1", y}, []string{x, a, y}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.system.set("lists.example", tc.answer...)
			get(e.client(func(cfg *Config) { cfg.FallbackResolver = nil }), "https://lists.example/")
			if got, want := dialOrder(e), strings.Join(tc.want, " "); got != want {
				t.Errorf("dialled %s, want %s", got, want)
			}
		})
	}
}

func TestMixedAnswerAfterPublicHop(t *testing.T) {
	const v6 = "2606:4700::a"
	for name, answer := range map[string][]string{
		"private first": {privA, v6, "fd12::1", privB, pubB},
		"private IPv6":  {"fd12::1", pubB, "fd12::2", v6, privA},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.serve(pubA, to("https://mixed.example/"))
			e.system.set("mixed.example", answer...)
			_, _, err := get(e.client(func(cfg *Config) { cfg.FallbackResolver = nil }), "https://lists.example/")
			got := strings.Fields(dialOrder(e))
			slices.Sort(got)
			want := []string{v6, pubA, pubB}
			slices.Sort(want)
			if err == nil || !slices.Equal(got, want) {
				t.Errorf("after a public hop, dialled %v, want only %v (error %v)", got, want, err)
			}
		})
	}
}

func TestHangingLookupStillReachesUpstream(t *testing.T) {
	e := newEnv(t)
	e.upstream.set("lists.example", pubA)
	e.serve(pubA, body("a.example\n"))
	c := e.client(func(cfg *Config) {
		cfg.Resolver = hangingResolver{}
		// The lookup uses up its whole limit; the connection after it has
		// the same again, which is ample.
		cfg.Limits.ConnectTimeout, cfg.Limits.ListTimeout = 3*time.Second, 20*time.Second
	})
	if _, _, err := get(c, "https://lists.example/"); err != nil {
		t.Errorf("a system resolver that never answers kept the upstream server from being asked: %v", err)
	}
}

type recordingResolver struct{ asked []string }

func (r *recordingResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.asked = append(r.asked, host)
	return nil, nil
}

func TestUpstreamQueryIsRooted(t *testing.T) {
	resolver, err := UpstreamResolver("9.9.9.9")
	if err != nil {
		t.Fatal(err)
	}
	recorder := &recordingResolver{}
	resolver.(*upstreamResolver).r = recorder
	for _, host := range []string{"unbound", "lists.example", "lists.example."} {
		resolver.LookupNetIP(context.Background(), "ip", host)
	}
	want := "unbound. lists.example. lists.example."
	if got := strings.Join(recorder.asked, " "); got != want {
		t.Errorf("queried %q, want %q: an unrooted name is open to the search domains", got, want)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestNoSuccessOnceStopped(t *testing.T) {
	e := newEnv(t)
	// With a Content-Length the last bytes and the end arrive in one read, so
	// stopping while they are written leaves no further read to notice it.
	e.serve(pubA, body("a.example\n"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	res, err := e.client().Fetch(ctx, "https://lists.example/", Validators{}, writerFunc(func(p []byte) (int, error) {
		cancel()
		return len(p), nil
	}), nil)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("a download that ended after the caller stopped was reported as %+v, %v", res, err)
	}
}

func TestNotModifiedBringsNewValidators(t *testing.T) {
	e := newEnv(t)
	e.serve(pubA, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("ETag", `"v2"`)
		w.Header().Set("Last-Modified", "later")
		w.WriteHeader(304)
	})
	res, err := e.client().Fetch(context.Background(), "https://lists.example/", Validators{`"v1"`, "then"}, io.Discard, nil)
	if err != nil || res.ETag != `"v2"` || res.LastModified != "later" {
		t.Errorf("the validators of the 304 were ignored: %q %q %v", res.ETag, res.LastModified, err)
	}
}

func TestHeadersAndFramingCountTowardsTheWireLimit(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"headers": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Big", strings.Repeat("a", 8<<10))
			io.WriteString(w, "a.example\n")
		},
		// 1000 bytes of body in chunks of one byte is about 6000 on the wire.
		"chunk framing": func(w http.ResponseWriter, _ *http.Request) {
			for range 1000 {
				io.WriteString(w, "a")
				w.(http.Flusher).Flush()
			}
		},
	} {
		e := newEnv(t)
		e.servePlain(pubA, handler)
		c := e.client(func(cfg *Config) {
			cfg.AllowHTTPHosts = []string{"lists.example"}
			cfg.Limits.WireBytes = 4 << 10
		})
		_, got, err := get(c, "http://lists.example/")
		if err == nil || err.Error() != msgWireLimit {
			t.Errorf("%s: not counted towards the limit: %v (%d bytes of body accepted)", name, err, len(got))
		}
	}
}

func TestListJustUnderTheWireLimitFitsOverTLS(t *testing.T) {
	const size = 1 << 20
	e := newEnv(t)
	// Small writes make many small TLS records and chunks, the costly case.
	e.serve(pubA, func(w http.ResponseWriter, _ *http.Request) {
		piece := strings.Repeat("a", 511) + "\n"
		for range size / len(piece) {
			io.WriteString(w, piece)
			w.(http.Flusher).Flush()
		}
	})
	c := e.client(func(cfg *Config) { cfg.Limits.WireBytes = size })
	res, _, err := get(c, "https://lists.example/")
	if err != nil || res.Bytes != size {
		t.Errorf("a list at the limit was refused for its TLS and framing overhead: %v (%d bytes)", err, res.Bytes)
	}
}
