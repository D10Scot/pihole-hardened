package fetch

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// Addresses that exist only in these tests: the dial hook sends them to
// servers on loopback, so the real policy can be used unchanged.
const (
	pubA  = "93.184.216.34"
	pubB  = "8.8.4.4"
	privA = "192.168.1.10"
	privB = "10.0.0.5"
	ownIP = "192.168.1.2"
)

var testCert, testRoots = mintCertificate()

func mintCertificate() (tls.Certificate, *x509.CertPool) {
	must := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	must(err)
	caCert, err := x509.ParseCertificate(caDER)
	must(err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		NotBefore:    ca.NotBefore, NotAfter: ca.NotAfter,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"lists.example", "other.example", "lan.example", "third.example"},
		IPAddresses: []net.IP{net.ParseIP(pubA), net.ParseIP(privA)},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, caCert, &key.PublicKey, caKey)
	must(err)
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, roots
}

type fakeResolver struct {
	mu      sync.Mutex
	names   map[string][]netip.Addr
	queries []string
}

func (r *fakeResolver) set(name string, addrs ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.names == nil {
		r.names = map[string][]netip.Addr{}
	}
	var out []netip.Addr
	for _, a := range addrs {
		out = append(out, netip.MustParseAddr(a))
	}
	r.names[name] = out
}

func (r *fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.queries = append(r.queries, host)
	if a, ok := r.names[strings.ToLower(host)]; ok {
		return a, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (r *fakeResolver) asked() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.queries)
}

type env struct {
	t        *testing.T
	system   *fakeResolver
	upstream *fakeResolver
	mu       sync.Mutex
	backends map[netip.Addr]string
	dialled  []netip.AddrPort
}

func newEnv(t *testing.T) *env {
	e := &env{t: t, system: &fakeResolver{}, upstream: &fakeResolver{}, backends: map[netip.Addr]string{}}
	e.system.set("lists.example", pubA)
	e.system.set("other.example", pubB)
	e.system.set("lan.example", privA)
	return e
}

func (e *env) dial(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
	e.mu.Lock()
	e.dialled = append(e.dialled, a)
	backend, ok := e.backends[a.Addr()]
	e.mu.Unlock()
	if !ok {
		return nil, errors.New("connection refused")
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", backend)
}

func (e *env) dials(ip string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, a := range e.dialled {
		if ip == "" || a.Addr() == netip.MustParseAddr(ip) {
			n++
		}
	}
	return n
}

func (e *env) start(ip string, secure bool, tlsConfig *tls.Config, h http.HandlerFunc) *httptest.Server {
	s := httptest.NewUnstartedServer(h)
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	if secure {
		if tlsConfig == nil {
			tlsConfig = &tls.Config{}
		}
		tlsConfig.Certificates = []tls.Certificate{testCert}
		s.TLS = tlsConfig
		s.StartTLS()
	} else {
		s.Start()
	}
	e.t.Cleanup(s.Close)
	e.mu.Lock()
	e.backends[netip.MustParseAddr(ip)] = s.Listener.Addr().String()
	e.mu.Unlock()
	return s
}

func (e *env) serve(ip string, h http.HandlerFunc)      { e.start(ip, true, nil, h) }
func (e *env) servePlain(ip string, h http.HandlerFunc) { e.start(ip, false, nil, h) }

func testPolicy() Policy {
	return ProductionPolicy(func() ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr(ownIP)}, nil
	})
}

func (e *env) config() Config {
	return Config{
		Policy: testPolicy(), Resolver: e.system, FallbackResolver: e.upstream,
		RootCAs: testRoots, Dial: e.dial,
		// Generous, so that no test depends on the speed of the machine. A test
		// of a limit sets that one short.
		Limits: Limits{ConnectTimeout: 30 * time.Second, HeaderTimeout: 30 * time.Second, ListTimeout: time.Minute},
	}
}

func (e *env) client(change ...func(*Config)) *Client {
	cfg := e.config()
	for _, f := range change {
		f(&cfg)
	}
	c, err := New(cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

func get(c *Client, url string) (Result, string, error) {
	var b strings.Builder
	r, err := c.Fetch(context.Background(), url, Validators{}, &b, nil)
	return r, b.String(), err
}

func wantError(t *testing.T, err error, text string) {
	t.Helper()
	if err == nil {
		t.Fatalf("got success, want an error containing %q", text)
	}
	if !strings.Contains(err.Error(), text) {
		t.Fatalf("error %q does not contain %q", err, text)
	}
}

func body(s string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, s) }
}

// stall says nothing more until the client has gone.
func stall(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }

// stallAfter sends the start of a list and then stalls.
func stallAfter(w http.ResponseWriter, r *http.Request) {
	io.WriteString(w, "a.example\n")
	w.(http.Flusher).Flush()
	stall(w, r)
}

func to(location string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", location)
		w.WriteHeader(http.StatusFound)
	}
}
