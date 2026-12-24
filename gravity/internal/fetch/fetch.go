// Package fetch downloads one list over HTTP under an address policy. It knows
// nothing about the database or the cache.
package fetch

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Config describes a Client. Policy and Resolver are required.
type Config struct {
	Policy   Policy
	Resolver Resolver
	// FallbackResolver is asked when Resolver does not lead to an HTTP answer.
	// Nil means there is none.
	FallbackResolver Resolver
	// RootCAs are the trusted roots; nil means the system's, which honour
	// SSL_CERT_FILE.
	RootCAs        *x509.CertPool
	AllowHTTPHosts []string
	Limits         Limits
	// Dial replaces the TCP dial in tests. It is only ever given an address
	// that the policy has already allowed. Nil dials for real.
	Dial func(ctx context.Context, address netip.AddrPort) (net.Conn, error)
}

// Client downloads lists. It is safe for concurrent use.
type Client struct {
	policy    Policy
	resolver  Resolver
	fallback  Resolver
	roots     *x509.CertPool
	allowHTTP []string
	limits    Limits
	dial      func(context.Context, netip.AddrPort) (net.Conn, error)
}

// New checks the configuration and builds a Client. It also silences the global
// logger for the whole process, and the program must not call slog.SetDefault or
// log.SetOutput afterwards, because either would undo the silencing.
func New(cfg Config) (*Client, error) {
	if cfg.Policy == nil {
		return nil, errors.New("fetch: no address policy")
	}
	if cfg.Resolver == nil {
		return nil, errors.New("fetch: no resolver")
	}
	// net/http logs "Unsolicited response received on idle HTTP channel" to the
	// global logger, quoting whatever a server sent before it was asked. Our
	// stderr is shown on the web page, where a list host could fake success and
	// a LAN service's banner could be read. Set here so no caller can forget;
	// the program does not use the global logger itself.
	log.SetOutput(io.Discard)
	c := &Client{
		policy:   cfg.Policy,
		resolver: cfg.Resolver,
		fallback: cfg.FallbackResolver,
		roots:    cfg.RootCAs,
		limits:   cfg.Limits.withDefaults(),
		dial:     cfg.Dial,
	}
	for _, h := range cfg.AllowHTTPHosts {
		h = strings.TrimSpace(h)
		h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
		if h != "" {
			c.allowHTTP = append(c.allowHTTP, h)
		}
	}
	if c.dial == nil {
		c.dial = func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", a.String())
		}
	}
	return c, nil
}

// Status says what the server answered.
type Status int

const (
	// Modified means the list was written to the destination.
	Modified Status = iota + 1
	// NotModified means the server confirmed the validators; nothing was written.
	NotModified
)

// Validators are what a conditional request sends.
type Validators struct {
	ETag         string
	LastModified string
}

// Result describes a successful download.
type Result struct {
	Status       Status
	ETag         string
	LastModified string
	SHA256       string // hex, of the unpacked bytes; empty when not modified
	// WireBytes is the size of the body as sent, still compressed. The limit of
	// the same name is applied to the connection too; see Limits.
	WireBytes int64
	Bytes     int64
	// Private is true if a private address was judged on some hop, whether or
	// not it is the one that answered.
	Private bool
}

// PrivateErrorText is the only error text for a list on a private address, so
// that the text tells a web user nothing about what is on the local network.
const PrivateErrorText = "could not download the list from this local network address"

// Error is the error type of Fetch. Its text is built only from fixed strings
// and status numbers, never from the URL or anything a server sent.
type Error struct {
	msg   string
	cause error
}

func (e *Error) Error() string { return e.msg }

// Unwrap exposes local causes only: the space check, the destination and the
// context. It is for errors.Is, not for printing.
func (e *Error) Unwrap() error { return e.cause }

type failure struct {
	msg   string
	cause error
}

func fail(msg string) *failure { return &failure{msg: msg} }

var (
	errNotAllowed = errors.New("address not allowed")
	errResolve    = errors.New("name did not resolve")
)

// state is what one Fetch learns about its targets. It outlives each attempt,
// so a retry through the fallback resolver is bound by the same history. The
// transport dials on its own goroutine, hence the lock.
type state struct {
	mu          sync.Mutex
	sawPublic   bool // an earlier hop answered from a public address
	sawPrivate  bool
	lastConnect Class
	overLimit   bool // the connection sent more than its ceiling
}

func (s *state) with(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

const (
	maxETag         = 1024
	maxLastModified = 128
)

// headerValue drops a validator that is too long or holds anything but visible
// ASCII and spaces: it comes from a server and goes to disk and back.
func headerValue(v string, max int) string {
	if len(v) > max {
		return ""
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			return ""
		}
	}
	return v
}

// Fetch downloads rawURL into dst. spaceCheck, if not nil, is called each time
// another SpaceCheckEvery bytes have been written, and its error stops the
// download. On error dst may hold part of a body and must be discarded.
func (c *Client) Fetch(ctx context.Context, rawURL string, v Validators, dst io.Writer, spaceCheck func() error) (Result, error) {
	listCtx, cancel := context.WithTimeout(ctx, c.limits.ListTimeout)
	defer cancel()

	st := &state{}
	res, f := c.fetch(listCtx, st, rawURL, v, dst, spaceCheck)
	if f == nil {
		st.with(func() { res.Private = st.sawPrivate })
		return res, nil
	}
	// The library reports a cut-off connection in several ways; say why it was.
	st.with(func() {
		if st.overLimit && f.cause == nil {
			f = fail(msgWireLimit)
		}
	})
	// Whatever went wrong, running out of time is the more useful explanation.
	if err := ctx.Err(); err != nil {
		f = &failure{"the download was stopped before it finished", err}
	} else if err := listCtx.Err(); err != nil {
		f = &failure{"the download took too long", err}
	}
	out := &Error{msg: f.msg, cause: f.cause}
	st.with(func() {
		if st.sawPrivate {
			out.msg = PrivateErrorText
		}
	})
	return Result{}, out
}

func (c *Client) fetch(ctx context.Context, st *state, rawURL string, v Validators, dst io.Writer, spaceCheck func() error) (Result, *failure) {
	u, user, f := parseListURL(rawURL)
	if f != nil {
		return Result{}, f
	}
	if f := c.checkScheme(u); f != nil {
		return Result{}, f
	}
	v = Validators{headerValue(v.ETag, maxETag), headerValue(v.LastModified, maxLastModified)}
	conditional := v.ETag != "" || v.LastModified != ""
	home := origin(u)

	for redirects := 0; ; redirects++ {
		var creds *url.Userinfo
		if origin(u) == home {
			creds = user
		}
		resp, err := c.roundTrip(ctx, st, c.resolver, u, creds, v)
		if err != nil && c.fallback != nil && ctx.Err() == nil {
			// An IP literal has no name to ask anyone else about.
			if _, notLiteral := netip.ParseAddr(u.Hostname()); notLiteral != nil {
				retried, retryErr := c.roundTrip(ctx, st, c.fallback, u, creds, v)
				// A retry that could not even resolve the name says less than
				// the first failure did.
				if !errors.Is(retryErr, errResolve) {
					resp, err = retried, retryErr
				}
			}
		}
		if err != nil {
			return Result{}, transportFailure(err)
		}
		st.with(func() { st.sawPublic = st.sawPublic || st.lastConnect == Public })

		switch resp.StatusCode {
		case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
			http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
			location := resp.Header.Get("Location")
			resp.Body.Close()
			if redirects >= c.limits.Redirects {
				return Result{}, fail("the server redirected too many times")
			}
			if u, f = c.redirect(u, location); f != nil {
				return Result{}, f
			}
			continue
		}
		defer resp.Body.Close()

		res := Result{
			ETag:         headerValue(resp.Header.Get("ETag"), maxETag),
			LastModified: headerValue(resp.Header.Get("Last-Modified"), maxLastModified),
		}
		switch {
		case resp.StatusCode == http.StatusOK:
			res.Status = Modified
			// Two statements: body writes to res, and the order within one is not specified.
			err := c.body(ctx, &res, resp, dst, spaceCheck)
			return res, err
		case resp.StatusCode == http.StatusNotModified && conditional:
			res.Status = NotModified
			if res.ETag == "" {
				res.ETag = v.ETag
			}
			if res.LastModified == "" {
				res.LastModified = v.LastModified
			}
			return res, nil
		}
		return Result{}, fail("the server answered with HTTP status " + strconv.Itoa(resp.StatusCode))
	}
}

// roundTrip makes one request on a new connection. The transport is new each
// time so that nothing is pooled and the dialer can be bound to ctx: the
// context the transport hands a dialer outlives the request.
func (c *Client) roundTrip(ctx context.Context, st *state, resolver Resolver, u *url.URL, creds *url.Userinfo, v Validators) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "pihole-gravity")
	req.Header.Set("Accept-Encoding", "gzip")
	if v.ETag != "" {
		req.Header.Set("If-None-Match", v.ETag)
	}
	if v.LastModified != "" {
		req.Header.Set("If-Modified-Since", v.LastModified)
	}
	if creds != nil {
		password, _ := creds.Password()
		req.SetBasicAuth(creds.Username(), password)
	}
	// RoundTrip, not http.Client: redirects are ours and no Referer is added.
	return c.transport(ctx, st, resolver, c.ceiling(u.Scheme)).RoundTrip(req)
}

// ceiling is how many bytes one connection may deliver. It is counted on the TCP
// connection, so status line, headers, chunk framing and body all count. Over
// TLS the handshake and record framing arrive there too; they get a sixteenth
// (records of 500 bytes and up) and 64 KiB on top, so that a list just under the
// limit still fits. The body alone is held to WireBytes exactly, in either case.
func (c *Client) ceiling(scheme string) int64 {
	n := c.limits.WireBytes
	if scheme == "https" {
		n += n/16 + 64<<10
	}
	return n
}

type countedConn struct {
	net.Conn
	st   *state
	left int64
}

func (c *countedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.left -= int64(n); c.left < 0 {
		c.st.with(func() { c.st.overLimit = true })
		return 0, errTooLarge
	}
	return n, err
}

func (c *Client) transport(ctx context.Context, st *state, resolver Resolver, ceiling int64) *http.Transport {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &http.Transport{
		Proxy: nil,
		DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
			conn, err := c.connect(ctx, st, resolver, address)
			if err != nil {
				return nil, err
			}
			// Only a new connection wipes the last one's verdict, so a retry
			// that never connects does not lose the reason.
			st.with(func() { st.overLimit = false })
			return &countedConn{Conn: conn, st: st, left: ceiling}, nil
		},
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: c.roots},
		Protocols:              protocols,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		TLSHandshakeTimeout:    c.limits.ConnectTimeout,
		ResponseHeaderTimeout:  c.limits.HeaderTimeout,
		MaxResponseHeaderBytes: c.limits.HeaderBytes,
	}
}

// connect resolves a name and dials the first address the policy allows. The
// judgement is made on the very address that is dialled, so a second DNS answer
// cannot slip past it.
func (c *Client) connect(ctx context.Context, st *state, resolver Resolver, address string) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, errNotAllowed
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil, errNotAllowed
	}
	var candidates []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		candidates = []netip.Addr{a}
	} else {
		lookupCtx, cancel := context.WithTimeout(ctx, c.limits.ConnectTimeout)
		candidates, err = resolver.LookupNetIP(lookupCtx, "ip", host)
		cancel()
		if err != nil || len(candidates) == 0 {
			return nil, errResolve
		}
	}
	var targets []target
	for _, a := range candidates {
		class := c.policy(a)
		if a.Zone() != "" {
			class = Refused
		}
		allowed := class == Public || class == Private
		st.with(func() {
			if class == Private {
				st.sawPrivate = true
				// A public server must not be able to send us into the LAN.
				allowed = !st.sawPublic
			}
		})
		if allowed {
			targets = append(targets, target{a, class})
		}
	}

	targets = interleave(targets)

	// One budget for all the addresses, shared out so that dead ones at the
	// front cannot use it up, but never so thinly that a slow one cannot answer.
	budget, cancel := context.WithTimeout(ctx, c.limits.ConnectTimeout)
	defer cancel()
	deadline, _ := budget.Deadline()
	lastErr := errNotAllowed
	for i, t := range targets {
		share := max(time.Until(deadline)/time.Duration(len(targets)-i), c.limits.MinConnectShare)
		dialCtx, cancelDial := context.WithTimeout(budget, share)
		conn, err := c.dial(dialCtx, netip.AddrPortFrom(t.address, uint16(port)))
		cancelDial()
		if err == nil {
			st.with(func() { st.lastConnect = t.class })
			return conn, nil
		}
		lastErr = err
		if budget.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

// target is an address the policy has allowed.
type target struct {
	address netip.Addr
	class   Class
}

// interleave alternates the address families, starting with the resolver's first
// choice and keeping its order within each. A host can have more dead addresses
// of one family than the connect budget has turns for, and the other family must
// not have to wait behind them.
func interleave(targets []target) []target {
	if len(targets) == 0 {
		return targets
	}
	// A mapped address is IPv4 on the wire.
	v4 := func(t target) bool { return t.address.Unmap().Is4() }
	var first, second []target
	for _, t := range targets {
		if v4(t) == v4(targets[0]) {
			first = append(first, t)
		} else {
			second = append(second, t)
		}
	}
	out := make([]target, 0, len(targets))
	for i := range max(len(first), len(second)) {
		if i < len(first) {
			out = append(out, first[i])
		}
		if i < len(second) {
			out = append(out, second[i])
		}
	}
	return out
}

// transportFailure replaces the library's error, which may quote the URL or
// bytes from the server, with a fixed text.
func transportFailure(err error) *failure {
	var certificate *tls.CertificateVerificationError
	var netErr net.Error
	switch {
	case errors.Is(err, errNotAllowed):
		return fail("the list's host has only addresses that are not allowed")
	case errors.Is(err, errResolve):
		return fail("could not resolve the list's host name")
	case errors.As(err, &certificate):
		return fail("the server's TLS certificate could not be verified")
	case errors.As(err, &netErr) && netErr.Timeout():
		return fail("timed out waiting for the server")
	}
	return fail("could not get an HTTP answer from the server")
}

var errTooLarge = errors.New("too large")

const msgWireLimit = "the list is larger than the download limit"

type wireCounter struct {
	r      io.Reader
	n, max int64
}

func (w *wireCounter) Read(p []byte) (int, error) {
	n, err := w.r.Read(p)
	w.n += int64(n)
	if w.n > w.max {
		return 0, errTooLarge
	}
	return n, err
}

// body unpacks the response into dst. Compression is handled here rather than
// by the transport so that both sizes can be bounded.
func (c *Client) body(ctx context.Context, res *Result, resp *http.Response, dst io.Writer, spaceCheck func() error) *failure {
	const msgBroken = "the download ended early or was damaged"
	wire := &wireCounter{r: resp.Body, max: c.limits.WireBytes}
	var src io.Reader = wire
	broken := func(err error) *failure {
		if errors.Is(err, errTooLarge) {
			return fail(msgWireLimit)
		}
		return fail(msgBroken)
	}

	encodings := resp.Header.Values("Content-Encoding")
	switch strings.ToLower(strings.TrimSpace(strings.Join(encodings, ","))) {
	case "", "identity":
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(wire)
		if err != nil {
			return broken(err)
		}
		src = zr
	default:
		return fail("the server used a content encoding that was not requested")
	}

	hash := sha256.New()
	sniffer := &htmlSniffer{}
	buf := make([]byte, 32<<10)
	line, unchecked := 0, int64(0)
	for {
		// Buffered data can keep arriving after the deadline has passed.
		if ctx.Err() != nil {
			return fail(msgBroken)
		}
		n, err := src.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			res.Bytes += int64(n)
			if res.Bytes > c.limits.Bytes {
				return fail("the list is larger than the size limit once unpacked")
			}
			for rest := chunk; ; {
				i := slices.Index(rest, '\n')
				if i < 0 {
					line += len(rest)
				} else {
					line += i
				}
				if line > c.limits.LineBytes {
					return fail("the list has a line that is too long")
				}
				if i < 0 {
					break
				}
				line, rest = 0, rest[i+1:]
			}
			if sniffer.feed(chunk) {
				return fail("the server sent a web page instead of a list")
			}
			hash.Write(chunk)
			if _, werr := dst.Write(chunk); werr != nil {
				return &failure{"could not save the downloaded list", werr}
			}
			unchecked += int64(n)
			for spaceCheck != nil && unchecked >= c.limits.SpaceCheckEvery {
				unchecked -= c.limits.SpaceCheckEvery
				if serr := spaceCheck(); serr != nil {
					return &failure{"the download was stopped to keep disk space free", serr}
				}
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return broken(err)
		}
	}
	// The end of a body is not proof that it is whole once the time is up:
	// closing a TLS connection says so to the server before the socket is shut,
	// and a server that answers by finishing its response can still be read.
	if ctx.Err() != nil {
		return fail(msgBroken)
	}
	res.WireBytes = wire.n
	res.SHA256 = hex.EncodeToString(hash.Sum(nil))
	return nil
}
