package fetch

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// Resolver is the part of *net.Resolver the downloader needs.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

var errUpstreamForm = errors.New("the first DNS upstream is not in a supported form (address, address#port or name#port)")

type upstreamResolver struct{ r *net.Resolver }

// UpstreamResolver asks one server, written as in FTL's dns.upstreams. The
// server is the operator's own setting, so no address policy applies to it;
// only the addresses it answers with are judged.
func UpstreamResolver(server string) (Resolver, error) {
	address, err := parseUpstream(server)
	if err != nil {
		return nil, err
	}
	return &upstreamResolver{&net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, address)
		},
	}}, nil
}

func (u *upstreamResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	// A rooted name keeps the system's search domains out of the question.
	return u.r.LookupNetIP(ctx, network, strings.TrimSuffix(host, ".")+".")
}

func parseUpstream(server string) (string, error) {
	host, port := strings.TrimSpace(server), "53"
	if host == "" {
		return "", errors.New("no DNS upstream is configured")
	}
	if i := strings.LastIndexByte(host, '#'); i >= 0 {
		host, port = host[:i], host[i+1:]
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return "", errUpstreamForm
	}
	if len(host) > 2 && host[0] == '[' && host[len(host)-1] == ']' {
		host = host[1 : len(host)-1]
		if a, err := netip.ParseAddr(host); err != nil || !a.Is6() {
			return "", errUpstreamForm
		}
	}
	if _, err := netip.ParseAddr(host); err != nil && !isDNSName(host) {
		return "", errUpstreamForm
	}
	return net.JoinHostPort(host, port), nil
}

func isDNSName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, c := range []byte(s) {
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
