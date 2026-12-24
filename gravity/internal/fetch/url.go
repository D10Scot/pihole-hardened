package fetch

import (
	"net/netip"
	"net/url"
	"strings"
	"unicode/utf8"
)

const allowHTTPVariable = "PIHOLE_GRAVITY_ALLOW_HTTP_HOSTS"

const (
	msgBadURL      = "the list address is not a valid URL"
	msgScheme      = "only https list addresses are supported"
	msgPlainHTTP   = "plain http is refused unless the host is named in " + allowHTTPVariable
	msgDowngrade   = "refused a redirect from https to http"
	msgBadRedirect = "the server sent a redirect that is not allowed"
)

// parseListURL splits the credentials from the address, so that they can only
// ever be sent by deliberate choice and never travel inside a URL.
func parseListURL(raw string) (*url.URL, *url.Userinfo, *failure) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, nil, fail(msgBadURL)
	}
	user := u.User
	u.User = nil
	u.Fragment, u.RawFragment = "", ""
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, nil, fail(msgScheme)
	}
	if u.Opaque != "" || !validHost(u) {
		return nil, nil, fail(msgBadURL)
	}
	return u, user, nil
}

func validHost(u *url.URL) bool {
	h := u.Hostname()
	if h == "" {
		return false
	}
	// Brackets mean IPv6 and nothing else; without them ":::" would read as the
	// address "::" with an empty port. A zone id picks an interface, which only
	// makes sense for addresses that are refused anyway.
	bracketed := strings.HasPrefix(u.Host, "[")
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Zone() == "" && a.Is6() == bracketed
	}
	if bracketed {
		return false
	}
	for _, r := range h {
		if r < utf8.RuneSelf && !isDNSName(string(r)) {
			return false
		}
	}
	return true
}

func (c *Client) checkScheme(u *url.URL) *failure {
	if u.Scheme == "https" {
		return nil
	}
	for _, h := range c.allowHTTP {
		if strings.EqualFold(h, u.Hostname()) {
			return nil
		}
	}
	return fail(msgPlainHTTP)
}

// redirect turns a Location header into the next URL to request.
func (c *Client) redirect(from *url.URL, location string) (*url.URL, *failure) {
	ref, err := url.Parse(location)
	if location == "" || err != nil || ref.User != nil {
		return nil, fail(msgBadRedirect)
	}
	next := from.ResolveReference(ref)
	next.User = nil
	next.Fragment, next.RawFragment = "", ""
	if next.Scheme != "https" && next.Scheme != "http" || next.Opaque != "" || !validHost(next) {
		return nil, fail(msgBadRedirect)
	}
	if from.Scheme == "https" && next.Scheme == "http" {
		return nil, fail(msgDowngrade)
	}
	if f := c.checkScheme(next); f != nil {
		return nil, f
	}
	return next, nil
}

// origin is what credentials are bound to: scheme, host and port.
func origin(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "443"
		if u.Scheme == "http" {
			port = "80"
		}
	}
	return u.Scheme + "://" + strings.ToLower(u.Hostname()) + " " + port
}
