package fetch

import (
	"bytes"
	"net/url"
	"strings"
	"testing"
)

func FuzzRedirect(f *testing.F) {
	for _, s := range []string{
		"/x", "x?y#z", "//other.example/", "https://u:p@h/", "http://lists.example/", "http://plain.example/",
		"https:opaque", "//:::", "\\\\evil", "https://[::1%25lo]:1/", "HTTP://PLAIN.EXAMPLE", "https://%31/", "?q", "#f", "..",
	} {
		f.Add(s, false)
		f.Add(s, true)
	}
	c := &Client{allowHTTP: []string{"plain.example"}}
	f.Fuzz(func(t *testing.T, location string, plain bool) {
		from := &url.URL{Scheme: "https", Host: "lists.example", Path: "/a/b"}
		if plain {
			from.Scheme, from.Host = "http", "plain.example"
		}
		next, failed := c.redirect(from, location)
		if failed != nil {
			switch failed.msg {
			case msgBadRedirect, msgDowngrade, msgPlainHTTP:
			default:
				t.Fatalf("unexpected text %q", failed.msg)
			}
			return
		}
		switch {
		case next.User != nil, next.Fragment != "", next.Opaque != "", next.Hostname() == "":
			t.Fatalf("%q gave %#v", location, next)
		case next.Scheme == "http" && (from.Scheme != "http" || !strings.EqualFold(next.Hostname(), "plain.example")):
			t.Fatalf("%q gave plain http %s", location, next)
		case next.Scheme != "http" && next.Scheme != "https":
			t.Fatalf("%q gave scheme %q", location, next.Scheme)
		}
		// What is requested must be what was checked.
		again, err := url.Parse(next.String())
		if err != nil || again.Hostname() != next.Hostname() || again.Scheme != next.Scheme || again.User != nil {
			t.Fatalf("%q does not survive printing: %q", location, next)
		}
	})
}

func FuzzHTMLSniffer(f *testing.F) {
	for _, s := range []string{"<html>", "\xef\xbb\xbf \n<?XML", "\xef\xbb<body>", "a.example", "  <headline", "<!doctyp"} {
		f.Add([]byte(s), 3)
	}
	f.Fuzz(func(t *testing.T, data []byte, split int) {
		rest := bytes.TrimPrefix(data, []byte(bom))
		rest = bytes.TrimLeft(rest, " \t\n\v\f\r")
		want := false
		for _, m := range htmlMarkers {
			// ASCII folding only: a marker is never matched by other letters.
			if len(rest) >= len(m) && strings.ToLower(string(rest[:len(m)])) == m && !bytes.ContainsFunc(rest[:len(m)], func(r rune) bool { return r > 127 }) {
				want = true
			}
		}
		s := &htmlSniffer{}
		split = min(max(split, 0), len(data))
		got := s.feed(data[:split])
		got = s.feed(data[split:]) || got
		if got != want {
			t.Fatalf("sniffed %v, want %v for %q split at %d", got, want, data, split)
		}
	})
}
