package main

import (
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/D10Scot/pihole-hardened/gravity/internal/fetch"
)

// A list downloaded from the local network leaves a copy behind. A later run parses that copy although the name may
// lead to a public address by then, and FTL echoes rejected lines of a public list to the web page.
func TestCachedCopyNeverEchoesItsLines(t *testing.T) {
	const secret = "printer-admin!"
	serveList := func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") != "" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"1"`)
		_, _ = w.Write([]byte("lan.example\n" + secret + "\n"))
	}
	paths := map[string]func(*fixture){
		"not modified":    func(*fixture) {},
		"failed download": func(f *fixture) { f.serve("/l", http.NotFound) },
		"budget used up": func(f *fixture) {
			// The list before it takes all the time there is.
			f.hang("/slow")
			f.lists(listRow{id: 1, path: "/slow"})
			f.a.timing.buttonDownloads = time.Second
		},
	}
	for name, arrange := range paths {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			var moved atomic.Bool
			f.a.policy = func(a netip.Addr) fetch.Class {
				if class := loopbackOnly(a); class != fetch.Public || moved.Load() {
					return class
				}
				return fetch.Private
			}
			f.create()
			f.serve("/l", serveList)
			f.lists(listRow{id: 2, path: "/l"})
			f.mustUpdate()
			if strings.Contains(f.out.String(), secret) {
				t.Fatalf("the first, private, download echoed the line:\n%s", f.out)
			}
			// The same name now leads to a public address.
			moved.Store(true)
			arrange(f)
			f.mustUpdate()
			f.expect("domains from the copy", f.domains("gravity"), "lan.example")
			if strings.Contains(f.out.String(), secret) {
				t.Errorf("a line of the cached copy was printed:\n%s", f.out)
			}
		})
	}

	// The check above means something only if the parser does echo this line for a public download.
	f := newFixture(t)
	f.create()
	f.serve("/l", serveList)
	f.lists(listRow{id: 2, path: "/l"})
	f.mustUpdate()
	if !strings.Contains(f.out.String(), secret) {
		t.Errorf("a public download did not echo the line, so this test proves nothing:\n%s", f.out)
	}
}
