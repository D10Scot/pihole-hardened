package run

import (
	"fmt"
	"io"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/D10Scot/pihole-hardened/gravity/internal/ftl"
)

const (
	doneLine = "  [✓] Done.\n"
	// donePause lets a slow reader empty the pipe, so that the last line arrives as a read of its own. FTL forwards
	// the output in whatever pieces it reads, and the web page looks for the word within one piece.
	donePause = 100 * time.Millisecond
)

// Printer is the only way a command writes. Every line is sanitised after it has been put together, so that no
// combination of texts from lists, addresses, the database or a child can spell the line that means success.
type Printer struct {
	mu sync.Mutex
	w  io.Writer
}

func NewPrinter(w io.Writer) *Printer { return &Printer{w: w} }

func (p *Printer) write(s string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	// The reader may be gone; the update carries on all the same.
	_, _ = io.WriteString(p.w, s)
}

// Line prints one message.
func (p *Printer) Line(format string, args ...any) {
	if s := ftl.Sanitize(fmt.Sprintf(format, args...)); s != "" {
		p.write(s + "\n")
	}
}

// Blank prints an empty line.
func (p *Printer) Blank() { p.write("\n") }

// Done prints the line the web page takes as success, in one write. Call it once, last, and only on success.
func (p *Printer) Done() {
	time.Sleep(donePause)
	p.write(doneLine)
}

// Redact is an address as it may be printed: without user information, query string or fragment. An address that
// cannot be taken apart with confidence is not shown at all.
func Redact(address string) string {
	const hidden = "(an address that cannot be shown safely)"
	u, err := url.Parse(address)
	if err != nil || u.Opaque != "" {
		return hidden
	}
	if u.Host == "" && strings.ContainsAny(address, "@?") {
		return hidden
	}
	// "https://user:12/34@host" parses as host "user:12"; what follows is the rest of a password.
	if u.User == nil && u.Port() != "" && strings.Contains(u.Path, "@") {
		return hidden
	}
	u.User, u.RawQuery, u.ForceQuery = nil, "", false
	u.Fragment, u.RawFragment = "", ""
	return u.String()
}
