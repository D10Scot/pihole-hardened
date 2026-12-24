package ftl

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// OutputLimit is how much of a child's output is kept by default.
	OutputLimit = 64 << 10
	// lineLimit is the longest line Sanitize returns, in characters.
	lineLimit = 200
	// doneText is what the web page takes as success. Only the updater itself may print it.
	doneText = "Done."
)

// capture keeps the first or the last limit bytes and accepts everything, so a child never blocks on its output.
type capture struct {
	limit     int
	tail      bool
	buf       []byte
	truncated bool
}

func (c *capture) Write(p []byte) (int, error) {
	n := len(p)
	if !c.tail {
		if room := c.limit - len(c.buf); len(p) > room {
			p, c.truncated = p[:room], true
		}
		c.buf = append(c.buf, p...)
		return n, nil
	}
	if len(p) > c.limit {
		p, c.truncated = p[len(p)-c.limit:], true
	}
	c.buf = append(c.buf, p...)
	// Let the buffer run to twice the limit before moving it, so a flood is not copied once per write.
	if len(c.buf) > 2*c.limit {
		c.keepTail()
	}
	return n, nil
}

func (c *capture) keepTail() {
	if len(c.buf) > c.limit {
		c.buf = append(c.buf[:0], c.buf[len(c.buf)-c.limit:]...)
		c.truncated = true
	}
}

func (c *capture) String() string {
	if c.tail {
		c.keepTail()
	}
	return string(c.buf)
}

var escapeSequence = regexp.MustCompile("\x1b\\[[0-9;?]*[ -/]*[@-~]")

// Sanitize makes text that came from a child, a list or the database safe to print: bounded, printable, and without
// the word the web page reads as success.
func Sanitize(s string) string {
	if len(s) > OutputLimit {
		s = s[:OutputLimit]
	}
	var out []string
	for _, line := range strings.Split(escapeSequence.ReplaceAllString(s, ""), "\n") {
		if line = sanitizeLine(line); line != "" {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

func sanitizeLine(line string) string {
	// FTL redraws a line with a carriage return; only the last drawing was meant to be seen.
	line = strings.TrimRight(line, "\r")
	line = line[strings.LastIndexByte(line, '\r')+1:]
	line = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, line)
	// After the filtering, which can join the halves, and until nothing changes, because removing one can make one.
	for strings.Contains(line, doneText) {
		line = strings.ReplaceAll(line, doneText, "")
	}
	if utf8.RuneCountInString(line) > lineLimit {
		line = string([]rune(line)[:lineLimit])
	}
	return strings.TrimRight(line, " ")
}
