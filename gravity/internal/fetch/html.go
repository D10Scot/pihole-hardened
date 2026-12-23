package fetch

var htmlMarkers = []string{"<!doctype", "<html", "<head", "<body", "<?xml", "<!--", "<script", "<meta"}

const bom = "\xef\xbb\xbf"

// htmlSniffer recognises a web page sent in place of a list. It is fed the body
// piece by piece, so any amount of leading white space costs no memory.
type htmlSniffer struct {
	bomSeen int
	bomDone bool
	start   []byte
	done    bool
}

// feed reports whether the body has just shown itself to be HTML or XML.
func (s *htmlSniffer) feed(p []byte) bool {
	for _, c := range p {
		if s.done {
			return false
		}
		if !s.bomDone {
			if c == bom[s.bomSeen] {
				s.bomSeen++
				s.bomDone = s.bomSeen == len(bom)
				continue
			}
			s.bomDone = true
			if s.bomSeen > 0 {
				// Part of a byte order mark is ordinary content.
				s.done = true
				continue
			}
		}
		if len(s.start) == 0 && (c == ' ' || c >= '\t' && c <= '\r') {
			continue
		}
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		s.start = append(s.start, c)
		prefix := false
		for _, m := range htmlMarkers {
			if len(s.start) <= len(m) && m[:len(s.start)] == string(s.start) {
				if len(s.start) == len(m) {
					s.done = true
					return true
				}
				prefix = true
			}
		}
		s.done = !prefix
	}
	return false
}
