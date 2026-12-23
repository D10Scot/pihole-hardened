package fetch

import "time"

// Limits bound one download. A field that is zero or negative takes its
// default, so there is no way to ask for "unlimited".
type Limits struct {
	// WireBytes bounds what is received: the compressed body exactly, and the
	// whole connection including headers and framing, with an allowance for TLS.
	WireBytes   int64
	Bytes       int64
	LineBytes   int
	HeaderBytes int64
	// ConnectTimeout is one budget for connecting to a host's addresses, and
	// also bounds the name lookup and the TLS handshake.
	ConnectTimeout time.Duration
	// MinConnectShare is the least each address gets of that budget.
	MinConnectShare time.Duration
	HeaderTimeout   time.Duration
	ListTimeout     time.Duration
	Redirects       int
	// SpaceCheckEvery is how many unpacked bytes are written between calls of
	// the space check.
	SpaceCheckEvery int64
}

// DefaultLimits are the limits of the design.
func DefaultLimits() Limits {
	return Limits{
		WireBytes:       64 << 20,
		Bytes:           128 << 20,
		LineBytes:       1 << 20,
		HeaderBytes:     64 << 10,
		ConnectTimeout:  10 * time.Second,
		MinConnectShare: 2 * time.Second,
		HeaderTimeout:   30 * time.Second,
		ListTimeout:     5 * time.Minute,
		Redirects:       5,
		SpaceCheckEvery: 8 << 20,
	}
}

func or[T int | int64 | time.Duration](v, def T) T {
	if v <= 0 {
		return def
	}
	return v
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	return Limits{
		WireBytes:       or(l.WireBytes, d.WireBytes),
		Bytes:           or(l.Bytes, d.Bytes),
		LineBytes:       or(l.LineBytes, d.LineBytes),
		HeaderBytes:     or(l.HeaderBytes, d.HeaderBytes),
		ConnectTimeout:  or(l.ConnectTimeout, d.ConnectTimeout),
		MinConnectShare: or(l.MinConnectShare, d.MinConnectShare),
		HeaderTimeout:   or(l.HeaderTimeout, d.HeaderTimeout),
		ListTimeout:     or(l.ListTimeout, d.ListTimeout),
		Redirects:       or(l.Redirects, d.Redirects),
		SpaceCheckEvery: or(l.SpaceCheckEvery, d.SpaceCheckEvery),
	}
}
