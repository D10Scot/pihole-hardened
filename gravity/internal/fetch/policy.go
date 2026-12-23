package fetch

import (
	"net"
	"net/netip"
)

// Class is the verdict of an address policy. The zero value refuses, so a
// forgotten case fails closed.
type Class int

const (
	Refused Class = iota
	Public
	Private
)

// Policy judges one address that is about to be connected to.
type Policy func(netip.Addr) Class

var (
	refused4 = prefixes(
		"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
		// Cloud metadata outside the link-local range.
		"192.0.0.0/24", "168.63.129.16/32", "100.100.100.200/32",
		// Reserved for documentation, benchmarking and the retired 6to4 relay.
		"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15", "192.88.99.0/24",
	)
	private4 = prefixes("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")

	uniqueLocal6 = netip.MustParsePrefix("fc00::/7")
	global6      = netip.MustParsePrefix("2000::/3")
	nat64        = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour    = netip.MustParsePrefix("2002::/16")
	refused6     = prefixes(
		// Cloud metadata inside the unique-local range.
		"fd00:ec2::254/128", "fd20:ce::254/128",
		// Local-use NAT64 and the retired IPv4-compatible form, whose inner
		// address cannot be trusted to mean anything.
		"64:ff9b:1::/48", "::/96",
		// Teredo, benchmarking and documentation inside global unicast.
		"2001::/32", "2001:2::/48", "2001:db8::/32", "3fff::/20",
	)
)

func prefixes(s ...string) []netip.Prefix {
	p := make([]netip.Prefix, len(s))
	for i := range s {
		p[i] = netip.MustParsePrefix(s[i])
	}
	return p
}

func within(a netip.Addr, list []netip.Prefix) bool {
	for _, p := range list {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// embedded returns the IPv4 address that traffic to a ends up at, when a is a
// form that carries one.
func embedded(a netip.Addr) (netip.Addr, bool) {
	b := a.As16()
	switch {
	case a.Is4In6(), nat64.Contains(a):
		return netip.AddrFrom4([4]byte(b[12:16])), true
	case sixToFour.Contains(a):
		return netip.AddrFrom4([4]byte(b[2:6])), true
	}
	return netip.Addr{}, false
}

// ProductionPolicy refuses everything that is not a public or private unicast
// address of another machine. localAddrs is called on every judgement because
// the container's addresses can change while it runs; if it fails, everything
// is refused.
func ProductionPolicy(localAddrs func() ([]netip.Addr, error)) Policy {
	return func(a netip.Addr) Class {
		if localAddrs == nil || !a.IsValid() || a.Zone() != "" {
			return Refused
		}
		local, err := localAddrs()
		if err != nil {
			return Refused
		}
		isLocal := func(x netip.Addr) bool {
			for _, l := range local {
				if l.WithZone("").Unmap() == x.Unmap() {
					return true
				}
			}
			return false
		}
		if isLocal(a) {
			return Refused
		}
		if a.Is6() {
			if v4, ok := embedded(a); ok {
				if isLocal(v4) {
					return Refused
				}
				return classify4(v4)
			}
			return classify6(a)
		}
		return classify4(a)
	}
}

func classify4(a netip.Addr) Class {
	switch {
	case within(a, refused4):
		return Refused
	case within(a, private4):
		return Private
	}
	return Public
}

// classify6 allows only unique-local and global unicast space; loopback,
// unspecified, link-local, multicast and unassigned ranges are all outside both.
func classify6(a netip.Addr) Class {
	switch {
	case within(a, refused6):
		return Refused
	case uniqueLocal6.Contains(a):
		return Private
	case global6.Contains(a):
		return Public
	}
	return Refused
}

// InterfaceAddrs lists the addresses of this machine, for ProductionPolicy.
func InterfaceAddrs() ([]netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out, nil
}
