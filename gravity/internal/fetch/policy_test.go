package fetch

import (
	"errors"
	"net/netip"
	"testing"
)

func TestProductionPolicy(t *testing.T) {
	policy := ProductionPolicy(func() ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr(ownIP), netip.MustParseAddr("2600:1::2"), netip.MustParseAddr("8.8.8.250")}, nil
	})
	for class, addresses := range map[Class][]string{
		Refused: {
			"127.0.0.1", "127.9.9.9", "0.0.0.0", "0.1.2.3", "169.254.169.254", "169.254.0.1", "224.0.0.1",
			"239.255.255.250", "255.255.255.255", "240.0.0.1", "192.0.0.192", "168.63.129.16", "100.100.100.200",
			"192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "192.88.99.1",
			"::", "::1", "fe80::1", "ff02::1", "fec0::1", "fd00:ec2::254", "fd20:ce::254", "100::1",
			"2001::1", "2001:db8::1", "3fff::1", "64:ff9b:1::808:808", "::8.8.8.8", "::127.0.0.1", "4000::1",
			"::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:0.0.0.0",
			"64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "2002:7f00:1::1", "2002:a9fe:a9fe::",
			ownIP, "8.8.8.250", "2600:1::2", "::ffff:192.168.1.2", "::ffff:8.8.8.250", "64:ff9b::808:8fa", "2002:808:8fa::1",
			"fe80::1%eth0", "2600:1::5%eth0",
		},
		Private: {
			"10.0.0.1", "10.255.255.255", "172.16.0.1", "172.31.255.255", "192.168.0.1", "100.64.0.1", "100.127.255.255",
			"fc00::1", "fd12:3456::1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:c0a8:101::1",
		},
		Public: {
			"8.8.8.8", pubA, "172.15.255.255", "172.32.0.1", "100.63.255.255", "100.128.0.1", "1.1.1.1",
			"2606:4700::1111", "::ffff:8.8.8.8", "64:ff9b::808:808", "2002:808:808::1",
		},
	} {
		for _, a := range addresses {
			if got := policy(netip.MustParseAddr(a)); got != class {
				t.Errorf("policy(%s) = %d, want %d", a, got, class)
			}
		}
	}
	if got := policy(netip.Addr{}); got != Refused {
		t.Errorf("the zero address is %d, want refused", got)
	}
}

func TestLocalAddressesReadAtEachJudgement(t *testing.T) {
	var local []netip.Addr
	var fail error
	policy := ProductionPolicy(func() ([]netip.Addr, error) { return local, fail })
	a := netip.MustParseAddr(privA)
	if policy(a) != Private {
		t.Fatal("address refused before it was local")
	}
	local = []netip.Addr{a}
	if policy(a) != Refused {
		t.Fatal("an address the container gained later is not refused: local addresses were cached")
	}
	local, fail = nil, errors.New("no interfaces")
	if policy(netip.MustParseAddr(pubA)) != Refused {
		t.Fatal("an unknown set of local addresses must refuse everything")
	}
	if ProductionPolicy(nil)(netip.MustParseAddr(pubA)) != Refused {
		t.Fatal("no source of local addresses must refuse everything")
	}
}

func TestInterfaceAddrsIncludesLoopback(t *testing.T) {
	addrs, err := InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if a == netip.MustParseAddr("127.0.0.1") {
			return
		}
	}
	t.Fatalf("no loopback in %v", addrs)
}
