package fetch

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestUpstreamForms(t *testing.T) {
	for in, want := range map[string]string{
		"9.9.9.9":           "9.9.9.9:53",
		" 9.9.9.9 ":         "9.9.9.9:53",
		"127.0.0.1#5335":    "127.0.0.1:5335",
		"[::1]#53":          "[::1]:53",
		"[2620:fe::fe]":     "[2620:fe::fe]:53",
		"2620:fe::fe":       "[2620:fe::fe]:53",
		"dns.example#53":    "dns.example:53",
		"unbound":           "unbound:53",
		"":                  "",
		"tls://9.9.9.9":     "",
		"tls:9.9.9.9":       "",
		"https://x/dns":     "",
		"sdns://AgcAAAA":    "",
		"9.9.9.9#0":         "",
		"9.9.9.9#70000":     "",
		"9.9.9.9#":          "",
		"#53":               "",
		"9.9.9.9@eth0":      "",
		"/example/9.9.9.9":  "",
		"9.9.9.9, 1.1.1.1":  "",
		"[9.9.9.9]":         "",
		"9.9.9.9:53":        "",
		"dns.example#53#54": "",
	} {
		got, err := parseUpstream(in)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("parseUpstream(%q) = %q, %v; want %q", in, got, err, want)
		}
		if _, err := UpstreamResolver(in); (err == nil) != (want != "") {
			t.Errorf("UpstreamResolver(%q): %v", in, err)
		}
	}
}

// answerA is just enough of a DNS server: one A record for A questions, an
// empty answer for the rest.
func answerA(conn net.PacketConn, address netip.Addr, names chan<- string) {
	buf := make([]byte, 512)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		q := buf[:n]
		end, name := 12, ""
		for end < len(q) && q[end] != 0 {
			name += string(q[end+1:end+1+int(q[end])]) + "."
			end += 1 + int(q[end])
		}
		end += 5
		reply := append([]byte(nil), q[:end]...)
		reply[2], reply[3] = 0x81, 0x80
		clear(reply[6:12])
		if binary.BigEndian.Uint16(q[end-4:]) == 1 {
			reply[7] = 1
			reply = append(reply, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
			reply = append(reply, address.AsSlice()...)
			names <- name
		}
		conn.WriteTo(reply, from)
	}
}

func TestUpstreamResolverAsksThatServer(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	names := make(chan string, 10)
	go answerA(conn, netip.MustParseAddr(pubA), names)

	_, port, _ := net.SplitHostPort(conn.LocalAddr().String())
	// The server is on loopback, which the address policy would refuse.
	r, err := UpstreamResolver("127.0.0.1#" + port)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	got, err := r.LookupNetIP(ctx, "ip", "lists.example")
	if err != nil || len(got) != 1 || got[0].Unmap() != netip.MustParseAddr(pubA) {
		t.Fatalf("%v %v", got, err)
	}
	if name := <-names; name != "lists.example." {
		t.Errorf("asked for %q", name)
	}
}
