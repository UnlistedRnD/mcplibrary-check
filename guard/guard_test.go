package guard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestPublic(t *testing.T) {
	for address, want := range map[string]bool{
		"8.8.8.8": true, "2606:4700:4700::1111": true, "::ffff:8.8.8.8": true, "203.0.114.1": true,
		"127.0.0.1": false, "10.0.0.1": false, "172.16.0.1": false, "192.168.1.1": false, "169.254.169.254": false, "0.0.0.0": false,
		"100.64.0.1": false, "198.18.0.1": false, "192.0.2.1": false, "224.0.0.1": false, "240.0.0.1": false, "255.255.255.255": false,
		"::1": false, "::": false, "fe80::1": false, "fe80::1%en0": false, "fd12::1": false, "ff02::1": false, "::ffff:127.0.0.1": false,
		"::ffff:169.254.169.254": false, "::127.0.0.1": false, "64:ff9b::7f00:1": false, "2002:7f00:1::1": false, "2001:db8::1": false,
	} {
		if got := Public(netip.MustParseAddr(address)); got != want {
			t.Errorf("Public(%s) = %v", address, got)
		}
	}
	if Public(netip.Addr{}) {
		t.Error("the zero address is public")
	}
}

type answers struct {
	list  [][]netip.Addr
	calls int
}

func (a *answers) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	ips := a.list[min(a.calls, len(a.list)-1)]
	a.calls++
	return ips, nil
}

func TestDialer(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	local, public := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("8.8.8.8")

	for name, tc := range map[string]struct {
		dialer  Dialer
		blocked bool
	}{
		"private":                      {Dialer{Resolver: &answers{list: [][]netip.Addr{{local}}}}, true},
		"one private among public":     {Dialer{Resolver: &answers{list: [][]netip.Addr{{public, local}}}}, true},
		"loopback on request":          {Dialer{Resolver: &answers{list: [][]netip.Addr{{local}}}, AllowLoopback: true}, false},
		"other private stays blocked":  {Dialer{Resolver: &answers{list: [][]netip.Addr{{netip.MustParseAddr("192.168.0.1")}}}, AllowLoopback: true}, true},
		"metadata address of a cloud":  {Dialer{Resolver: &answers{list: [][]netip.Addr{{netip.MustParseAddr("169.254.169.254")}}}, AllowLoopback: true}, true},
		"loopback written as a number": {Dialer{}, true},
	} {
		t.Run(name, func(t *testing.T) {
			host := "mcp.test"
			if tc.dialer.Resolver == nil {
				host = "127.0.0.1"
			}
			conn, err := tc.dialer.DialContext(t.Context(), "tcp", net.JoinHostPort(host, port))
			if conn != nil {
				_ = conn.Close()
			}
			if errors.Is(err, ErrBlocked) != tc.blocked || (err == nil) == tc.blocked {
				t.Fatalf("err = %v, blocked = %v", err, tc.blocked)
			}
		})
	}
}

func TestDialerLooksUpOnce(t *testing.T) {
	resolver := &answers{list: [][]netip.Addr{{netip.MustParseAddr("127.0.0.1")}, {netip.MustParseAddr("8.8.8.8")}}}
	_, err := Dialer{Resolver: resolver}.DialContext(t.Context(), "tcp", "mcp.test:443")
	if !errors.Is(err, ErrBlocked) || resolver.calls != 1 {
		t.Fatalf("err = %v after %d lookups", err, resolver.calls)
	}
}

func TestDialerBadAddress(t *testing.T) {
	if _, err := (Dialer{}).DialContext(t.Context(), "tcp", "no-port"); err == nil {
		t.Fatal("no error for an address without a port")
	}
}
