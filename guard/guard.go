// Package guard holds the dialer that never connects to a private address.
package guard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
)

// ErrBlocked is matched with errors.Is when an address was refused.
var ErrBlocked = errors.New("address inside a private network")

// Resolver finds the addresses of a name; *net.Resolver satisfies it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Dialer connects only to public addresses. It checks the address it connects to, so a name that changes between two lookups does not help.
type Dialer struct {
	// Resolver is net.DefaultResolver if it is nil.
	Resolver Resolver
	// AllowLoopback also allows this computer itself, for somebody who checks their own server.
	AllowLoopback bool
}

// DialContext resolves the host once, refuses it if any of its addresses is not public, and connects to one of exactly these addresses.
func (d Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	var resolver Resolver = net.DefaultResolver
	if d.Resolver != nil {
		resolver = d.Resolver
	}
	ips, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		if !Public(ip) && (!d.AllowLoopback || !ip.Unmap().IsLoopback()) {
			return nil, fmt.Errorf("%s: %w", ip, ErrBlocked)
		}
	}
	err = fmt.Errorf("%s has no address", host)
	for _, ip := range ips {
		var conn net.Conn
		if conn, err = new(net.Dialer).DialContext(ctx, network, net.JoinHostPort(ip.String(), port)); err == nil {
			return conn, nil
		}
	}
	return nil, err
}

// special are ranges that are not public but that the standard library does not name.
var special = prefixes(
	"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
	"::/96", "::ffff:0:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/32", "2001:db8::/32", "2002::/16", "3fff::/20", "5f00::/16", "fec0::/10",
)

func prefixes(list ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range list {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// Public says that an address belongs to the public internet.
func Public(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, p := range special {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}
