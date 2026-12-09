package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/config"
	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/connections"
	"github.com/tinfoilsh/confidential-agent-monitor/core/connector"
)

const (
	lookupTimeout = 2 * time.Second
	lookupFresh   = time.Minute
)

// An SSH port an exclusive connection keeps to itself, named by a server's host or, for its first server, by the connection's name.
type reservation struct {
	connection, protocol, host string
	port                       uint32
	addr                       netip.Addr
	resolve                    bool
}

func hostName(host string) string { return strings.TrimSuffix(strings.ToLower(host), ".") }

func parseAddr(host string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(host)
	return addr.WithZone("").Unmap(), err == nil
}

// The servers' addresses are looked up ahead, so the rechecks that follow a change compare with them.
func (st *settings) reserve(ctx context.Context) {
	var names []string
	for _, name := range slices.Sorted(maps.Keys(st.connections)) {
		c := st.connections[name]
		if !st.Connections[name].Exclusive || len(c.Servers) == 0 {
			continue
		}
		st.reserved = append(st.reserved, reservation{connection: name, protocol: c.Protocol, host: hostName(name), port: c.Servers[0].Port})
		for _, server := range c.Servers {
			host := hostName(server.Host)
			if host == "" {
				continue
			}
			addr, literal := parseAddr(host)
			if !literal {
				names = append(names, host)
			}
			st.reserved = append(st.reserved, reservation{connection: name, protocol: c.Protocol, host: host, port: server.Port, addr: addr, resolve: !literal})
		}
	}
	st.addresses.refresh(ctx, names)
}

func (st *settings) reservedNames(port uint32) []string {
	var names []string
	for _, r := range st.reserved {
		if r.resolve && r.port == port {
			names = append(names, r.host)
		}
	}
	return names
}

// The exclusive connections whose SSH port a destination is; an address a server's name could not be looked up to rule out may be one.
func (st *settings) reservedBy(host string, port uint32) []config.Reservation {
	host = hostName(host)
	addr, literal := parseAddr(host)
	found := map[string]config.Reservation{}
	for _, r := range st.reserved {
		if r.port != port {
			continue
		}
		matched, unknown := false, false
		switch {
		case !literal:
			matched = host == r.host
		case r.addr.IsValid():
			matched = addr == r.addr
		case r.resolve:
			l, ok := st.addresses.cached(r.host)
			matched, unknown = slices.Contains(l.addrs, addr), !ok || l.err != nil
		}
		if _, seen := found[r.connection]; matched || unknown && !seen {
			found[r.connection] = config.Reservation{Connection: r.connection, Protocol: r.protocol, Unresolved: !matched}
		}
	}
	reserved := []config.Reservation{}
	for _, name := range slices.Sorted(maps.Keys(found)) {
		reserved = append(reserved, found[name])
	}
	return reserved
}

// A decision holds the state lock, so the addresses it compares an IP destination with are looked up before.
func (st *settings) lookUpReserved(ctx context.Context, connection string, target connector.Target) {
	c := st.connections[connection]
	if _, literal := parseAddr(hostName(target.Host)); c != nil && c.Protocol == "tcp" && literal {
		st.addresses.refresh(ctx, st.reservedNames(target.Port))
	}
}

func (st *settings) requestReserved(connection string, parameters map[string]any) []config.Reservation {
	var destination struct {
		Host string `json:"host"`
		Port uint32 `json:"port"`
	}
	raw, err := json.Marshal(parameters)
	if c := st.connections[connection]; c == nil || c.Protocol != "tcp" || err != nil || json.Unmarshal(raw, &destination) != nil {
		return []config.Reservation{}
	}
	return st.reservedBy(destination.Host, destination.Port)
}

// A name the decision did not compare can still resolve to a reserved server, so a raw TCP connection's dialer checks the address it reaches.
func (s *state) keepReserved(next func(network, address string, c syscall.RawConn) error) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		if err := next(network, address, c); err != nil {
			return err
		}
		st := s.settings.Load()
		if st == nil {
			return errLocked
		}
		target, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		port := uint32(target.Port())
		st.addresses.refresh(context.Background(), st.reservedNames(port))
		if reserved := st.reservedBy(target.Addr().String(), port); len(reserved) != 0 {
			return fmt.Errorf("%s is reached only through connection %s%s", address, reserved[0].Connection, connections.DomainSuffix)
		}
		return nil
	}
}

type lookup struct {
	addrs []netip.Addr
	err   error
	at    time.Time
}

type addressBook struct {
	mu      sync.Mutex
	lookups map[string]lookup
}

func (b *addressBook) cached(host string) (lookup, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	l, ok := b.lookups[host]
	return l, ok
}

func (b *addressBook) refresh(ctx context.Context, hosts []string) {
	var lookups sync.WaitGroup
	for _, host := range slices.Compact(slices.Sorted(slices.Values(hosts))) {
		if l, ok := b.cached(host); ok && time.Since(l.at) < lookupFresh {
			continue
		}
		lookups.Go(func() {
			timed, cancel := context.WithTimeout(ctx, lookupTimeout)
			defer cancel()
			addrs, err := net.DefaultResolver.LookupNetIP(timed, "ip", host)
			if ctx.Err() != nil {
				return
			}
			// A name that does not exist reaches nothing; any other failure leaves its addresses unknown.
			if dns, ok := errors.AsType[*net.DNSError](err); ok && dns.IsNotFound {
				addrs, err = nil, nil
			}
			for i, addr := range addrs {
				addrs[i] = addr.WithZone("").Unmap()
			}
			b.mu.Lock()
			defer b.mu.Unlock()
			if b.lookups == nil {
				b.lookups = map[string]lookup{}
			}
			b.lookups[host] = lookup{addrs, err, time.Now()}
		})
	}
	lookups.Wait()
}
