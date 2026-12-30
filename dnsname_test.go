package main

import (
	"context"
	"net"
	"slices"
	"sync"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// fakeDNS makes the resolver ask a DNS server that fails for every name in
// failing and says that all others don't exist, and returns the names asked.
func fakeDNS(t *testing.T, failing string) func() []string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	old := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = old; conn.Close() })
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "udp", conn.LocalAddr().String())
	}}
	var mu sync.Mutex
	var asked []string
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buf[:n]) != nil || len(m.Questions) != 1 {
				continue
			}
			name := m.Questions[0].Name.String()
			mu.Lock()
			if !slices.Contains(asked, name) {
				asked = append(asked, name)
			}
			mu.Unlock()
			reply := dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true, RCode: dnsmessage.RCodeNameError}, Questions: m.Questions}
			if name == failing {
				reply.RCode = dnsmessage.RCodeServerFailure
			}
			if b, err := reply.Pack(); err == nil {
				conn.WriteTo(b, from)
			}
		}
	}()
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(asked)
	}
}

// TestLookupFullNames checks that DNS is only asked for the recipient's
// domain, not for that name in the machine's search domains, whose answer
// would hide a failure for the domain itself and get the mail deleted.  On a
// machine without a search domain it can't tell the difference.
func TestLookupFullNames(t *testing.T) {
	setupTestConfig(t)
	asked := fakeDNS(t, "failing.example.")
	for what, lookup := range map[string]func() error{
		"MX":      func() error { _, err := lookupMX("failing.example"); return err },
		"address": func() error { _, err := lookupHost("failing.example"); return err },
		"dial": func() error {
			_, err := smtpDial("tcp", "failing.example:25")
			return err
		},
	} {
		if err := lookup(); err == nil || isNotFound(err) {
			t.Errorf("%s: a DNS failure gives %v, want a temporary error", what, err)
		}
	}
	if names := asked(); !slices.Equal(names, []string{"failing.example."}) {
		t.Errorf("DNS was asked for %q, want only the domain itself", names)
	}
}
