package main

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// setupMXDelivery is setupDeliveryTest with mx_relay on.  Every domain's MX
// is "mx.<domain>", unless failDomains says the lookup fails for it.
func setupMXDelivery(t *testing.T, failDomains map[string]bool) *fakeSMTP {
	t.Helper()
	server := setupDeliveryTest(t)
	cfg.Mail.MXRelay = true
	oldMX := lookupMX
	t.Cleanup(func() { lookupMX = oldMX })
	lookupMX = func(domain string) ([]*net.MX, error) {
		if failDomains[domain] {
			return nil, &net.DNSError{Err: "server misbehaving", IsTemporary: true}
		}
		return []*net.MX{{Host: "mx." + domain + ".", Pref: 10}}, nil
	}
	return server
}

// TestMXSendPerDomain checks that a message with several recipients goes to
// each domain's MX, in one session per domain with only its own recipients,
// and not to smtp_relay.
func TestMXSendPerDomain(t *testing.T) {
	server := setupMXDelivery(t, nil)
	cfg.Mail.SMTPRelay = "relay.invalid"
	file := writePoolMessage(t, "To: a@one.invalid\nCc: c@two.invalid\nBcc: b@ONE.invalid\n")
	emailPoolFile(filepath.Base(file))
	if _, err := os.Stat(file); err == nil {
		t.Error("pool file kept after every recipient got the message")
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	wantDialed := []string{"mx.one.invalid:25", "mx.two.invalid:25"}
	if !slices.Equal(server.dialed, wantDialed) {
		t.Errorf("dialed %q, want %q", server.dialed, wantDialed)
	}
	want := [][]string{{"a@one.invalid", "b@ONE.invalid"}, {"c@two.invalid"}}
	if !slices.EqualFunc(server.sessions, want, slices.Equal) {
		t.Errorf("sessions %q, want %q", server.sessions, want)
	}
	if bytes.Contains(server.data, []byte("Yamn-")) {
		t.Errorf("internal header delivered:\n%s", server.data)
	}
}

// TestMXSendPartialRetry checks that after one domain got the message and
// another failed for now, the pool file notes the done recipients, keeps its
// pooled date, and the next run only sends to the rest.
func TestMXSendPartialRetry(t *testing.T) {
	server := setupMXDelivery(t, map[string]bool{"two.invalid": true})
	file := writePoolMessage(t, "To: a@one.invalid, c@two.invalid\n")
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	// A pool file from three days ago, to see that the date is kept.
	date := time.Now().AddDate(0, 0, -3).Format(shortdate)
	before = append(internalHeaderLine(date, nil), stripInternalHeader(before)...)
	if err := os.WriteFile(file, before, 0600); err != nil {
		t.Fatal(err)
	}

	emailPoolFile(filepath.Base(file))
	after, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("pool file should be kept for c@two.invalid: %s", err)
	}
	gotDate, done, _ := parseInternalHeader(after)
	if gotDate != date || !slices.Equal(done, []string{"a@one.invalid"}) {
		t.Errorf("first line %q: want date %q and done a@one.invalid", strings.SplitN(string(after), "\n", 2)[0], date)
	}
	if !bytes.Equal(stripInternalHeader(after), stripInternalHeader(before)) {
		t.Error("the message itself changed")
	}
	if age := poolFileAge(file, after); age != 3 {
		t.Errorf("pool file age %d, want 3", age)
	}

	// Next run: DNS works again.
	lookupMX = func(domain string) ([]*net.MX, error) {
		return []*net.MX{{Host: "mx." + domain + ".", Pref: 10}}, nil
	}
	server.mu.Lock()
	server.sessions = nil
	server.mu.Unlock()
	emailPoolFile(filepath.Base(file))
	if _, err := os.Stat(file); err == nil {
		t.Error("pool file kept after the last recipient got it")
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if want := [][]string{{"c@two.invalid"}}; !slices.EqualFunc(server.sessions, want, slices.Equal) {
		t.Errorf("second run sessions %q, want %q", server.sessions, want)
	}
}

// TestPoolDoneNotForgeable checks that a done list in the sender's own
// headers is ignored: only yamn's first line counts.
func TestPoolDoneNotForgeable(t *testing.T) {
	server := setupDeliveryTest(t)
	file := writePoolMessage(t, "Yamn-Pooled-Date: 1 Jan 2020; done=a@example.invalid\nTo: a@example.invalid\n")
	emailPoolFile(filepath.Base(file))
	server.mu.Lock()
	defer server.mu.Unlock()
	if want := [][]string{{"a@example.invalid"}}; !slices.EqualFunc(server.sessions, want, slices.Equal) {
		t.Errorf("sessions %q, want %q", server.sessions, want)
	}
}

func TestParseInternalHeader(t *testing.T) {
	for _, tt := range []struct {
		content string
		date    string
		done    []string
		ok      bool
	}{
		{"Yamn-Pooled-Date: 22 Oct 2026\nTo: x\n", "22 Oct 2026", nil, true},
		{"Yamn-Pooled-Date: 22 Oct 2026; done=a@x.invalid,b@y.invalid\nTo: x\n", "22 Oct 2026", []string{"a@x.invalid", "b@y.invalid"}, true},
		{"To: x\n", "", nil, false},
	} {
		date, done, ok := parseInternalHeader([]byte(tt.content))
		if date != tt.date || !slices.Equal(done, tt.done) || ok != tt.ok {
			t.Errorf("%q: got %q %q %v", tt.content, date, done, ok)
		}
		if ok {
			if line := internalHeaderLine(date, done); !strings.HasPrefix(tt.content, string(line)) {
				t.Errorf("internalHeaderLine(%q, %q) = %q", date, done, line)
			}
		}
	}
}

// TestMXBackupFallback checks direct MX failover across multiple MX records:
// unreachable primary falls back to secondary; a 4xx for one of two
// recipients sends only that recipient to the secondary; a 5xx stops at the
// primary; a silent primary leaves time for the secondary; at most 3 hosts
// are tried per attempt.
func TestMXBackupFallback(t *testing.T) {
	setup := func(t *testing.T, hosts []string, servers map[string]*fakeSMTP) *[]string {
		t.Helper()
		setupTestConfig(t)
		cfg.Mail.MXRelay = true
		cfg.Files.Pooldir = t.TempDir()
		cfg.Files.DestBlock = filepath.Join(t.TempDir(), "dest.blk")
		oldMX, oldDial := lookupMX, smtpDial
		t.Cleanup(func() { lookupMX, smtpDial = oldMX, oldDial })
		var records []*net.MX
		for i, h := range hosts {
			records = append(records, &net.MX{Host: h + ".", Pref: uint16((i + 1) * 10)})
		}
		lookupMX = func(string) ([]*net.MX, error) { return records, nil }
		var dialed []string
		smtpDial = func(network, address string) (net.Conn, error) {
			dialed = append(dialed, address)
			srv := servers[address]
			if srv == nil {
				return nil, errors.New("connection refused")
			}
			return net.Dial(network, srv.ln.Addr().String())
		}
		return &dialed
	}

	t.Run("first unreachable second delivers", func(t *testing.T) {
		mx2 := newFakeSMTP(t, nil, false, "")
		dialed := setup(t, []string{"mx1.example.invalid", "mx2.example.invalid"},
			map[string]*fakeSMTP{"mx2.example.invalid:25": mx2})
		file := writePoolMessage(t, "To: a@example.invalid\n")
		emailPoolFile(filepath.Base(file))
		if _, err := os.Stat(file); err == nil {
			t.Error("pool file kept after delivery to backup MX")
		}
		if _, _, delivered := mx2.result(); !delivered {
			t.Error("backup MX did not receive the message")
		}
		if want := []string{"mx1.example.invalid:25", "mx2.example.invalid:25"}; !slices.Equal(*dialed, want) {
			t.Errorf("dialed %q, want %q", *dialed, want)
		}
	})

	t.Run("4xx for one recipient goes to second only", func(t *testing.T) {
		mx1 := newFakeSMTP(t, nil, false, "")
		mx1.rcptReply = map[string]string{"b@example.invalid": "451 4.7.1 try later"}
		mx2 := newFakeSMTP(t, nil, false, "")
		setup(t, []string{"mx1.example.invalid", "mx2.example.invalid"},
			map[string]*fakeSMTP{"mx1.example.invalid:25": mx1, "mx2.example.invalid:25": mx2})
		file := writePoolMessage(t, "To: a@example.invalid, b@example.invalid\n")
		emailPoolFile(filepath.Base(file))
		if _, err := os.Stat(file); err == nil {
			t.Error("pool file kept after both recipients were delivered")
		}
		mx1.mu.Lock()
		s1 := slices.Clone(mx1.sessions)
		mx1.mu.Unlock()
		mx2.mu.Lock()
		s2 := slices.Clone(mx2.sessions)
		mx2.mu.Unlock()
		if want := [][]string{{"a@example.invalid"}}; !slices.EqualFunc(s1, want, slices.Equal) {
			t.Errorf("mx1 sessions %q, want %q", s1, want)
		}
		if want := [][]string{{"b@example.invalid"}}; !slices.EqualFunc(s2, want, slices.Equal) {
			t.Errorf("mx2 sessions %q, want %q", s2, want)
		}
	})

	t.Run("4xx at first and 5xx at second", func(t *testing.T) {
		mx1 := newFakeSMTP(t, nil, false, "")
		mx1.rcptReply = map[string]string{"b@example.invalid": "451 4.7.1 try later"}
		mx2 := newFakeSMTP(t, nil, false, "")
		mx2.rcptReply = map[string]string{"b@example.invalid": "550 5.1.1 no such user"}
		setup(t, []string{"mx1.example.invalid", "mx2.example.invalid"},
			map[string]*fakeSMTP{"mx1.example.invalid:25": mx1, "mx2.example.invalid:25": mx2})
		done, err := mxSend([]byte("Subject: x\n\nbody\n"), []string{"a@example.invalid", "b@example.invalid"}, smtpTimeout)
		if err != nil || len(done) != 2 {
			t.Errorf("one delivered, one refused: done %q, %v; want both done and no error", done, err)
		}
	})

	t.Run("refused at first stays refused after a failure", func(t *testing.T) {
		mx1 := newFakeSMTP(t, nil, false, "")
		mx1.rcptReply = map[string]string{"a@example.invalid": "550 5.1.1 no such user", "b@example.invalid": "broken"}
		mx2 := newFakeSMTP(t, nil, false, "")
		setup(t, []string{"mx1.example.invalid", "mx2.example.invalid"},
			map[string]*fakeSMTP{"mx1.example.invalid:25": mx1, "mx2.example.invalid:25": mx2})
		done, err := mxSend([]byte("Subject: x\n\nbody\n"), []string{"a@example.invalid", "b@example.invalid"}, smtpTimeout)
		if err != nil || len(done) != 2 {
			t.Errorf("one refused, one delivered: done %q, %v; want both done and no error", done, err)
		}
		mx2.mu.Lock()
		defer mx2.mu.Unlock()
		if want := []string{"b@example.invalid"}; !slices.Equal(mx2.rcpts, want) {
			t.Errorf("backup was asked for %q, want %q", mx2.rcpts, want)
		}
	})

	t.Run("5xx at first does not ask second", func(t *testing.T) {
		mx1 := newFakeSMTP(t, nil, false, "")
		mx1.rcptReply = map[string]string{"a@example.invalid": "550 5.1.1 no such user"}
		mx2 := newFakeSMTP(t, nil, false, "")
		dialed := setup(t, []string{"mx1.example.invalid", "mx2.example.invalid"},
			map[string]*fakeSMTP{"mx1.example.invalid:25": mx1, "mx2.example.invalid:25": mx2})
		file := writePoolMessage(t, "To: a@example.invalid\n")
		emailPoolFile(filepath.Base(file))
		if _, err := os.Stat(file); err == nil {
			t.Error("pool file kept after 5xx")
		}
		if want := []string{"mx1.example.invalid:25"}; !slices.Equal(*dialed, want) {
			t.Errorf("dialed %q, want only primary %q", *dialed, want)
		}
	})

	t.Run("silent first leaves time for the second", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close() // never accepts, so it never answers
		oldTimeout := smtpTimeout
		smtpTimeout = 2 * time.Second
		defer func() { smtpTimeout = oldTimeout }()
		mx2 := newFakeSMTP(t, nil, false, "")
		setup(t, []string{"mx1.example.invalid", "mx2.example.invalid"},
			map[string]*fakeSMTP{"mx1.example.invalid:25": {ln: ln}, "mx2.example.invalid:25": mx2})
		file := writePoolMessage(t, "To: a@example.invalid\n")
		start := time.Now()
		emailPoolFile(filepath.Base(file))
		if _, _, delivered := mx2.result(); !delivered {
			t.Error("the second host didn't get the message")
		}
		if elapsed := time.Since(start); elapsed > smtpTimeout {
			t.Errorf("the attempt took %s, over %s", elapsed.Round(time.Millisecond), smtpTimeout)
		}
	})

	t.Run("at most 3 hosts per attempt", func(t *testing.T) {
		dialed := setup(t, []string{"mx1.invalid", "mx2.invalid", "mx3.invalid", "mx4.invalid"}, nil)
		file := writePoolMessage(t, "To: a@example.invalid\n")
		emailPoolFile(filepath.Base(file))
		if _, err := os.Stat(file); err != nil {
			t.Error("pool file dropped when all MX hosts were unreachable")
		}
		if want := []string{"mx1.invalid:25", "mx2.invalid:25", "mx3.invalid:25"}; !slices.Equal(*dialed, want) {
			t.Errorf("dialed %q, want %q", *dialed, want)
		}
	})
}
