package main

import (
	"bytes"
	"net"
	"net/mail"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// setupDeliveryTest gives the test an empty pool and a fake SMTP server.
func setupDeliveryTest(t *testing.T) *fakeSMTP {
	t.Helper()
	setupTestConfig(t)
	cfg.Mail.MXRelay = false
	cfg.Mail.SMTPRelay = "localhost"
	cfg.Files.Pooldir = t.TempDir()
	cfg.Files.DestBlock = filepath.Join(t.TempDir(), "dest.blk")
	return newFakeSMTP(t, nil, false, "")
}

// TestDeliveryFailures checks which SMTP failures keep a pool file for the
// next run: temporary ones (4xx, network), and those that a relay gives for
// other reasons than the recipient.  Another 5xx is permanent and the file is
// deleted, and a recipient rejected with 5xx doesn't stop delivery
// to the others.
func TestDeliveryFailures(t *testing.T) {
	tests := []struct {
		name          string
		to            string
		rcptReply     map[string]string
		dataReply     string
		noServer      bool
		wantDelivered bool
		wantKept      bool
		wantRcpts     []string // recipients of the delivered message
		wantDone      []string // done recipients noted in a kept file
	}{
		{name: "accepted", to: "a@example.invalid", wantDelivered: true, wantRcpts: []string{"a@example.invalid"}},
		{name: "recipient rejected", to: "a@example.invalid",
			rcptReply: map[string]string{"a@example.invalid": "550 5.1.1 no such user"}},
		{name: "one of two rejected", to: "a@example.invalid, b@example.invalid",
			rcptReply:     map[string]string{"a@example.invalid": "550 5.1.1 no such user"},
			wantDelivered: true, wantRcpts: []string{"b@example.invalid"}},
		// The accepted recipient gets it now; the file stays for the
		// deferred one, and notes that a is done.
		{name: "recipient deferred", to: "a@example.invalid, b@example.invalid",
			rcptReply:     map[string]string{"b@example.invalid": "451 4.7.1 greylisted"},
			wantDelivered: true, wantKept: true, wantRcpts: []string{"a@example.invalid"},
			wantDone: []string{"a@example.invalid"}},
		{name: "deferred and rejected", to: "a@example.invalid, b@example.invalid",
			rcptReply: map[string]string{"a@example.invalid": "550 5.1.1 no such user", "b@example.invalid": "451 4.7.1 greylisted"},
			wantKept:  true, wantDone: []string{"a@example.invalid"}},
		{name: "message rejected", to: "a@example.invalid", dataReply: "554 5.1.0 bad recipient"},
		// From the relay, a policy 5xx usually means a misconfiguration
		// (relaying denied, missing login): keep the mail.
		{name: "relaying denied by relay", to: "a@example.invalid",
			rcptReply: map[string]string{"a@example.invalid": "554 5.7.1 relaying denied"},
			wantKept:  true},
		{name: "sender refused by relay", to: "a@example.invalid",
			rcptReply: map[string]string{"a@example.invalid": "550 5.1.8 sender address rejected: domain not found"},
			wantKept:  true},
		{name: "sender refused by relay in two lines", to: "a@example.invalid",
			rcptReply: map[string]string{"a@example.invalid": "550-5.1.7\r\n550 5.1.7 bad sender address"},
			wantKept:  true},
		{name: "message refused by relay policy", to: "a@example.invalid", dataReply: "554 5.7.1 spam", wantKept: true},
		{name: "message deferred", to: "a@example.invalid", dataReply: "452 4.3.1 out of space", wantKept: true},
		{name: "no server", to: "a@example.invalid", noServer: true, wantKept: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := setupDeliveryTest(t)
			server.mu.Lock()
			server.rcptReply = tt.rcptReply
			server.dataReply = tt.dataReply
			server.mu.Unlock()
			if tt.noServer {
				oldDial := smtpDial
				smtpDial = func(network, _ string) (net.Conn, error) {
					return net.Dial(network, "127.0.0.1:1")
				}
				t.Cleanup(func() { smtpDial = oldDial })
			}
			file := writePoolMessage(t, "To: "+tt.to+"\n")
			emailPoolFile(filepath.Base(file))
			content, err := os.ReadFile(file)
			if kept := err == nil; kept != tt.wantKept {
				t.Errorf("pool file kept = %v, want %v", kept, tt.wantKept)
			}
			if _, done, _ := parseInternalHeader(content); !slices.Equal(done, tt.wantDone) {
				t.Errorf("done recipients in the pool file = %q, want %q", done, tt.wantDone)
			}
			_, _, delivered := server.result()
			if delivered != tt.wantDelivered {
				t.Fatalf("delivered = %v, want %v", delivered, tt.wantDelivered)
			}
			if !delivered {
				return
			}
			server.mu.Lock()
			var accepted []string
			for _, r := range server.rcpts {
				if server.rcptReply[r] == "" {
					accepted = append(accepted, r)
				}
			}
			server.mu.Unlock()
			if !slices.Equal(accepted, tt.wantRcpts) {
				t.Errorf("accepted recipients = %q, want %q", accepted, tt.wantRcpts)
			}
		})
	}
}

// TestMXLookupFailures checks direct MX delivery when DNS has no usable
// answer: a null MX (RFC 7505) or a domain that doesn't exist is permanent,
// a temporary DNS failure keeps the file, and only a domain without MX
// records falls back to its own address.
func TestMXLookupFailures(t *testing.T) {
	notFound := &net.DNSError{Err: "no such host", IsNotFound: true}
	servFail := &net.DNSError{Err: "server misbehaving", IsTemporary: true}
	tests := []struct {
		name          string
		to            string // default a@example.invalid
		mx            []*net.MX
		mxErr         error
		hostErr       error
		wantDelivered bool
		wantKept      bool
	}{
		{name: "MX", mx: []*net.MX{{Host: "mx.example.invalid.", Pref: 10}}, wantDelivered: true},
		{name: "null MX", mx: []*net.MX{{Host: ".", Pref: 0}}},
		{name: "only onion MX", mx: []*net.MX{{Host: "abc.onion.", Pref: 0}}},
		{name: "only onion MX, upper case", mx: []*net.MX{{Host: "ABC.Onion.", Pref: 0}}},
		{name: "onion MX first", mx: []*net.MX{{Host: "abc.onion.", Pref: 0}, {Host: "mx.example.invalid.", Pref: 10}}, wantDelivered: true},
		{name: "onion recipient", to: "a@abc.ONION", mxErr: servFail},
		{name: "temporary DNS failure", mxErr: servFail, wantKept: true},
		{name: "no MX, address found", mxErr: notFound, wantDelivered: true},
		{name: "no MX, no address (NXDOMAIN)", mxErr: notFound, hostErr: notFound},
		{name: "no MX, address lookup fails", mxErr: notFound, hostErr: servFail, wantKept: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := setupDeliveryTest(t)
			cfg.Mail.MXRelay = true
			oldMX, oldHost := lookupMX, lookupHost
			t.Cleanup(func() { lookupMX, lookupHost = oldMX, oldHost })
			lookupMX = func(string) ([]*net.MX, error) { return tt.mx, tt.mxErr }
			lookupHost = func(string) ([]string, error) {
				if tt.hostErr != nil {
					return nil, tt.hostErr
				}
				return []string{"192.0.2.1"}, nil
			}
			to := tt.to
			if to == "" {
				to = "a@example.invalid"
			}
			file := writePoolMessage(t, "To: "+to+"\n")
			emailPoolFile(filepath.Base(file))
			_, err := os.Stat(file)
			if kept := err == nil; kept != tt.wantKept {
				t.Errorf("pool file kept = %v, want %v", kept, tt.wantKept)
			}
			if _, _, delivered := server.result(); delivered != tt.wantDelivered {
				t.Errorf("delivered = %v, want %v", delivered, tt.wantDelivered)
			}
		})
	}
}

// TestDeliveryFailuresDirectMX checks that every 5xx from the recipient's
// own mail server is permanent, including policy rejections that the
// configured relay would get a retry for.
func TestDeliveryFailuresDirectMX(t *testing.T) {
	tests := []struct {
		name      string
		rcptReply map[string]string
		dataReply string
	}{
		{name: "recipient refused by policy", rcptReply: map[string]string{"a@example.invalid": "550 5.7.1 refused"}},
		{name: "message refused by policy", dataReply: "554 5.7.1 spam"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := setupDeliveryTest(t)
			cfg.Mail.MXRelay = true
			oldMX := lookupMX
			t.Cleanup(func() { lookupMX = oldMX })
			lookupMX = func(string) ([]*net.MX, error) {
				return []*net.MX{{Host: "mx.example.invalid.", Pref: 10}}, nil
			}
			server.mu.Lock()
			server.rcptReply = tt.rcptReply
			server.dataReply = tt.dataReply
			server.mu.Unlock()
			file := writePoolMessage(t, "To: a@example.invalid\n")
			emailPoolFile(filepath.Base(file))
			if _, err := os.Stat(file); err == nil {
				t.Error("pool file kept after a 5xx from the recipient's MX")
			}
		})
	}
}

// TestRetryMessageID checks that an exit's mail has the same Message-ID in
// every try, also after some recipients got it: a mail2news gateway can get it
// twice, if its reply was lost, and must not post it twice.
func TestRetryMessageID(t *testing.T) {
	server := setupDeliveryTest(t)
	flag.Remailer = true
	server.rcptReply = map[string]string{"b@example.invalid": "451 4.7.1 greylisted"}
	file := filepath.Base(writePoolMessage(t, "To: a@example.invalid, b@example.invalid\n"))
	sentID := func() string {
		sendPoolFiles([]string{file}, 0)
		server.mu.Lock()
		defer server.mu.Unlock()
		msg, err := mail.ReadMessage(bytes.NewReader(server.data))
		if err != nil {
			t.Fatal(err)
		}
		server.data, server.rcptReply = nil, nil
		return msg.Header.Get("Message-Id")
	}
	first := sentID()
	left := poolFilesNames(t, cfg.Files.Pooldir, "d")
	if len(left) != 1 {
		t.Fatalf("%q left in the pool, want the message to b", left)
	}
	file = left[0]
	if second := sentID(); first == "" || second != first {
		t.Errorf("tried with the Message-IDs %q and %q, want one", first, second)
	}
}

// TestSMTPUTF8Sender checks that yamn asks for SMTPUTF8 if the sender's address
// needs it: a relay would refuse it otherwise.
func TestSMTPUTF8Sender(t *testing.T) {
	server := setupDeliveryTest(t)
	server.extras = []string{"8BITMIME", "SMTPUTF8"}
	cfg.Mail.Sender = "m\u00fcller@exit.invalid"
	emailPoolFile(filepath.Base(writePoolMessage(t, "To: a@example.invalid\n")))
	server.mu.Lock()
	defer server.mu.Unlock()
	if !strings.HasPrefix(server.mailFrom, "MAIL FROM:<"+cfg.Mail.Sender+">") || !strings.Contains(server.mailFrom, " SMTPUTF8") {
		t.Errorf("the server got %q", server.mailFrom)
	}
}

// TestNoSMTPUTF8 checks that yamn doesn't ask for SMTPUTF8, not even for a
// message with UTF-8 in a header: a server that took it that way would have to
// return it if the next one didn't have SMTPUTF8.
func TestNoSMTPUTF8(t *testing.T) {
	server := setupDeliveryTest(t)
	server.extras = []string{"8BITMIME", "SMTPUTF8"}
	cfg.Mail.Sender = "mix@exit.invalid"
	const to = "\"J\u00fcrgen\" <a@example.invalid>"
	file := writePoolMessage(t, "To: "+to+"\n")
	emailPoolFile(filepath.Base(file))
	server.mu.Lock()
	defer server.mu.Unlock()
	if want := "MAIL FROM:<mix@exit.invalid> BODY=8BITMIME"; server.mailFrom != want {
		t.Errorf("the server got %q, want %q", server.mailFrom, want)
	}
	if !strings.Contains(string(server.data), "To: "+to+"\n") {
		t.Errorf("the header has changed:\n%s", server.data)
	}
}
