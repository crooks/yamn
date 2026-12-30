package main

import (
	"bytes"
	"net/mail"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestFilterHeaders(t *testing.T) {
	setupTestConfig(t)
	cfg.Mail.AllowHeaders = []string{"x-custom"}
	h := mail.Header{
		"To":           {"a@example.invalid"},
		"Subject":      {"hi"},
		"Content-Type": {"text/plain"},
		"Newsgroups":   {"alt.test"},
		"X-Custom":     {"allowed by config"},
		"Bcc":          {"b@example.invalid"},
		"User-Agent":   {"Leaky/1.0"},
		"X-Mailer":     {"Leaky"},
		"Sender":       {"someone@example.invalid"},
		"Resent-From":  {"someone@example.invalid"},
		"Received":     {"from host"},
	}
	filterHeaders(h)
	var got []string
	for k := range h {
		got = append(got, k)
	}
	slices.Sort(got)
	want := []string{"Content-Type", "Newsgroups", "Subject", "To", "X-Custom"}
	if !slices.Equal(got, want) {
		t.Fatalf("Headers after filtering: got %q, want %q", got, want)
	}
}

// TestParseFromName checks the From an exit sets without custom_from: the
// sender's name with the outbound address, quoted so it can't add an
// address, and the outbound name instead of a name with an "@" in it, which
// mail programs would show like an address.
func TestParseFromName(t *testing.T) {
	setupTestConfig(t)
	cfg.Mail.CustomFrom = false
	cfg.Mail.OutboundName = "Anonymous Remailer"
	cfg.Mail.OutboundAddy = "remailer@exit.invalid"
	for from, wantName := range map[string]string{
		`Bob <someone@example.invalid>`:                            "Bob",
		`"Bob, the builder" <someone@example.invalid>`:             "Bob, the builder",
		`"Bank <security@bank.example>" <someone@example.invalid>`: "Anonymous Remailer",
		`"security@bank.example" <someone@example.invalid>`:        "Anonymous Remailer",
		`someone@example.invalid`:                                  "Anonymous Remailer",
	} {
		got := parseFrom(mail.Header{"From": {from}})[0]
		addr, err := mail.ParseAddress(got)
		if err != nil {
			t.Fatalf("From %q: parseFrom produced an invalid address %q: %s", from, got, err)
		}
		if addr.Address != "remailer@exit.invalid" {
			t.Errorf("From %q: address %q, want the outbound address", from, addr.Address)
		}
		if addr.Name != wantName {
			t.Errorf("From %q: name %q, want %q", from, addr.Name, wantName)
		}
	}
}

// TestMailPoolFileHeaders sends a pooled exit message through mailPoolFile to
// a fake SMTP server and checks recipients and headers of what's delivered.
func TestMailPoolFileHeaders(t *testing.T) {
	setupTestConfig(t)
	cfg.Mail.MXRelay = false
	cfg.Mail.SMTPRelay = "localhost"
	cfg.Mail.CustomFrom = false
	cfg.Mail.OutboundAddy = "remailer@exit.invalid"
	cfg.Files.Pooldir = t.TempDir()
	server := newFakeSMTP(t, nil, false, "")

	poolFile := filepath.Join(cfg.Files.Pooldir, "mtest")
	msg := "Yamn-Pooled-Date: " + time.Now().Format(shortdate) + "\n" +
		"To: alice@example.invalid\n" +
		"To: dave@example.invalid\n" +
		"Cc: carol@example.invalid\n" +
		"Bcc: bob@example.invalid, alice@example.invalid\n" +
		"Subject: hi\n" +
		"User-Agent: Leaky/1.0\n" +
		"Sender: someone@example.invalid\n" +
		"Content-Type: text/plain\n" +
		`From: "Bank <security@bank.example>" <someone@example.invalid>` + "\n" +
		"\nThe body.\n"
	if err := os.WriteFile(poolFile, []byte(msg), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := mailPoolFile(poolFile); err != nil {
		t.Fatalf("mailPoolFile failed: %s", err)
	}

	server.mu.Lock()
	rcpts, data := slices.Clone(server.rcpts), server.data
	server.mu.Unlock()
	slices.Sort(rcpts)
	wantRcpts := []string{"alice@example.invalid", "bob@example.invalid", "carol@example.invalid", "dave@example.invalid"}
	if !slices.Equal(rcpts, wantRcpts) {
		t.Errorf("Recipients: got %q, want %q", rcpts, wantRcpts)
	}

	delivered, err := mail.ReadMessage(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("Delivered message doesn't parse: %s\n%s", err, data)
	}
	for _, h := range []string{"Bcc", "User-Agent", "Sender", "Yamn-Pooled-Date"} {
		if _, ok := delivered.Header[h]; ok {
			t.Errorf("Header %s should have been removed", h)
		}
	}
	if got := delivered.Header["To"]; len(got) != 2 {
		t.Errorf("Both To headers should be kept, got %q", got)
	}
	for _, h := range []string{"Subject", "Content-Type", "Date", "Message-Id"} {
		if delivered.Header.Get(h) == "" {
			t.Errorf("Header %s missing from delivered message", h)
		}
	}
	from, err := delivered.Header.AddressList("From")
	if err != nil || len(from) != 1 || from[0].Address != "remailer@exit.invalid" {
		t.Errorf("From should be the outbound address, got %q (%v)", delivered.Header.Get("From"), err)
	}
	if !strings.Contains(string(data), "The body.") {
		t.Error("Body missing from delivered message")
	}
}

// TestFoldLongHeader checks that a header longer than 998 characters is
// folded at spaces (surviving client, pool and exit with the same value),
// while shorter headers and space-less values are left unchanged.
func TestFoldLongHeader(t *testing.T) {
	setupTestConfig(t)
	cfg.Mail.MXRelay = false
	cfg.Mail.SMTPRelay = "localhost"
	cfg.Files.Pooldir = t.TempDir()
	server := newFakeSMTP(t, nil, false, "")

	var refs []string
	for i := range 60 {
		refs = append(refs, "<msg-"+strings.Repeat("a", 12)+string(rune('0'+i/10))+string(rune('0'+i%10))+"@example.invalid>")
	}
	longRefs := strings.Join(refs, " ")
	shortSubj := strings.Repeat("word ", 40) + "end"
	noSpace := strings.Repeat("x", 1100)
	cfg.Mail.AllowHeaders = []string{"X-No-Space"}

	raw := "To: alice@example.invalid\n" +
		"Subject: " + shortSubj + "\n" +
		"References: " + longRefs + "\n" +
		"X-No-Space: " + noSpace + "\n\nBody.\n"
	// Through client (readMessage), pool, and exit (mailPoolFile).
	plain := readMessage(strings.NewReader(raw), "test")
	poolName, err := writePlainToPool(plain, "m")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mailPoolFile(filepath.Join(cfg.Files.Pooldir, poolName)); err != nil {
		t.Fatalf("mailPoolFile: %v", err)
	}

	server.mu.Lock()
	data := server.data
	server.mu.Unlock()

	head, _, ok := bytes.Cut(data, []byte("\n\n"))
	if !ok {
		t.Fatalf("no header/body separator in delivered mail:\n%s", data)
	}
	for _, line := range strings.Split(string(head), "\n") {
		if strings.HasPrefix(line, "X-No-Space:") {
			if line != "X-No-Space: "+noSpace {
				t.Errorf("space-less header changed: len=%d", len(line))
			}
			continue
		}
		if len(line) > 998 {
			t.Errorf("header line exceeds 998 chars (%d): %.60q...", len(line), line)
		}
	}
	if !strings.Contains(string(head), "Subject: "+shortSubj) {
		t.Errorf("short header was folded unexpectedly")
	}

	delivered, err := mail.ReadMessage(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("delivered message doesn't parse: %v", err)
	}
	if got := delivered.Header.Get("References"); got != longRefs {
		t.Errorf("References round-trip mismatch:\ngot  %q\nwant %q", got, longRefs)
	}
	if got := delivered.Header.Get("X-No-Space"); got != noSpace {
		t.Errorf("X-No-Space mismatch: got len %d, want %d", len(got), len(noSpace))
	}
}
