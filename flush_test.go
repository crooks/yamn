package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// TestPoolFlushWithDaemonConfig checks that yamn -S with a daemon's
// configuration neither panics nor flushes the pool: that would send the
// messages a running daemon is mixing.
func TestPoolFlushWithDaemonConfig(t *testing.T) {
	setupTestConfig(t)
	cfg.Mail.MXRelay = false
	cfg.Mail.SMTPRelay = "localhost"
	cfg.Files.Pooldir = t.TempDir()
	cfg.Remailer.Daemon = true
	server := newFakeSMTP(t, nil, false, "")
	file := writePoolMessage(t, "To: a@example.invalid\n")
	poolOutboundSend()
	if _, _, delivered := server.result(); delivered {
		t.Error("the pool was flushed")
	}
	if _, err := os.Stat(file); err != nil {
		t.Errorf("the message left the pool: %v", err)
	}
}

// TestClientSendDropped checks what --send counts for its exit status: mail
// that is refused for good, and packets that are so old that remailers would
// refuse them.
func TestClientSendDropped(t *testing.T) {
	server := setupMXDelivery(t, nil)
	server.rcptReply = map[string]string{"refused@example.invalid": "550 5.7.1 go away"}
	date := func(days int) string { return time.Now().UTC().AddDate(0, 0, -days).Format(shortdate) }
	for to, days := range map[string]int{"refused": 0, "old": 12, "good": 10} {
		msg := "Yamn-Pooled-Date: " + date(days) + "\nTo: " + to + "@example.invalid\n\nbody\n"
		if err := os.WriteFile(filepath.Join(cfg.Files.Pooldir, "m"+to), []byte(msg), 0600); err != nil {
			t.Fatal(err)
		}
	}
	before := stats.outDropped.Load()
	poolOutboundSend()
	if n := stats.outDropped.Load() - before; n != 2 {
		t.Errorf("%d mails count as dropped, want 2", n)
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	slices.Sort(server.rcpts)
	if want := []string{"good@example.invalid", "refused@example.invalid"}; !slices.Equal(server.rcpts, want) {
		t.Errorf("tried %q, want %q", server.rcpts, want)
	}
}

// TestPooledDateUTC checks that pool files have the UTC date, like the packets
// in them, also where it's another day: a client would send packets that are
// too old for the remailers.
func TestPooledDateUTC(t *testing.T) {
	tz := "Pacific/Kiritimati" // UTC+14: tomorrow from 10:00 UTC on
	if time.Now().UTC().Hour() < 11 {
		tz = "Etc/GMT+12" // UTC-12: yesterday until 12:00 UTC
	}
	if !inTimeZone(t, tz) {
		return
	}
	today := func() string { return "Yamn-Pooled-Date: " + time.Now().UTC().Format(shortdate) + "\n" }
	want := today()
	var header bytes.Buffer
	writeInternalHeader(&header)
	if got := header.String(); got != want && got != today() {
		t.Errorf("got %q, want %q", got, want)
	}
}
