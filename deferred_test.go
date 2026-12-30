package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crooks/yamn/idlog"
)

// setupDeferredTest gives the test a pool that sends every message in a
// batch, and a mail server that defers a@example.invalid.
func setupDeferredTest(t *testing.T) *fakeSMTP {
	t.Helper()
	server := setupDeliveryTest(t)
	server.mu.Lock()
	server.rcptReply = map[string]string{"a@example.invalid": "451 4.7.1 try later"}
	server.mu.Unlock()
	cfg.Pool.Size, cfg.Pool.MinSend, cfg.Pool.Rate = 0, 1, 100
	return server
}

// rcptCount returns how many recipients the server has been given so far.
func rcptCount(s *fakeSMTP) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.rcpts)
}

// TestDeferredMailLeavesMix checks that messages whose delivery failed for
// now don't count as messages to mix with: a new one mustn't leave almost
// alone because its pool also holds twenty that somebody made undeliverable.
func TestDeferredMailLeavesMix(t *testing.T) {
	server := setupDeferredTest(t)
	for range 20 {
		if _, err := writePlainToPool([]byte("To: a@example.invalid\n\nbody\n"), "m"); err != nil {
			t.Fatal(err)
		}
	}
	sendPoolBatch()
	tried := rcptCount(server)
	if tried != 20 {
		t.Fatalf("the first batch tried %d messages, want 20", tried)
	}
	// A normal remailer now gets a single new message.
	cfg.Pool.Size, cfg.Pool.MinSend, cfg.Pool.Rate = 5, 5, 65
	file := writePoolMessage(t, "To: b@example.invalid\n")
	for range 3 {
		sendPoolBatch()
	}
	if _, err := os.Stat(file); err != nil {
		t.Error("the only new message was sent without others to mix with")
	}
	if n := rcptCount(server); n != tried {
		t.Errorf("%d more deliveries were tried before their retry was due", n-tried)
	}
}

// TestDeferredMailRetries checks when a deferred message is tried again:
// after 15 minutes, after 30 and then every hour, also in a pool too small
// for a batch, and only for the recipients that aren't done.
func TestDeferredMailRetries(t *testing.T) {
	server := setupDeferredTest(t)
	writePoolMessage(t, "To: a@example.invalid, b@example.invalid\n")
	sendPoolBatch()
	cfg.Pool.Size, cfg.Pool.MinSend = 5, 5
	deferred := func() string {
		t.Helper()
		files, err := os.ReadDir(cfg.Files.Pooldir)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if !strings.HasPrefix(f.Name(), ".") {
				return filepath.Join(cfg.Files.Pooldir, f.Name())
			}
		}
		t.Fatal("the message left the pool")
		return ""
	}
	tries := rcptCount(server)
	for i, wait := range []time.Duration{15, 30, 60, 60, 60} {
		for _, tt := range []struct {
			passed time.Duration
			want   int
		}{{wait*time.Minute - time.Minute, tries}, {wait*time.Minute + time.Second, tries + 1}} {
			failed := time.Now().Add(-tt.passed)
			if err := os.Chtimes(deferred(), failed, failed); err != nil {
				t.Fatal(err)
			}
			sendPoolBatch()
			if got := rcptCount(server); got != tt.want {
				t.Fatalf("%s after failure %d: %d recipients tried, want %d", tt.passed, i+1, got, tt.want)
			}
		}
		tries++
	}
	// The server accepts it at last.
	server.mu.Lock()
	server.rcptReply = nil
	server.sessions = nil
	server.mu.Unlock()
	failed := time.Now().Add(-61 * time.Minute)
	if err := os.Chtimes(deferred(), failed, failed); err != nil {
		t.Fatal(err)
	}
	sendPoolBatch()
	server.mu.Lock()
	defer server.mu.Unlock()
	if want := [][]string{{"a@example.invalid"}}; !slices.EqualFunc(server.sessions, want, slices.Equal) {
		t.Errorf("the last try went to %q, want %q", server.sessions, want)
	}
	for _, prefix := range []string{"m", "d"} {
		if n := len(poolFiles(t, cfg.Files.Pooldir, prefix)); n != 0 {
			t.Errorf("%d %s files left after the delivery", n, prefix)
		}
	}
}

// TestDeferredMailFlush checks that a client's -S tries a message again at
// once, whatever failed before.
func TestDeferredMailFlush(t *testing.T) {
	server := setupDeferredTest(t)
	writePoolMessage(t, "To: a@example.invalid\n")
	poolOutboundSend()
	if n := len(poolFiles(t, cfg.Files.Pooldir, "d")); n != 1 {
		t.Fatalf("%d messages wait for another try after the first flush, want 1", n)
	}
	server.mu.Lock()
	server.rcptReply = nil
	server.mu.Unlock()
	poolOutboundSend()
	if _, _, delivered := server.result(); !delivered {
		t.Error("the second flush didn't send the message")
	}
}

// TestRetryOrder checks that among messages with as many failures the one
// tried last the longest ago comes first: when there are more than one round
// can try, always starting with the same ones would leave out the others.
// After nine failures the next try comes after four hours.
func TestRetryOrder(t *testing.T) {
	setupDeferredTest(t)
	for name, hours := range map[string]int{"d9-a": 5, "d9-b": 7, "d9-c": 6, "d9-d": 3, "d8-g": 2, "d1-e": 1, "d2-f": 5} {
		file := filepath.Join(cfg.Files.Pooldir, name)
		if err := os.WriteFile(file, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(time.Duration(-hours) * time.Hour)
		if err := os.Chtimes(file, at, at); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := dueRetries(), []string{"d1-e", "d2-f", "d8-g", "d9-b", "d9-c", "d9-a"}; !slices.Equal(got, want) {
		t.Errorf("order %q, want %q", got, want)
	}
}

// TestSingleRunSendsWithoutDatabases checks that a single remailer run has
// released the databases before it sends: a slow mail server would keep the
// next run, from cron, from reading mail.
func TestSingleRunSendsWithoutDatabases(t *testing.T) {
	setupSingleRun(t)
	cfg.Files.IDlog = filepath.Join(t.TempDir(), "idlog")
	dialed := false
	smtpDial = func(string, string) (net.Conn, error) {
		dialed = true
		db, err := idlog.NewIDLog(cfg.Files.IDlog, 16)
		if err != nil {
			t.Errorf("the ID log is still in use while sending: %s", err)
		} else {
			db.Close()
		}
		return nil, errors.New("no mail server")
	}
	if err := loopServer(); err != nil {
		t.Fatalf("loopServer: %s", err)
	}
	if !dialed {
		t.Error("the run sent nothing")
	}
}

// TestRetryLimit checks that messages to servers that never answer can't fill
// the disk, and that those with the most failed tries go first.
func TestRetryLimit(t *testing.T) {
	setupDeferredTest(t)
	// 9 messages of 200 MB, as sparse files.
	for i := range 9 {
		name := filepath.Join(cfg.Files.Pooldir, fmt.Sprintf("d%d-%d", i+1, 10-i))
		if err := os.WriteFile(name, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(name, 200<<20); err != nil {
			t.Fatal(err)
		}
	}
	dueRetries()
	left, err := readDir(cfg.Files.Pooldir, "d")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"d1-10", "d2-9", "d3-8", "d4-7", "d5-6"}; !slices.Equal(left, want) {
		t.Errorf("kept %q, want %q", left, want)
	}
}
