package main

import (
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// TestPoolBatchRepliesCapped checks that a pool batch sends at most
// maxRepliesPerBatch remailer-* replies, so replies to mail servers that
// never answer hold up a batch for one SMTP timeout, not one per reply.
func TestPoolBatchRepliesCapped(t *testing.T) {
	setupTarpitTest(t, time.Second)
	// Every connection goes to a server that never says a word.
	var dials atomic.Int32
	oldDial := smtpDial
	smtpDial = func(string, string) (net.Conn, error) {
		dials.Add(1)
		c, s := net.Pipe()
		t.Cleanup(func() { s.Close() })
		return c, nil
	}
	t.Cleanup(func() { smtpDial = oldDial })
	for i := 0; i < 11; i++ {
		if err := writeReplyToPool([]byte("To: victim@tarpit.example\n\nHelp\n")); err != nil {
			t.Fatal(err)
		}
	}
	sendPoolBatch()
	left, _ := readDir(cfg.Files.Pooldir, "r")
	if n := dials.Load(); n != 8 || len(left) != 3 {
		t.Errorf("one batch made %d connections and left %d replies, want 8 and 3", n, len(left))
	}
}

// TestReplyPoolCapped checks that no more replies are pooled while 32 wait
// to be sent.
func TestReplyPoolCapped(t *testing.T) {
	setupTarpitTest(t, time.Second)
	for i := 0; i < 32; i++ {
		if err := writeReplyToPool([]byte("To: victim@tarpit.example\n\nHelp\n")); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeReplyToPool([]byte("To: victim@tarpit.example\n\nHelp\n")); err == nil {
		t.Error("a 33rd reply was pooled")
	}
	if left, _ := readDir(cfg.Files.Pooldir, "r"); len(left) != 32 {
		t.Errorf("%d replies in the pool, want 32", len(left))
	}
}

// TestReplyPoolCapDoesNotBurnQuota checks that a remailer-* request rejected
// because the reply pool is full does not consume the sender's daily quota
// (Y-F2).
func TestReplyPoolCapDoesNotBurnQuota(t *testing.T) {
	setupTarpitTest(t, time.Second)
	for i := 0; i < maxPooledReplies; i++ {
		if err := writeReplyToPool([]byte("To: victim@tarpit.example\n\nHelp\n")); err != nil {
			t.Fatal(err)
		}
	}
	if err := remailerFoo("remailer-help", "alice@example.invalid"); err == nil {
		t.Fatal("remailerFoo should fail when the reply pool is full")
	}
	if !fooReplies.allowed("alice@example.invalid") {
		t.Error("sender quota was consumed even though pooling the reply failed")
	}
}
