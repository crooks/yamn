package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// setupTarpitTest gives the test an empty pool, a help file and a fresh
// reply limiter, and makes SMTP sessions time out after timeout.
func setupTarpitTest(t *testing.T, timeout time.Duration) {
	t.Helper()
	setupTestConfig(t)
	cfg.Mail.MXRelay = false
	cfg.Mail.SMTPRelay = "localhost"
	cfg.Files.Pooldir = t.TempDir()
	cfg.Files.DestBlock = filepath.Join(t.TempDir(), "dest.blk")
	cfg.Files.Help = filepath.Join(t.TempDir(), "help.txt")
	if err := os.WriteFile(cfg.Files.Help, []byte("Help\n"), 0600); err != nil {
		t.Fatal(err)
	}
	oldLimiter := fooReplies
	fooReplies = newReplyLimiter()
	t.Cleanup(func() { fooReplies = oldLimiter })
	oldTimeout := smtpTimeout
	smtpTimeout = timeout
	t.Cleanup(func() { smtpTimeout = oldTimeout })
}

// TestRemailerFooDoesNotBlock checks that a remailer-* request whose reply
// goes to a mail server that never answers doesn't hold up the caller (the
// loop that reads incoming mail), and that the request counts even though
// the reply wasn't sent, so it can't be repeated.
func TestRemailerFooDoesNotBlock(t *testing.T) {
	setupTarpitTest(t, 2*time.Second)
	newFakeSMTP(t, nil, false, "greeting")
	start := time.Now()
	remailerFoo("remailer-help", "victim@tarpit.example")
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("remailerFoo blocked for %s on a server that never answers", elapsed.Round(time.Millisecond))
	}
	if fooReplies.allowed("victim@tarpit.example") {
		t.Error("the request should count as today's reply before it's sent")
	}
}

// TestPoolSendConcurrent checks that a mail server that never answers holds
// up only the pool file sent to it: another file is delivered meanwhile.
func TestPoolSendConcurrent(t *testing.T) {
	setupTarpitTest(t, 2*time.Second)
	stalled := newFakeSMTP(t, nil, false, "greeting")
	good := newFakeSMTP(t, nil, false, "")
	// The first connection goes to the stalled server, the others to the
	// good one.
	var dials atomic.Int32
	smtpDial = func(network, _ string) (net.Conn, error) {
		if dials.Add(1) == 1 {
			return net.Dial(network, stalled.ln.Addr().String())
		}
		return net.Dial(network, good.ln.Addr().String())
	}
	writePoolMessage(t, "To: a@example.invalid\n")
	writePoolMessage(t, "To: b@example.invalid\n")
	done := make(chan struct{})
	go func() {
		poolOutboundSend()
		close(done)
	}()
	deadline := time.Now().Add(time.Second)
	for {
		if _, _, delivered := good.result(); delivered {
			break
		}
		if time.Now().After(deadline) {
			t.Error("the second file waited for the server that never answers")
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	<-done
}

// TestMXSendTimeLimit checks that a message to several domains whose mail
// servers never answer takes one smtpTimeout, not one per domain, and that
// the domain after them gets its mail in the same attempt.
func TestMXSendTimeLimit(t *testing.T) {
	setupMXDelivery(t, nil)
	oldTimeout := smtpTimeout
	smtpTimeout = 2 * time.Second
	t.Cleanup(func() { smtpTimeout = oldTimeout })
	dialGood := smtpDial
	smtpDial = func(network, address string) (net.Conn, error) {
		if address == "mx.good.invalid:25" {
			return dialGood(network, address)
		}
		c, s := net.Pipe()
		t.Cleanup(func() { s.Close() })
		return c, nil
	}
	start := time.Now()
	done, err := mxSend([]byte("Subject: x\n\nbody\n"), []string{
		"a@silent1.invalid", "a@silent2.invalid", "a@silent3.invalid", "a@silent4.invalid", "a@good.invalid",
	}, smtpTimeout)
	if elapsed := time.Since(start); elapsed > 2*smtpTimeout {
		t.Errorf("the attempt took %s, want about %s", elapsed.Round(time.Millisecond), smtpTimeout)
	}
	if !slices.Equal(done, []string{"a@good.invalid"}) {
		t.Errorf("done %q, want a@good.invalid", done)
	}
	if err == nil || errors.Is(err, errPermanent) {
		t.Errorf("error %v, want one that keeps the other recipients", err)
	}
}

// TestMXSendStallAtData checks that a mail server that accepts the recipient,
// but never asks for the message, takes no more than its share of the time.
func TestMXSendStallAtData(t *testing.T) {
	setupMXDelivery(t, nil)
	oldTimeout := smtpTimeout
	smtpTimeout = 2 * time.Second
	t.Cleanup(func() { smtpTimeout = oldTimeout })
	dialGood := smtpDial
	stalled := newFakeSMTP(t, nil, false, "DATA")
	smtpDial = func(network, address string) (net.Conn, error) {
		if address == "mx.good.invalid:25" {
			return dialGood(network, address)
		}
		return net.Dial(network, stalled.ln.Addr().String())
	}
	done, err := mxSend([]byte("Subject: x\n\nbody\n"), []string{"a@stalled.invalid", "a@good.invalid"}, smtpTimeout)
	if !slices.Equal(done, []string{"a@good.invalid"}) {
		t.Errorf("done %q (%v), want a@good.invalid", done, err)
	}
}

// lateConn is a connection to a server that waits before it answers.
type lateConn struct {
	net.Conn
	once sync.Once
	wait time.Duration
}

func (c *lateConn) Read(p []byte) (int, error) {
	c.once.Do(func() { time.Sleep(c.wait) })
	return c.Conn.Read(p)
}

// TestFirstAttemptTimeLimit checks that the first attempt, which the mix
// waits for, gives up on a slow server early, and that a retry delivers.
func TestFirstAttemptTimeLimit(t *testing.T) {
	server := setupMXDelivery(t, nil)
	oldFirst := firstTimeout
	firstTimeout = 200 * time.Millisecond
	t.Cleanup(func() { firstTimeout = oldFirst })
	dial := smtpDial
	smtpDial = func(network, address string) (net.Conn, error) {
		c, err := dial(network, address)
		return &lateConn{Conn: c, wait: 2 * time.Second}, err
	}
	name := filepath.Base(writePoolMessage(t, "To: a@example.invalid\n"))
	if !emailPoolFile(name) {
		t.Fatal("the first attempt waited for the slow server")
	}
	putOff(name)
	retries, err := readDir(cfg.Files.Pooldir, "d")
	if err != nil || len(retries) != 1 {
		t.Fatalf("files to try again: %q, error %v", retries, err)
	}
	if emailPoolFile(retries[0]) {
		t.Error("the retry didn't wait for the slow server either")
	}
	if _, _, delivered := server.result(); !delivered {
		t.Error("the message wasn't delivered")
	}
}

// TestOnionTarpit checks that .onion services that never answer don't hold up
// the mail for the relay: anyone can run some.
func TestOnionTarpit(t *testing.T) {
	setupTarpitTest(t, time.Second)
	oldFirst, oldOnion := firstTimeout, onionDial
	firstTimeout = time.Second
	t.Cleanup(func() { firstTimeout, onionDial = oldFirst, oldOnion })
	cfg.Mail.TorSocks = "127.0.0.1:9050"
	relay := newFakeSMTP(t, nil, false, "")
	onionDial = func(string, time.Duration) (net.Conn, error) {
		client, server := net.Pipe()
		t.Cleanup(func() { server.Close() })
		return client, nil
	}
	onion := testOnion(13)
	var files []string
	for range 8 {
		files = append(files, filepath.Base(writePoolMessage(t, "To: a@"+onion+"\n")))
	}
	files = append(files, filepath.Base(writePoolMessage(t, "To: b@example.invalid\n")))
	start := time.Now()
	done := make(chan struct{})
	go func() {
		sendPoolFiles(files, 0)
		close(done)
	}()
	for {
		if _, _, delivered := relay.result(); delivered || time.Since(start) > 5*time.Second {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if waited := time.Since(start); waited > 500*time.Millisecond {
		t.Errorf("the relay's mail waited %s for the .onion services", waited.Round(time.Millisecond))
	}
	<-done
}
