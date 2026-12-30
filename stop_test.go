package main

import (
	"bytes"
	"context"
	"errors"
	stdlog "log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Masterminds/log-go"
	"github.com/luksen/maildir"
)

func withStopCtx(t *testing.T) context.CancelFunc {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	old := stopCtx.Swap(&ctx)
	t.Cleanup(func() {
		cancel()
		stopCtx.Store(old)
	})
	return cancel
}

type logTrigger struct {
	substr []byte
	once   sync.Once
	fn     func()
}

func (w *logTrigger) Write(p []byte) (int, error) {
	if bytes.Contains(p, w.substr) {
		w.once.Do(w.fn)
	}
	return len(p), nil
}

// TestStopBetweenPackets checks that a stop arriving while processing a
// packet finishes that packet, leaves the second packet in the Maildir (or
// inbound pool) with its ID unrecorded, and a subsequent run decodes it.
func TestStopBetweenPackets(t *testing.T) {
	_, exit := setupRoundTrip(t)
	poolDir := actAs(t, exit, true)
	cfg.Files.Maildir = filepath.Join(t.TempDir(), "Maildir")
	dir := maildir.Dir(cfg.Files.Maildir)
	if err := dir.Create(); err != nil {
		t.Fatal(err)
	}

	// Packet 1 loops back to exit (logging "Message loops back to us.");
	// Packet 2 is a final-hop exit packet for alice.
	loopPkt, err := encodeMsg([]byte("To: loop@example.invalid\n\nloop-body\n"), []string{exit.address, exit.address}, *newSlotFinal())
	if err != nil {
		t.Fatal(err)
	}
	exitPkt, err := encodeMsg([]byte("To: alice@example.invalid\n\nsecond-packet\n"), []string{exit.address}, *newSlotFinal())
	if err != nil {
		t.Fatal(err)
	}

	writeMaildirPacket := func(name string, pkt []byte) {
		t.Helper()
		var buf bytes.Buffer
		if err := writeYamnMail(&buf, exit.address, pkt); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(string(dir), "new", name), buf.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeMaildirPacket("01.first", loopPkt)
	writeMaildirPacket("02.second", exitPkt)

	cancel := withStopCtx(t)
	oldCurrent, oldWriter := log.Current, stdlog.Writer()
	stdlog.SetOutput(&logTrigger{substr: []byte("Message loops back to us."), fn: cancel})
	log.Current = log.StdLogger{Level: log.InfoLevel}
	t.Cleanup(func() {
		log.Current = oldCurrent
		stdlog.SetOutput(oldWriter)
	})

	if err := processMail(exit.secring); err != nil {
		t.Fatalf("processMail: %v", err)
	}

	if got := poolFiles(t, poolDir, "i"); len(got) != 1 {
		t.Fatalf("first packet should finish into 1 inbound pool file, got %v", got)
	}
	if got := poolFiles(t, poolDir, "m"); len(got) != 0 {
		t.Fatalf("second packet should not be processed while stopping, got %v", got)
	}
	keys, err := dir.Keys()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0] != "02.second" {
		t.Fatalf("Maildir keys = %v, want [02.second]", keys)
	}

	// Resume without stop: second packet must decode cleanly (ID not recorded).
	stopCtx.Store(nil)
	stdlog.SetOutput(oldWriter)
	if err := processMail(exit.secring); err != nil {
		t.Fatalf("second processMail: %v", err)
	}
	if got := poolFiles(t, poolDir, "m"); len(got) != 1 {
		t.Fatalf("after resuming, want 1 outbound pool file from second packet, got %v", got)
	}

	// Also check processInpool stops between two inbound pool files.
	inpoolDir := actAs(t, exit, true)
	loopPkt2, err := encodeMsg([]byte("To: loop2@example.invalid\n\nloop2\n"), []string{exit.address, exit.address}, *newSlotFinal())
	if err != nil {
		t.Fatal(err)
	}
	exitPkt2, err := encodeMsg([]byte("To: bob@example.invalid\n\nsecond-inpool\n"), []string{exit.address}, *newSlotFinal())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inpoolDir, "i01"), loopPkt2, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inpoolDir, "i02"), exitPkt2, 0600); err != nil {
		t.Fatal(err)
	}
	cancel2 := withStopCtx(t)
	stdlog.SetOutput(&logTrigger{substr: []byte("Message loops back to us."), fn: cancel2})
	processInpool("i", exit.secring)
	if _, err := os.Stat(filepath.Join(inpoolDir, "i01")); !os.IsNotExist(err) {
		t.Errorf("i01 should have been processed and removed")
	}
	if _, err := os.Stat(filepath.Join(inpoolDir, "i02")); err != nil {
		t.Errorf("i02 should remain in inbound pool after stop: %v", err)
	}
	if got := poolFiles(t, inpoolDir, "m"); len(got) != 0 {
		t.Errorf("no outbound file should be created from i02 while stopping, got %v", got)
	}
	stopCtx.Store(nil)
	stdlog.SetOutput(oldWriter)
	processInpool("i", exit.secring)
	foundSecond := false
	for _, data := range poolFiles(t, inpoolDir, "m") {
		if bytes.Contains(data, []byte("second-inpool")) {
			foundSecond = true
		}
	}
	if !foundSecond {
		t.Errorf("i02 did not decode after resuming (its ID may have been recorded early)")
	}
}

// TestStopBetweenDomainsAndMX checks that stopping during delivery finishes
// the active SMTP session, starts no other domain, MX host or pool file, and
// notes done recipients in the pool file as after a temporary failure.
func TestStopBetweenDomainsAndMX(t *testing.T) {
	t.Run("between domains", func(t *testing.T) {
		server := setupMXDelivery(t, nil)
		cancel := withStopCtx(t)
		prevDial := smtpDial
		smtpDial = func(network, address string) (net.Conn, error) {
			if address == "mx.one.invalid:25" {
				cancel()
			}
			return prevDial(network, address)
		}

		file := writePoolMessage(t, "To: a@one.invalid, b@two.invalid\n")
		emailPoolFile(filepath.Base(file))

		after, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("pool file should stay for b@two.invalid: %v", err)
		}
		_, done, ok := parseInternalHeader(after)
		if !ok || !slices.Equal(done, []string{"a@one.invalid"}) {
			t.Errorf("pool file done=%v (ok=%v), want [a@one.invalid]", done, ok)
		}
		server.mu.Lock()
		dialed := slices.Clone(server.dialed)
		sessions := slices.Clone(server.sessions)
		server.mu.Unlock()
		if !slices.Equal(dialed, []string{"mx.one.invalid:25"}) {
			t.Errorf("dialed %v, want only [mx.one.invalid:25]", dialed)
		}
		if !slices.EqualFunc(sessions, [][]string{{"a@one.invalid"}}, slices.Equal) {
			t.Errorf("sessions %v, want [[a@one.invalid]]", sessions)
		}

		// Next run after stop is cleared delivers only to the remaining domain.
		stopCtx.Store(nil)
		smtpDial = prevDial
		server.mu.Lock()
		server.dialed = nil
		server.sessions = nil
		server.mu.Unlock()
		emailPoolFile(filepath.Base(file))
		if _, err := os.Stat(file); err == nil {
			t.Error("pool file should be deleted after remaining recipient gets it")
		}
		server.mu.Lock()
		sessions = slices.Clone(server.sessions)
		server.mu.Unlock()
		if !slices.EqualFunc(sessions, [][]string{{"b@two.invalid"}}, slices.Equal) {
			t.Errorf("retry sessions %v, want [[b@two.invalid]]", sessions)
		}
	})

	t.Run("between MX hosts", func(t *testing.T) {
		setupMXDelivery(t, nil)
		lookupMX = func(string) ([]*net.MX, error) {
			return []*net.MX{
				{Host: "mx1.example.invalid.", Pref: 10},
				{Host: "mx2.example.invalid.", Pref: 20},
			}, nil
		}
		cancel := withStopCtx(t)
		var dialed []string
		smtpDial = func(network, address string) (net.Conn, error) {
			dialed = append(dialed, address)
			cancel()
			return nil, errors.New("connection refused")
		}
		file := writePoolMessage(t, "To: a@example.invalid\n")
		emailPoolFile(filepath.Base(file))
		if !slices.Equal(dialed, []string{"mx1.example.invalid:25"}) {
			t.Errorf("dialed %v, want only [mx1.example.invalid:25]", dialed)
		}
		if _, err := os.Stat(file); err != nil {
			t.Errorf("pool file should stay after stopping between MX hosts: %v", err)
		}
	})

	t.Run("between pool files", func(t *testing.T) {
		server := setupDeliveryTest(t)
		cancel := withStopCtx(t)
		prevDial := smtpDial
		release := make(chan struct{})
		allBusy := make(chan struct{})
		var active atomic.Int32
		smtpDial = func(network, address string) (net.Conn, error) {
			if active.Add(1) == poolWorkers {
				close(allBusy)
			}
			<-release
			return prevDial(network, address)
		}

		var names []string
		for i := 0; i < poolWorkers+2; i++ {
			f := writePoolMessage(t, "To: a@example.invalid\n")
			names = append(names, filepath.Base(f))
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			sendPoolFiles(names)
		}()
		<-allBusy
		cancel()
		close(release)
		<-done

		server.mu.Lock()
		sentCount := len(server.sessions)
		server.mu.Unlock()
		if sentCount != poolWorkers {
			t.Errorf("sent %d files, want %d (no further pool files after stop)", sentCount, poolWorkers)
		}
		if rem := poolFiles(t, cfg.Files.Pooldir, "m"); len(rem) != 2 {
			t.Errorf("remaining pool files = %d, want 2", len(rem))
		}
	})
}

// TestStopWaitLimit checks that waiting for active sends stops after
// stopWait when a mail server never answers.
func TestStopWaitLimit(t *testing.T) {
	setupTarpitTest(t, 5*time.Second)
	oldStopWait := stopWait
	stopWait = 100 * time.Millisecond
	t.Cleanup(func() { stopWait = oldStopWait })

	cfg.Pool.Size = 0
	cfg.Pool.MinSend = 1
	cfg.Pool.Rate = 100
	cfg.Pool.Loop = 120

	stalled := newFakeSMTP(t, nil, false, "greeting")
	cancel := withStopCtx(t)

	dialed := make(chan struct{})
	var (
		mu    sync.Mutex
		conns []net.Conn
		once  sync.Once
	)
	smtpDial = func(network, _ string) (net.Conn, error) {
		c, err := net.Dial(network, stalled.ln.Addr().String())
		if err == nil {
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			once.Do(func() { close(dialed) })
		}
		return c, err
	}

	writePoolMessage(t, "To: a@example.invalid\n")
	poolDone := make(chan struct{})
	go func() {
		defer close(poolDone)
		serverPoolOutboundSend()
	}()
	t.Cleanup(func() {
		cancel()
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
		<-poolDone
	})

	<-dialed
	cancel()
	start := time.Now()
	if waitFor(stopWait, poolDone) {
		t.Fatal("waitFor returned true while server was still stalled")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("waitFor took %s, want ~%s", elapsed, stopWait)
	}
}
