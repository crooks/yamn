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

	"github.com/Masterminds/log-go"
	"github.com/luksen/maildir"
)

func withStopCtx(t *testing.T) context.CancelFunc {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	stopCtx = ctx
	t.Cleanup(func() {
		cancel()
		stopCtx = context.Background()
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

	// Two packets for exit itself.  Decoding one logs "Message loops back
	// to us.", which stops the daemon.  Their order isn't known: a Maildir
	// is read in the order of its directory.
	loopPacket := func(text string) []byte {
		t.Helper()
		pkt, err := encodeMsg([]byte("To: loop@example.invalid\n\n"+text+"\n"), []string{exit.address, exit.address}, *newSlotFinal())
		if err != nil {
			t.Fatal(err)
		}
		return pkt
	}
	for _, name := range []string{"01.one", "02.two"} {
		var buf bytes.Buffer
		if err := writeYamnMail(&buf, exit.address, loopPacket(name)); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(string(dir), "new", name), buf.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
	}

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
	keys, err := dir.Keys()
	if err != nil {
		t.Fatal(err)
	}
	if n := len(poolFiles(t, poolDir, "i")); n != 1 || len(keys) != 1 {
		t.Fatalf("%d packets decoded and mails %v left, want one each", n, keys)
	}

	// Without the stop the other one must decode: its ID isn't recorded.
	stopCtx = context.Background()
	stdlog.SetOutput(oldWriter)
	if err := processMail(exit.secring); err != nil {
		t.Fatalf("second processMail: %v", err)
	}
	if n := len(poolFiles(t, poolDir, "i")); n != 2 {
		t.Fatalf("%d packets decoded after resuming, want 2", n)
	}

	// Also check processInpool stops between two inbound pool files.
	inpoolDir := actAs(t, exit, true)
	exitPkt2, err := encodeMsg([]byte("To: bob@example.invalid\n\nsecond-inpool\n"), []string{exit.address}, *newSlotFinal())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inpoolDir, "i01"), loopPacket("three"), 0600); err != nil {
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
	stopCtx = context.Background()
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
		sendPoolFiles([]string{filepath.Base(file)}, 0)

		if _, err := os.Stat(file); err == nil {
			t.Error("a message that has left in part goes back into the mix")
		}
		names := poolFilesNames(t, cfg.Files.Pooldir, "d")
		if len(names) != 1 {
			t.Fatalf("%d messages wait for another try, want the one for b@two.invalid", len(names))
		}
		file = filepath.Join(cfg.Files.Pooldir, names[0])
		after, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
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
		stopCtx = context.Background()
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
		sendPoolFiles([]string{filepath.Base(file)}, 0)
		if !slices.Equal(dialed, []string{"mx1.example.invalid:25"}) {
			t.Errorf("dialed %v, want only [mx1.example.invalid:25]", dialed)
		}
		if _, err := os.Stat(file); err != nil {
			t.Errorf("a stop counts as a failed delivery: %v", err)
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
			if active.Add(1) == int32(poolWorkers()) {
				close(allBusy)
			}
			<-release
			return prevDial(network, address)
		}

		var names []string
		for i := 0; i < poolWorkers()+2; i++ {
			f := writePoolMessage(t, "To: a@example.invalid\n")
			names = append(names, filepath.Base(f))
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			sendPoolFiles(names, 0)
		}()
		<-allBusy
		cancel()
		close(release)
		<-done

		server.mu.Lock()
		sentCount := len(server.sessions)
		server.mu.Unlock()
		if sentCount != poolWorkers() {
			t.Errorf("sent %d files, want %d (no further pool files after stop)", sentCount, poolWorkers())
		}
		if rem := poolFiles(t, cfg.Files.Pooldir, "m"); len(rem) != 2 {
			t.Errorf("remaining pool files = %d, want 2", len(rem))
		}
	})
}
