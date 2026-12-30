package main

import (
	"testing"
)

// TestOutputMessagesRollback checks that when outputMessages fails on a
// later packet, the pool files already written for the message are removed.
func TestOutputMessagesRollback(t *testing.T) {
	_, exit := setupRoundTrip(t)
	cfg.Files.Pooldir = t.TempDir()
	flag.Stdout = false
	pkt := make([]byte, messageBytes)
	err := outputMessages([]encodedMail{
		{sendTo: exit.address, msg: pkt},
		{sendTo: "bad\n@example.invalid", msg: pkt},
	})
	if err == nil {
		t.Fatal("expected an error on the second packet")
	}
	if n := len(poolFiles(t, cfg.Files.Pooldir, "m")); n != 0 {
		t.Errorf("failed pool write left %d file(s) behind, want 0", n)
	}
}
