package main

import (
	"os"
	"testing"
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
