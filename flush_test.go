package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestPoolFlushWithDaemonConfig checks that yamn -S flushes the pool without
// panicking when remailer.daemon is true in yamn.yml (lockPool guards
// against a running daemon).
func TestPoolFlushWithDaemonConfig(t *testing.T) {
	setupTestConfig(t)
	cfg.Mail.MXRelay = false
	cfg.Mail.SMTPRelay = "localhost"
	cfg.Files.Pooldir = t.TempDir()
	cfg.Files.DestBlock = filepath.Join(t.TempDir(), "dest.blk")
	cfg.Remailer.Daemon = true
	flag.Send = true
	server := newFakeSMTP(t, nil, false, "")

	file := writePoolMessage(t, "To: a@example.invalid\n")
	poolOutboundSend()
	if _, _, delivered := server.result(); !delivered {
		t.Fatal("pool was not flushed with remailer.daemon: true")
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("sent pool file was not deleted")
	}
}
