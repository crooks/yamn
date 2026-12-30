package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestQuietPoolExpiry checks that outbound messages ("m" files) older than
// pool.max_age are deleted even when the pool is too small to send, while a
// file at the limit and non-"m" pool files stay, and a second batch the same
// day does not scan the files again.
func TestQuietPoolExpiry(t *testing.T) {
	setupTestConfig(t)
	cfg.Files.Pooldir = t.TempDir()
	cfg.Mail.Outfile = true
	now := time.Now().UTC()

	writeDated := func(prefix string, days int) string {
		t.Helper()
		d := now.AddDate(0, 0, -days).Format(shortdate)
		name, err := writePoolFile(prefix, internalHeaderLine(d, nil), []byte("To: recipient@example.invalid\n\nbody\n"))
		if err != nil {
			t.Fatal(err)
		}
		return filepath.Join(cfg.Files.Pooldir, name)
	}

	expired := writeDated("m", cfg.Pool.MaxAge+17)
	atLimit := writeDated("m", cfg.Pool.MaxAge)
	fresh := writeDated("m", 1)
	chunk := writeDated("p", cfg.Pool.MaxAge+17)

	// Confirm the pool is below size+min_send, so binomialMix sends nothing.
	if got := getBatchSize(3); got != 0 {
		t.Fatalf("getBatchSize(3) = %d, want 0 (quiet pool)", got)
	}

	sendPoolBatch()

	if _, err := os.Stat(expired); !os.IsNotExist(err) {
		t.Errorf("expired outbound file remains after quiet batch (max_age=%d)", cfg.Pool.MaxAge)
	}
	if _, err := os.Stat(atLimit); err != nil {
		t.Errorf("outbound file at max_age (%d days) was deleted: %v", cfg.Pool.MaxAge, err)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Errorf("fresh outbound file was deleted: %v", err)
	}
	if _, err := os.Stat(chunk); err != nil {
		t.Errorf("non-outbound chunk file was deleted: %v", err)
	}

	// A second batch the same day must not scan the pool files again.
	laterExpired := writeDated("m", cfg.Pool.MaxAge+17)
	sendPoolBatch()
	if _, err := os.Stat(laterExpired); err != nil {
		t.Errorf("second batch the same day re-scanned and deleted %s", filepath.Base(laterExpired))
	}
}
