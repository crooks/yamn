package main

import (
	"os"
	"testing"
	"time"
)

// TestQuietPoolExpiry checks that a remailer deletes outbound messages older
// than pool.max_age even if the pool holds too few messages to send any, and
// leaves the others and the other kinds of pool files.
func TestQuietPoolExpiry(t *testing.T) {
	setupSingleRun(t)
	cfg.Pool.MaxAge = 28
	aged := func(prefix string, days int) string {
		t.Helper()
		name, err := writePlainToPool([]byte("To: someone@example.invalid\n\nbody\n"), prefix)
		if err != nil {
			t.Fatal(err)
		}
		date := time.Now().AddDate(0, 0, -days)
		if err := os.Chtimes(cfg.Files.Pooldir+"/"+name, date, date); err != nil {
			t.Fatal(err)
		}
		return name
	}
	expired, recent, chunk := aged("m", 29), aged("m", 27), aged("p", 1)
	if err := loopServer(); err != nil {
		t.Fatalf("loopServer: %s", err)
	}
	for name, want := range map[string]bool{expired: false, recent: true, chunk: true} {
		if _, err := os.Stat(cfg.Files.Pooldir + "/" + name); (err == nil) != want {
			t.Errorf("%s (%s) still there: %v, want %v", name, map[string]string{expired: "29 days", recent: "27 days", chunk: "chunk"}[name], err == nil, want)
		}
	}
}
