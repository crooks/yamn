package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestReopenDBs checks that after a failed write the databases are opened
// again, the kept packet is delivered, and an ID that couldn't be forgotten
// at the time is forgotten.
func TestReopenDBs(t *testing.T) {
	_, exit := setupRoundTrip(t)
	pool := actAs(t, exit, true)
	setupChunkDbOnly(t)
	t.Cleanup(func() {
		IDDb.Close()
		ChunkDb.Close()
		dbFailed, unforgotten = false, nil
	})
	packet := encodeTestMsg([]byte("To: alice@example.invalid\n\nhi\n"), exit)
	if err := os.WriteFile(filepath.Join(pool, "i1"), packet, 0600); err != nil {
		t.Fatal(err)
	}
	known := []byte("0123456789abcdef")
	if _, err := IDDb.Unique(known); err != nil {
		t.Fatal(err)
	}
	unforgotten = [][]byte{known}
	IDDb.Close()
	processInpool("i", exit.secring)
	if !dbFailed {
		t.Fatal("the failed write wasn't noticed")
	}
	if err := reopenDBs(); err != nil {
		t.Fatal(err)
	}
	if dbFailed || len(unforgotten) != 0 {
		t.Errorf("after reopening: dbFailed %v, %d IDs not forgotten", dbFailed, len(unforgotten))
	}
	if unique, err := IDDb.Unique(known); !unique || err != nil {
		t.Errorf("Unique = %v, %v for a forgotten ID", unique, err)
	}
	processInpool("i", exit.secring)
	if i, m := len(poolFiles(t, pool, "i")), len(poolFiles(t, pool, "m")); i != 0 || m != 1 {
		t.Errorf("%d packets left, %d messages delivered, want 0 and 1", i, m)
	}
}
