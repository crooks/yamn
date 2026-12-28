package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestIDLogWriteErrorKeepsPacket checks that a packet whose ID can't be
// stored stays in the pool.
func TestIDLogWriteErrorKeepsPacket(t *testing.T) {
	_, exit := setupRoundTrip(t)
	pool := actAs(t, exit, true)
	packet := encodeTestMsg([]byte("To: alice@example.invalid\n\nhi\n"), exit)
	if err := os.WriteFile(filepath.Join(pool, "i1"), packet, 0600); err != nil {
		t.Fatal(err)
	}
	IDDb.Close()
	processInpool("i", exit.secring)
	if n := len(poolFiles(t, pool, "i")); n != 1 {
		t.Errorf("%d packets kept, want 1", n)
	}
}

// TestChunkRecordWriteError checks that a chunk whose record can't be stored
// gives errPoolWrite, so its packet is kept, and leaves no chunk file.
func TestChunkRecordWriteError(t *testing.T) {
	pool := setupChunkDb(t)
	if err := ChunkDb.db.SetReadOnly(); err != nil {
		t.Fatal(err)
	}
	if err := smtpMethod([]byte("part one"), testFinal(1, 2)); !errors.Is(err, errPoolWrite) {
		t.Errorf("smtpMethod = %v, want errPoolWrite", err)
	}
	if n := len(poolFiles(t, pool, "p")); n != 0 {
		t.Errorf("%d chunk files left without a record", n)
	}
}
