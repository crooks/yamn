package main

import (
	"encoding/binary"
	"os"
	"path"
	"testing"

	"github.com/crooks/yamn/config"
)

// TestFinalValidate ensures attacker-controlled Final slot fields are rejected
// before they can be used to index slices.
func TestFinalValidate(t *testing.T) {
	encode := func(chunkNum, numChunks uint8, bodyLen uint32) []byte {
		b := make([]byte, encDataBytes)
		b[16] = chunkNum
		b[17] = numChunks
		binary.LittleEndian.PutUint32(b[34:38], bodyLen)
		return b
	}
	tests := []struct {
		name      string
		chunkNum  uint8
		numChunks uint8
		bodyLen   uint32
		wantErr   bool
	}{
		{"valid single", 1, 1, 100, false},
		{"valid max body", 2, 3, bodyBytes, false},
		{"body too long", 1, 1, bodyBytes + 1, true},
		{"body huge", 1, 1, 0xffffffff, true},
		{"zero chunks", 0, 0, 100, true},
		{"chunk zero", 0, 2, 100, true},
		{"chunk exceeds count", 3, 2, 100, true},
	}
	for _, tc := range tests {
		f := decodeFinal(encode(tc.chunkNum, tc.numChunks, tc.bodyLen))
		err := f.validate()
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: validate() err=%v, wantErr=%v", tc.name, err, tc.wantErr)
		}
	}
}

// TestChunkExpireKeepsPooldir checks that expiring a partially populated
// chunk record doesn't attempt to delete the Pooldir itself.
func TestChunkExpireKeepsPooldir(t *testing.T) {
	dir := t.TempDir()
	cfg = new(config.Config)
	cfg.Files.Pooldir = path.Join(dir, "pool")
	if err := os.MkdirAll(cfg.Files.Pooldir, 0700); err != nil {
		t.Fatal(err)
	}
	chunkFile := path.Join(cfg.Files.Pooldir, "pchunk1")
	if err := os.WriteFile(chunkFile, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	c := OpenChunk(path.Join(dir, "chunkdb"))
	defer c.Close()
	// A negative expiry puts the record's expiry date in the past.
	c.SetExpire(-2)
	c.Insert([]byte("msgid"), []string{"pchunk1", ""})
	retained, deleted := c.Expire()
	if retained != 0 || deleted != 1 {
		t.Errorf("Expire: want retained=0 deleted=1, got retained=%d deleted=%d", retained, deleted)
	}
	if _, err := os.Stat(cfg.Files.Pooldir); err != nil {
		t.Fatalf("Pooldir was removed: %v", err)
	}
	if _, err := os.Stat(chunkFile); !os.IsNotExist(err) {
		t.Errorf("Expected chunk file to be deleted, got err=%v", err)
	}
	if items := c.Get([]byte("msgid"), 2); items[0] != "" {
		t.Errorf("Expected record to be deleted, got %v", items)
	}
}
