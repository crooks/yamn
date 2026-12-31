package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crooks/yamn/keymgr"
)

func TestCheckNextHop(t *testing.T) {
	middle, exit := setupRoundTrip(t)
	tests := []struct {
		addr    string
		wantErr bool
	}{
		{exit.address, false},
		{middle.address, false},
		{"unknown@remailer.invalid", true},
		{"exit", true}, // a remailer name, not an address
		{"", true},
		{exit.address + "\nCc: someone@example.invalid", true},
		{exit.address + "\r", true},
		{"exit\t@remailer.invalid", true},
	}
	for _, tt := range tests {
		err := checkNextHop(tt.addr)
		if (err != nil) != tt.wantErr {
			t.Errorf("checkNextHop(%q) error = %v, wantErr %v", tt.addr, err, tt.wantErr)
		}
	}
}

func TestWriteMessageToPool(t *testing.T) {
	middle, exit := setupRoundTrip(t)
	pool := actAs(t, middle, false)
	payload := make([]byte, messageBytes)

	if err := writeMessageToPool(exit.address+"\nCc: someone@example.invalid", payload); err == nil {
		t.Fatal("writeMessageToPool should refuse a recipient with a line break")
	}
	if n := len(poolFiles(t, pool, "m")); n != 0 {
		t.Fatalf("Refused message should not be pooled, got %d files", n)
	}

	if err := writeMessageToPool(exit.address, payload); err != nil {
		t.Fatalf("writeMessageToPool failed: %s", err)
	}
	files := poolFiles(t, pool, "m")
	if len(files) != 1 {
		t.Fatalf("Expected 1 pooled message, got %d", len(files))
	}
	if !bytes.Contains(files[0], []byte("To: "+exit.address+"\n")) {
		t.Fatalf("Pooled message not addressed to %s:\n%s", exit.address, files[0])
	}
}

// TestMiddleRefusesUnknownNextHop checks that a middle remailer does not
// forward a packet to a next hop that isn't in its own public keyring.  The
// packet is an ordinary one from encodeMsg; the middle just decodes it with a
// keyring that lacks the exit remailer.
func TestMiddleRefusesUnknownNextHop(t *testing.T) {
	middle, exit := setupRoundTrip(t)
	packet := encodeTestMsg([]byte("Hello"), middle, exit)

	// The middle's keyring knows nobody, so the exit is an unknown next hop.
	Pubring = keymgr.NewPubring(filepath.Join(t.TempDir(), "pubring.mix"), filepath.Join(t.TempDir(), "mlist2.txt"))
	pool := actAs(t, middle, false)
	err := decodeMsg(packet, middle.secring)
	if err == nil || !strings.Contains(err.Error(), "not a known remailer") {
		t.Fatalf("Expected the next hop to be refused, got: %v", err)
	}
	if n := len(poolFiles(t, pool, "")); n != 0 {
		t.Fatalf("Packet for an unknown next hop should not be pooled, got %d files", n)
	}
}

// TestCheckNextHopExpiredAndHeld checks that a middle remailer still accepts
// a next hop whose key has expired or is held by key pinning (also after a
// new import), while Pubring.Get still refuses both.
func TestCheckNextHopExpiredAndHeld(t *testing.T) {
	middle, exit := setupRoundTrip(t)
	pubringFile := filepath.Join(flag.Dir, "pubring.mix")
	orig, err := os.ReadFile(pubringFile)
	if err != nil {
		t.Fatal(err)
	}

	// Expire exit's key in pubring.mix and re-import.
	past := time.Now().UTC().AddDate(0, 0, -2).Format("2006-01-02")
	lines := strings.Split(string(orig), "\n")
	for i, line := range lines {
		if f := strings.Fields(line); len(f) == 7 && f[1] == exit.address {
			f[5], f[6] = past, past
			lines[i] = strings.Join(f, " ")
		}
	}
	if err := os.WriteFile(pubringFile, []byte(strings.Join(lines, "\n")), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Pubring.ImportPubring(); err != nil {
		t.Fatal(err)
	}
	if err := checkNextHop(exit.address); err != nil {
		t.Errorf("checkNextHop rejected expired remailer: %v", err)
	}
	if _, err := Pubring.Get(exit.address); err == nil {
		t.Error("Pubring.Get accepted expired remailer")
	}

	// Restore valid keyring with key pinning enabled, then replace exit's
	// key early so pinning holds it.
	if err := os.WriteFile(pubringFile, orig, 0600); err != nil {
		t.Fatal(err)
	}
	pinFile := filepath.Join(t.TempDir(), "keypins.json")
	Pubring = keymgr.NewPubring(pubringFile, filepath.Join(flag.Dir, "mlist2.txt"))
	Pubring.SetPinning(pinFile, keymgr.PinHold)
	if err := Pubring.ImportPubring(); err != nil {
		t.Fatal(err)
	}
	// Replace exit's key with a brand new key (early rotation -> held).
	dir := t.TempDir()
	newExit := keymgr.NewSecring(filepath.Join(dir, "sec"), filepath.Join(dir, "key.txt"))
	newExit.SetName(exit.name)
	newExit.SetAddress(exit.address)
	newExit.SetExit(true)
	newExit.SetValidity(14, 28)
	newExit.SetVersion(version)
	pub, sec := eccGenerate()
	id := newExit.Insert(pub, sec)
	newExit.WritePublic(pub, id)
	newExitKey, err := os.ReadFile(filepath.Join(dir, "key.txt"))
	if err != nil {
		t.Fatal(err)
	}
	middleKey, err := os.ReadFile(filepath.Join(flag.Dir, "middle.key.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubringFile, append(append(middleKey, '\n'), newExitKey...), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Pubring.ImportPubring(); err != nil {
		t.Fatal(err)
	}
	if err := checkNextHop(exit.address); err != nil {
		t.Errorf("checkNextHop rejected held remailer: %v", err)
	}
	if err := checkNextHop(middle.address); err != nil {
		t.Errorf("checkNextHop rejected active remailer: %v", err)
	}
	if _, err := Pubring.Get(exit.address); err == nil || !strings.Contains(err.Error(), "held by key pinning") {
		t.Errorf("Pubring.Get(held) = %v, want held by key pinning", err)
	}
}
