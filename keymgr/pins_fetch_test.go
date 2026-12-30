package keymgr

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestPinSightingNeedsDownload checks that re-reading a keyring that wasn't
// downloaded again doesn't count as another sighting of a held key change,
// so the change isn't accepted after 24 hours on the strength of one
// download.
func TestPinSightingNeedsDownload(t *testing.T) {
	dir := t.TempDir()
	pub, pinFile := filepath.Join(dir, "pubring.mix"), filepath.Join(dir, "keypins.json")
	day := func(d int) string { return time.Now().UTC().AddDate(0, 0, d).Format("2006-01-02") }
	old := testKey{name: "alpha", addr: "alpha@example.org", seed: 10, from: day(-7), to: day(60)}
	repl := testKey{name: "alpha", addr: "alpha@example.org", seed: 11, from: day(0), to: day(90)}
	p := NewPubring(pub, filepath.Join(dir, "mlist2.txt"))
	p.SetPinning(pinFile, PinHold)
	now := time.Now()
	load := func(k testKey, mtime time.Time) {
		t.Helper()
		if k.seed != 0 {
			if err := os.WriteFile(pub, testPubring(k), 0644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chtimes(pub, mtime, mtime); err != nil {
			t.Fatal(err)
		}
		if err := p.ImportPubring(); err != nil {
			t.Fatal(err)
		}
	}
	load(old, now)
	load(repl, now)
	if !p.HasHeld() {
		t.Fatal("an unexpected key change wasn't held")
	}
	// As if the change was first seen 25 hours ago and last counted an
	// hour ago, the old key last seen before it, and the keyring not
	// downloaded since.
	s, err := LoadPins(pinFile)
	if err != nil {
		t.Fatal(err)
	}
	s.held(repl).Since = now.Add(-25 * time.Hour)
	s.held(repl).LastSighting = now.Add(-time.Hour)
	s.Pins["alpha@example.org"].LastSeen = now.Add(-26 * time.Hour)
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	load(testKey{}, now.Add(-2*time.Hour))
	if !p.HasHeld() {
		t.Fatal("accepted with one download")
	}
	load(testKey{}, now)
	if p.HasHeld() {
		t.Error("not accepted after a second download")
	}
}
