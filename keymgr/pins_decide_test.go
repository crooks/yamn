package keymgr

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// pinImport imports keyrings one after the other with the same pin file.
type pinImport struct {
	t                   *testing.T
	pubFile, pinFile    string
	alpha, forged, beta testKey
}

func newPinImport(t *testing.T) *pinImport {
	t.Helper()
	day := func(d int) string { return time.Now().UTC().AddDate(0, 0, d).Format(date_format) }
	dir := t.TempDir()
	return &pinImport{
		t: t, pubFile: filepath.Join(dir, "pubring.mix"), pinFile: filepath.Join(dir, "keypins.json"),
		alpha:  testKey{name: "alpha", addr: "alpha@example.org", seed: 40, from: day(-2), to: day(12)},
		forged: testKey{name: "alpha", addr: "alpha@example.org", seed: 41, from: day(-1), to: day(13)},
		beta:   testKey{name: "beta", addr: "beta@example.org", seed: 42, from: day(-2), to: day(12)},
	}
}

// load imports a keyring of keys and returns the address and key in use for
// alpha, or "".
func (pi *pinImport) load(keys ...testKey) string {
	pi.t.Helper()
	if err := os.WriteFile(pi.pubFile, testPubring(keys...), 0644); err != nil {
		pi.t.Fatal(err)
	}
	p := NewPubring(pi.pubFile, filepath.Join(pi.t.TempDir(), "mlist2.txt"))
	p.SetPinning(pi.pinFile, PinHold)
	if err := p.ImportPubring(); err != nil {
		pi.t.Fatal(err)
	}
	r, err := p.Get("alpha")
	if err != nil {
		return ""
	}
	return uses(testKey{addr: r.Address, seed: r.PK[0]})
}

// TestPinnedNameWins checks that a second entry with a remailer's name, or
// for its address, doesn't take a pinned remailer out of use. Without a pin
// neither is used.
func TestPinnedNameWins(t *testing.T) {
	pi := newPinImport(t)
	impostor := pi.alpha
	impostor.addr, impostor.seed = "alpha@evil.example", 43
	alias := pi.alpha
	alias.name, alias.seed = "omega", 44

	if got := pi.load(pi.alpha, impostor); got != "" {
		t.Errorf("without a pin %s is used", got)
	}
	if got := pi.load(pi.alpha); got != uses(pi.alpha) {
		t.Fatalf("first import uses %q", got)
	}
	for name, keys := range map[string][]testKey{
		"impostor last": {pi.alpha, impostor}, "impostor first": {impostor, pi.alpha},
		"alias last": {pi.alpha, alias}, "alias first": {alias, pi.alpha},
	} {
		if got := pi.load(keys...); got != uses(pi.alpha) {
			t.Errorf("%s: %q is used, want the pinned %q", name, got, uses(pi.alpha))
		}
	}
}
