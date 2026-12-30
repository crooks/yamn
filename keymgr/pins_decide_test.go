package keymgr

import (
	"errors"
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

// pins changes the pin file as f does, after moving its times back by age.
func (pi *pinImport) pins(age time.Duration, f func(*PinStore) error) error {
	pi.t.Helper()
	s, err := LoadPins(pi.pinFile)
	if err != nil {
		pi.t.Fatal(err)
	}
	for _, p := range s.Pins {
		p.LastSeen = p.LastSeen.Add(-age)
	}
	for _, h := range s.Held {
		h.Since, h.LastSighting, h.LastSeen = h.Since.Add(-age), h.LastSighting.Add(-age), h.LastSeen.Add(-age)
	}
	if err := f(s); err != nil {
		return err
	}
	return s.Save()
}

// TestPinRejectStays checks that a refused key stays refused when another
// change comes and goes, and that this other one isn't accepted by itself
// either: somebody is feeding the pinger wrong keys.
func TestPinRejectStays(t *testing.T) {
	pi := newPinImport(t)
	other := pi.forged
	other.seed = 45
	aDayLater := func() {
		if err := pi.pins(25*time.Hour, func(*PinStore) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	pi.load(pi.alpha)
	pi.load(pi.forged)
	err := pi.pins(0, func(s *PinStore) error {
		_, err := s.Reject("alpha")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	pi.load(other)
	pi.load(pi.forged)
	aDayLater()
	if got := pi.load(pi.forged); got != "" {
		t.Errorf("the refused key is used after another change: %s", got)
	}
	pi.load(other)
	aDayLater()
	if got := pi.load(other); got != "" {
		t.Errorf("after the refusal another unexpected key was accepted: %s", got)
	}
	// The pinned key coming back is fine.
	if got := pi.load(pi.alpha); got != uses(pi.alpha) {
		t.Errorf("%q is used, want the pinned key", got)
	}
}

// TestPinAcceptNamesOne checks that --pin-accept doesn't pick one of several
// held changes by itself, and that a key ID names one.
func TestPinAcceptNamesOne(t *testing.T) {
	pi := newPinImport(t)
	moved := pi.alpha
	moved.addr, moved.seed = "alpha@evil.example", 46
	pi.load(pi.alpha)
	pi.load(pi.forged)
	pi.load(moved)
	accept := func(ref string) error {
		return pi.pins(0, func(s *PinStore) error {
			_, err := s.Accept(ref, time.Now())
			return err
		})
	}
	if err := accept("alpha"); err == nil {
		t.Fatal("one of two held changes was accepted by the remailer's name")
	}
	// A refused one counts too: it may be the one that is meant.
	err := pi.pins(0, func(s *PinStore) error {
		_, err := s.Reject(moved.keyid())
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := accept("alpha"); err == nil {
		t.Fatal("the other of two changes was accepted after one was refused")
	}
	if err := accept(pi.forged.keyid()); err != nil {
		t.Fatal(err)
	}
	if got := pi.load(pi.forged); got != uses(pi.forged) {
		t.Errorf("%q is used, want the accepted key", got)
	}
}

// TestPinAcceptTwoMoves checks that a remailer is in use after two changes of
// its address were accepted one after the other.  With the same key, only
// the address says which one is meant.
func TestPinAcceptTwoMoves(t *testing.T) {
	pi := newPinImport(t)
	first, second := pi.alpha, pi.alpha
	first.addr = "alpha@first.example"
	second.addr = "alpha@second.example"
	pi.load(pi.alpha)
	pi.load(first)
	pi.load(second)
	err := pi.pins(0, func(s *PinStore) error {
		if _, err := s.Accept(pi.alpha.keyid(), time.Now()); err == nil {
			return errors.New("one of two moves was accepted by the key ID they share")
		}
		if _, err := s.Accept(first.addr, time.Now()); err != nil {
			return err
		}
		_, err := s.Accept(second.addr, time.Now())
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := pi.load(second); got != uses(second) {
		t.Errorf("%q is used, want the address accepted last", got)
	}
}

// TestPinExpiryRaised checks that a pin whose key was first listed with too
// early an end is corrected: any new key would count as a rotation.
func TestPinExpiryRaised(t *testing.T) {
	pi := newPinImport(t)
	short := pi.alpha
	short.to = time.Now().UTC().AddDate(0, 0, 1).Format(date_format)
	pi.load(short)
	pi.load(pi.alpha)
	if got := pi.load(pi.forged); got != "" {
		t.Errorf("an unexpected key is used at once: %s", got)
	}
}
