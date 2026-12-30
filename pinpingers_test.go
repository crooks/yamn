package main

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/crooks/yamn/config"
	"github.com/crooks/yamn/keymgr"
)

// pinPingers imports a keyring merged from the pingers a, b and c with a
// quorum of two.
type pinPingers struct{ t *testing.T }

func setupPinPingers(t *testing.T) pinPingers {
	t.Helper()
	setupTestConfig(t)
	cfg.Urls.Fetch = false
	cfg.Urls.KeyQuorum = 2
	cfg.Urls.Pingers = []config.Pinger{{Name: "a"}, {Name: "b"}, {Name: "c"}}
	oldPubring := Pubring
	t.Cleanup(func() { Pubring = oldPubring })
	return pinPingers{t}
}

// download stores pinger's keyring as downloaded age ago.
func (p pinPingers) download(pinger, keyring string, age time.Duration) {
	p.t.Helper()
	file := pingerFile(cfg.Files.Pubring, pinger)
	if err := os.WriteFile(file, []byte(keyring), 0600); err != nil {
		p.t.Fatal(err)
	}
	at := time.Now().Add(-age)
	if err := os.Chtimes(file, at, at); err != nil {
		p.t.Fatal(err)
	}
}

// load merges and imports the keyrings and reports whether alpha is in use.
func (p pinPingers) load() bool {
	p.t.Helper()
	var files []keymgr.PingerFiles
	for _, pg := range cfg.Urls.Pingers {
		files = append(files, keymgr.PingerFiles{Name: pg.Name, Pubring: readIfExists(pingerFile(cfg.Files.Pubring, pg.Name))})
	}
	mergePingerFiles(files)
	Pubring = newPubring()
	if err := importPubring(); err != nil {
		p.t.Fatal(err)
	}
	_, err := Pubring.Get("alpha")
	return err == nil
}

// aDayLater moves the times in the pin file back by 25 hours.
func (p pinPingers) aDayLater() {
	p.t.Helper()
	s, err := keymgr.LoadPins(cfg.Files.Keypins)
	if err != nil {
		p.t.Fatal(err)
	}
	const day = -25 * time.Hour
	for _, pin := range s.Pins {
		pin.LastSeen = pin.LastSeen.Add(day)
	}
	for _, h := range s.Held {
		h.Since, h.LastSighting, h.LastSeen = h.Since.Add(day), h.LastSighting.Add(day), h.LastSeen.Add(day)
	}
	if err := s.Save(); err != nil {
		p.t.Fatal(err)
	}
}

// TestPinPingers checks that with several pingers a held key change needs
// new downloads from a quorum that lists it, and that it stays held while
// another one still lists the pinned key.
func TestPinPingers(t *testing.T) {
	alpha, _ := pingerKey("alpha", 1)
	forged, _ := pingerKey("alpha", 2)
	beta, _ := pingerKey("beta", 3)
	p := setupPinPingers(t)
	for _, pg := range []string{"a", "b", "c"} {
		p.download(pg, alpha+beta, time.Hour)
	}
	if !p.load() {
		t.Fatal("alpha isn't in use at first")
	}

	// a and b publish another key once and can't be reached after that; c
	// doesn't list alpha.
	p.download("a", forged+beta, time.Minute)
	p.download("b", forged+beta, time.Minute)
	p.download("c", beta, 0)
	if p.load() {
		t.Fatal("the other key is used at once")
	}
	p.aDayLater()
	p.download("a", forged+beta, 25*time.Hour+time.Minute)
	p.download("b", forged+beta, 25*time.Hour+time.Minute)
	p.download("c", beta, 0)
	if p.load() {
		t.Fatal("a download from a pinger that doesn't list the key confirmed it")
	}

	// a and b answer again, but c still lists the pinned key.
	p.download("a", forged+beta, 0)
	p.download("b", forged+beta, 0)
	p.download("c", alpha+beta, 0)
	if p.load() {
		t.Fatal("the key is used although one pinger still lists the pinned one")
	}
	p.download("c", forged+beta, 0)
	if !p.load() {
		t.Error("the key isn't used after a day, confirmed by all pingers")
	}
}

// TestPinnedNameOutvoted checks that a pinned remailer stays in use when more
// pingers list another one with its name, and that the name doesn't pass to
// that one once the real one has its next key, also while the pingers list
// different ones and the merged keyring has only the other.
func TestPinnedNameOutvoted(t *testing.T) {
	alpha, _ := pingerKey("alpha", 1)
	next, _ := pingerKey("alpha", 2)
	another, _ := pingerKey("alpha", 4)
	second, _ := pingerKey("alpha", 3)
	second = strings.ReplaceAll(second, "alpha@example.org", "alpha@evil.example")
	for _, bs := range []string{next, another} {
		p := setupPinPingers(t)
		keyrings := func(a, b, c string) {
			p.download("a", a, 0)
			p.download("b", b, 0)
			p.download("c", c, 0)
		}
		keyrings(alpha, alpha, alpha)
		if !p.load() {
			t.Fatal("alpha isn't in use at first")
		}
		keyrings(alpha+second, alpha+second, second)
		if !p.load() {
			t.Error("alpha is out of use although two pingers list it")
		}
		for range 3 {
			keyrings(next+second, bs+second, second)
			p.load()
			if r, err := Pubring.Get("alpha"); err == nil && r.Address != "alpha@example.org" {
				t.Fatalf("alpha is %s now, although two pingers still list the real one", r.Address)
			}
			p.aDayLater()
		}
	}
}
