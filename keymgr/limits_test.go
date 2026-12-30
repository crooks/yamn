package keymgr

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// madeUp returns n valid keys for remailers that don't exist.
func madeUp(prefix string, n int, from, to string) (keys []testKey) {
	for i := range n {
		name := fmt.Sprintf("%s%d", prefix, i)
		keys = append(keys, testKey{name: name, addr: name + "@example.org", seed: byte(i), from: from, to: to})
	}
	return
}

// TestKeyringLimits checks that a keyring or stats file with far more
// remailers than there can be is refused, and a key whose version or
// capabilities are too long or not printable ignored.
func TestKeyringLimits(t *testing.T) {
	pi := newPinImport(t)
	from, to := pi.alpha.from, pi.alpha.to
	if err := CheckPubring(testPubring(madeUp("r", 1000, from, to)...)); err != nil {
		t.Errorf("1000 keys: %s", err)
	}
	if err := CheckPubring(testPubring(madeUp("r", 1001, from, to)...)); err == nil {
		t.Error("a keyring of 1001 keys is accepted")
	}
	// The import of a keyring reads its expired keys too.
	expired := append(madeUp("old", 1, "2020-01-01", "2020-01-15"), madeUp("r", 1000, from, to)...)
	if err := CheckPubring(testPubring(expired...)); err == nil {
		t.Error("a keyring of 1000 valid keys and an expired one is accepted")
	}
	if res := merge(1, PingerFiles{Name: "a", Pubring: testPubring(madeUp("a", 600, "", "")...)},
		PingerFiles{Name: "b", Pubring: testPubring(madeUp("b", 600, "", "")...)}); res.Pubring != nil {
		t.Error("two keyrings are merged into one of 1200 keys")
	}
	rows := make([]string, 1001)
	for i := range rows {
		rows[i] = fmt.Sprintf("r%d 10 100", i)
	}
	if err := CheckStats(testStats(time.Hour, rows...)); err == nil {
		t.Error("stats of 1001 remailers are accepted")
	}
	long := make([]byte, 65)
	for i := range long {
		long[i] = '1'
	}
	for _, version := range []string{"4:\r0", "4:\x1b[2J", string(long)} {
		k := pi.alpha
		k.version = version
		if err := CheckPubring(testPubring(k)); err == nil {
			t.Errorf("a key with the version %q is accepted", version)
		}
	}
}

// TestPinLimit checks that a pinger can't fill the pin file with made-up
// remailers or key changes, and that this doesn't push out the pins of real
// ones.
func TestPinLimit(t *testing.T) {
	pi := newPinImport(t)
	pi.load(pi.alpha)
	for i := range 6 {
		pi.load(append(madeUp(fmt.Sprintf("r%dx", i), 999, pi.alpha.from, pi.alpha.to), pi.alpha)...)
	}
	for i := range 6 {
		changed := madeUp("r0x", 999, pi.alpha.from, pi.alpha.to)
		for j := range changed {
			changed[j].seed += byte(i + 1)
		}
		pi.load(append(changed, pi.alpha)...)
	}
	s, err := LoadPins(pi.pinFile)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(s.Pins); n > 5000 {
		t.Errorf("%d remailers are pinned", n)
	}
	if n := len(s.Held); n > 5000 || n < 999 {
		t.Errorf("%d changes are held", n)
	}
	if got := pi.load(pi.forged); got != "" {
		t.Errorf("an unexpected key is used: %s", got)
	}
}

// TestHeadersValid checks that the list of remailers in a remailer-conf
// reply has only keys, not any line of seven words in the pinger's file.
func TestHeadersValid(t *testing.T) {
	pi := newPinImport(t)
	file := filepath.Join(t.TempDir(), "pubring.mix")
	content := append([]byte("Buy pills at our new shop today\n\n"), testPubring(pi.alpha, pi.beta)...)
	if err := os.WriteFile(file, content, 0644); err != nil {
		t.Fatal(err)
	}
	headers, err := Headers(file)
	if err != nil || len(headers) != 2 {
		t.Errorf("headers %q, error %v; want those of alpha and beta", headers, err)
	}
}
