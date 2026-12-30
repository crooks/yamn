package keymgr

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTestSecring(t *testing.T) *Secring {
	t.Helper()
	dir := t.TempDir()
	s := NewSecring(filepath.Join(dir, "secring.mix"), filepath.Join(dir, "key.txt"))
	s.SetValidity(14, 28)
	return s
}

// addSecret puts a key with the given dates into s and appends it to the
// secring file.
func addSecret(s *Secring, seed byte, from, until time.Time) string {
	k := secret{keyid: bytes.Repeat([]byte{seed}, 16), sk: bytes.Repeat([]byte{seed + 0x10}, 32),
		from: from, until: until}
	id := hex.EncodeToString(k.keyid)
	s.sec[id] = k
	s.WriteSecret(id)
	return id
}

// TestPurgeRemovesPurgedKey checks that a purged secret key doesn't stay on
// disk: not in secring.mix, nor in a secring.mix.tmp left by older versions.
func TestPurgeRemovesPurgedKey(t *testing.T) {
	s := newTestSecring(t)
	now := time.Now().UTC()
	oldID := addSecret(s, 1, now.AddDate(0, 0, -100), now.AddDate(0, 0, -60))
	curID := addSecret(s, 2, now.AddDate(0, 0, -1), now.AddDate(0, 0, 13))
	oldSK := hex.EncodeToString(s.sec[oldID].sk)
	// A secring.mix.tmp as older versions left it.
	ring, _ := os.ReadFile(s.secringFile)
	os.WriteFile(s.secringFile+".tmp", ring, 0600)

	active, _, _, purged := s.Purge()
	if active != 1 || purged != 1 {
		t.Fatalf("active=%d purged=%d, want 1 and 1", active, purged)
	}
	dir := filepath.Dir(s.secringFile)
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		if strings.Contains(string(b), oldSK) {
			t.Errorf("the purged secret key is still on disk in %s", e.Name())
		}
		if e.Name() != "secring.mix" {
			t.Errorf("Purge left %s behind", e.Name())
		}
	}
	// The remaining key reads back.
	r := NewSecring(s.secringFile, s.pubkeyFile)
	r.ImportSecring()
	if _, err := r.GetSK(curID); err != nil || r.Count() != 1 {
		t.Errorf("after Purge: count=%d, current key: %v", r.Count(), err)
	}
	if _, err := s.Get(oldID); err == nil {
		t.Error("purged key is still in memory")
	}
}

// TestPurgeWritesUTCDates checks that Purge writes the same UTC dates as
// WriteSecret and WritePublic, whatever the local time zone.
func TestPurgeWritesUTCDates(t *testing.T) {
	s := newTestSecring(t)
	// 02:00 UTC is 21:00 the day before in UTC-5.  (Not by setting
	// time.Local: that races with timers running in the process.)  The
	// key expires in two weeks, so Purge keeps it whenever the test runs.
	until := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, 14).Add(2 * time.Hour).
		In(time.FixedZone("UTC-5", -5*3600))
	from := until.AddDate(0, 0, -14)
	addSecret(s, 3, from, until)
	s.Purge()
	b, _ := os.ReadFile(s.secringFile)
	want := "Created: " + from.UTC().Format("2006-01-02") + "\nExpires: " + until.UTC().Format("2006-01-02") + "\n"
	if !strings.Contains(string(b), want) {
		t.Errorf("Purge didn't write UTC dates:\n%s", b)
	}
	// Insert stores UTC times too.  time.Local is never time.UTC, so this
	// fails without the conversion even on a machine in UTC.
	id := s.Insert(bytes.Repeat([]byte{4}, 32), bytes.Repeat([]byte{5}, 32))
	if loc := s.sec[id].from.Location(); loc != time.UTC {
		t.Errorf("Insert stores times in %s", loc)
	}
}

// TestWriteFileSyncFailureKeepsOriginal checks that a failed rewrite leaves
// the original file as it was.
func TestWriteFileSyncFailureKeepsOriginal(t *testing.T) {
	file := filepath.Join(t.TempDir(), "secring.mix")
	os.WriteFile(file, []byte("original\n"), 0600)
	// A non-empty directory where the new file should go can't be
	// replaced.
	os.MkdirAll(filepath.Join(file+".new", "x"), 0700)
	if err := writeFileSync(file, []byte("new\n")); err == nil {
		t.Fatal("expected an error")
	}
	if b, _ := os.ReadFile(file); string(b) != "original\n" {
		t.Errorf("original changed: %q", b)
	}
	os.RemoveAll(file + ".new")
	if err := writeFileSync(file, []byte("new\n")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(file); string(b) != "new\n" {
		t.Errorf("not replaced: %q", b)
	}
	if st, _ := os.Stat(file); st.Mode().Perm() != 0600 {
		t.Errorf("mode %v, want 0600", st.Mode().Perm())
	}
}

// TestImportSecringBadSecretHex checks that a secret key line with trailing
// non-hex is rejected, even though 32 bytes decode before it.
func TestImportSecringBadSecretHex(t *testing.T) {
	file := filepath.Join(t.TempDir(), "secring.mix")
	today := time.Now().UTC().Format(date_format)
	later := time.Now().UTC().AddDate(0, 0, 14).Format(date_format)
	sk := strings.Repeat("ab", 32)
	ring := "-----Begin Mixmaster Secret Key-----\nCreated: " + today + "\nExpires: " + later + "\n" +
		strings.Repeat("cd", 16) + "\n" + sk + "zz\n-----End Mixmaster Secret Key-----\n"
	os.WriteFile(file, []byte(ring), 0600)
	s := NewSecring(file, filepath.Join(t.TempDir(), "key.txt"))
	if err := s.ImportSecring(); err != nil {
		t.Fatalf("damaged block returned error: %v", err)
	}
	if s.Count() != 0 {
		t.Errorf("secret key line %q (not valid hex) was accepted", sk+"zz")
	}
}

// TestImportSecringErrorsAndFutureKey checks that an unreadable secring
// returns an error and leaves the path intact, that a key created tomorrow
// is preserved by Purge without counting as active (and CheckAdvertised
// still fails for it), and that a damaged block doesn't hide a good one.
func TestImportSecringErrorsAndFutureKey(t *testing.T) {
	// A directory at secring.mix can't be read by any user.
	dir := t.TempDir()
	badPath := filepath.Join(dir, "secring.mix")
	if err := os.Mkdir(badPath, 0700); err != nil {
		t.Fatal(err)
	}
	s := NewSecring(badPath, filepath.Join(dir, "key.txt"))
	if err := s.ImportSecring(); err == nil {
		t.Fatal("ImportSecring succeeded on a directory")
	}
	if fi, err := os.Stat(badPath); err != nil || !fi.IsDir() {
		t.Fatalf("unreadable secring path changed: %v, %v", fi, err)
	}

	// A key created tomorrow is kept in memory and written back by Purge,
	// with active = 0, and CheckAdvertised still rejects it.
	s = newTestSecring(t)
	s.SetName("test")
	s.SetAddress("test@example.invalid")
	s.SetVersion("0.2.7")
	now := time.Now().UTC()
	tomorrow := now.AddDate(0, 0, 1)
	futureID := addSecret(s, 7, tomorrow, now.AddDate(0, 0, 15))
	s.WritePublic(bytes.Repeat([]byte{7}, 32), futureID)

	r := NewSecring(s.secringFile, s.pubkeyFile)
	r.SetValidity(14, 28)
	if err := r.ImportSecring(); err != nil {
		t.Fatalf("ImportSecring: %v", err)
	}
	active, _, _, purged := r.Purge()
	if active != 0 || purged != 0 {
		t.Fatalf("future key Purge: active=%d purged=%d, want 0 and 0", active, purged)
	}
	if b, err := os.ReadFile(s.secringFile); err != nil || !strings.Contains(string(b), futureID) {
		t.Fatalf("Purge dropped tomorrow's key from secring.mix: %v", err)
	}
	if _, err := r.CheckAdvertised(); err == nil || !strings.Contains(err.Error(), "not valid until") {
		t.Errorf("CheckAdvertised on future key = %v, want not valid until", err)
	}

	// A damaged block next to a good one still loads the good one with nil error.
	good := newTestSecring(t)
	goodID := addSecret(good, 8, now.AddDate(0, 0, -1), now.AddDate(0, 0, 13))
	raw, err := os.ReadFile(good.secringFile)
	if err != nil {
		t.Fatal(err)
	}
	damaged := "-----Begin Mixmaster Secret Key-----\nCreated: bad-date\n-----End Mixmaster Secret Key-----\n\n"
	if err := os.WriteFile(good.secringFile, append([]byte(damaged), raw...), 0600); err != nil {
		t.Fatal(err)
	}
	g := NewSecring(good.secringFile, good.pubkeyFile)
	if err := g.ImportSecring(); err != nil {
		t.Fatalf("damaged block next to good one returned error: %v", err)
	}
	if _, err := g.GetSK(goodID); err != nil || g.Count() != 1 {
		t.Errorf("good key not loaded: count=%d err=%v", g.Count(), err)
	}
}
