package keymgr

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// mergeNow is the time all merge tests run at.
var mergeNow = time.Date(2026, 10, 21, 12, 0, 0, 0, time.UTC)

// testKey describes one key in a test pubring.
type testKey struct {
	name, addr string
	seed       byte   // the public key is 32 bytes of seed
	raw        []byte // or this
	version    string // default 4:0.2.7
	caps       string // default E
	from, to   string // default 2026-10-15 and 2026-10-29
}

func (k testKey) pk() []byte {
	if k.raw != nil {
		return k.raw
	}
	return bytes.Repeat([]byte{k.seed}, 32)
}

func (k testKey) keyid() string { return hex.EncodeToString(makeKeyID(k.pk())) }

func testPubring(keys ...testKey) []byte {
	var b strings.Builder
	for _, k := range keys {
		version, caps, from, to := k.version, k.caps, k.from, k.to
		if version == "" {
			version = "4:0.2.7"
		}
		if caps == "" {
			caps = "E"
		}
		if from == "" {
			from = "2026-10-15"
		}
		if to == "" {
			to = "2026-10-29"
		}
		fmt.Fprintf(&b, "%s %s %s %s %s %s %s\n\n", k.name, k.addr, k.keyid(), version, caps, from, to)
		fmt.Fprintf(&b, "-----Begin Mix Key-----\n%s\n%s\n-----End Mix Key-----\n\n",
			k.keyid(), hex.EncodeToString(k.pk()))
	}
	return []byte(b.String())
}

// testStats returns an mlist2.txt generated age ago with rows of
// "name latency-minutes uptime-percent".
func testStats(age time.Duration, rows ...string) []byte {
	var b strings.Builder
	b.WriteString("Stats-Version: 2.0\n")
	fmt.Fprintf(&b, "Generated: %s\n", mergeNow.Add(-age).Format(generatedFormat))
	b.WriteString("Mixmaster    Latent-Hist   Latent  Uptime-Hist   Uptime  Options\n")
	b.WriteString(strings.Repeat("-", 72) + "\n")
	for _, r := range rows {
		var name string
		var lat int
		var up float64
		fmt.Sscan(r, &name, &lat, &up)
		fmt.Fprintf(&b, "%-12s 000000000000 %2d:%02d   ++++++++++++  %5.1f%%  D\n", name, lat/60, lat%60, up)
	}
	b.WriteString("\nRemailer-Capabilities:\n\n")
	return []byte(b.String())
}

var (
	alpha    = testKey{name: "alpha", addr: "alpha@example.org", seed: 1}
	beta     = testKey{name: "beta", addr: "beta@example.org", seed: 2}
	gamma    = testKey{name: "gamma", addr: "gamma@example.org", seed: 3}
	alphaNew = testKey{name: "alpha", addr: "alpha@example.org", seed: 11, from: "2026-10-20", to: "2026-11-03"}
)

// mergedKeys returns "name keyid" for every key in a merged pubring.
func mergedKeys(t *testing.T, res MergeResult) (keys []string) {
	t.Helper()
	if res.Pubring == nil {
		t.Fatalf("no merged pubring; warnings: %v", res.Warnings)
	}
	rems, err := readPubring(bytes.NewReader(res.Pubring), mergeNow, false, func(format string, a ...any) {
		t.Errorf("merged pubring: "+format, a...)
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rems {
		keys = append(keys, r.name+" "+hex.EncodeToString(r.Keyid))
	}
	return
}

func want(keys ...testKey) (w []string) {
	for _, k := range keys {
		w = append(w, k.name+" "+k.keyid())
	}
	return
}

func checkKeys(t *testing.T, res MergeResult, keys ...testKey) {
	t.Helper()
	got, exp := mergedKeys(t, res), want(keys...)
	if !slices.Equal(got, exp) {
		t.Errorf("merged keys:\n got %v\nwant %v\nwarnings: %v\nnotes: %v", got, exp, res.Warnings, res.Notes)
	}
}

func merge(quorum int, pingers ...PingerFiles) MergeResult {
	return MergePingers(pingers, quorum, 24, false, nil, mergeNow)
}

func TestMergeAgreement(t *testing.T) {
	ring := testPubring(alpha, beta, gamma)
	res := merge(2,
		PingerFiles{Name: "a", Pubring: ring},
		PingerFiles{Name: "b", Pubring: ring},
		PingerFiles{Name: "c", Pubring: ring},
	)
	checkKeys(t, res, alpha, beta, gamma)
	if res.Quorum != 2 {
		t.Errorf("quorum %d, want 2", res.Quorum)
	}
	// No stats were given; that's the only thing to warn about.
	if len(res.Notes) > 0 || !slices.Equal(res.Warnings, []string{"no pinger has usable stats"}) {
		t.Errorf("unexpected messages: %v %v", res.Warnings, res.Notes)
	}
	if res.Stats != nil {
		t.Error("merged stats without any input stats")
	}
	// Agreeing pingers produce the same file as their own.
	if !bytes.Equal(res.Pubring, ring) {
		t.Errorf("merged pubring differs from the input:\n%s", res.Pubring)
	}
}

// TestMergeOneLyingPinger checks that one pinger can't replace a key or add
// a remailer.
func TestMergeOneLyingPinger(t *testing.T) {
	forged := testKey{name: "beta", addr: "beta@example.org", seed: 66}
	evil := testKey{name: "evil", addr: "evil@example.org", seed: 99}
	res := merge(2,
		PingerFiles{Name: "a", Pubring: testPubring(alpha, beta)},
		PingerFiles{Name: "b", Pubring: testPubring(alpha, beta)},
		PingerFiles{Name: "c", Pubring: testPubring(alpha, forged, evil)},
	)
	checkKeys(t, res, alpha, beta)
	joined := strings.Join(res.Notes, "\n")
	if !strings.Contains(joined, "beta@example.org: pingers disagree") {
		t.Errorf("disagreement on beta not reported: %v", res.Notes)
	}
	if !strings.Contains(joined, "evil@example.org: no key is published by 2 pingers") {
		t.Errorf("rejected key not reported: %v", res.Notes)
	}
}

func TestMergeRotation(t *testing.T) {
	// Two pingers already have the new key: it's used.
	res := merge(2,
		PingerFiles{Name: "a", Pubring: testPubring(alphaNew, beta)},
		PingerFiles{Name: "b", Pubring: testPubring(alphaNew, beta)},
		PingerFiles{Name: "c", Pubring: testPubring(alpha, beta)},
	)
	checkKeys(t, res, alphaNew, beta)

	// Only one has it: the old key, still valid, stays in use.
	res = merge(2,
		PingerFiles{Name: "a", Pubring: testPubring(alphaNew, beta)},
		PingerFiles{Name: "b", Pubring: testPubring(alpha, beta)},
		PingerFiles{Name: "c", Pubring: testPubring(alpha, beta)},
	)
	checkKeys(t, res, alpha, beta)

	// With a quorum of one both keys qualify; the newer one wins.
	res = merge(1,
		PingerFiles{Name: "a", Pubring: testPubring(alpha, beta)},
		PingerFiles{Name: "b", Pubring: testPubring(alphaNew, beta)},
	)
	checkKeys(t, res, alphaNew, beta)
}

// TestMergeQuorumNotLowered checks that with fewer usable keyrings than the
// quorum nothing is merged (the current keyring is kept), so one pinger
// can't decide the keys, e.g. on a first run.  A lower key_quorum is the
// way to accept fewer.
func TestMergeQuorumNotLowered(t *testing.T) {
	pingers := []PingerFiles{
		{Name: "a", Pubring: testPubring(alpha, beta), Stats: testStats(time.Hour, "alpha 10 100")},
		{Name: "b", Pubring: []byte("<html>not a keyring</html>")},
		{Name: "c"},
	}
	res := merge(2, pingers...)
	if res.Pubring != nil || res.Stats != nil {
		t.Errorf("merged with 1 usable keyring and key_quorum 2:\n%s", res.Pubring)
	}
	w := strings.Join(res.Warnings, "\n")
	if !strings.Contains(w, "b: keyring unusable") ||
		!strings.Contains(w, "only 1 of 3 pinger(s) have a usable keyring, key_quorum is 2; keeping the current one") {
		t.Errorf("missing warnings: %v", res.Warnings)
	}
	res = merge(1, pingers...)
	checkKeys(t, res, alpha, beta)
	if res.Quorum != 1 {
		t.Errorf("quorum %d, want 1", res.Quorum)
	}

	res = merge(2, PingerFiles{Name: "a"}, PingerFiles{Name: "b", Pubring: []byte("junk")})
	if res.Pubring != nil || res.Stats != nil {
		t.Error("merged files without any usable keyring")
	}
}

func TestMergeNameConflict(t *testing.T) {
	impostor := testKey{name: "alpha", addr: "impostor@example.org", seed: 77}
	// The real alpha has more votes.
	res := merge(2,
		PingerFiles{Name: "a", Pubring: testPubring(alpha, beta)},
		PingerFiles{Name: "b", Pubring: testPubring(alpha, impostor, beta)},
		PingerFiles{Name: "c", Pubring: testPubring(alpha, impostor, beta)},
	)
	checkKeys(t, res, alpha, beta)
	// A tie: neither is used.
	res = merge(2,
		PingerFiles{Name: "a", Pubring: testPubring(alpha, beta)},
		PingerFiles{Name: "b", Pubring: testPubring(alpha, impostor, beta)},
		PingerFiles{Name: "c", Pubring: testPubring(impostor, beta)},
	)
	checkKeys(t, res, beta)
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "name alpha is used by several addresses") {
		t.Errorf("name conflict not reported: %v", res.Warnings)
	}
}

// TestMergePinnedName checks that a pinned remailer keeps its name and
// address whatever the votes are.
func TestMergePinnedName(t *testing.T) {
	pinned := map[string]string{alpha.addr: "alpha"}
	impostor := testKey{name: "alpha", addr: "impostor@example.org", seed: 77}
	alias := testKey{name: "omega", addr: alpha.addr, seed: 78, from: "2026-10-16"}
	for name, c := range map[string]struct {
		rings []string
		used  testKey
	}{
		"outvoted by an impostor": {[]string{"alpha impostor", "alpha impostor", "impostor"}, alpha},
		"tie with an impostor":    {[]string{"alpha", "alpha impostor", "impostor"}, alpha},
		"newer key, other name":   {[]string{"alpha", "alpha alias", "alias"}, alpha},
		"not listed any more":     {[]string{"impostor", "impostor", "impostor"}, impostor},
	} {
		var pingers []PingerFiles
		for i, ring := range c.rings {
			var keys []testKey
			for _, k := range strings.Fields(ring) {
				keys = append(keys, map[string]testKey{"alpha": alpha, "impostor": impostor, "alias": alias}[k])
			}
			// A pinger votes once per address: the alias has one of its own.
			if ring == "alpha alias" {
				pingers = append(pingers, PingerFiles{Name: "x", Pubring: testPubring(alias)})
				keys = keys[:1]
			}
			pingers = append(pingers, PingerFiles{Name: string(rune('a' + i)), Pubring: testPubring(keys...)})
		}
		res := MergePingers(pingers, 2, 24, false, pinned, mergeNow)
		if got := mergedKeys(t, res); !slices.Equal(got, want(c.used)) {
			t.Errorf("%s: merged %v, want %v", name, got, want(c.used))
		}
	}
}

func TestMergeExpiredKeys(t *testing.T) {
	old := testKey{name: "old", addr: "old@example.org", seed: 5, from: "2026-09-01", to: "2026-10-15"}
	ring := testPubring(alpha, old)
	pingers := []PingerFiles{{Name: "a", Pubring: ring}, {Name: "b", Pubring: ring}}
	checkKeys(t, MergePingers(pingers, 2, 24, false, nil, mergeNow), alpha)
	res := MergePingers(pingers, 2, 24, true, nil, mergeNow)
	rems, _ := readPubring(bytes.NewReader(res.Pubring), mergeNow, true, func(string, ...any) {})
	if len(rems) != 2 {
		t.Errorf("use_expired: got %d keys, want 2", len(rems))
	}
}

// TestMergeHeaderMajority checks that the header fields most pingers
// publish are used.
func TestMergeHeaderMajority(t *testing.T) {
	older := alpha
	older.version, older.caps = "4:0.2.6", "M"
	res := merge(2,
		PingerFiles{Name: "a", Pubring: testPubring(older)},
		PingerFiles{Name: "b", Pubring: testPubring(alpha)},
		PingerFiles{Name: "c", Pubring: testPubring(alpha)},
	)
	if !bytes.Contains(res.Pubring, []byte(" 4:0.2.7 E ")) {
		t.Errorf("majority header not used:\n%s", res.Pubring)
	}
}

// TestMergeHeaderTie checks that when the pingers publishing a key are
// split evenly on its header, each field is decided conservatively, not by
// the pinger with the newest (here future-dated) stats.
func TestMergeHeaderTie(t *testing.T) {
	honest := alpha
	honest.caps, honest.version = "M", "4:0.2.7"
	lying := alpha
	lying.caps, lying.version, lying.from, lying.to = "E", "4:0.2.8", "2026-10-10", "2026-12-31"
	res := merge(2,
		PingerFiles{Name: "honest", Pubring: testPubring(honest), Stats: testStats(time.Hour, "alpha 10 100")},
		PingerFiles{Name: "evil", Pubring: testPubring(lying), Stats: testStats(-1000*time.Hour, "alpha 10 100")},
	)
	rems, err := readPubring(bytes.NewReader(res.Pubring), mergeNow, false, func(string, ...any) {})
	if err != nil || len(rems) != 1 {
		t.Fatalf("keys %v, %v; warnings %v", rems, err, res.Warnings)
	}
	r := rems[0]
	if got := r.header(); got != "alpha alpha@example.org "+alpha.keyid()+" 4:0.2.7 M 2026-10-15 2026-10-29" {
		t.Errorf("merged header %q, want the middleman, the later from and the earlier until", got)
	}
	// A majority still decides.
	res = merge(2,
		PingerFiles{Name: "a", Pubring: testPubring(lying)},
		PingerFiles{Name: "b", Pubring: testPubring(lying)},
		PingerFiles{Name: "c", Pubring: testPubring(honest)},
	)
	if !bytes.Contains(res.Pubring, []byte(" 4:0.2.8 E 2026-10-10 2026-12-31")) {
		t.Errorf("majority header not used:\n%s", res.Pubring)
	}
}

func TestMergeStats(t *testing.T) {
	ring := testPubring(alpha, beta, gamma)
	res := merge(2,
		PingerFiles{Name: "a", Pubring: ring, Stats: testStats(1*time.Hour, "alpha 10 100.0", "beta 70 99.0")},
		PingerFiles{Name: "b", Pubring: ring, Stats: testStats(2*time.Hour, "alpha 20 98.0", "beta 80 97.0", "gamma 75 90.0")},
		PingerFiles{Name: "c", Pubring: ring, Stats: testStats(3*time.Hour, "alpha 40 99.5")},
		// Stale stats: a third opinion on beta, not needed for alpha.
		PingerFiles{Name: "d", Pubring: ring, Stats: testStats(30*time.Hour, "alpha 600 10.0", "beta 600 10.0")},
	)
	if res.Stats == nil {
		t.Fatalf("no merged stats: %v", res.Warnings)
	}
	dir := t.TempDir()
	pubFile, statsFile := filepath.Join(dir, "pubring.mix"), filepath.Join(dir, "mlist2.txt")
	os.WriteFile(pubFile, res.Pubring, 0644)
	os.WriteFile(statsFile, res.Stats, 0644)
	p := NewPubring(pubFile, statsFile)
	// ImportPubring checks keys against the real clock, and testPubring's
	// keys expired on 2026-10-29; this test is about the merged stats.
	p.UseExpired()
	if err := p.ImportPubring(); err != nil {
		t.Fatal(err)
	}
	if err := p.ImportStats(); err != nil {
		t.Fatalf("merged stats don't import: %s\n%s", err, res.Stats)
	}
	for _, c := range []struct {
		addr           string
		latent, uptime int
	}{
		{"alpha@example.org", 20, 995}, // median of 3
		{"beta@example.org", 80, 970},  // median of 2 fresh values and a stale one
		{"gamma@example.org", 0, 0},    // only one pinger has stats: none
	} {
		r := p.pub[c.addr]
		if r.latent != c.latent || r.uptime != c.uptime {
			t.Errorf("%s: latency %d uptime %d, want %d %d", c.addr, r.latent, r.uptime, c.latent, c.uptime)
		}
	}
	// The oldest source needed for a quorum sets the Generated time.
	if wantGen := mergeNow.Add(-2 * time.Hour); !p.statsGenerated.Equal(wantGen) {
		t.Errorf("Generated %s, want %s", p.statsGenerated, wantGen)
	}
	notes := strings.Join(res.Notes, "\n")
	if !strings.Contains(notes, "d: stats are 30h0m0s old, used where fewer than 3 fresher ones exist") {
		t.Errorf("stale stats not reported: %v", res.Notes)
	}
	if !strings.Contains(notes, "gamma: stats from 1 pingers, 2 needed; not used") {
		t.Errorf("gamma's missing quorum not reported: %v", res.Notes)
	}
	// Latencies over an hour use the hh:mm form.
	if !bytes.Contains(res.Stats, []byte(" 1:20   ")) {
		t.Errorf("beta's latency not formatted as 1:20:\n%s", res.Stats)
	}
}

// mergedStats returns the merged uptime of each remailer.
func mergedStats(t *testing.T, res MergeResult) map[string]int {
	t.Helper()
	up := make(map[string]int)
	if res.Stats == nil {
		return up
	}
	_, rows, err := readStats(bytes.NewReader(res.Stats), "merged", func(f string, a ...any) { t.Errorf(f, a...) })
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		up[r.name] = r.uptime
	}
	return up
}

// TestMergeStatsQuorum checks that one pinger can't decide a remailer's
// stats: they come from key_quorum pingers, older ones filling in when
// there are fewer than 2*key_quorum-1 fresh ones, and future-dated stats
// aren't used.
func TestMergeStatsQuorum(t *testing.T) {
	ring := testPubring(alpha, beta)
	honest := "alpha 10 100"
	// Two fresh pingers: an older one keeps a wrong one from halving alpha's
	// uptime, but doesn't make the merged stats old.
	res := merge(2,
		PingerFiles{Name: "a", Pubring: ring, Stats: testStats(time.Hour, honest, "beta 10 100")},
		PingerFiles{Name: "b", Pubring: ring, Stats: testStats(30*time.Hour, honest, "beta 10 100")},
		PingerFiles{Name: "evil", Pubring: ring, Stats: testStats(time.Hour, "alpha 10 0", "beta 10 100")},
	)
	if up := mergedStats(t, res); up["alpha"] != 1000 || up["beta"] != 1000 {
		t.Errorf("two fresh pingers: uptimes %v, want 1000 each", up)
	}
	if gen := []byte("Generated: " + mergeNow.Add(-time.Hour).Format(generatedFormat)); !bytes.Contains(res.Stats, gen) {
		t.Errorf("merged stats aren't dated %q:\n%s", gen, res.Stats)
	}
	// No third pinger: the mean of the two, not the worse value.
	res = merge(2,
		PingerFiles{Name: "a", Pubring: ring, Stats: testStats(time.Hour, honest, "beta 10 100")},
		PingerFiles{Name: "evil", Pubring: ring, Stats: testStats(time.Hour, "alpha 10 0", "beta 10 100")},
	)
	if up := mergedStats(t, res); up["alpha"] != 500 || up["beta"] != 1000 {
		t.Errorf("two pingers: uptimes %v, want alpha 500 beta 1000", up)
	}
	// Only one fresh pinger: the two newest stale ones fill in.
	res = merge(2,
		PingerFiles{Name: "a", Pubring: ring, Stats: testStats(30*time.Hour, honest, "beta 10 100")},
		PingerFiles{Name: "b", Pubring: ring, Stats: testStats(40*time.Hour, honest, "beta 10 50")},
		PingerFiles{Name: "c", Pubring: ring, Stats: testStats(50*time.Hour, "alpha 10 0", "beta 10 0")},
		PingerFiles{Name: "evil", Pubring: ring, Stats: testStats(time.Hour, "alpha 10 0", "beta 10 0")},
	)
	if up := mergedStats(t, res); up["alpha"] != 1000 || up["beta"] != 500 {
		t.Errorf("one fresh pinger: uptimes %v, want alpha 1000 beta 500", up)
	}
	if !strings.Contains(strings.Join(res.Notes, "\n"), "a: stats are 30h0m0s old, used where fewer than 3 fresher ones exist") {
		t.Errorf("fallback not reported: %v", res.Notes)
	}
	if !strings.Contains(strings.Join(res.Notes, "\n"), "c: stats are 50h0m0s old, not used") {
		t.Errorf("unused stats not reported: %v", res.Notes)
	}
	// Future stats aren't fresh, and aren't used at all.
	res = merge(2,
		PingerFiles{Name: "a", Pubring: ring, Stats: testStats(time.Hour, honest, "beta 10 100")},
		PingerFiles{Name: "b", Pubring: ring, Stats: testStats(2*time.Hour, honest, "beta 10 100")},
		PingerFiles{Name: "evil", Pubring: ring, Stats: testStats(-1000*time.Hour, "alpha 10 0", "beta 10 0")},
	)
	if up := mergedStats(t, res); up["alpha"] != 1000 || up["beta"] != 1000 {
		t.Errorf("future stats: uptimes %v, want 1000 each", up)
	}
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "evil: stats are dated in the future") {
		t.Errorf("future stats not reported: %v", res.Warnings)
	}
	// A little clock skew is fine.
	res = merge(2,
		PingerFiles{Name: "a", Pubring: ring, Stats: testStats(-30*time.Minute, honest, "beta 10 100")},
		PingerFiles{Name: "b", Pubring: ring, Stats: testStats(time.Hour, honest, "beta 10 100")},
	)
	if up := mergedStats(t, res); len(up) != 2 {
		t.Errorf("stats 30 minutes ahead: %v %v", up, res.Warnings)
	}
	// Not enough pingers with stats at all: no merged stats.
	res = merge(2,
		PingerFiles{Name: "a", Pubring: ring, Stats: testStats(time.Hour, honest, "beta 10 100")},
		PingerFiles{Name: "b", Pubring: ring},
	)
	if res.Stats != nil {
		t.Errorf("stats from one pinger used:\n%s", res.Stats)
	}
}

// TestMergeLongOptions checks that a pinger with a very long Options column
// can't get a remailer's merged line skipped as too long, which would take
// the remailer out of the random choice.
func TestMergeLongOptions(t *testing.T) {
	ring := testPubring(alpha, beta)
	honest := testStats(2*time.Hour, "alpha 10 100", "beta 10 100")
	// Dated half an hour ahead, so that it's the freshest.  Its line for
	// alpha is just short enough to be read.
	evil := bytes.Replace(testStats(-30*time.Minute, "beta 10 100"), []byte("beta "),
		[]byte("alpha x 0:10 x 100%"+strings.Repeat("D", maxLine-40)+"\nbeta "), 1)
	res := merge(2,
		PingerFiles{Name: "a", Pubring: ring, Stats: honest},
		PingerFiles{Name: "b", Pubring: ring, Stats: honest},
		PingerFiles{Name: "evil", Pubring: ring, Stats: evil},
	)
	if up := mergedStats(t, res); up["alpha"] != 1000 || up["beta"] != 1000 {
		t.Errorf("uptimes %v, want 1000 each", up)
	}
}

// TestStatsNaN checks that an uptime that is no number is refused: it's
// neither below 0 nor above 100.
func TestStatsNaN(t *testing.T) {
	stats := bytes.Replace(testStats(time.Hour, "alpha 10 100", "beta 10 100"), []byte("100.0%"), []byte("NaN%"), 1)
	res := merge(1, PingerFiles{Name: "a", Pubring: testPubring(alpha, beta), Stats: stats})
	if up := mergedStats(t, res); len(up) != 1 || up["beta"] != 1000 {
		t.Errorf("uptimes %v, want only that of beta", up)
	}
}

func TestMedian(t *testing.T) {
	for _, c := range []struct {
		v           []int
		higherWorse bool
		want        int
	}{
		{[]int{5}, true, 5},
		{[]int{9, 1, 5}, false, 5},
		{[]int{10, 15}, true, 13},
		{[]int{10, 15}, false, 12},
		{[]int{0, 1000, 990, 1000}, false, 995},
	} {
		if got := median(c.v, c.higherWorse); got != c.want {
			t.Errorf("median(%v, %v) = %d, want %d", c.v, c.higherWorse, got, c.want)
		}
	}
}

// TestMergeStaleStatsFallback checks that old stats are used when there are
// no fresh ones, keeping their age so the client warns about it.
func TestMergeStaleStatsFallback(t *testing.T) {
	ring := testPubring(alpha)
	res := merge(1, PingerFiles{Name: "a", Pubring: ring, Stats: testStats(48*time.Hour, "alpha 10 99.0")})
	if res.Stats == nil {
		t.Fatal("stale stats dropped")
	}
	if !bytes.Contains(res.Stats, []byte(mergeNow.Add(-48*time.Hour).Format(generatedFormat))) {
		t.Errorf("Generated not kept:\n%s", res.Stats)
	}
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "older than 24 hours") {
		t.Errorf("no warning: %v", res.Warnings)
	}
}

// TestMergeRealPubrings merges the format of a real Echolot pubring: the
// output must be what yamn reads, key for key.
func TestMergeRealPubrings(t *testing.T) {
	ring := []byte(fakePubring())
	res := MergePingers([]PingerFiles{{Name: "a", Pubring: ring}, {Name: "b", Pubring: ring}}, 2, 24, false, nil, time.Now())
	dir := t.TempDir()
	orig, merged := filepath.Join(dir, "orig.mix"), filepath.Join(dir, "merged.mix")
	os.WriteFile(orig, ring, 0644)
	os.WriteFile(merged, res.Pubring, 0644)
	a, b := NewPubring(orig, ""), NewPubring(merged, "")
	a.ImportPubring()
	b.ImportPubring()
	ka, kb := a.KeyList(), b.KeyList()
	slices.Sort(ka)
	slices.Sort(kb)
	if len(ka) != 10 || !slices.Equal(ka, kb) {
		t.Errorf("keys differ:\n%v\n%v", ka, kb)
	}
}
