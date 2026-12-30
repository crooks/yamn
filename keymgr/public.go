package keymgr

import (
	"bytes"
	"crypto/ecdh"
	"encoding/hex"
	"fmt"
	"github.com/dchest/blake2s"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	date_format     string = "2006-01-02"
	generatedFormat string = "Mon 02 Jan 2006 15:04:05 GMT"
)

type Remailer struct {
	name    string    // Remailer Shortname
	Address string    // Remailer Address
	Keyid   []byte    // 16 Byte Mixmaster KeyID
	version string    // Mixmaster version
	caps    string    // Remailer capstring
	PK      []byte    // Curve25519 Public Key
	from    time.Time // Valid-from date
	until   time.Time // Valid until date
	latent  int       // Latency (minutes)
	uptime  int       // Uptime (10ths of a %)
}

// Middle reports whether the remailer is a middleman (capability M) rather
// than an exit.
func (r Remailer) Middle() bool {
	return strings.Contains(r.caps, "M")
}

type Pubring struct {
	pubringFile    string // Pubring filename
	statsFile      string // mlist type file
	useExpired     bool   // Consider exired keys (for Echolot)
	pub            map[string]Remailer
	xref           map[string]string // A cross-reference of shortnames to addresses
	known          map[string]bool   // Every address listed in pubring.mix, expired and held included
	stats          bool              // Have current reliability stats been imported?
	advertised     string            // The keyid a local server is currently advertising
	keysImported   time.Time         // Timestamp on most recently read pubring.mix file
	statsImported  time.Time         // Timestamp on most recently read mlist2.txt file
	statsGenerated time.Time         // Generated timestamp on mlist2.txt file
	pinFile        string            // Key pins (see pins.go); "" for none
	pinMode        PinMode
	held           map[string]string  // Remailers held by pinning, by name and address: why
	pinEvents      []PinEvent         // What pinning reported at the last import
	sources        func() []KeySource // The keyrings that the keyring is merged from, if it is
	quorum         int                // How many of them have to list a key
}

// KeySource is a keyring as a pinger published it.
type KeySource struct {
	Pubring []byte
	Fetched time.Time // when it was downloaded
}

func NewPubring(pubfile, statfile string) *Pubring {
	return &Pubring{
		pubringFile: pubfile,
		statsFile:   statfile,
		useExpired:  false,
		pub:         make(map[string]Remailer),
		xref:        make(map[string]string),
		known:       make(map[string]bool),
		stats:       false,
	}
}

// StatsStale returns true if stats are over h hours old
func (p *Pubring) StatsStale(h int) bool {
	return p.stats && int((time.Since(p.statsGenerated).Hours())) > h
}

func (p *Pubring) HaveStats() bool {
	return p.stats
}

func (p *Pubring) UseExpired() {
	p.useExpired = true
}

// SetPinning makes ImportPubring check the keys against the pins in file
// (see pins.go).
func (p *Pubring) SetPinning(file string, mode PinMode) {
	p.pinFile = file
	p.pinMode = mode
}

// SetSources sets how to read the pingers' keyrings, for a keyring that is
// merged from those that quorum of them list.  It's only rewritten when it
// changes, and doesn't say who still lists what, which pinning has to know.
func (p *Pubring) SetSources(quorum int, sources func() []KeySource) {
	p.quorum, p.sources = quorum, sources
}

// HasHeld reports whether pinning held a remailer at the last import.
func (p *Pubring) HasHeld() bool {
	return len(p.held) > 0
}

// PinEvents returns what pinning reported at the last ImportPubring.
func (p *Pubring) PinEvents() []PinEvent {
	return p.pinEvents
}

// KeyRefresh returns True if the Pubring file has been modified.  Without
// a file there's nothing to refresh.
func (p *Pubring) KeyRefresh() bool {
	stat, err := os.Stat(p.pubringFile)
	if err != nil {
		return false
	}
	return stat.ModTime().After(p.keysImported)
}

// expired reports whether r's key is past its valid-until day and must not
// be used.
func (p Pubring) expired(r Remailer) bool {
	if p.useExpired {
		return false
	}
	_, untilNextMidnight := midnights(r.until)
	return time.Now().After(untilNextMidnight)
}

// StatRefresh returns True if the mlist2.txt file has been modified
func (p *Pubring) StatRefresh() (refresh bool) {
	stat, err := os.Stat(p.statsFile)
	if err != nil {
		// If there's no stats file, it's not time to refresh it
		return
	}
	refresh = stat.ModTime().After(p.statsImported)
	return
}

// Candidates provides a list of remailer addresses that match the specified criteria
func (p Pubring) Candidates(minlat, maxlat int, minrel float32, exit bool) (c []string) {
	for addy := range p.pub {
		stats := p.pub[addy]
		if p.expired(stats) {
			continue
		}
		if exit {
			if strings.Contains(stats.caps, "M") {
				// Exits are required and this is a Middle
				continue
			}
		}
		if stats.latent < minlat || stats.latent > maxlat {
			continue
		}
		if stats.uptime < int(minrel*10) {
			continue
		}
		c = append(c, addy)
	}
	return
}

// Count returns the number of known Public keys
func (p Pubring) Count() int {
	return len(p.pub)
}

// Produces a list of public key headers
func (p Pubring) KeyList() (addresses []string) {
	for addy := range p.pub {
		key := p.pub[addy]
		header := key.name + " "
		header += key.Address + " "
		header += hex.EncodeToString(key.Keyid) + " "
		header += key.version + " "
		header += key.caps + " "
		header += key.from.UTC().Format(date_format) + " "
		header += key.until.UTC().Format(date_format)
		addresses = append(addresses, header)
	}
	return
}

// Put inserts a new remailer struct into the Keyring
func (p Pubring) Put(r Remailer) {
	p.pub[r.Address] = r
	p.xref[r.name] = r.Address
}

// Known reports whether addr is listed in the public keyring, even if its
// key has expired or is held by key pinning.
func (p Pubring) Known(addr string) bool {
	if _, ok := p.pub[addr]; ok {
		return true
	}
	return p.known[addr]
}

// Get returns a remailer's public info when requested by name or address
func (p Pubring) Get(ref string) (r Remailer, err error) {
	var exists bool
	if strings.Contains(ref, "@") {
		r, exists = p.pub[ref]
		if !exists {
			if why, ok := p.held[ref]; ok {
				err = fmt.Errorf("%s: held by key pinning: %s", ref, why)
				return
			}
			err = fmt.Errorf(
				"%s: Remailer address not found in public "+
					"keyring",
				ref,
			)
			return
		}
	} else {
		var addy string
		addy, exists = p.xref[ref]
		if !exists {
			if why, ok := p.held[ref]; ok {
				err = fmt.Errorf("%s: held by key pinning: %s", ref, why)
				return
			}
			err = fmt.Errorf(
				"%s: Remailer name not found in public "+
					"keyring",
				ref,
			)
			return
		}
		r = p.pub[addy]
	}
	// A key can expire while a long-running remailer has it in memory.
	if p.expired(r) {
		err = fmt.Errorf(
			"%s: Remailer key expired on %s",
			ref,
			r.until.UTC().Format(date_format),
		)
	}
	return
}

// statsRow is one remailer's line in an mlist2.txt file.
type statsRow struct {
	name   string
	latent int // Latency (minutes)
	uptime int // Uptime (10ths of a %)
}

// warnFunc reports a problem with a single entry of a keyring or stats
// file.  The entry is skipped and reading continues.
type warnFunc func(format string, a ...any)

// stderrWarn prints warnings to stderr, as the Import functions always have.
func stderrWarn(format string, a ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
}

// usableKey reports whether pk isn't one of the few public keys, such as 32 zero
// bytes, with which the shared key is the same for everybody: everyone could
// read what is encrypted for them, and box.Seal panics.
func usableKey(pk []byte) bool {
	pub, err := ecdh.X25519().NewPublicKey(pk)
	if err != nil {
		return false
	}
	// Any private key gives the error.
	priv, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		return false
	}
	_, err = priv.ECDH(pub)
	return err == nil
}

// ImportStats reads an mlist2.txt style file into a Pubring struct
func (p *Pubring) ImportStats() (err error) {
	f, err := os.Open(p.statsFile)
	if err != nil {
		return
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		return
	}
	generated, rows, err := readStats(f, p.statsFile, stderrWarn)
	if err != nil {
		return
	}
	p.statsGenerated = generated
	for addy, rem := range p.pub {
		rem.latent = 0
		rem.uptime = 0
		p.pub[addy] = rem
	}
	for _, row := range rows {
		remAddr, exists := p.xref[row.name]
		if _, held := p.held[row.name]; !exists && held {
			continue // reported by pinning
		}
		if !exists {
			fmt.Fprintf(os.Stderr, "%s: Stats for unknown remailer\n", row.name)
			continue
		}
		tmp := p.pub[remAddr]
		tmp.latent = row.latent
		tmp.uptime = row.uptime
		p.pub[remAddr] = tmp
	}
	// Update last-imported timestamp for stats
	p.statsImported = stat.ModTime()
	p.stats = true
	return
}

// readStats parses an mlist2.txt style file: its Generated timestamp and
// the rows of the stats table.  Malformed rows are reported through warn
// and skipped.  name identifies the file in errors.
func readStats(r io.Reader, name string, warn warnFunc) (generated time.Time, rows []statsRow, err error) {
	scanner, skipped := lineScanner(r)
	defer warnSkipped(warn, name, skipped)
	warn = atMost(warn)
	parsePhase := 0
	/* Stat phases are:
	0 Want Generated timestamp
	1 Expecting long string of dashes
	2 Expecting stats lines
	3 Done (the empty line after the table)
	*/
	for parsePhase < 3 && scanner.Scan() {
		line := scanner.Text()
		switch parsePhase {
		case 0:
			// Generated: Tue 07 Oct 2014 10:50:01 GMT
			if stamp, ok := strings.CutPrefix(line, "Generated: "); ok {
				generated, err = time.Parse(generatedFormat, stamp)
				if err != nil {
					err = fmt.Errorf("Failed to parse Generated date: %s", err)
					return
				}
				parsePhase++
			}
		case 1:
			// Expecting dashes
			if strings.HasPrefix(line, "----------") {
				parsePhase++
			}
		case 2:
			// Expecting stats.  The Options after the % sign can have
			// any number of fields, and aren't used.
			fields, _, _ := strings.Cut(line, "%")
			elements := strings.Fields(fields)
			if len(elements) == 0 {
				// An empty line implies we've read all stats entries
				parsePhase++
				continue
			}
			if len(elements) != 5 {
				warn("Invalid stats line.  Expected 7 elements, got %d", len(elements))
				continue
			}
			row, ok := parseStatsRow(elements, warn)
			if !ok {
				continue
			}
			if len(rows) == maxKeys {
				err = fmt.Errorf("more than %d remailers in the stats", maxKeys)
				return
			}
			rows = append(rows, row)
		}
	}
	if err = scanner.Err(); err != nil {
		return
	}
	// Test that all stats phases have been achieved.
	if parsePhase < 3 {
		err = fmt.Errorf(
			"Unexpected EOF reading %s during phase %d",
			name,
			parsePhase,
		)
	}
	return
}

// parseStatsRow reads the name, latency and uptime of a stats line, split
// into its fields: name, latency history, latency, uptime history, uptime.
func parseStatsRow(elements []string, warn warnFunc) (row statsRow, ok bool) {
	row.name = elements[0]
	// Element 2 is Latency in the format (hrs:mins)
	lat := strings.Split(elements[2], ":")
	if len(lat) != 2 {
		warn("%s: Invalid latency", row.name)
		return
	}
	lathrs := 0
	if lat[0] != "" {
		var err error
		lathrs, err = strconv.Atoi(lat[0])
		if err != nil {
			warn("%s: Invalid latent hours", row.name)
			return
		}
		if lathrs < 0 || lathrs > 99 {
			warn("%s: Latent hours out of range", row.name)
			return
		}
	}
	latmin, err := strconv.Atoi(lat[1])
	if err != nil {
		warn("%s: Invalid latent minutes", row.name)
		return
	}
	if latmin < 0 || latmin > 59 {
		warn("%s: Latent minutes out of range", row.name)
		return
	}
	// Element 4 is Uptime in format (xxx.xx)
	uptmp, err := strconv.ParseFloat(elements[4], 32)
	if err != nil {
		warn("%s: Invalid uptime", row.name)
		return
	}
	// Written so that NaN, which ParseFloat takes, is refused too.
	if !(uptmp >= 0 && uptmp <= 100) {
		warn("%s: Uptime out of range", row.name)
		return
	}
	row.latent = (lathrs * 60) + latmin
	row.uptime = int(uptmp * 10)
	return row, true
}

// Headers returns the header lines of the keys in a pubring.mix file, also
// of expired ones.
func Headers(filename string) (headers []string, err error) {
	f, err := os.Open(filename)
	if err != nil {
		return
	}
	defer f.Close()
	rems, err := readPubring(f, time.Now(), true, func(string, ...any) {})
	for _, r := range rems {
		headers = append(headers, r.header())
	}
	return
}

// ImportPubring reads a YAMN Pubring.mix file
func (p *Pubring) ImportPubring() (err error) {
	var f *os.File
	f, err = os.Open(p.pubringFile)
	if err != nil {
		return
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		return
	}
	now := time.Now()
	all, err := readPubring(f, now, true, stderrWarn)
	if err != nil {
		return
	}
	known := make(map[string]bool)
	var rems []Remailer
	for _, r := range all {
		known[r.Address] = true
		if _, untilNextMidnight := midnights(r.until); !p.useExpired && now.After(untilNextMidnight) {
			stderrWarn(
				"Key expired: Name=%s, Key=%s, Date=%s",
				r.name,
				hex.EncodeToString(r.Keyid),
				r.until.UTC().Format(date_format),
			)
			continue
		}
		rems = append(rems, r)
	}
	var pins *PinStore
	if p.pinMode != PinOff && p.pinFile != "" {
		if pins, err = LoadPins(p.pinFile); err != nil {
			return fmt.Errorf("key pins: %w", err)
		}
	}
	// MergePingers decides ambiguous names and addresses by the pingers'
	// votes; within one keyring only the pins can tell.
	rems = dropAmbiguous(rems, pins, stderrWarn)
	p.held, p.pinEvents = nil, nil
	if pins != nil {
		seen := newSightings(1)
		if p.sources == nil {
			seen.add(rems, stat.ModTime())
		} else {
			seen = newSightings(p.quorum)
			for _, src := range p.sources() {
				entries, err := readPubring(bytes.NewReader(src.Pubring), now, p.useExpired, func(string, ...any) {})
				if err == nil {
					seen.add(entries, src.Fetched)
				}
			}
		}
		rems, p.held, p.pinEvents = pins.check(rems, p.pinMode, now, seen)
		if err := pins.Save(); err != nil {
			p.pinEvents = append(p.pinEvents, PinEvent{Warn: true, Msg: fmt.Sprintf("Saving key pins: %s", err)})
		}
	}
	// Replace the keys, so keys that left the file are dropped.
	p.pub = make(map[string]Remailer)
	p.xref = make(map[string]string)
	p.known = known
	for _, rem := range rems {
		p.Put(rem)
	}
	// The stats are kept in the keys: read them again on next use.
	p.statsImported = time.Time{}
	// Set key imported timestamp
	p.keysImported = stat.ModTime()
	return
}

// readPubring parses a pubring.mix file and returns its keys that are
// valid at now (and expired ones too if useExpired is set).  Malformed or
// invalid keys are reported through warn and skipped.
func readPubring(r io.Reader, now time.Time, useExpired bool, warn warnFunc) (rems []Remailer, err error) {
	scanner, skipped := lineScanner(r)
	defer warnSkipped(warn, "keyring", skipped)
	warn = atMost(warn)
	var rem *Remailer
	keys := 0 // also expired ones: a file must be readable for all uses
	key_phase := 0
	/* Key phases are:
	0	Expecting header line
	1	Expecting Begin cutmark
	2	Expecting Keyid line
	3	Expecting public key
	4	Got End cutmark
	*/

	for scanner.Scan() {
		line := scanner.Text()
		switch key_phase {
		case 0:
			// Expecting key header line
			elements := strings.Split(line, " ")
			// 7 elements indicates a remailer header line in Pubring.mix
			if len(elements) != 7 {
				continue
			}
			if !ValidName(elements[0]) {
				warn("%q: Invalid remailer name. Ignoring key.", elements[0])
				continue
			}
			if !ValidAddress(elements[1]) {
				warn("%s: Invalid remailer address %q. Ignoring key.", elements[0], elements[1])
				continue
			}
			if !validField(elements[3]) || !validField(elements[4]) {
				warn("%s: Invalid version or capabilities. Ignoring key.", elements[0])
				continue
			}
			if keys++; keys > maxKeys {
				return nil, fmt.Errorf("more than %d keys in the keyring", maxKeys)
			}
			from, err := time.Parse(date_format, elements[5])
			if err != nil {
				warn("Malformed valid-from date")
				continue
			}
			fromLastMidnight, _ := midnights(from)
			if now.Before(fromLastMidnight) {
				warn("%s: Key not yet valid", elements[0])
				continue
			}
			until, err := time.Parse(date_format, elements[6])
			if err != nil {
				warn("Malformed valid-to date")
				continue
			}
			// Calculate the next midnight after the until date.
			_, untilNextMidnight := midnights(until)
			if !useExpired && now.After(untilNextMidnight) {
				warn(
					"Key expired: Name=%s, Key=%s, Date=%s",
					elements[0],
					elements[2],
					elements[6],
				)
				continue
			}
			rem = new(Remailer)
			rem.name = elements[0]
			rem.Keyid, err = hex.DecodeString(elements[2])
			if err != nil {
				// keyid is not valid hex
				warn("Keyid in header is not hex")
				continue
			}
			rem.from = from
			rem.until = until
			rem.version = elements[3]
			rem.caps = elements[4]
			rem.Address = elements[1]
			key_phase = 1
		case 1:
			// Expecting Begin cutmark
			if line == "-----Begin Mix Key-----" {
				key_phase = 2
			}
		case 2:
			// Expecting Keyid line
			keyid, err := hex.DecodeString(line)
			if err != nil {
				// keyid is not valid hex
				warn("Keyid in pubkey is not hex")
				key_phase = 0
				continue
			}
			if !bytes.Equal(keyid, rem.Keyid) {
				// Corrupt keyblock - header keyid doesn't match keyid in block
				warn("Keyid in header differs from keyid in pubkey")
				key_phase = 0
				continue
			}
			key_phase = 3
		case 3:
			// Expecting Public key
			pkdata, err := hex.DecodeString(line)
			if err != nil {
				// Public key is not valid hex
				warn("Unable to decode Public key")
				key_phase = 0
				continue
			}
			if len(pkdata) != 32 {
				warn("Public key is not 32 bits")
				key_phase = 0
				continue
			}
			// The keyid is defined as the hash of the public key.  A
			// mismatch means the key block was altered or corrupted.
			if !bytes.Equal(makeKeyID(pkdata), rem.Keyid) {
				warn("%s: Keyid does not match public key. Ignoring key.", rem.name)
				key_phase = 0
				continue
			}
			if !usableKey(pkdata) {
				warn("%s: Public key can't be used for encryption. Ignoring key.", rem.name)
				key_phase = 0
				continue
			}
			rem.PK = pkdata
			key_phase = 4
		case 4:
			// Expecting end cutmark
			if line == "-----End Mix Key-----" {
				rems = append(rems, *rem)
				key_phase = 0
			}
		} // End of phases
	} // End of file scan loop
	err = scanner.Err()
	return
}

// ValidName reports whether name can be a remailer name: lowercase letters
// and digits.  Chains, stats and Get refer to remailers by name, so it
// mustn't contain "@", "," or "%", nor be "*".
func ValidName(name string) bool {
	if name == "" {
		return false
	}
	for _, c := range name {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// ValidAddress reports whether addr can be a remailer address: one
// local@domain of at most 52 bytes (the size of the next-hop field), in
// printable ASCII without spaces or the special characters of mail
// headers.
func ValidAddress(addr string) bool {
	if len(addr) > maxAddyLen {
		return false
	}
	local, domain, ok := strings.Cut(addr, "@")
	if !ok || local == "" || domain == "" || strings.Contains(domain, "@") {
		return false
	}
	for i := 0; i < len(addr); i++ {
		c := addr[i]
		if c <= ' ' || c >= 0x7f || strings.IndexByte(`"(),:;<>[\]`, c) >= 0 {
			return false
		}
	}
	return true
}

// dropAmbiguous removes the keys whose name is used by several addresses,
// or whose address is used by several names: there's no telling which one
// is meant, unless the name and address are pinned together.  Several keys
// for one name and address (a key rotation) are fine.
func dropAmbiguous(rems []Remailer, pins *PinStore, warn warnFunc) []Remailer {
	pinned := func(r Remailer) bool {
		return pins != nil && pins.Pins[r.Address] != nil && pins.Pins[r.Address].Name == r.name
	}
	addrs := make(map[string]map[string]bool) // name -> addresses
	names := make(map[string]map[string]bool) // address -> names
	for _, r := range rems {
		if addrs[r.name] == nil {
			addrs[r.name] = make(map[string]bool)
		}
		addrs[r.name][r.Address] = true
		if names[r.Address] == nil {
			names[r.Address] = make(map[string]bool)
		}
		names[r.Address][r.name] = true
	}
	var keep []Remailer
	for _, r := range rems {
		switch {
		case pinned(r):
			keep = append(keep, r)
		case len(addrs[r.name]) > 1:
			warn("%s: Name is used by several addresses. Ignoring %s.", r.name, r.Address)
		case len(names[r.Address]) > 1:
			warn("%s: Address is used by several names. Ignoring %s.", r.Address, r.name)
		default:
			keep = append(keep, r)
		}
	}
	return keep
}

// makeKeyID generates a 16 Byte KeyID based on the hash of a Public Key
func makeKeyID(pub []byte) []byte {
	digest, err := blake2s.New(&blake2s.Config{Size: 16})
	if err != nil {
		panic(err)
	}
	digest.Write(pub)
	return digest.Sum(nil)
}

// midnights returns the timestamp for the previous and next midnights of a
// given timestamp
func midnights(t time.Time) (lastMidnight, nextMidnight time.Time) {
	lastMidnight = time.Date(t.Year(), t.Month(), t.Day(),
		0, 0, 0, 0, time.UTC)
	nextMidnight = time.Date(t.Year(), t.Month(), t.Day()+1,
		0, 0, 0, 0, time.UTC)
	return
}
