package keymgr

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Key pinning (Y-03).  Pingers collect remailer keys by unsigned mail, so a
// forged key reply that reaches enough pingers would put someone else's key
// into every client's keyring.  The pins remember each remailer's key, name
// and address as first seen, and hold a change that isn't a normal key
// rotation until it has been published for a while without the old key
// coming back.  The rules are those of the go-echolot pinger.

// PinMode says what ImportPubring does with an unexpected change.
type PinMode int

const (
	PinOff  PinMode = iota // no pinning
	PinWarn                // warn, and use the new key at once
	PinHold                // don't use the remailer until the change is accepted
)

// ParsePinMode reads urls.key_pinning: hold, warn or off.
func ParsePinMode(s string) (PinMode, error) {
	switch s {
	case "hold":
		return PinHold, nil
	case "warn":
		return PinWarn, nil
	case "off":
		return PinOff, nil
	}
	return PinOff, fmt.Errorf("key pinning must be hold, warn or off, not %q", s)
}

const (
	// A new key is a normal rotation when the pinned one expires within
	// this time.  yamn makes its next key when the current one has 48
	// hours left; a day more for the pingers to pick it up.
	pinRotationWindow = 72 * time.Hour
	// A held change is accepted after this time, if it was seen at least
	// pinMinSightings times, pinSightingGap apart, and the old key or name
	// hasn't been seen again since it appeared.
	pinQuarantine   = 24 * time.Hour
	pinMinSightings = 2
	pinSightingGap  = 30 * time.Minute
	// Pins of remailers that are no longer listed, and held changes that
	// are no longer published, are dropped after these times.
	pinRetention      = 90 * 24 * time.Hour
	heldRetention     = 7 * 24 * time.Hour
	rejectedRetention = 30 * 24 * time.Hour
)

// Pin is what is known about one remailer, by address.
type Pin struct {
	Name      string    `json:"name"`
	Address   string    `json:"address"`
	Keyid     string    `json:"keyid"`
	Created   string    `json:"created"` // the key's dates, as in the keyring
	Expires   string    `json:"expires"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"` // when the keyring last listed this key
}

// HeldChange is a keyring entry that differs from the pins in a way a key
// rotation doesn't explain.
type HeldChange struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	Keyid   string `json:"keyid"`
	Created string `json:"created"`
	Expires string `json:"expires"`
	// What it changes: the name pinned to its address, the address pinned
	// to its name, the key pinned to its address.
	OldName    string `json:"old_name,omitempty"`
	OldAddress string `json:"old_address,omitempty"`
	OldKeyid   string `json:"old_keyid,omitempty"`
	Reason     string `json:"reason"`

	Since        time.Time `json:"since"`         // first seen
	LastSighting time.Time `json:"last_sighting"` // last one counted
	Sightings    int       `json:"sightings"`
	LastSeen     time.Time `json:"last_seen"` // last listed
	Rejected     bool      `json:"rejected,omitempty"`
}

// PinEvent is something pinning reports after an import.
type PinEvent struct {
	Warn bool
	Msg  string
}

// PinStore is the pin file.
type PinStore struct {
	Pins map[string]*Pin        `json:"pins"` // by address
	Held map[string]*HeldChange `json:"held"` // by changeID
	file string
}

// changeID names a keyring entry by everything that pinning watches.
func changeID(addr, keyid, name string) string {
	return addr + " " + keyid + " " + name
}

func (h *HeldChange) id() string { return changeID(h.Address, h.Keyid, h.Name) }

func (r Remailer) changeID() string {
	return changeID(r.Address, hex.EncodeToString(r.Keyid), r.name)
}

// sightings says when the entries of the pingers' keyrings, by changeID,
// were downloaded, and how many pingers list a name at an address.
type sightings struct {
	times  map[string][]time.Time // one per pinger that lists it
	votes  map[string]*keyVote    // what these pingers say about it
	named  map[[2]string]int      // by address and name, whatever the key
	quorum int
}

func newSightings(quorum int) sightings {
	return sightings{times: make(map[string][]time.Time), votes: make(map[string]*keyVote), named: make(map[[2]string]int), quorum: quorum}
}

// add notes the entries of one pinger's keyring.
func (s sightings) add(rems []Remailer, fetched time.Time) {
	seen := make(map[string]bool)
	named := make(map[[2]string]bool)
	for _, r := range rems {
		if id := r.changeID(); !seen[id] {
			seen[id] = true
			s.times[id] = append(s.times[id], fetched)
			if s.votes[id] == nil {
				s.votes[id] = &keyVote{rem: r, headers: make(map[string][]string)}
			}
			h := r.header()
			s.votes[id].headers[h] = append(s.votes[id].headers[h], "")
		}
		if n := [2]string{r.Address, r.name}; !named[n] {
			named[n] = true
			s.named[n]++
		}
	}
}

// latest returns since when a quorum's last downloads have listed the entry
// id, or the zero time if fewer pingers do.
func (s sightings) latest(id string) time.Time {
	times := s.times[id]
	if len(times) < s.quorum {
		return time.Time{}
	}
	slices.SortFunc(times, func(a, b time.Time) int { return b.Compare(a) })
	return times[s.quorum-1]
}

// entry returns the entry id as most of the pingers that list it have it, and
// false if they're fewer than a quorum.
func (s sightings) entry(id string) (Remailer, bool) {
	if len(s.times[id]) < s.quorum {
		return Remailer{}, false
	}
	return pickHeader(s.votes[id]), true
}

// LoadPins reads the pin file.  A missing file gives an empty store.
func LoadPins(file string) (*PinStore, error) {
	s := &PinStore{file: file}
	b, err := os.ReadFile(file)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(b, s); err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
	}
	if s.Pins == nil {
		s.Pins = make(map[string]*Pin)
	}
	for addr, p := range s.Pins {
		if p == nil || p.Address != addr {
			return nil, fmt.Errorf("%s: pin for %s is damaged", file, addr)
		}
	}
	held := make(map[string]*HeldChange)
	for k, h := range s.Held {
		// Older files have one change per address, listed under that.
		if h == nil || k != h.id() && k != h.Address {
			return nil, fmt.Errorf("%s: held change for %s is damaged", file, k)
		}
		held[h.id()] = h
	}
	s.Held = held
	return s, nil
}

// Save writes the pin file, replacing it in one step.
func (s *PinStore) Save() error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if old, err := os.ReadFile(s.file); err == nil && string(old) == string(b) {
		return nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.file), filepath.Base(s.file)+".tmp*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(b)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), s.file)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}

// Names returns the name pinned to each address.
func (s *PinStore) Names() map[string]string {
	names := make(map[string]string)
	for addr, p := range s.Pins {
		names[addr] = p.Name
	}
	return names
}

// nameOwner returns the pin that has name for another address than addr.
func (s *PinStore) nameOwner(name, addr string) *Pin {
	for _, p := range s.Pins {
		if p.Name == name && p.Address != addr {
			return p
		}
	}
	return nil
}

// findHeld returns the held change that ref stands for: its key ID, or a
// remailer's name or address.  It's an error if several match, refused ones
// included, as the others may be someone else's.
func (s *PinStore) findHeld(ref string) (*HeldChange, error) {
	var found []*HeldChange
	var list []string
	for _, h := range s.Held {
		if ref == h.Keyid || ref == h.Name || ref == h.Address {
			found = append(found, h)
			list = append(list, fmt.Sprintf("%s (%s) with key %s", h.Name, h.Address, h.Keyid))
		}
	}
	switch len(found) {
	case 0:
		return nil, fmt.Errorf("%s: no held change", ref)
	case 1:
		return found[0], nil
	}
	slices.Sort(list)
	return nil, fmt.Errorf("%s: several changes are held, give a key ID or address that only one of them has: %s",
		ref, strings.Join(list, "; "))
}

// Accept applies the held change for ref (see findHeld) now.
func (s *PinStore) Accept(ref string, now time.Time) (*HeldChange, error) {
	h, err := s.findHeld(ref)
	if err != nil {
		return nil, err
	}
	s.apply(h, now)
	return h, nil
}

// Reject refuses the held change for ref (see findHeld): it isn't accepted
// automatically, and neither is another unexpected one for that remailer.
// It's forgotten once it hasn't been published for 30 days.
func (s *PinStore) Reject(ref string) (*HeldChange, error) {
	h, err := s.findHeld(ref)
	if err != nil {
		return nil, err
	}
	h.Rejected = true
	return h, nil
}

// refused reports whether the operator has refused the keyring entry r.
func (s *PinStore) refused(r Remailer) bool {
	h := s.Held[r.changeID()]
	return h != nil && h.Rejected
}

// dropHeld forgets the held changes for addr, apart from refused ones.
func (s *PinStore) dropHeld(addr string) {
	for id, h := range s.Held {
		if h.Address == addr && !h.Rejected {
			delete(s.Held, id)
		}
	}
}

// apply makes the held change h the pin for its address.
func (s *PinStore) apply(h *HeldChange, now time.Time) {
	first := now
	if p := s.Pins[h.Address]; p != nil && p.Name == h.Name {
		first = p.FirstSeen
	}
	for addr, p := range s.Pins {
		if p.Name == h.Name && addr != h.Address {
			delete(s.Pins, addr) // a name belongs to one address
		}
	}
	s.Pins[h.Address] = &Pin{
		Name: h.Name, Address: h.Address, Keyid: h.Keyid,
		Created: h.Created, Expires: h.Expires,
		FirstSeen: first, LastSeen: now,
	}
	h.Rejected = false
	s.dropHeld(h.Address)
}

func newPin(r Remailer, now time.Time) *Pin {
	return &Pin{
		Name: r.name, Address: r.Address, Keyid: hex.EncodeToString(r.Keyid),
		Created: r.from.UTC().Format(date_format), Expires: r.until.UTC().Format(date_format),
		FirstSeen: now, LastSeen: now,
	}
}

// rotationProblem returns why r isn't a normal rotation of the pinned key
// p, or "".
func rotationProblem(p *Pin, r Remailer, now time.Time) string {
	created, err1 := time.Parse(date_format, p.Created)
	expires, err2 := time.Parse(date_format, p.Expires)
	if err1 != nil || err2 != nil {
		return "the dates of its pinned key can't be read"
	}
	if r.from.Before(created) {
		return fmt.Sprintf("its new key %x was created %s, before the pinned key %s (%s)",
			r.Keyid, r.from.UTC().Format(date_format), p.Keyid, p.Created)
	}
	_, end := midnights(expires)
	if left := end.Sub(now); left > pinRotationWindow {
		return fmt.Sprintf("it has a new key %x while the pinned key %s is valid for another %s",
			r.Keyid, p.Keyid, roundDuration(left))
	}
	return ""
}

// roundDuration writes d as days or hours.
func roundDuration(d time.Duration) string {
	if d >= 48*time.Hour {
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	}
	return fmt.Sprintf("%d hours", int(d.Hours()))
}

// valid reports whether the pinned key hasn't expired at now.
func (p *Pin) valid(now time.Time) bool {
	expires, err := time.Parse(date_format, p.Expires)
	_, end := midnights(expires)
	return err == nil && now.Before(end)
}

// released reports whether the held change h may be applied at now.
func (s *PinStore) released(h *HeldChange, now time.Time, seen sightings) bool {
	if now.Sub(h.Since) < pinQuarantine || h.Sightings < pinMinSightings {
		return false
	}
	for _, o := range s.Held {
		if o.Rejected && (o.Address == h.Address || o.Name == h.Name) {
			return false // the operator has refused this one or a similar one
		}
	}
	for _, addr := range []string{h.Address, h.OldAddress} {
		p := s.Pins[addr]
		if addr == "" || p == nil {
			continue
		}
		if !p.LastSeen.Before(h.Since) {
			return false // the old key or name is still published
		}
		// One of several pingers may still list it, too few for the merged
		// keyring.  A wrong one can hold the change that way until the old
		// key expires, but no longer.
		if len(seen.times[changeID(p.Address, p.Keyid, p.Name)]) > 0 && p.valid(now) {
			return false
		}
		// A remailer that is still listed at its address, whatever its key,
		// hasn't moved, and one whose address keeps the name wasn't renamed:
		// another one claims the name or the address.
		moved := p.Address != h.Address || p.Name != h.Name
		if moved && seen.named[[2]string{p.Address, p.Name}] >= seen.quorum {
			return false
		}
	}
	return true
}

// check compares the keys of a keyring (after dropAmbiguous) with the pins
// at now; seen says when they were downloaded.  It returns the keys to use,
// why remailers are held (by name and address), and what to report.
func (s *PinStore) check(rems []Remailer, mode PinMode, now time.Time, seen sightings) (use []Remailer, held map[string]string, events []PinEvent) {
	held = make(map[string]string)
	note := func(warn bool, format string, a ...any) {
		events = append(events, PinEvent{Warn: warn, Msg: fmt.Sprintf(format, a...)})
	}

	// The entries for each address, in keyring order; the last one is the
	// one ImportPubring would use.
	var order []string
	byAddr := make(map[string][]Remailer)
	for _, r := range rems {
		if byAddr[r.Address] == nil {
			order = append(order, r.Address)
		}
		byAddr[r.Address] = append(byAddr[r.Address], r)
		if s.refused(r) {
			s.Held[r.changeID()].LastSeen = now
		}
	}
	// Pinned keys that are still published.
	for addr, p := range s.Pins {
		if slices.ContainsFunc(byAddr[addr], func(r Remailer) bool { return r.changeID() == changeID(addr, p.Keyid, p.Name) }) {
			p.LastSeen = now
		}
	}

	for _, addr := range order {
		// The last entry that isn't refused, if there is one.
		entries := byAddr[addr]
		r := entries[len(entries)-1]
		for _, e := range slices.Backward(entries) {
			if !s.refused(e) {
				r = e
				break
			}
		}
		refused := s.refused(r)
		keyid := hex.EncodeToString(r.Keyid)
		pin := s.Pins[addr]
		owner := s.nameOwner(r.name, addr)

		var why []string
		h := &HeldChange{
			Name: r.name, Address: addr, Keyid: keyid,
			Created: r.from.UTC().Format(date_format), Expires: r.until.UTC().Format(date_format),
		}
		switch {
		case pin == nil && owner == nil && !refused:
			if len(s.Pins) < maxPins {
				s.Pins[addr] = newPin(r, now)
				note(false, "%s (%s): first seen, key %s pinned", r.name, addr, keyid)
			} else {
				note(true, "%d remailers are pinned already, new ones aren't: a pinger seems to make them up. "+
					"To start again, check the pinger and delete %s", maxPins, s.file)
			}
			use = append(use, r)
			continue
		case pin != nil && pin.Name == r.name && owner == nil:
			if pin.Keyid == keyid {
				// The first date may have been too early: a wrong one would
				// leave the rotation window open for as long as the key lives.
				pin.Expires = max(pin.Expires, h.Expires)
				use = append(use, r)
				continue
			}
			problem := rotationProblem(pin, r, now)
			if problem == "" && refused {
				problem = fmt.Sprintf("its new key %s was refused with --pin-reject", keyid)
			}
			if problem == "" {
				note(false, "%s: new key %s replaces %s (expires %s)", r.name, keyid, pin.Keyid, pin.Expires)
				first := pin.FirstSeen
				s.Pins[addr] = newPin(r, now)
				s.Pins[addr].FirstSeen = first
				s.dropHeld(addr)
				use = append(use, r)
				continue
			}
			h.OldKeyid = pin.Keyid
			why = append(why, problem)
		default:
			if pin != nil {
				h.OldKeyid = pin.Keyid
				if pin.Name != r.name {
					h.OldName = pin.Name
					why = append(why, fmt.Sprintf("its address %s was pinned to the name %s", addr, pin.Name))
				}
			}
			if owner != nil {
				h.OldAddress = owner.Address
				why = append(why, fmt.Sprintf("its name was pinned to the address %s", owner.Address))
			}
			if pin == nil && owner == nil {
				why = append(why, "it was refused with --pin-reject")
			}
		}
		h.Reason = strings.Join(why, "; ")

		// The same change as before counts as another sighting, if it was
		// downloaded again since the last one, from a quorum of pingers:
		// re-reading the same files proves nothing.
		if old := s.Held[h.id()]; old != nil {
			old.OldName, old.OldAddress, old.OldKeyid, old.Reason = h.OldName, h.OldAddress, h.OldKeyid, h.Reason
			h = old
			if now.Sub(h.LastSighting) >= pinSightingGap && seen.latest(h.id()).After(h.LastSighting) {
				h.Sightings++
				h.LastSighting = now
			}
		} else {
			h.Since, h.LastSighting, h.Sightings = now, now, 1
			if len(s.Held) < maxPins { // else held, but not remembered
				s.Held[h.id()] = h
			}
		}
		h.LastSeen = now

		switch {
		case mode == PinWarn && !refused:
			s.apply(h, now)
			note(true, "%s (%s): %s. Using it anyway (key_pinning: warn).", r.name, addr, h.Reason)
			use = append(use, r)
		case s.released(h, now, seen):
			s.apply(h, now)
			note(true, "%s (%s): accepted after %s held: %s.", r.name, addr, roundDuration(now.Sub(h.Since)), h.Reason)
			use = append(use, r)
		default:
			state := fmt.Sprintf("held since %s", h.Since.UTC().Format("2006-01-02 15:04 MST"))
			if h.Rejected {
				state = "rejected"
			}
			msg := fmt.Sprintf("%s (%s): %s; %s. Check it with the remailer's operator; "+
				"yamn --pin-accept %s uses it now.", r.name, addr, h.Reason, state, keyid)
			note(true, "%s", msg)
			// A key change while the pinned key is still published: use that.
			// The merged keyring only has the newer one.
			if pin != nil && pin.Name == r.name && owner == nil {
				if old, ok := seen.entry(changeID(addr, pin.Keyid, pin.Name)); ok {
					use = append(use, old)
					continue
				}
			}
			held[r.name] = msg
			held[addr] = msg
		}
	}

	// Forget remailers and changes that are gone, but not the pins that a
	// held change is compared with.
	needed := make(map[string]bool)
	for _, h := range s.Held {
		needed[h.Address], needed[h.OldAddress] = true, true
	}
	for addr, p := range s.Pins {
		if now.Sub(p.LastSeen) > pinRetention && !needed[addr] {
			delete(s.Pins, addr)
		}
	}
	for id, h := range s.Held {
		keep := heldRetention
		if h.Rejected {
			keep = rejectedRetention
		}
		if now.Sub(h.LastSeen) > keep {
			delete(s.Held, id)
		}
	}
	return
}

// List returns the pins and held changes, sorted by name, for --pins.
func (s *PinStore) List() (pins []Pin, held []HeldChange) {
	for _, p := range s.Pins {
		pins = append(pins, *p)
	}
	for _, h := range s.Held {
		held = append(held, *h)
	}
	slices.SortFunc(pins, func(a, b Pin) int { return strings.Compare(a.Name+a.Address, b.Name+b.Address) })
	slices.SortFunc(held, func(a, b HeldChange) int {
		return strings.Compare(a.Name+" "+a.id(), b.Name+" "+b.id())
	})
	return
}
