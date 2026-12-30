package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/crooks/yamn/crandom"
)

// replyLimiter allows one remailer-* reply per address per day (UTC), and
// at most maxPerMailbox per mailbox and maxReplies in all.  The
// From address of a request can be forged, so without a limit anyone could
// make a remailer mail its key or help text to a third party any number of
// times.  Forged requests can also use the limits up: see open.
//
// Addresses are not stored: only the first 8 bytes of an HMAC-SHA256 of each
// address, keyed with a random secret generated at startup.  That's about 8
// bytes per address instead of the whole string, accidental collisions are
// negligible at 64 bits, and without the key nobody can craft an address
// whose hash collides with someone else's to block their replies.
//
// With a file (load), the key, the day and the hashes are kept there, so the
// limit also holds across processes, such as remailer runs from cron.
type replyLimiter struct {
	mu   sync.Mutex
	key  []byte
	day  int64 // UTC day number the set below belongs to
	sent map[uint64]struct{}
	now  func() time.Time // replaced in tests
	file string           // where the state is kept, if anywhere
}

// replyLimitMagic starts the limiter's file: "YRL1", then the 32-byte key,
// the day (int64) and the 8-byte hashes, all big-endian.
var replyLimitMagic = []byte("YRL1")

// maxReplies caps the replies a remailer sends in one UTC day, to all
// addresses together: forged requests can't make it mail more, and the file,
// rewritten on every reply, stays small (maxReplyLimitFile, about 32 KiB).
// maxPerMailbox caps them per mailbox, the address without its +tag: a
// forged From of victim+1, victim+2 ... reaches one inbox.  A go-echolot
// pinger asks one remailer at most 14 times a day, each time from a new
// +tag.  Each reply stores two hashes (address and mailbox slot).
// firstReplies and firstPerMailbox of them are free from the start of the day.
const (
	maxReplies        = 2048
	firstReplies      = 64
	maxPerMailbox     = 32
	firstPerMailbox   = 8
	maxReplyHashes    = 2 * maxReplies
	maxReplyLimitFile = 4 + 32 + 8 + 8*maxReplyHashes
)

// load reads the limiter's state from file and keeps it there from now on.
// A missing file starts a fresh limiter; a damaged or oversized one is
// replaced; the hashes of an earlier day aren't kept.
func (l *replyLimiter) load(file string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.file = file
	f, err := os.Open(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxReplyLimitFile+1))
	if err != nil {
		return err
	}
	if len(b) > maxReplyLimitFile {
		return fmt.Errorf("%s is over %d bytes, starting a new one", file, maxReplyLimitFile)
	}
	if len(b) < len(replyLimitMagic)+32+8 || !bytes.HasPrefix(b, replyLimitMagic) ||
		(len(b)-len(replyLimitMagic)-40)%8 != 0 {
		return fmt.Errorf("%s is damaged, starting a new one", file)
	}
	b = b[len(replyLimitMagic):]
	l.key = append([]byte(nil), b[:32]...)
	l.day = int64(binary.BigEndian.Uint64(b[32:40]))
	l.sent = make(map[uint64]struct{})
	if l.day != l.now().UTC().Unix()/86400 {
		return nil // an earlier day: nothing to keep
	}
	for b = b[40:]; len(b) > 0; b = b[8:] {
		l.sent[binary.BigEndian.Uint64(b[:8])] = struct{}{}
	}
	return nil
}

// save writes the state to the file, if there is one.  The caller holds
// l.mu.
func (l *replyLimiter) save() error {
	if l.file == "" {
		return nil
	}
	b := append([]byte(nil), replyLimitMagic...)
	b = append(b, l.key...)
	b = binary.BigEndian.AppendUint64(b, uint64(l.day))
	for h := range l.sent {
		b = binary.BigEndian.AppendUint64(b, h)
	}
	return writeFileAtomic(l.file, b, 0600)
}

func newReplyLimiter() *replyLimiter {
	return &replyLimiter{
		key:  crandom.Randbytes(32),
		sent: make(map[uint64]struct{}),
		now:  time.Now,
	}
}

// hash returns the keyed 64-bit hash of an address, ignoring case.
func (l *replyLimiter) hash(addr string) uint64 {
	mac := hmac.New(sha256.New, l.key)
	mac.Write([]byte(strings.ToLower(addr)))
	return binary.BigEndian.Uint64(mac.Sum(nil))
}

// rollover clears the set when a new UTC day has started.  The caller holds
// l.mu.
func (l *replyLimiter) rollover() {
	if day := l.now().UTC().Unix() / 86400; day != l.day {
		l.day = day
		l.sent = make(map[uint64]struct{})
	}
}

// open returns how many of the day's n replies to a mailbox, or to all with "",
// can have been given by now: first of them from the start, the others one by
// one over the day, each at a moment that can't be known outside.  If all were
// free at midnight, a few forged requests would use them up every day, and a
// pinger would never get the remailer's next key.  The caller holds l.mu.
func (l *replyLimiter) open(mailbox string, first, n int) int {
	const day = 24 * 60 * 60
	step := day / (n - first)
	now := int(l.now().UTC().Unix() % day)
	free := first + now/step
	at := l.hash(fmt.Sprintf("\x01%s\x00%d\x00%d", mailbox, l.day, free)) % uint64(step)
	if now%step >= int(at) {
		free++
	}
	return min(free, n)
}

// mailboxSlot returns the hash of the first of addr's mailbox slots not used
// today, and false when all that are open by now are.  The mailbox is the address
// with the +tag of its local part removed and any .onion subdomain folded to
// its base .onion host; the NUL bytes keep slot strings apart from addresses
// (validRecipient refuses NUL).  The caller holds l.mu.
func (l *replyLimiter) mailboxSlot(addr string) (uint64, bool) {
	at := strings.LastIndexByte(addr, '@')
	local, domain := addr[:max(at, 0)], strings.ToLower(addr[at+1:])
	if plus := strings.IndexByte(local, '+'); plus >= 0 {
		local = local[:plus]
	}
	if base, ok := onionBase(domain); ok {
		domain = base
	}
	mailbox := local + "@" + domain
	for i := range l.open(mailbox, firstPerMailbox, maxPerMailbox) {
		h := l.hash(fmt.Sprintf("\x00%s\x00%d", mailbox, i))
		if _, used := l.sent[h]; !used {
			return h, true
		}
	}
	return 0, false
}

// allowed reports whether addr hasn't had a reply yet today, and its mailbox
// and all together have had fewer than are open by now.
func (l *replyLimiter) allowed(addr string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rollover()
	if len(l.sent)+2 > 2*l.open("", firstReplies, maxReplies) {
		return false
	}
	if _, done := l.sent[l.hash(addr)]; done {
		return false
	}
	_, free := l.mailboxSlot(addr)
	return free
}

// record notes that addr got a reply today.  An error means the note
// couldn't be saved: the limit then holds for this process only.
func (l *replyLimiter) record(addr string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rollover()
	if h, free := l.mailboxSlot(addr); free {
		l.sent[h] = struct{}{}
	}
	l.sent[l.hash(addr)] = struct{}{}
	return l.save()
}

// fooReplies limits replies to remailer-* requests.
var fooReplies = newReplyLimiter()
