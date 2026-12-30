// vim: tabstop=2 shiftwidth=2

package main

import (
	"bytes"
	"cmp"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	//"github.com/codahale/blake2"
	"github.com/Masterminds/log-go"
	"github.com/crooks/yamn/crandom"
	"github.com/crooks/yamn/keymgr"
	"github.com/luksen/maildir"
)

// serverPoolOutboundSend is intended to be run concurrently with the server
// daemon.  It sends messages from the pool at timed intervals until the
// daemon stops, and holds the pool lock all that time: a flush by another
// process between two batches would undo the mixing.
func serverPoolOutboundSend() {
	if cfg.Pool.Loop < 120 {
		log.Warnf(
			"Pool loop of %d Seconds is too short. "+
				"Adjusting to minimum of 120 Seconds.",
			cfg.Pool.Loop,
		)
		cfg.Pool.Loop = 120
	}
	sleepFor := time.Duration(cfg.Pool.Loop) * time.Second
	unlock, err := lockPool()
	for err != nil {
		log.Infof("Not sending from the pool yet: %s", err)
		rest(10 * time.Second)
		if stopping() {
			return
		}
		unlock, err = lockPool()
	}
	defer unlock()
	// Mail servers that don't answer hold up the retries, but not the mix.
	var wg sync.WaitGroup
	for _, send := range []func(){sendMix, sendUnmixed} {
		wg.Go(func() {
			for !stopping() {
				send()
				rest(sleepFor)
			}
		})
	}
	wg.Wait()
}

// errPoolLocked is returned by lockPool when another process is sending
// from the pool.
var errPoolLocked = errors.New("another yamn process is sending from the pool")

// sendPoolBatch is a single run's sending: one binomial mix batch, the
// retries and the replies, unless another process holds the pool lock.
func sendPoolBatch() {
	unlock, err := lockPool()
	if err != nil {
		log.Infof("Skipping this pool run: %s", err)
		return
	}
	defer unlock()
	var wg sync.WaitGroup
	wg.Go(sendUnmixed)
	sendMix()
	wg.Wait()
}

// sendMix sends one binomial mix batch from the pool.
func sendMix() {
	sendPoolFiles(binomialMix(), 0)
}

// sendUnmixed sends what isn't part of the mix: the retries that are due and
// remailer-* replies, which aren't anonymous.  At most maxRepliesPerBatch
// replies go at a time: their From can be forged to name mail servers that
// never answer.
func sendUnmixed() {
	replies, _ := readDir(cfg.Files.Pooldir, "r")
	if len(replies) > maxRepliesPerBatch {
		replies = replies[:maxRepliesPerBatch]
	}
	var wg sync.WaitGroup
	wg.Go(func() { sendPoolFiles(replies, 0) })
	// Start no retry later than this, so that newer ones get their turn.
	sendPoolFiles(dueRetries(), smtpTimeout)
	wg.Wait()
}

// maxRepliesPerBatch is how many remailer-* replies are sent at a time.
// They run side by side and take one smtpTimeout at most; the rest wait for
// the next time.  At this rate those of a whole day (maxReplies) get through.
const maxRepliesPerBatch = 8

// A message whose delivery fails for now leaves the mix: its file is renamed
// from "m<random>" to "d<failures>-<random>".  It's no cover for the others,
// as its sender may know it from its recipient, and tried with every batch, a
// few messages to servers that never answer would hold up all mail until they
// expire.  The next tries follow retryWait, twice and then four times that
// after the last one, which is the file's modification time, and lateWait
// after maxFailures: anyone can name servers for an exit to bother.
const (
	retryWait   = 15 * time.Minute
	lateWait    = 4 * time.Hour
	maxFailures = 9 // counted no further
)

// putOff renames the pool file after a failed delivery.
func putOff(filename string) {
	failures, _ := splitPoolName(filename)
	retryAs(filename, min(failures+1, maxFailures))
}

// retryAs makes a pool file a retry, from now on, with that many failures.
func retryAs(filename string, failures int) {
	_, random := splitPoolName(filename)
	old := path.Join(cfg.Files.Pooldir, filename)
	name := path.Join(cfg.Files.Pooldir, fmt.Sprintf("d%d-%s", failures, random))
	now := time.Now()
	err := os.Rename(old, name)
	if err == nil {
		err = os.Chtimes(name, now, now)
	}
	if err != nil {
		log.Warnf("%s: putting off its delivery failed: %s", filename, err)
	}
}

// splitPoolName splits the name of an outbound pool file into the number of
// failed deliveries (up to maxFailures) and its random part, which stays the
// same.
func splitPoolName(filename string) (failures int, random string) {
	n, rest, ok := strings.Cut(filename, "-")
	if !ok || !strings.HasPrefix(n, "d") {
		return 0, strings.TrimPrefix(filename, "m")
	}
	failures, _ = strconv.Atoi(n[1:])
	return failures, rest
}

// At most this much mail waits for another try.  Anyone can send mail to
// servers that never answer, and a full disk stops the remailer.
const (
	maxRetryFiles = 100000
	maxRetryBytes = 1 << 30
)

// retryFile is a message that waits for another try.
type retryFile struct {
	name     string
	failures int
	last     time.Time // when it was tried last
}

// retryFiles returns the messages that wait for another try, those with the
// fewest failures first.  Over the limits it deletes those with the most.
func retryFiles() (files []retryFile) {
	names, err := readDir(cfg.Files.Pooldir, "d")
	if err != nil {
		log.Warnf("Unable to access pool: %s", err)
		return
	}
	var size int64
	deleted := 0
	for i, name := range names { // sorted, and they start with the failures
		fi, err := os.Stat(path.Join(cfg.Files.Pooldir, name))
		if err != nil {
			continue
		}
		if size += fi.Size(); i >= maxRetryFiles || size > maxRetryBytes {
			poolDelete(name)
			deleted++
			continue
		}
		failures, _ := splitPoolName(name)
		files = append(files, retryFile{name, failures, fi.ModTime()})
	}
	if deleted > 0 {
		log.Warnf("Deleted %d messages that couldn't be delivered, those with the most failed tries, "+
			"to keep at most %d and %d MB", deleted, maxRetryFiles, maxRetryBytes>>20)
	}
	return
}

// dueRetries returns the pool files whose next try is due: those with the
// fewest failures first, and among them the one tried last the longest ago,
// so that each gets its turn when there are more than can be tried.
func dueRetries() (due []string) {
	files := retryFiles()
	slices.SortFunc(files, func(a, b retryFile) int {
		return cmp.Or(cmp.Compare(a.failures, b.failures), a.last.Compare(b.last))
	})
	for _, f := range files {
		wait := retryWait << min(max(f.failures-1, 0), 2)
		if f.failures >= maxFailures {
			wait = lateWait
		}
		// A time in the future is from a clock that was wrong.
		if age := time.Since(f.last); age >= wait || age < 0 {
			due = append(due, f.name)
		}
	}
	return
}

// poolWorkers returns how many pool files are sent at the same time.  Mail
// servers that are slow or never answer hold up one of them each, for a
// minute or two at the first attempt and up to smtpTimeout later, while the
// others carry on.  There are more where the senders choose the servers, with
// direct MX delivery and for .onion hosts, than for the one relay.
func poolWorkers() int {
	switch {
	case cfg.Mail.Outfile || strings.TrimSpace(cfg.Mail.Pipe) != "":
		return 4
	case usesSMTPRelay() && !onionDelivery():
		return 4
	}
	return 20
}

// sendPoolFiles sends the given pool files, poolWorkers at a time, and
// returns when all are done.  After limit, unless that's 0, it starts no
// other.  Names starting with "r" are remailer-* replies, the others outbound
// messages.
func sendPoolFiles(filenames []string, limit time.Duration) {
	start := time.Now()
	sem := make(chan struct{}, poolWorkers())
	var wg sync.WaitGroup
	for _, filename := range filenames {
		select {
		case sem <- struct{}{}:
		case <-stopCtx.Done():
		}
		if stopping() || limit > 0 && time.Since(start) >= limit {
			break
		}
		wg.Add(1)
		go func() {
			defer func() {
				<-sem
				wg.Done()
			}()
			if strings.HasPrefix(filename, "r") {
				sendReplyFile(filename)
			} else if emailPoolFile(filename) {
				putOff(filename)
			}
		}()
	}
	wg.Wait()
}

// writeReplyToPool stores a remailer-* reply in the pool, to be sent by
// sendReplyFile.
// At most maxPooledReplies remailer-* replies wait in the pool: they leave
// maxRepliesPerBatch per batch, and under a flood of forged requests more
// would only grow the pool and keep a genuine reply waiting for days.
func writeReplyToPool(msg []byte) error {
	if waiting, _ := readDir(cfg.Files.Pooldir, "r"); len(waiting) >= maxPooledReplies {
		return fmt.Errorf("%d replies already wait to be sent", len(waiting))
	}
	_, err := writePoolFile("r", msg)
	return err
}

const maxPooledReplies = 32

// sendReplyFile sends a pooled remailer-* reply to its To address and
// deletes it.  A reply gets one attempt: the request's From can be forged,
// so it isn't worth retrying.
func sendReplyFile(filename string) {
	defer poolDelete(filename)
	content, err := os.ReadFile(path.Join(cfg.Files.Pooldir, filename))
	if err != nil {
		log.Warnf("Failed to read reply %s: %s", filename, err)
		return
	}
	msg, err := mail.ReadMessage(bytes.NewReader(content))
	if err != nil {
		log.Warnf("Reply %s is not a mail: %s", filename, err)
		return
	}
	to, err := mail.ParseAddress(msg.Header.Get("To"))
	if err != nil {
		log.Warnf("Reply %s has no valid To: %s", filename, err)
		return
	}
	if err = mailBytes(content, []string{to.Address}); err != nil {
		log.Infof("Failed to send remailer-* reply %s: %s", filename, logKinds(err))
		log.Tracef("Reply %s: %s", filename, err)
	}
}

// poolLockWait is how long a flush waits for another process that sends from
// the pool.  Tests shorten it.
var poolLockWait = time.Minute

// poolOutboundSend flushes the outbound pool.  This should only be performed
// on clients, where all messages should be sent instantly after creation.
func poolOutboundSend() (err error) {
	if cfg.Remailer.Daemon || flag.Daemon {
		// Flushing the pool would undo the daemon's mixing.
		log.Warn("Not flushing the pool: this is a daemon's configuration " +
			"(remailer.daemon or --daemon), and the daemon sends the pool")
		return
	}
	unlock, err := lockPool()
	// Two clients can be sending at the same time, and the first may have read
	// the list of files before the second one's message came in.
	for end := time.Now().Add(poolLockWait); errors.Is(err, errPoolLocked) && time.Now().Before(end); {
		time.Sleep(100 * time.Millisecond)
		unlock, err = lockPool()
	}
	if err != nil {
		log.Warnf("Not flushing the pool, its mails wait for the next --send: %s", err)
		return
	}
	defer unlock()
	var filenames []string
	// Read all the pool files
	filenames, err = readDir(cfg.Files.Pooldir, "m")
	if err != nil {
		log.Warnf("Reading pool failed: %s", err)
		return
	}
	if flag.Remailer {
		// During normal operation, the pool shouldn't be flushed.
		log.Warn("Flushing outbound remailer pool")
	} else {
		cfg.Pool.MaxAge = min(cfg.Pool.MaxAge, clientMaxAge)
	}
	for _, f := range retryFiles() {
		filenames = append(filenames, f.name)
	}
	replies, _ := readDir(cfg.Files.Pooldir, "r")
	sendPoolFiles(append(filenames, replies...), 0)
	return
}

// clientMaxAge is how many days a client's packets can wait for --send.
// Remailers refuse them after 14 (remailer.max_age), and the dates in a packet
// are up to 3 days older than the packet.
const clientMaxAge = 11

// emailPoolFile tries to email a given file from the Pool.  The file is then
// deleted, unless it has to be tried again.  It reports whether that's to be
// put off: a stop is no failure, but a message that has left in part doesn't
// belong in the mix any more.
func emailPoolFile(filename string) (failed bool) {
	delFlag, err := mailPoolFile(path.Join(cfg.Files.Pooldir, filename))
	if errors.Is(err, errNewsLimit) {
		// Not a failure.  With ever longer waits, an article that has waited for
		// days would come after all those that are new when the next day begins.
		log.Debugf("%s: %s", filename, err)
		retryAs(filename, 1)
		return false
	}
	if err != nil {
		state := "kept for a retry"
		if delFlag {
			state = "dropped"
		}
		log.Warnf("%s: mailing failed, %s: %s", filename, state, logKinds(err))
		log.Tracef("%s: %s", filename, err)
		if delFlag {
			// If delFlag is true, we delete the file, even though
			// mailing failed.
			poolDelete(filename)
			stats.outDropped.Add(1)
		}
		var pe *pendingError
		partly := errors.As(err, &pe) && pe.todo < pe.total
		return !delFlag && (partly || !stopping())
	}
	stats.outMail.Add(1)
	poolDelete(filename)
	return false
}

// getBatchSize takes a Pool size and returns a corresponding batch size.  This
// is intended for use with Binomial Mix Pools.
func getBatchSize(poolSize int) int {
	/*
		poolSize         -  Number of files in the pool
		cfg.Pool.Size    -  Minimum messages to keep in pool
		cfg.Pool.MinSend -  Minimum number of messages to consider sending
		cfg.Pool.Rate    -  Percentage of Pool in the batch
	*/
	if poolSize < (cfg.Pool.Size + cfg.Pool.MinSend) {
		return 0
	}
	sendable := poolSize - cfg.Pool.Size
	rate := float32(cfg.Pool.Rate) / 100
	maxSend := max(1, int(float32(poolSize)*rate))
	return min(sendable, maxSend)
}

// binomialMix returns a subset of pool files to send: it considers
// getBatchSize(poolSize) random files (up to pool.rate percent of the pool)
// and sends each with probability batchSize/poolSize, so with rate 65 about
// 42 percent of a large pool leave per batch, and fewer of a small one.
func binomialMix() (batch []string) {
	poolFiles, err := readDir(cfg.Files.Pooldir, "m")
	if err != nil {
		log.Warnf("Unable to access pool: %s", err)
		return
	}
	poolSize := len(poolFiles)
	batchSize := getBatchSize(poolSize)
	if batchSize == 0 {
		log.Tracef("Binomial Mix Pool: Size=%d", poolSize)
		// If the batch is empty, don't bother to process it.
		return
	}
	// Shuffle the slice of filenames now as we're only going to consider a
	// subset in the following loop.
	crandom.Shuffle(poolFiles)
	// Multiply probability by 255 as dice() returns 0-255.
	prob := int((float32(batchSize) / float32(poolSize)) * 255)
	// Test each pool filename against a biased coin-toss
	for _, s := range poolFiles[:batchSize] {
		if prob >= crandom.Dice() {
			batch = append(batch, s)
		}
	}
	log.Tracef(
		"Binomial Mix Pool: Size=%d, Batch=%d, Prob=%d/255, Sending=%d",
		poolSize,
		batchSize,
		prob,
		len(batch),
	)
	return
}

// Delete a given file from the pool
func poolDelete(filename string) {
	// Delete a pool file
	err := os.Remove(path.Join(cfg.Files.Pooldir, filename))
	if err != nil {
		log.Errorf("Failed to remove %s from %s\n", filename, cfg.Files.Pooldir)
	} else {
		log.Tracef("Deleted %s from Pool", filename)
	}
}

// maxMaildirRead caps how many bytes processMail reads from one Maildir file.
const maxMaildirRead = 1 << 20

// readMaildirEntry opens a Maildir file once, parses its headers and body
// within maxMaildirRead bytes, and closes it before returning.
func readMaildirEntry(dir maildir.Dir, key string) (head mail.Header, msg []byte, rejectReason string, err error) {
	filename, err := dir.Filename(key)
	if err != nil {
		return nil, nil, "reading message failed", err
	}
	f, err := os.Open(filename)
	if err != nil {
		return nil, nil, "reading message failed", err
	}
	defer f.Close()
	mailMsg, err := mail.ReadMessage(io.LimitReader(f, maxMaildirRead))
	if err != nil {
		return nil, nil, "getting headers failed", err
	}
	head = mailMsg.Header
	subject := strings.TrimSpace(strings.ToLower(head.Get("Subject")))
	if strings.HasPrefix(subject, "remailer-") {
		return head, nil, "", nil
	}
	msg, err = stripArmor(mailMsg.Body)
	if err != nil {
		return head, nil, "not a yamn message", err
	}
	if msg == nil {
		return head, nil, "dearmor returned zero bytes", nil
	}
	return head, msg, "", nil
}

// processMail reads the Remailer's Maildir and processes the content
func processMail(secret *keymgr.Secring) (err error) {
	dir := maildir.Dir(cfg.Files.Maildir)
	// Move new mail to cur, then read everything in cur.  If Unseen fails
	// part way, the messages it already moved are still in cur; they'd
	// never be read if only its result were used.  Processed mail is
	// deleted or moved to .rejected, so cur holds nothing else.
	if _, err = dir.Unseen(); err != nil {
		log.Warnf("Reading %s/new: %s", cfg.Files.Maildir, err)
	}
	keys, err := dir.Keys()
	if err != nil {
		return
	}
	newMsgs := len(keys)
	if newMsgs == 0 {
		// Nothing to do, move along!
		return
	}
	log.Tracef(
		"Reading %d messages from %s\n",
		newMsgs,
		cfg.Files.Maildir,
	)
	rejected := false
	for _, key := range keys {
		if stopping() {
			break
		}
		// Increment inbound Email counter
		stats.inMail.Add(1)
		head, msg, rejectReason, rerr := readMaildirEntry(dir, key)
		if rejectReason != "" {
			if rejectReason == "not a yamn message" {
				// From and Subject (often a bounce of delivered mail, quoting
				// its recipient) only at trace level.
				log.Tracef("%s: not a yamn message, From=%q, Subject=%q", key, head.Get("From"), head.Get("Subject"))
			}
			rejectMail(dir, key, rejectReason, rerr)
			rejected = true
			continue
		}
		// The Subject determines if the message needs remailer-foo handling
		subject := strings.TrimSpace(strings.ToLower(head.Get("Subject")))
		if strings.HasPrefix(subject, "remailer-") {
			// It's a remailer-foo request
			err = remailerFoo(subject, head.Get("From"))
			if err == nil {
				// Increments stats counter
				stats.inRemFoo.Add(1)
			} else {
				log.Info(err)
			}
			err = dir.Purge(key)
			if err != nil {
				log.Warnf(
					"Cannot delete remailer-foo mail: %s",
					err,
				)
			}
			// Nothing else to do, move on to the next message
			continue
		}
		err = decodeSafely(msg, secret)
		if errors.Is(err, errPoolWrite) {
			// A local problem, so keep the mail for the next run.
			log.Warnf("%s: keeping the mail: %s", key, err)
			requeueMail(dir, key)
			continue
		}
		logDecodeError(err, log.Info)
		err = dir.Purge(key)
		if err != nil {
			log.Warnf("Cannot delete mail: %s", err)
		}
	} // Maildir keys loop
	if rejected {
		trimRejected()
	}
	return
}

// requeueMail moves a message back from cur to new in the Maildir, so the
// next processMail run reads it again.
func requeueMail(dir maildir.Dir, key string) {
	filename, err := dir.Filename(key)
	if err == nil {
		err = os.Rename(filename, path.Join(string(dir), "new", key))
	}
	if err != nil {
		log.Warnf("%s: moving it back to new failed: %s", key, err)
	}
}

// rejectedMaildir is a Maildir++ subfolder for incoming mail that isn't a
// yamn message (spam, abuse complaints, bounces...).  Operators can read it
// with a mail client; expireRejected deletes old messages from it.
func rejectedMaildir() maildir.Dir {
	return maildir.Dir(path.Join(cfg.Files.Maildir, ".rejected"))
}

// rejectMail moves a message that can't be processed from the remailer's
// Maildir to the rejected folder.  If that fails, the message stays where it
// is.
//
// The parser's error, which can quote a line of the mail (a recipient, a
// subject), is logged at trace level only.
func rejectMail(dir maildir.Dir, key, reason string, detail error) {
	if detail != nil {
		log.Tracef("%s: %s: %s", key, reason, detail)
	}
	rejected := rejectedMaildir()
	err := rejected.Create()
	if err == nil {
		err = dir.Move(rejected, key)
	}
	if err != nil {
		log.Warnf("%s: %s. Moving it to %s failed: %s", key, reason, rejected, err)
		return
	}
	log.Infof("%s: %s. Moved to %s", key, reason, rejected)
}

// expireRejected deletes messages in the rejected Maildir folder that are
// older than pool.rejected_age days.
func expireRejected() {
	deleted := 0
	for _, sub := range []string{"cur", "new"} {
		// The folder only exists once a message has been rejected.
		deleted += expireFiles(path.Join(string(rejectedMaildir()), sub), "", cfg.Pool.RejectedAge)
	}
	if deleted > 0 {
		log.Infof("Deleted %d rejected mails older than %d days", deleted, cfg.Pool.RejectedAge)
	}
	trimRejected()
}

// At most this much rejected mail is kept.  Anyone can send it, and a full
// disk stops the remailer.
const (
	maxRejectedMails = 10000
	maxRejectedBytes = 256 << 20
)

// trimRejected deletes the oldest rejected mails over these limits.
func trimRejected() {
	type rejectedMail struct {
		file string
		info os.FileInfo
	}
	var mails []rejectedMail
	for _, sub := range []string{"cur", "new"} {
		dir := path.Join(string(rejectedMaildir()), sub)
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if info, err := e.Info(); err == nil && !e.IsDir() {
				mails = append(mails, rejectedMail{path.Join(dir, e.Name()), info})
			}
		}
	}
	slices.SortFunc(mails, func(a, b rejectedMail) int { return b.info.ModTime().Compare(a.info.ModTime()) })
	var size int64
	deleted := 0
	for i, m := range mails {
		if i < maxRejectedMails && size+m.info.Size() <= maxRejectedBytes {
			size += m.info.Size()
			continue
		}
		if err := os.Remove(m.file); err != nil {
			log.Warnf("Failed to delete a rejected mail: %s", err)
			continue
		}
		deleted++
	}
	if deleted > 0 {
		log.Warnf("Deleted the %d oldest rejected mails, to keep at most %d and %d MB",
			deleted, maxRejectedMails, maxRejectedBytes>>20)
	}
}

// expirePool deletes outbound messages older than pool.max_age days.
// mailPoolFile refuses to send them, but gets to see them only when the pool
// holds enough messages for a batch.
func expirePool() {
	n := expireFiles(cfg.Files.Pooldir, "m", cfg.Pool.MaxAge)
	n += expireFiles(cfg.Files.Pooldir, "d", cfg.Pool.MaxAge)
	if n > 0 {
		log.Infof("Deleted %d outbound messages older than %d days", n, cfg.Pool.MaxAge)
	}
}

// expireFiles deletes the files in dir that are older than days and whose
// names start with prefix, and returns how many.
func expireFiles(dir, prefix string, days int) (deleted int) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	maxAge := time.Duration(days) * 24 * time.Hour
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || e.IsDir() || !strings.HasPrefix(e.Name(), prefix) || time.Since(info.ModTime()) <= maxAge {
			continue
		}
		if err := os.Remove(path.Join(dir, e.Name())); err != nil {
			log.Warnf("Failed to delete the expired %s: %s", e.Name(), err)
			continue
		}
		deleted++
	}
	return
}

// logDecodeError logs an error from decoding a received message with logf.
// A duplicate packet is normal (see errDuplicatePacket), so it's only logged
// at Trace level.  Based on lampeh/yamn 0f2038d "duplicate messsages are not
// worth a warning".
func logDecodeError(err error, logf func(...interface{})) {
	switch {
	case err == nil:
	case errors.Is(err, errDuplicatePacket):
		log.Trace("Discarding duplicate packet: another copy was already processed")
	default:
		logf(err)
	}
}

// processInpool is similar to processMail but reads the Inbound Pool
func processInpool(prefix string, secret *keymgr.Secring) {
	poolFiles, err := readDir(cfg.Files.Pooldir, prefix)
	if err != nil {
		log.Warnf("Unable to access inbound pool: %s", err)
		return
	}
	poolSize := len(poolFiles)
	processed := 0
	for _, f := range poolFiles {
		if stopping() {
			break
		}
		filename := path.Join(cfg.Files.Pooldir, f)
		msg := make([]byte, messageBytes)
		msg, err = os.ReadFile(filename)
		if err != nil {
			log.Warnf("Failed to read %s from pool: %s", f, err)
			continue
		}
		err = decodeSafely(msg, secret)
		if errors.Is(err, errPoolWrite) {
			// Keep the file to try again on the next run.
			log.Warnf("%s: keeping it in the pool: %s", f, err)
			continue
		}
		logDecodeError(err, log.Warn)
		poolDelete(f)
		processed++
	}
	if poolSize > 0 {
		log.Tracef("Inbound pool processing complete. Read=%d, Decoded=%d",
			poolSize, processed)
	}
}

// randPoolFilename returns a random filename with a given prefix.  This should
// be used in all instances where a new pool file is required.
func randPoolFilename(prefix string) (fqfn string) {
	for {
		outfileName := prefix + hex.EncodeToString(crandom.Randbytes(7))
		fqfn = path.Join(cfg.Files.Pooldir, outfileName)
		_, err := os.Stat(fqfn)
		if err != nil {
			// For once we want an error (indicating the file
			// doesn't exist)
			break
		}
	}
	return
}

// errPoolWrite marks a failure to store a file in the pool.  That's a local
// problem (disk full, permissions), not a bad message, so the message is
// kept where it came from and processed again later.
var errPoolWrite = errors.New("pool write failed")

// poolTempPrefix starts the names of pool files that are still being
// written.  No pool reader looks for it.
const poolTempPrefix = ".tmp-"

// writePoolFile stores content as a new pool file and returns its name.
// Supported prefixes:
//
//	m        outbound message (final or intermediate), then d if it has to
//	         be tried again (see putOff)
//	i        inbound message (destined for this remailer)
//	p        partial message chunk needing assembly
//	outfile- delivered message (mail.outfile)
//
// The content goes to a temporary file (mode 0600, created exclusively) that
// is synced and then renamed, so a pool reader never sees a partial file and
// a crash leaves none behind.
func writePoolFile(prefix string, content ...[]byte) (filename string, err error) {
	fqfn := randPoolFilename(prefix)
	if err = writePoolFileAs(fqfn, content...); err != nil {
		return "", err
	}
	_, filename = path.Split(fqfn)
	return filename, nil
}

// writePoolFileAs atomically writes content to the pool file fqfn, replacing
// it if it exists, in the same way as writePoolFile.
func writePoolFileAs(fqfn string, content ...[]byte) (err error) {
	tmp, err := os.CreateTemp(cfg.Files.Pooldir, poolTempPrefix+"*")
	if err != nil {
		return fmt.Errorf("%w: %w", errPoolWrite, err)
	}
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
			err = fmt.Errorf("%w: %w", errPoolWrite, err)
		}
	}()
	for _, c := range content {
		if _, err = tmp.Write(c); err != nil {
			return
		}
	}
	if err = tmp.Sync(); err != nil {
		return
	}
	if err = tmp.Close(); err != nil {
		return
	}
	if err = os.Rename(tmp.Name(), fqfn); err != nil {
		return
	}
	// Sync the directory too, so the new name survives a crash.
	if d, derr := os.Open(cfg.Files.Pooldir); derr == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// cleanPoolTemp deletes temporary pool files left behind by a crash.
func cleanPoolTemp() {
	names, err := readDir(cfg.Files.Pooldir, poolTempPrefix)
	if err != nil {
		return
	}
	for _, name := range names {
		fqfn := path.Join(cfg.Files.Pooldir, name)
		info, err := os.Stat(fqfn)
		if err == nil && time.Since(info.ModTime()) > 24*time.Hour {
			os.Remove(fqfn)
		}
	}
}

// internalHeader returns the internal Yamn-Pooled-Date line that starts
// every pooled message.
func internalHeader() []byte {
	buf := new(bytes.Buffer)
	writeInternalHeader(buf)
	return buf.Bytes()
}

// writeMessageToPool requires a recipient address (another remailer) and a
// payload (that gets Base64 armored).
func writeMessageToPool(sendTo string, payload []byte) error {
	// Build the mail first, so nothing is pooled if it's refused.
	mail := new(bytes.Buffer)
	if err := writeYamnMail(mail, sendTo, payload); err != nil {
		return err
	}
	_, err := writePoolFile("m", internalHeader(), mail.Bytes())
	return err
}

// deliverToMaildir stores incoming mail (-R, --read-mail) in the remailer's
// Maildir.  data is a single mail, or the output of --stdout, which is split
// into one Maildir message per mail.
func deliverToMaildir(dir maildir.Dir, data []byte) (delivered int, err error) {
	mails := [][]byte{data}
	if bytes.HasPrefix(data, []byte(mboxSeparator)) {
		mails = splitMbox(data)
	} else if isMbox(data) {
		// MTAs start a mail for a command with a "From sender date" line, but
		// don't escape such lines in the mail itself, so it's no mbox: every
		// one of them would become a mail.
		_, mails[0], _ = bytes.Cut(data, []byte("\n"))
	}
	for _, mail := range mails {
		d, err := dir.NewDelivery()
		if err != nil {
			return delivered, err
		}
		if _, err := d.Write(mail); err != nil {
			d.Abort()
			return delivered, err
		}
		if err := d.Close(); err != nil {
			return delivered, err
		}
		delivered++
	}
	return delivered, nil
}

// writePlainToPool writes a plaintext file to the pool and returns the filename
func writePlainToPool(payload []byte, prefix string) (filename string, err error) {
	return writePoolFile(prefix, internalHeader(), payload)
}
