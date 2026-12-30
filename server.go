// vim: tabstop=2 shiftwidth=2

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/Masterminds/log-go"
	"github.com/crooks/yamn/config"
	"github.com/crooks/yamn/crandom"
	"github.com/crooks/yamn/idlog"
	"github.com/crooks/yamn/keymgr"
	"github.com/crooks/yamn/quickmail"
	//"github.com/codahale/blake2"
	dberrors "github.com/syndtr/goleveldb/leveldb/errors"
)

// stopCtx is cancelled when the daemon gets SIGTERM or SIGINT.  Single runs
// and the client don't handle signals.
var stopCtx = context.Background()

// stopWait is how long a stopping daemon waits for the mails being sent.
const stopWait = 15 * time.Second

// errStopping keeps the recipients that a stop left undone for the next start.
var errStopping = safeErrorf("the daemon is stopping")

func stopping() bool { return stopCtx.Err() != nil }

// rest sleeps for d, or until the daemon has to stop.
func rest(d time.Duration) {
	select {
	case <-stopCtx.Done():
	case <-time.After(d):
	}
}

// Start the server process.  If run with --daemon, this will loop forever.
func loopServer() (err error) {
	// Initialize the Public Keyring
	Pubring = newPubring()
	// Fetch keyring and stats URLs
	refreshKeyring(false)
	// Initialize the Secret Keyring
	secret := keymgr.NewSecring(cfg.Files.Secring, cfg.Files.Pubkey)
	if err := importPubring(); err != nil {
		log.Warnf("Importing %s: %s", cfg.Files.Pubring, err)
	}
	if err := secret.ImportSecring(); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Errorf("Importing %s: %s", cfg.Files.Secring, err)
		os.Exit(1)
	}
	// Tell the secret keyring some basic info about this remailer
	secret.SetName(cfg.Remailer.Name)
	secret.SetAddress(cfg.Remailer.Address)
	secret.SetExit(cfg.Remailer.Exit)
	secret.SetValidity(cfg.Remailer.Keylife, cfg.Remailer.Keygrace)
	secret.SetVersion(version)
	// Check what the pingers publish for this remailer.
	checkPublishedKeys(secret, time.Now())
	// Create some dirs if they don't already exist
	warnIDLogGone(secret)
	createDirs()
	// Delete old rejected mail and outbound messages, before the databases
	// are opened: on a full disk that fails.
	expireRejected()
	expirePool()

	// Open the ID log and the chunk DB
	if err := openDBs(); err != nil {
		log.Error(err)
		os.Exit(1)
	}
	// The once-a-day limit on remailer-* replies also holds across runs.
	// Read it only now: holding the database locks, no other remailer on
	// these files can write it until this one ends.
	if err := fooReplies.load(filepath.Join(cfg.Files.Pooldir, ".replylimit")); err != nil {
		log.Warnf("remailer-* reply limit: %s", err)
	}

	// Expire old entries in the ID Log
	idLogExpire()
	// Clean the chunk DB
	chunkClean()
	// Complain about poor configs
	nagOperator()
	startupKeys(secret)

	log.Infof("Secret keyring contains %d keys", secret.Count())
	if flag.MemInfo {
		logMemInfo()
	}

	// Define triggers for timed events
	daily := time.Now()
	hourly := time.Now()
	dayOfMonth := time.Now().Day()
	oneDay := time.Duration(dayLength) * time.Second

	// Determine if this is a single run or the start of a Daemon
	runAsDaemon := cfg.Remailer.Daemon || flag.Daemon

	// Actually start the server loop
	poolDone := make(chan struct{})
	if runAsDaemon {
		var release context.CancelFunc
		stopCtx, release = signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		go func() {
			<-stopCtx.Done()
			release() // a second signal ends yamn at once
		}()
		reopenOnHangup()
		log.Infof("Starting YAMN server: %s", cfg.Remailer.Name)
		log.Infof("Detaching Pool processing")
		go func() {
			serverPoolOutboundSend()
			close(poolDone)
		}()
	} else {
		log.Infof("Performing routine remailer functions for: %s",
			cfg.Remailer.Name)
	}
	for !stopping() {
		// Panic if the pooldir doesn't exist
		assertIsPath(cfg.Files.Pooldir)
		if dbFailed {
			if err := reopenDBs(); err != nil {
				log.Errorf("%s. Trying again in a minute.", err)
				// The disk may be full.
				expireRejected()
				expirePool()
				rest(60 * time.Second)
				continue
			}
			log.Info("Opened the ID log and the chunk database again after a write error")
		}
		// Process the inbound Pool
		processInpool("i", secret)
		// Process the Maildir
		processMail(secret)
		if stopping() {
			break
		}

		// Midnight events
		if time.Now().Day() != dayOfMonth {
			log.Info("Performing midnight events")
			// Remove expired keys from memory and rewrite a
			// secring file without expired keys.
			ensureKey(secret)
			// Expire entries in the ID Log
			idLogExpire()
			// Expire entries in the chunker
			chunkClean()
			// Delete old rejected mail and outbound messages
			expireRejected()
			expirePool()
			// Report daily throughput and reset to zeros
			stats.reportAndReset()
			// Reset dayOfMonth to today
			dayOfMonth = time.Now().Day()
		}
		// Daily events
		if time.Since(daily) > oneDay {
			log.Info("Performing daily events")
			// Complain about poor configs
			nagOperator()
			// Reset today so we don't do these tasks for the next
			// 24 hours.
			daily = time.Now()
		}
		// Hourly events
		if time.Since(hourly) > time.Hour {
			log.Trace("Performing hourly events")
			// Retrieve Mlist2 and Pubring URLs
			refreshKeyring(false)
			// Import pubring.mix again if it has changed, or while key
			// pinning holds a change: each hour counts as a sighting.
			if Pubring.KeyRefresh() || Pubring.HasHeld() {
				log.Tracef(
					"Reimporting Public Keyring: %s",
					cfg.Files.Pubring,
				)
				if err := importPubring(); err != nil {
					log.Warnf("Importing %s: %s", cfg.Files.Pubring, err)
				}
			}
			hourlyKeyCheck(secret)
			checkPublishedKeys(secret, time.Now())
			// Report throughput
			stats.report()
			if flag.MemInfo {
				logMemInfo()
			}
			hourly = time.Now()
		}

		// Break out of the loop if we're not running as a daemon
		if !runAsDaemon {
			break
		}

		// And rest a while
		rest(60 * time.Second)
	} // End of server loop
	// Release the databases before sending: a single run that sends for
	// long mustn't keep the next one from reading mail.
	IDDb.Close()
	ChunkDb.Close()
	if !runAsDaemon {
		// A single run reads, processes and sends: without the daemon's
		// pool goroutine, send one pool batch (and the remailer-*
		// replies) here, unless -S flushes the whole pool afterwards.
		if !flag.Send {
			sendPoolBatch()
		}
	} else {
		log.Info("Stopping: finishing the mails being sent")
		select {
		case <-poolDone:
		case <-time.After(stopWait):
			log.Warnf("Some mails were still being sent after %s; they stay in the pool", stopWait)
		}
	}
	return
}

// dbFailed is set when a write to the ID log or the chunk DB has failed, for
// example on a full disk.  goleveldb then refuses every write until the
// database is opened again.
var dbFailed bool

// unforgotten holds the packet IDs that IDDb.Forget couldn't delete.
var unforgotten [][]byte

// dbWriteError returns err as a local write failure, so the packet is kept
// and processed again, and has the databases opened again before that.
func dbWriteError(what string, err error) error {
	dbFailed = true
	return fmt.Errorf("%w: %s: %w", errPoolWrite, what, err)
}

// openDBs opens the ID log and the chunk DB.
func openDBs() error {
	log.Tracef("Opening ID Log: %s", cfg.Files.IDlog)
	id, err := idlog.NewIDLog(cfg.Files.IDlog, replayLogDays())
	if err != nil {
		msg := dbOpenError("ID log", cfg.Files.IDlog, err)
		if dberrors.IsCorrupted(err) {
			msg += ". Don't just delete it. " + idLogAdvice()
		}
		return errors.New(msg)
	}
	log.Tracef("Opening the Chunk DB: %s", cfg.Files.ChunkDB)
	chunk, err := OpenChunk(cfg.Files.ChunkDB)
	if err != nil {
		id.Close()
		return errors.New(dbOpenError("chunk database", cfg.Files.ChunkDB, err))
	}
	chunk.SetExpire(cfg.Remailer.ChunkExpire)
	IDDb, ChunkDb = id, chunk
	return nil
}

// reopenDBs opens the databases again after a failed write.
func reopenDBs() error {
	IDDb.Close()
	ChunkDb.Close()
	if err := openDBs(); err != nil {
		return err
	}
	for len(unforgotten) > 0 {
		if err := IDDb.Forget(unforgotten[0]); err != nil {
			return fmt.Errorf("ID log: %w", err)
		}
		unforgotten = unforgotten[1:]
	}
	dbFailed = false
	return nil
}

// ensureKey runs a key purge and generates a new key if none is active or
// key.txt doesn't advertise a usable one.  It reports whether it did.
func ensureKey(secret *keymgr.Secring) bool {
	if purgeSecring(secret) == 0 {
		// If there are zero active keys, generate a new one.
		generateKeypair(secret)
		return true
	}
	// key.txt can advertise a key the remailer can't decrypt: after a
	// crash while generating it, a restore of mismatched files, or a key
	// generated while the clock was wrong (not valid yet, or expired).
	if _, err := secret.CheckAdvertised(); err != nil {
		log.Warnf("%s. Generating a new key.", err)
		generateKeypair(secret)
		return true
	}
	return false
}

// hourlyKeyCheck makes the next key as soon as the current one has 48 hours
// left.  Midnight is too late for that where it comes shortly before midnight
// UTC, when keys change: in the Central European winter, 25 hours were left.
func hourlyKeyCheck(secret *keymgr.Secring) {
	if _, err := secret.CheckAdvertised(); err != nil {
		ensureKey(secret)
	}
}

// startupKeys makes sure key.txt advertises a usable key with the current
// settings.
func startupKeys(secret *keymgr.Secring) {
	if ensureKey(secret) {
		return
	}
	/*
		If the operator changes his configuration, (such as
		upgrading to a new version or switching from exit to
		middleman), the published key will not match the
		configuration.  This element of code writes a new
		key.txt file with current settings.  This only needs to
		be done if we haven't generated a new key.
	*/
	refreshPubkey(secret)
}

// refreshPubkey updates an existing Public key file
func refreshPubkey(secret *keymgr.Secring) {
	tmpKey := cfg.Files.Pubkey + ".tmp"
	keyidstr := secret.WriteMyKey(tmpKey)
	log.Infof("Advertising keyid: %s", keyidstr)
	log.Tracef("Writing current public key to %s", tmpKey)
	// Overwrite the published key with the refreshed version
	log.Tracef("Renaming %s to %s", tmpKey, cfg.Files.Pubkey)
	err := os.Rename(tmpKey, cfg.Files.Pubkey)
	if err != nil {
		log.Warn(err)
	}
}

// purgeSecring deletes old keys and counts active ones.  If no active keys
// are found, it triggers a generation.
func purgeSecring(secret *keymgr.Secring) (active int) {
	active, expiring, expired, purged := secret.Purge()
	log.Infof(
		"Key purge complete. Active=%d, Expiring=%d, Expired=%d, "+
			"Purged=%d",
		active,
		expiring,
		expired,
		purged,
	)
	return
}

// generateKeypair creates a new keypair and publishes it
func generateKeypair(secret *keymgr.Secring) {
	log.Info("Generating and advertising a new key pair")
	pub, sec := eccGenerate()
	keyidstr := secret.Insert(pub, sec)
	log.Infof("Generated new keypair with keyid: %s", keyidstr)
	// The secret first: a key must never be advertised before it's
	// stored.
	log.Info("Inserting Secret Key into Secring")
	secret.WriteSecret(keyidstr)
	log.Info("Writing new Public Key to disc")
	secret.WritePublic(pub, keyidstr)
}

// idLogExpire deletes old entries in the ID Log
func idLogExpire() {
	count, deleted, bad := IDDb.Expire()
	if bad > 0 {
		log.Warnf("ID Log: %d entries had an unreadable expiry date and were given a new one", bad)
	}
	log.Infof("ID Log: Expired=%d, Contains=%d", deleted, count)
}

// chunkClean expires entries from the chunk DB and deletes any stranded files
func chunkClean() {
	cret, cexp := ChunkDb.Expire()
	if cexp > 0 {
		log.Infof(
			"Chunk expiry complete. Retained=%d, Expired=%d\n",
			cret,
			cexp,
		)
	}
	cleanPoolTemp()
	fret, fdel := ChunkDb.Housekeep()
	if fdel > 0 {
		log.Infof(
			"Stranded chunk deletion: Retained=%d, Deleted=%d",
			fret,
			fdel,
		)
	}
}

// nagOperator prompts a remailer operator about poor practices.
func nagOperator() {
	if cfg.Mail.MessageDomain != "" && !validMessageDomain(cfg.Mail.MessageDomain) {
		log.Warnf(
			"mail.message_domain %q isn't a valid domain and is ignored. "+
				"Message-IDs use the domain of remailer.address.",
			cfg.Mail.MessageDomain,
		)
	}
	if usesSMTPRelay() && cfg.Mail.SMTPRelay == config.DefaultSMTPRelay {
		log.Warnf(
			"mail.smtp_relay is still the default %s, a server of the "+
				"upstream author that refuses to relay for other hosts "+
				"unless they're allowed there. Set smtp_relay to your own "+
				"mail server, or use mx_relay.",
			config.DefaultSMTPRelay,
		)
	}
	switch {
	case cfg.Mail.TorSocks == "" && cfg.Mail.OnionRelay:
		log.Warn("mail.onion_relay is ignored: .onion hosts can only be " +
			"reached through Tor. Set mail.tor_socks (e.g. 127.0.0.1:9050) " +
			"to deliver to them.")
	case cfg.Mail.TorSocks == "":
	case cfg.Mail.Outfile || strings.TrimSpace(cfg.Mail.Pipe) != "":
		log.Warn("mail.tor_socks has no effect with mail.pipe or mail.outfile.")
	default:
		if host, _, err := net.SplitHostPort(cfg.Mail.TorSocks); err == nil && !isLoopbackHost(host) {
			log.Warnf("mail.tor_socks %s isn't on this machine: the .onion "+
				"addresses this remailer mails to cross the network "+
				"unencrypted on the way to it.", cfg.Mail.TorSocks)
		}
	}
	if pipeReadsHeaders(cfg.Mail.Pipe) {
		log.Warnf(
			"mail.pipe %q reads the recipients from the headers (-t), "+
				"so yamn can't pass them: the block list doesn't apply "+
				"and Bcc recipients get nothing. Remove the -t; yamn "+
				"then passes the recipients as arguments.",
			cfg.Mail.Pipe,
		)
	}
	// By their numbers: they can have addresses of people in them.
	if lines := uselessBlocks(cfg.Files.DestBlock); len(lines) > 0 {
		log.Warnf("%s: %d line(s) block nobody, the first is line %d. "+
			"Each needs an address, @domain or @*.domain.",
			cfg.Files.DestBlock, len(lines), lines[0])
	}
	// Complain about excessively small loop values.
	if cfg.Pool.Loop < 60 {
		log.Warnf(
			"Loop time of %d is excessively low. Will loop "+
				"every 60 seconds. A higher setting is recommended.",
			cfg.Pool.Loop,
		)
	}
	// Complain about high pool rates.
	if cfg.Pool.Rate > 90 && !flag.Send {
		log.Warnf(
			"Your pool rate of %d is excessively high. Unless "+
				"testing, a lower setting is recommended.",
			cfg.Pool.Rate,
		)
	}
	// Complain about running a remailer with flag_send
	if flag.Send && flag.Remailer {
		log.Warnf(
			"Your remailer will flush the outbound pool every "+
				"%d seconds. Unless you're testing, this is "+
				"probably not what you want.",
			cfg.Pool.Loop,
		)
	}
}

// dbOpenError explains why the database what in file couldn't be opened.
// Each database can be open in one process only, so a lock held elsewhere
// almost always means a second remailer running with the same files.
func dbOpenError(what, file string, err error) string {
	if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
		return fmt.Sprintf("%s %s is locked by another process: is another yamn remailer running with these files? (%v)", what, file, err)
	}
	return fmt.Sprintf("Can't open the %s %s: %v", what, file, err)
}

// warnIDLogGone warns if there are keys, but no ID log yet: it was deleted or
// didn't come along to a new machine.
func warnIDLogGone(secret *keymgr.Secring) {
	if _, err := os.Stat(filepath.Join(cfg.Files.IDlog, "CURRENT")); secret.Count() > 0 && errors.Is(err, os.ErrNotExist) {
		log.Warnf("There is no ID log in %s, but this remailer isn't new. %s", cfg.Files.IDlog, idLogAdvice())
	}
}

// idLogAdvice says what a lost ID log means.
func idLogAdvice() string {
	return fmt.Sprintf("Without the old ID log, anyone who has a copy of a packet from the last %d days "+
		"can send it through again and see where it goes: see \"Backups and moving\" in yamn(1).", cfg.Remailer.MaxAge)
}

func createDirs() {
	var err error
	err = os.MkdirAll(cfg.Files.IDlog, 0700)
	if err != nil {
		log.Errorf(
			"Failed to create %s. %s",
			cfg.Files.IDlog,
			err,
		)
		os.Exit(1)
	}
	err = os.MkdirAll(cfg.Files.Pooldir, 0700)
	if err != nil {
		log.Errorf(
			"Failed to create %s. %s",
			cfg.Files.Pooldir,
			err,
		)
		os.Exit(1)
	}
	err = os.MkdirAll(cfg.Files.ChunkDB, 0700)
	if err != nil {
		log.Errorf(
			"Failed to create %s. %s",
			cfg.Files.ChunkDB,
			err,
		)
		os.Exit(1)
	}
	err = os.MkdirAll(cfg.Files.Maildir, 0700)
	if err != nil {
		log.Errorf(
			"Failed to create %s. %s",
			cfg.Files.Maildir,
			err,
		)
		os.Exit(1)
	}
	mdirnew := path.Join(cfg.Files.Maildir, "new")
	err = os.MkdirAll(mdirnew, 0700)
	if err != nil {
		log.Errorf("Failed to create %s. %s", mdirnew, err)
		os.Exit(1)
	}
	mdircur := path.Join(cfg.Files.Maildir, "cur")
	err = os.MkdirAll(mdircur, 0700)
	if err != nil {
		log.Errorf("Failed to create %s. %s", mdircur, err)
		os.Exit(1)
	}
	mdirtmp := path.Join(cfg.Files.Maildir, "tmp")
	err = os.MkdirAll(mdirtmp, 0700)
	if err != nil {
		log.Errorf("Failed to create %s. %s", mdirtmp, err)
		os.Exit(1)
	}
}

// checkNextHop verifies the next-hop address from an intermediate header.  It
// is set by the sender, so it must be a remailer in our public keyring and
// must not contain characters that could inject mail headers.
func checkNextHop(addr string) error {
	if addr == "" {
		return errors.New("next hop is empty")
	}
	for _, r := range addr {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("next hop contains control characters: %q", addr)
		}
	}
	if !strings.Contains(addr, "@") {
		return fmt.Errorf("next hop is not an email address: %q", addr)
	}
	if !Pubring.Known(addr) {
		return fmt.Errorf("next hop is not a known remailer: %s", addr)
	}
	return nil
}

// errDuplicatePacket is returned for a packet whose ID was already seen.
// That's usually another copy of the same message (clients send 2 copies by
// default and share the packet ID so it's delivered once); it can't be told
// apart from a replay, and both are simply dropped.
var errDuplicatePacket = errors.New("packet ID collision")

// replayLogDays returns how many days packet IDs are kept in the ID log.  A
// packet is accepted until it's max_age days old, so its ID must be kept at
// least max_age+1 days (it may arrive at the very start of its stamp day).
// Shorter settings would let a packet be replayed after its ID has expired,
// so they're raised to max_age+2, a day of margin.
func replayLogDays() int {
	minimum := cfg.Remailer.MaxAge + 1
	if cfg.Remailer.IDexp >= minimum {
		return cfg.Remailer.IDexp
	}
	days := cfg.Remailer.MaxAge + 2
	log.Warnf(
		"remailer.id_expire (%d days) must be at least remailer.max_age+1 (%d) "+
			"to prevent replays. Using %d days.",
		cfg.Remailer.IDexp,
		minimum,
		days,
	)
	return days
}

// decodeSafely runs decodeMsg and turns a panic into an error.  Received
// messages come from untrusted senders, so a bug triggered by one message
// must drop that message instead of stopping the remailer.
func decodeSafely(rawMsg []byte, secret *keymgr.Secring) (err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Errorf("Recovered from panic while decoding message: %v\n%s", r, debug.Stack())
			err = fmt.Errorf("message decode panicked: %v", r)
		}
	}()
	return decodeMsg(rawMsg, secret)
}

// decodeMsg is the actual YAMN message decoder.  It's output is always a
// pooled file, either in the Inbound or Outbound queue.
func decodeMsg(rawMsg []byte, secret *keymgr.Secring) (err error) {

	// At this point, rawMsg should always be messageBytes in length
	err = lenCheck(len(rawMsg), messageBytes)
	if err != nil {
		log.Error(err)
		return
	}

	d := newDecMessage(rawMsg)
	// Extract the top header
	header := newDecodeHeader(d.getHeader())
	recipientKeyID := header.getRecipientKeyID()
	recipientSK, err := secret.GetSK(recipientKeyID)
	if err != nil {
		log.Warnf("Failed to ascertain Recipient SK: %s", err)
		return
	}
	header.setRecipientSK(recipientSK)

	slotDataBytes, packetVersion, err := header.decode()
	if err != nil {
		log.Warnf("Header decode failed: %s", err)
		return
	}
	switch packetVersion {
	case 2:
		err = decodeV2(d, slotDataBytes)
	default:
		err = fmt.Errorf("cannot decode packet version %d", packetVersion)
	}
	return
}

func decodeV2(d *decMessage, slotDataBytes []byte) (err error) {
	// Convert the raw Slot Data Bytes to meaningful slotData.
	slotData := decodeSlotData(slotDataBytes)
	if !d.testAntiTag(slotData.getTagHash()) {
		log.Warn("Anti-tag digest mismatch")
		return
	}
	if slotData.ageTimestamp() > cfg.Remailer.MaxAge {
		log.Warnf(
			"Max packet age in days exceeded. Age=%d, Max=%d",
			slotData.ageTimestamp(),
			cfg.Remailer.MaxAge,
		)
		return
	}
	if slotData.ageTimestamp() < 0 {
		log.Warn("Packet timestamp is in the future. Rejecting")
		return
	}
	// Test uniqueness of packet ID.  This runs after the checks above, so a
	// tampered or expired copy can't record the ID and get the genuine
	// packet rejected as a replay.
	unique, err := IDDb.Unique(slotData.getPacketID())
	if err != nil {
		return dbWriteError("ID log", err)
	}
	if !unique {
		err = errDuplicatePacket
		return
	}
	defer func() {
		// A local write failure isn't the packet's fault.  Forget its ID,
		// so the copy that's kept can be processed again.
		if errors.Is(err, errPoolWrite) {
			if ferr := IDDb.Forget(slotData.getPacketID()); ferr != nil {
				dbFailed = true
				unforgotten = append(unforgotten, slotData.getPacketID())
			}
		}
	}()
	if slotData.getPacketType() == 0 {
		d.shiftHeaders()
		// Decode Intermediate
		inter := decodeIntermediate(slotData.packetInfo)
		d.decryptAll(slotData.aesKey, inter.aesIV12)
		/*
			The following conditional tests if we are the next hop
			in addition to being the current hop.  If we are, then
			it's better to store the message in the inbound pool.
			This prevents it being emailed back to us.
		*/
		if inter.getNextHop() == cfg.Remailer.Address {
			log.Info(
				"Message loops back to us.",
				"Storing in pool instead of sending it.")
			if _, err = writePoolFile("i", d.getPayload()); err != nil {
				log.Warnf("Failed to write to pool: %s", err)
				return
			}
			stats.outLoop.Add(1)
		} else {
			if err = checkNextHop(inter.getNextHop()); err != nil {
				err = fmt.Errorf("refusing to forward: %w", err)
				return
			}
			if err = writeMessageToPool(inter.getNextHop(), d.getPayload()); err != nil {
				return
			}
			stats.outYamn.Add(1)
			// Decide if we want to inject a dummy
			if !flag.NoDummy && crandom.Dice() < 55 {
				dummy()
				stats.outDummy.Add(1)
			}
		} // End of local or remote delivery
	} else if slotData.getPacketType() == 1 {
		// Decode Exit
		final := decodeFinal(slotData.packetInfo)
		if err = final.validate(); err != nil {
			err = fmt.Errorf("invalid exit header: %w", err)
			return
		}
		if final.getDeliveryMethod() == 255 {
			log.Trace("Discarding dummy message")
			stats.inDummy.Add(1)
			return
		}
		// Decrypt the payload body
		// This could be done under Delivery Method 0 but, future
		// delivery methods (other than dummies) will require a
		// decrypted body.
		plain := d.decryptBody(
			slotData.getAesKey(),
			final.getAesIV(),
			final.getBodyBytes(),
		)
		// Test delivery methods
		switch final.getDeliveryMethod() {
		case 0:
			stats.inYamn.Add(1)
			if !cfg.Remailer.Exit {
				if final.numChunks == 1 {
					// Need to randhop as we're not an exit
					// remailer
					err = randhop(plain)
				} else {
					log.Warn(
						"Randhopping doesn't support " +
							"multi-chunk messages. As " +
							"per Mixmaster, this " +
							"message will be dropped.",
					)
				}
				return
			}
			err = smtpMethod(plain, final)
		default:
			log.Warnf(
				"Unsupported Delivery Method: %d",
				final.getDeliveryMethod(),
			)
			return
		}
	} else {
		log.Warnf(
			"Unknown Packet Type: %d",
			slotData.getPacketType(),
		)
		return
	}
	return
}

// smtpMethod is concerned with final-hop processing.
func smtpMethod(plain []byte, final *slotFinal) (err error) {
	// remailer.max_size limits the size of delivered messages (0 = none).
	limit := cfg.Remailer.MaxSize * 1024
	if final.getNumChunks() == 1 {
		if limit > 0 && len(plain) > limit {
			err = fmt.Errorf("message of %d bytes exceeds max_size of %d kB", len(plain), cfg.Remailer.MaxSize)
			return
		}
		// If this is a single chunk message, pool it and get out.
		if _, err = writePlainToPool(plain, "m"); err != nil {
			return
		}
		stats.outPlain.Add(1)
		return
	}
	// Every chunk but the last is maxFragLength bytes, so a message whose
	// other chunks already exceed the limit can be rejected now, before its
	// chunks fill the pool.  The exact size is checked when it's assembled.
	if limit > 0 && (final.getNumChunks()-1)*maxFragLength >= limit {
		err = fmt.Errorf("message of %d chunks exceeds max_size of %d kB", final.getNumChunks(), cfg.Remailer.MaxSize)
		return
	}
	// Fetch the chunks info from the DB for the given message ID
	chunks := ChunkDb.Get(final.getMessageID(), final.getNumChunks())
	// A stored record from an earlier chunk must agree with this header,
	// otherwise the chunk number below could index outside it.
	if len(chunks) != final.getNumChunks() {
		err = fmt.Errorf(
			"chunk count mismatch for MsgID %x: header says %d, stored record has %d",
			final.getMessageID(),
			final.getNumChunks(),
			len(chunks),
		)
		return
	}
	// We're an exit and this is a multi-chunk message
	// This saves losts of -1's as slices start at 0 and chunks at 1
	cslot := final.getChunkNum() - 1
	var chunkFilename string
	insert := func() error {
		err := ChunkDb.Insert(final.getMessageID(), chunks)
		if err == nil {
			return nil
		}
		// The packet is processed again and stores its chunk again.
		if chunkFilename != "" {
			poolDelete(chunkFilename)
		}
		return dbWriteError("chunk database", err)
	}
	// Keep the first copy of a chunk.  Storing another one would orphan
	// the first file and extend the record's life.
	if chunks[cslot] != "" {
		log.Infof(
			"Duplicate chunk %d in MsgID %x, keeping the first copy",
			final.getChunkNum(),
			final.getMessageID(),
		)
		if !IsPopulated(chunks) {
			return
		}
		// The record is complete, so an earlier assembly failed.
		// Try again below.
	} else {
		// Limit the space taken by messages that never complete.  A
		// chunk that completes its message is always accepted, as
		// assembling it frees space.  Otherwise older partial messages
		// make room, so messages that never complete can't block new
		// ones until they expire.  Chunk files without a record (after
		// a crash) don't cost any message if dropping all records still
		// wouldn't make room.
		if cfg.Remailer.ChunkLimit > 0 && countEmpty(chunks) > 1 {
			if n := ChunkDb.Count(); n >= cfg.Remailer.ChunkLimit {
				if !ChunkDb.EvictOldest(final.getMessageID(), n-cfg.Remailer.ChunkLimit+1) {
					err = fmt.Errorf("refusing chunk: %d partial chunks stored, chunk_limit is %d", n, cfg.Remailer.ChunkLimit)
					return
				}
			}
		}
		if chunkFilename, err = writePlainToPool(plain, "p"); err != nil {
			return
		}
		log.Tracef(
			"Pooled partial chunk. MsgID=%x, Num=%d, "+
				"Parts=%d, Filename=%s",
			final.getMessageID(),
			final.getChunkNum(),
			final.getNumChunks(),
			chunkFilename,
		)
		// Insert the new chunk into the slice
		chunks[cslot] = chunkFilename
	}
	log.Tracef(
		"Chunk state: %s",
		strings.Join(chunks, ","),
	)
	// Test if all chunk slots are populated
	if IsPopulated(chunks) {
		if size := ChunkDb.AssembledSize(chunks); limit > 0 && size > limit {
			ChunkDb.DeleteItems(chunks)
			ChunkDb.Delete(final.getMessageID())
			err = fmt.Errorf("assembled message of %d bytes exceeds max_size of %d kB", size, cfg.Remailer.MaxSize)
			return
		}
		var newPoolFile string
		newPoolFile, err = ChunkDb.Assemble(chunks)
		if err != nil {
			// Keep the record and its chunks.  After a write error
			// the packet is processed again; otherwise they expire
			// after chunk_expire days.
			err = fmt.Errorf("chunk assembly failed: %w", err)
			if ierr := insert(); ierr != nil {
				err = ierr
			}
			return
		}
		log.Tracef("Assembled chunked message into %s", newPoolFile)
		// Now the message is assembled into the Pool, the DB record
		// can be deleted
		ChunkDb.Delete(final.getMessageID())
		stats.outPlain.Add(1)
	} else {
		// Write the updated chunk status to
		// the DB
		err = insert()
	}
	return
}

// randhop is a simplified client function that does single-hop encodings.
// Only a failure to pool the result is returned; other problems drop the
// message.
func randhop(plainMsg []byte) error {
	if len(plainMsg) == 0 {
		log.Info("Zero-byte message during randhop, ignoring it.")
		return nil
	}
	// Make a single hop chain with a random node
	inChain := []string{"*"}
	final := newSlotFinal()
	chain, err := makeChain(inChain)
	if err != nil {
		log.Warn(err)
		return nil
	}
	sendTo := chain[0]
	if len(chain) != 1 {
		err = fmt.Errorf("randhop chain must be single hop.  Got=%d", len(chain))
		panic(err)
	}
	log.Tracef("Performing a random hop to Exit Remailer: %s.", chain[0])
	yamnMsg, err := encodeMsg(plainMsg, chain, *final)
	if err != nil {
		log.Warnf("Randhop failed, message dropped: %s", err)
		return nil
	}
	if err = writeMessageToPool(sendTo, yamnMsg); err != nil {
		return err
	}
	stats.outRandhop.Add(1)
	return nil
}

// remailerFoo responds to requests for remailer-* info
func remailerFoo(subject, from string) (err error) {
	// Reply to the bare address: the From header usually includes a display
	// name ("Alice <alice@example.org>"), which isn't a valid SMTP recipient.
	fromAddr, err := mail.ParseAddress(from)
	if err != nil {
		log.Tracef("remailer-* request with invalid From %q: %s", from, err)
		err = errors.New("ignoring a remailer-* request with an invalid From")
		return
	}
	sender := fromAddr.Address
	if !validRecipient(sender) {
		err = errors.New("ignoring remailer-* request from an address that can't be replied to safely")
		return
	}
	// The From header can be forged, so reply at most once a day per address.
	if !fooReplies.allowed(sender) {
		log.Tracef("already replied to %s today, ignoring %q", sender, subject)
		err = errors.New("ignoring a remailer-* request: already replied to this sender today")
		return
	}
	// Addresses on the destination block list get no replies either.  If
	// the list can't be read, don't reply.
	blockList, err := readDestBlock(cfg.Files.DestBlock)
	if err != nil {
		err = fmt.Errorf("ignoring a remailer-* request: unable to read destination block list: %w", err)
		return
	}
	if destBlocked(blockList, sender) {
		log.Tracef("%s is on the destination block list, ignoring %q", sender, subject)
		err = errors.New("ignoring a remailer-* request: the sender is on the destination block list")
		return
	}
	m := quickmail.NewMessage()
	m.Set("From", cfg.Remailer.Address)
	m.Set("To", sender)
	m.Set("Date", time.Now().UTC().Format(rfc5322date))
	m.Set("Message-ID", messageID())
	m.Set("MIME-Version", "1.0")
	m.Set("Content-Type", "text/plain; charset=UTF-8")
	if strings.HasPrefix(subject, "remailer-key") {
		// remailer-key
		log.Tracef("remailer-key request from %s", sender)
		m.Set("Subject", fmt.Sprintf("Remailer key for %s", cfg.Remailer.Name))
		m.Filename = cfg.Files.Pubkey
		m.Prefix = "Here is the Mixmaster key:\n\n=-=-=-=-=-=-=-=-=-=-=-="
	} else if strings.HasPrefix(subject, "remailer-conf") {
		// remailer-conf
		log.Tracef("remailer-conf request from %s", sender)
		m.Set(
			"Subject",
			fmt.Sprintf("Capabilities of the %s remailer", cfg.Remailer.Name))
		m.Text(fmt.Sprintf("Remailer-Type: Mixmaster %s\n", version))
		m.Text("Supported Formats:\n   Mixmaster\n")
		m.Text(fmt.Sprintf("Pool size: %d\n", cfg.Pool.Size))
		if cfg.Remailer.MaxSize > 0 {
			m.Text(fmt.Sprintf("Maximum message size: %d kB\n", cfg.Remailer.MaxSize))
		} else {
			m.Text("Maximum message size: unlimited\n")
		}
		if cfg.Mail.MaxRecipients > 0 {
			m.Text(fmt.Sprintf("Maximum recipients: %d\n", cfg.Mail.MaxRecipients))
		} else {
			m.Text("Maximum recipients: unlimited\n")
		}
		if cfg.Remailer.Exit {
			m.Text("The following header lines will be passed on, all others are filtered:\n")
			for _, h := range passedHeaders() {
				m.Text("   " + h + "\n")
			}
		}
		if cfg.Remailer.Exit && cfg.News.Server != "" {
			m.Text(fmt.Sprintf("News posting (Newsgroups header, no To, Cc or Bcc) to: %s\n",
				strings.Join(cfg.News.Groups, " ")))
			m.Text(fmt.Sprintf("Maximum crossposts: %d, article size: %d kB, articles a day: %d (0 = unlimited)\n",
				cfg.News.MaxCrossposts, cfg.News.MaxSize, cfg.News.MaxPerDay))
		}
		m.Text(
			fmt.Sprintf("\n$remailer{\"%s\"} = \"<%s>",
				cfg.Remailer.Name, cfg.Remailer.Address))
		if !cfg.Remailer.Exit {
			m.Text(" middle")
		}
		packetVersions := []string{"v2"}
		for _, v := range packetVersions {
			m.Text(fmt.Sprintf(" %s", v))
		}
		m.Text("\";\n")
		m.Text("\nSUPPORTED MIXMASTER (TYPE II) REMAILERS")
		var pubList []string
		pubList, err := keymgr.Headers(cfg.Files.Pubring)
		if err != nil {
			log.Infof("Could not read %s", cfg.Files.Pubring)
		} else {
			m.List(pubList)
		}
	} else if strings.HasPrefix(subject, "remailer-adminkey") {
		// remailer-adminkey
		log.Tracef("remailer-adminkey request from %s", sender)
		m.Set(
			"Subject",
			fmt.Sprintf("Admin key for the %s remailer", cfg.Remailer.Name))
		m.Filename = cfg.Files.Adminkey
	} else if strings.HasPrefix(subject, "remailer-help") {
		// remailer-help
		log.Tracef("remailer-help request from %s", sender)
		m.Set(
			"Subject",
			fmt.Sprintf("Your help request for the %s Anonymous Remailer",
				cfg.Remailer.Name))
		m.Filename = cfg.Files.Help
	} else {
		log.Tracef("unknown remailer-* request %q", subject)
		err = errors.New("ignoring an unknown remailer-* request")
		return
	}
	var msg []byte
	msg, err = m.Compile()
	if err != nil {
		log.Infof("Unable to build the remailer-* reply: %s", err)
		return
	}
	// The reply is sent from the pool, so a slow mail server can't hold up
	// the processing of incoming mail.
	if err = writeReplyToPool(msg); err != nil {
		log.Tracef("unable to pool the reply to %q", subject)
		err = fmt.Errorf("unable to pool the remailer-* reply: %w", err)
		return
	}
	// Count the reply only after it's pooled, before it's sent.  Its address
	// may belong to a mail server that never answers, and each request would
	// cost a send.
	if rerr := fooReplies.record(sender); rerr != nil {
		log.Warnf("Saving the remailer-* reply limit: %s", rerr)
	}
	return
}
