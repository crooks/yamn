package main

import (
	"fmt"
	stdlog "log"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/Masterminds/log-go"
	"github.com/crooks/jlog"
	loglevel "github.com/crooks/log-go-level"
	"github.com/crooks/yamn/config"
	"github.com/crooks/yamn/idlog"
	"github.com/crooks/yamn/keymgr"
	"github.com/luksen/maildir"
)

const (
	// upstreamVersion is the crooks/yamn release this fork is based on.  It
	// is the version in every encrypted mail (Subject and Remailer-Type), so
	// mails sent with this fork look like those of upstream yamn and don't
	// single out its users.
	upstreamVersion string = "0.2.7"
	// version identifies this build: the upstream version plus "+gw<N>",
	// the N-th release of the go-while fork on top of it.  It's shown by
	// --version, in a remailer's key header and in its remailer-conf reply.
	version        string = upstreamVersion + "+gw1"
	dayLength      int    = 24 * 60 * 60 // Day in seconds
	maxFragLength         = 17910
	maxCopies             = 10 // OmniMix sends 6 to 8 by default
	base64LineWrap        = 64
	rfc5322date           = "Mon, 2 Jan 2006 15:04:05 -0700"
	shortdate             = "2 Jan 2006"
	// exTempFail is EX_TEMPFAIL from <sysexits.h>: an MTA queues and retries
	// the mail instead of bouncing it (see also config.Flags.StartFailed).
	exTempFail = 75
)

var (
	// flags - Command line flags
	flag *config.Flags
	// cfg - Config parameters
	cfg *config.Config
	// Pubring - Public Keyring
	Pubring *keymgr.Pubring
	// IDDb - Message ID log (replay protection)
	IDDb *idlog.IDLog
	// ChunkDb - Chunk database
	ChunkDb *Chunk
)

func main() {
	var err error
	flag, cfg = config.GetCfg()
	if flag.Version {
		fmt.Println(version)
		os.Exit(0)
	}
	if w := checkPrivileged(flag.IAmRoot); w != "" {
		cfg.Warnings = append(cfg.Warnings, w)
	}
	// If the debug flag is set, print the config and exit
	if flag.Debug {
		if cfg.Files.Config != "" {
			fmt.Printf("# Config file: %s\n", cfg.Files.Config)
		}
		for _, w := range cfg.Warnings {
			fmt.Fprintln(os.Stderr, "Warning:", w)
		}
		y, err := cfg.Debug()
		if err != nil {
			fmt.Printf("Debugging Error: %s\n", err)
			os.Exit(1)
		}
		fmt.Printf("%s\n", y)
		os.Exit(0)
	}

	// Set up logging
	loglevel, err := loglevel.ParseLevel(cfg.General.Loglevel)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: Unknown loglevel\n", cfg.General.Loglevel)
		os.Exit(flag.StartFailed())
	}
	// If we're logging to a file, open the file and redirect output to it
	if cfg.General.LogToFile && cfg.General.LogToJournal {
		fmt.Fprintln(os.Stderr, "Cannot log to file and journal")
		os.Exit(flag.StartFailed())
	} else if cfg.General.LogToFile {
		logfile = &rotatedFile{name: cfg.Files.Logfile}
		if err := logfile.open(); err != nil {
			fmt.Fprintf(os.Stderr, "%s: Error opening logfile: %v\n", cfg.Files.Logfile, err)
			os.Exit(flag.StartFailed())
		}
		stdlog.SetOutput(logfile)
		log.Current = log.StdLogger{Level: loglevel}
	} else if cfg.General.LogToJournal {
		log.Current = jlog.NewJournal(loglevel)
	} else {
		log.Current = log.StdLogger{Level: loglevel}
	}

	// Inform the user which (if any) config file was used.
	if cfg.Files.Config != "" {
		log.Infof("Using config file: %s", cfg.Files.Config)
	} else {
		log.Warn("No config file was found. Resorting to defaults")
	}
	for _, w := range cfg.Warnings {
		log.Warn(w)
	}
	if local, ok := config.IgnoredLocalConfig(cfg.Files.Config); ok {
		log.Warnf(
			"Ignoring %s: yamn no longer reads yamn.yml from the current "+
				"directory. Use --config %s to use it.",
			local, local,
		)
	}
	for _, w := range cfg.PathWarnings() {
		log.Warn(w)
	}

	if !flag.Client && !flag.Remailer && !flag.Stdin &&
		(len(flag.Args) > 0 || flag.To != "" || flag.Subject != "" || flag.Chain != "" && !flag.Dummy) {
		// The message would be ignored, and with --send nobody would notice.
		fmt.Fprintln(os.Stderr, "A message file, recipient, subject or chain needs --mail")
		os.Exit(2)
	}

	// Setup complete, time to do some work
	if pinCommandRequested() {
		exitOnPinCommand()
	}
	notImported := 0
	if flag.Client {
		mixprep()
	} else if flag.Import {
		if err := os.MkdirAll(cfg.Files.Pooldir, 0700); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		imported, errs := importMails(os.Stdin)
		for _, err := range errs {
			fmt.Fprintf(os.Stderr, "Not imported: %s\n", err)
		}
		fmt.Fprintf(os.Stderr, "Imported %d mails into the pool\n", imported)
		notImported = len(errs)
	} else if flag.Stdin {
		stdin, err := readIncoming(os.Stdin)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(exTempFail)
		}
		if _, err := deliverToMaildir(maildir.Dir(cfg.Files.Maildir), stdin); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(exTempFail)
		}
	} else if flag.Remailer {
		err = loopServer()
		if err != nil {
			panic(err)
		}
		if cfg.Remailer.Daemon || flag.Daemon {
			return
		}
	} else if flag.Dummy {
		injectDummy()
	} else if flag.Refresh {
		if len(cfg.Urls.Pingers) == 0 {
			fmt.Printf("Keyring refresh: from=%s, to=%s\n", cfg.Urls.Pubring, cfg.Files.Pubring)
			fmt.Printf("Stats refresh: from=%s, to=%s\n", cfg.Urls.Mlist2, cfg.Files.Mlist2)
		} else {
			fmt.Printf(
				"Keyring and stats refresh: from %d pingers, to=%s and %s\n",
				len(cfg.Urls.Pingers), cfg.Files.Pubring, cfg.Files.Mlist2,
			)
		}
		// Errors are logged as warnings.
		refreshKeyring(true)
	}
	if flag.Send {
		// Flush the outbound pool
		err := poolOutboundSend()
		n := stats.outDropped.Load()
		if n > 0 && !flag.Remailer {
			fmt.Fprintf(os.Stderr, "%d of the mails in the pool were too old or refused for good, and are deleted\n", n)
		}
		if (err != nil || n > 0) && !flag.Remailer {
			os.Exit(1)
		}
	}
	if notImported > 0 {
		os.Exit(1)
	}
}

// logfile is the log file, if yamn has one.
var logfile *rotatedFile

// rotatedFile is a log file that can be opened again under its name, after
// logrotate has given the old one another.
type rotatedFile struct {
	name string
	sync.Mutex
	f *os.File
}

// open opens the file (again).  If that fails, the old one stays in use.
func (r *rotatedFile) open() error {
	f, err := openLogFile(r.name)
	if err != nil {
		return err
	}
	r.Lock()
	defer r.Unlock()
	if r.f != nil {
		r.f.Close()
	}
	r.f = f
	return nil
}

func (r *rotatedFile) Write(p []byte) (int, error) {
	r.Lock()
	defer r.Unlock()
	return r.f.Write(p)
}

// reopenOnHangup has a daemon open its log file again on SIGHUP, which would
// end it otherwise.
func reopenOnHangup() {
	if logfile == nil {
		return
	}
	hangup := make(chan os.Signal, 1)
	signal.Notify(hangup, syscall.SIGHUP)
	go func() {
		for range hangup {
			if err := logfile.open(); err != nil {
				log.Warnf("Opening the log file again: %s", err)
			}
		}
	}()
}
// openLogFile opens the log file for appending.  A new one is only readable
// by its owner: logs can show when mail was sent and to which remailer.
func openLogFile(name string) (*os.File, error) {
	return os.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0600)
}
