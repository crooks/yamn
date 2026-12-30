package main

import (
	"errors"
	"io"
	"net/mail"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// clientExitChild runs the test named name again in a child process, with
// YAMN_EXIT_CHILD set to a new pool directory, for client code that ends
// with os.Exit.  It returns the output, the number of packets pooled and
// the error from the child (nil for exit status 0).
func clientExitChild(t *testing.T, name string) (string, int, error) {
	t.Helper()
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^"+name+"$")
	cmd.Env = append(os.Environ(), "YAMN_EXIT_CHILD="+dir)
	out, err := cmd.CombinedOutput()
	return string(out), len(poolFiles(t, dir, "m")), err
}

// clientExitMessage makes msg the client's input file.
func clientExitMessage(t *testing.T, msg string) {
	t.Helper()
	msgFile := filepath.Join(t.TempDir(), "message.txt")
	if err := os.WriteFile(msgFile, []byte(msg), 0600); err != nil {
		t.Fatal(err)
	}
	flag.Args = []string{msgFile}
}

// TestClientChainErrorExitStatus checks that a chain that can't be built
// (an unknown remailer) ends the client with exit status 1, not 0.
func TestClientChainErrorExitStatus(t *testing.T) {
	if dir := os.Getenv("YAMN_EXIT_CHILD"); dir != "" {
		setupRandomExits(t)
		cfg.Urls.Fetch = false
		cfg.Files.Pooldir = dir
		flag.Chain = "nosuchremailer,*"
		flag.Copies = 1
		clientExitMessage(t, "To: alice@example.invalid\n\nHello\n")
		mixprep()
		os.Exit(0)
	}
	out, pooled, err := clientExitChild(t, "TestClientChainErrorExitStatus")
	if err == nil || pooled != 0 {
		t.Errorf("Unknown remailer: want exit status 1 and nothing pooled, got %v, %d pooled\n%s", err, pooled, out)
	}
}

// TestClientImportFailureExitStatus checks that a missing keyring ends the
// client with exit status 1.
func TestClientImportFailureExitStatus(t *testing.T) {
	if dir := os.Getenv("YAMN_EXIT_CHILD"); dir != "" {
		setupTestConfig(t)
		cfg.Urls.Fetch = false
		cfg.Files.Pooldir = dir
		cfg.Files.Pubring = filepath.Join(dir, "missing.mix")
		clientExitMessage(t, "To: alice@example.invalid\n\nHello\n")
		mixprep()
		os.Exit(0)
	}
	out, _, err := clientExitChild(t, "TestClientImportFailureExitStatus")
	if err == nil {
		t.Errorf("Missing pubring: want exit status 1, got 0\n%s", out)
	}
}

// TestClientDummyFailureExitStatus checks that a dummy that can't be built
// after the message was pooled is only a warning: the client exits 0, so
// the user doesn't send the message again.
func TestClientDummyFailureExitStatus(t *testing.T) {
	if dir := os.Getenv("YAMN_EXIT_CHILD"); dir != "" {
		middle, exits := setupRandomExits(t)
		if err := Pubring.ImportStats(); err != nil {
			t.Fatal(err)
		}
		cfg.Urls.Fetch = false
		cfg.Files.Pooldir = dir
		cfg.Stats.Relfinal = 100.1 // No random exit qualifies, for the dummy
		cfg.Stats.Chain = middle.name + "," + exits[0].name
		flag.Copies = 1
		clientExitMessage(t, "To: alice@example.invalid\n\nHello\n")
		mixprep()
		dummy() // What mixprep does with probability 80/256
		os.Exit(0)
	}
	out, pooled, err := clientExitChild(t, "TestClientDummyFailureExitStatus")
	if err != nil || pooled != 1 {
		t.Errorf("Failed dummy: want exit status 0 and the message pooled, got %v, %d pooled\n%s", err, pooled, out)
	}
}

// TestClientNoRecipient checks that a message without a To, Cc or Bcc
// address is refused instead of being sent and dropped at the exit.
func TestClientNoRecipient(t *testing.T) {
	if dir := os.Getenv("YAMN_EXIT_CHILD"); dir != "" {
		_, exit := setupRoundTrip(t)
		cfg.Urls.Fetch = false
		cfg.Files.Pooldir = dir
		flag.Chain = exit.address
		flag.Copies = 1
		clientExitMessage(t, "Subject: hi\nTo: not an address\n\nno recipient\n")
		mixprep()
		os.Exit(0)
	}
	out, pooled, err := clientExitChild(t, "TestClientNoRecipient")
	if err == nil || pooled != 0 || !strings.Contains(out, "No recipient") {
		t.Errorf("No recipient: want exit status 1 and nothing pooled, got %v, %d pooled\n%s", err, pooled, out)
	}
}

func TestHasRecipient(t *testing.T) {
	for _, tt := range []struct {
		head string
		want bool
	}{
		{"Subject: x\n", false},
		{"To: bob\n", false},
		{"To: bob@example.invalid\n", true},
		{"Cc: Bob <bob@example.invalid>\n", true},
		{"Bcc: bob@example.invalid\n", true},
	} {
		msg, err := mail.ReadMessage(strings.NewReader(tt.head + "\nbody\n"))
		if err != nil {
			t.Fatal(err)
		}
		if got := hasRecipient(msg.Header); got != tt.want {
			t.Errorf("%q: hasRecipient = %v, want %v", tt.head, got, tt.want)
		}
	}
}

// TestClientEmptyRecipient checks that a recipient argument that is empty, as
// from a script with a variable that isn't set, is refused: the message would
// go to the address in its own To header.
func TestClientEmptyRecipient(t *testing.T) {
	if dir := os.Getenv("YAMN_EXIT_CHILD"); dir != "" {
		_, exit := setupRoundTrip(t)
		cfg.Urls.Fetch = false
		cfg.Files.Pooldir = dir
		flag.Chain = exit.address
		flag.Copies = 1
		clientExitMessage(t, "To: alice@example.invalid\n\nHello\n")
		flag.Args = []string{"", flag.Args[0]}
		mixprep()
		os.Exit(0)
	}
	out, pooled, err := clientExitChild(t, "TestClientEmptyRecipient")
	if err == nil || pooled != 0 || !strings.Contains(out, "recipient is empty") {
		t.Errorf("want exit status 1 and nothing pooled, got %v, %d pooled\n%s", err, pooled, out)
	}
}

// TestClientTooManyArgs checks that a third argument is an error instead
// of being ignored.
func TestClientTooManyArgs(t *testing.T) {
	if dir := os.Getenv("YAMN_EXIT_CHILD"); dir != "" {
		_, exit := setupRoundTrip(t)
		cfg.Urls.Fetch = false
		cfg.Files.Pooldir = dir
		flag.Chain = exit.address
		flag.Copies = 1
		clientExitMessage(t, "To: alice@example.invalid\n\nHello\n")
		flag.Args = []string{"bob@example.invalid", flag.Args[0], "extra"}
		mixprep()
		os.Exit(0)
	}
	out, pooled, err := clientExitChild(t, "TestClientTooManyArgs")
	if err == nil || pooled != 0 || !strings.Contains(out, "Too many arguments") {
		t.Errorf("Three arguments: want exit status 1 and nothing pooled, got %v, %d pooled\n%s", err, pooled, out)
	}
}

func TestParseChain(t *testing.T) {
	for _, tt := range []struct {
		in   string
		want []string // nil: an error
	}{
		{"*,*,*", []string{"*", "*", "*"}},
		{"*, *", []string{"*", "*"}},
		{" alpha , *", []string{"alpha", "*"}},
		{"*,,*", nil},
		{"", nil},
		{" ", nil},
		{"*,", nil},
	} {
		got, err := parseChain(tt.in)
		if (err != nil) != (tt.want == nil) || !slices.Equal(got, tt.want) {
			t.Errorf("parseChain(%q) = %q, %v; want %q", tt.in, got, err, tt.want)
		}
	}
}

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

// TestClientBodyReadError checks that a read error while reading the message
// body ends the client with exit status 1 instead of sending a truncated
// message.
func TestClientBodyReadError(t *testing.T) {
	if os.Getenv("YAMN_EXIT_CHILD") != "" {
		setupTestConfig(t)
		r := io.MultiReader(strings.NewReader("To: alice@example.invalid\n\nfirst part"), failReader{})
		_ = readMessage(r, "test")
		os.Exit(0)
	}
	out, _, err := clientExitChild(t, "TestClientBodyReadError")
	if err == nil || !strings.Contains(out, "Error reading message") {
		t.Errorf("Body read error: want exit status 1 with error message, got %v\n%s", err, out)
	}
}

// TestClientChainWithSpaces sends a message with --chain "*, exit".
func TestClientChainWithSpaces(t *testing.T) {
	_, exits := setupRandomExits(t)
	cfg.Urls.Fetch = false
	cfg.Files.Pooldir = t.TempDir()
	flag.Chain = "*, " + exits[0].name
	flag.Copies = 1
	clientExitMessage(t, "To: alice@example.invalid\n\nHello\n")
	mixprep()
	if n := len(poolFiles(t, cfg.Files.Pooldir, "m")); n != 1 {
		t.Errorf("Chain with a space: %d packets pooled, want 1", n)
	}
}

// TestClientNamedMiddleMultiChunk checks that a multi-chunk message whose
// last hop is a named middle remailer is refused before anything is pooled,
// while a single-chunk message to the same middle remailer is still pooled.
func TestClientNamedMiddleMultiChunk(t *testing.T) {
	if dir := os.Getenv("YAMN_EXIT_CHILD"); dir != "" {
		middle, _ := setupRandomExits(t)
		cfg.Urls.Fetch = false
		cfg.Files.Pooldir = dir
		flag.Chain = middle.name
		flag.Copies = 1
		clientExitMessage(t, "To: alice@example.invalid\n\n"+strings.Repeat("x", maxFragLength))
		mixprep()
		os.Exit(0)
	}
	out, pooled, err := clientExitChild(t, "TestClientNamedMiddleMultiChunk")
	if err == nil || pooled != 0 || !strings.Contains(out, "middle") {
		t.Errorf("Multi-chunk to named middle: want exit status 1, nothing pooled and hop named, got %v, %d pooled\n%s", err, pooled, out)
	}

	middle, _ := setupRandomExits(t)
	cfg.Urls.Fetch = false
	cfg.Files.Pooldir = t.TempDir()
	flag.Chain = middle.name
	flag.Copies = 1
	clientExitMessage(t, "To: alice@example.invalid\n\nshort\n")
	mixprep()
	if n := len(poolFiles(t, cfg.Files.Pooldir, "m")); n != 1 {
		t.Errorf("Single chunk to named middle: %d packets pooled, want 1", n)
	}
}

// TestClientRecipientExitStatus checks that the client refuses recipients
// that aren't addresses, instead of leaving them to an exit, which could post
// the message as news, and a line break in --to or --subject, which would
// start another header.
func TestClientRecipientExitStatus(t *testing.T) {
	const news = "Newsgroups: alt.test\n"
	tests := []struct {
		to, subject, headers string
		ok                   bool
	}{
		{"alice@example.invalid", "hi", news, true},
		{"", "", news, true},
		{"", "", news + "To: undisclosed-recipients:;\n", true},
		{"bob", "", news, false},
		{"", "", news + "To: bob\n", false},
		{"alice@example.invalid\nBcc: eve@example.invalid", "", "", false},
		{"alice@example.invalid", "hi\nBcc: eve@example.invalid", "", false},
	}
	if dir := os.Getenv("YAMN_EXIT_CHILD"); dir != "" {
		setupRandomExits(t)
		cfg.Urls.Fetch = false
		cfg.Files.Pooldir = dir
		flag.Copies = 1
		n, _ := strconv.Atoi(os.Getenv("YAMN_EXIT_CASE"))
		flag.To, flag.Subject = tests[n].to, tests[n].subject
		clientExitMessage(t, tests[n].headers+"\nprivate\n")
		mixprep()
		os.Exit(0)
	}
	for i, tt := range tests {
		t.Setenv("YAMN_EXIT_CASE", strconv.Itoa(i))
		out, pooled, err := clientExitChild(t, "TestClientRecipientExitStatus")
		if (err == nil) != tt.ok || (pooled == 1) != tt.ok {
			t.Errorf("%+v: exit %v, %d pooled\n%s", tt, err, pooled, out)
		}
		if tt.to == "bob" && !strings.Contains(out, `"bob"`) {
			t.Errorf("%+v: the error doesn't name the recipient: %s", tt, out)
		}
	}
}
