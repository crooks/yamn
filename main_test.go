package main

import (
	"context"
	"errors"
	stdflag "flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luksen/maildir"
)

// runMain runs yamn with args in a child process, in the directory dir and with
// an empty home directory.  It returns the output and the exit status.
func runMain(t *testing.T, dir, stdin string, args ...string) (string, int) {
	t.Helper()
	if _, err := os.Stat("/etc/yamn.yml"); err == nil {
		t.Skip("this machine has a configuration for yamn")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	home := t.TempDir()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMainChild$")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "YAMN_MAIN_ARGS="+strings.Join(args, "\n"), "HOME="+home, "USERPROFILE="+home, "YAMNCFG=")
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return string(out), cmd.ProcessState.ExitCode()
}

// TestMainChild is the child of runMain.
func TestMainChild(t *testing.T) {
	args, ok := os.LookupEnv("YAMN_MAIN_ARGS")
	if !ok {
		t.Skip("runs in a child process")
	}
	stdflag.CommandLine = stdflag.NewFlagSet("yamn", stdflag.ExitOnError)
	os.Args = append([]string{"yamn"}, strings.Split(args, "\n")...)
	main()
	os.Exit(0)
}

// TestReadMailStartFailed checks that -R has the MTA keep the mail, and not
// return it, while yamn can't start.
func TestReadMailStartFailed(t *testing.T) {
	for _, tt := range []struct {
		config string
		want   int
	}{
		{"files:\n  maildir: mail\n", 0},
		{"files: [\n", exTempFail},
		{"general:\n  loglevel: loud\n", exTempFail},
		{"general:\n  logtofile: true\n  logtojournal: true\n", exTempFail},
		{"general:\n  logtofile: true\nfiles:\n  logfile: no/such/dir/yamn.log\n", exTempFail},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "yamn.yml"), []byte(tt.config), 0600); err != nil {
			t.Fatal(err)
		}
		mail := maildir.Dir(filepath.Join(dir, "mail"))
		if err := mail.Create(); err != nil {
			t.Fatal(err)
		}
		out, status := runMain(t, dir, "To: mix@example.invalid\n\nbody\n", "--dir", dir, "-R")
		if status != tt.want {
			t.Errorf("%q: exit status %d, want %d\n%s", tt.config, status, tt.want, out)
		}
		keys, _ := mail.Unseen()
		if (len(keys) == 1) != (tt.want == 0) {
			t.Errorf("%q: %d mails stored", tt.config, len(keys))
		}
	}
}
