package main

import (
	"errors"
	stdflag "flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestReadMailTempFail checks that yamn -R exits with 75 (EX_TEMPFAIL) when
// reading stdin or storing mail in the Maildir fails, and 0 on success.
func TestReadMailTempFail(t *testing.T) {
	if mode := os.Getenv("YAMN_READ_MAIL_CHILD"); mode != "" {
		dir := os.Getenv("YAMN_READ_MAIL_DIR")
		cfgFile := filepath.Join(dir, "yamn.yml")
		if err := os.WriteFile(cfgFile, []byte("---\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if mode == "stdin-err" {
			f, err := os.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			os.Stdin = f
		}
		stdflag.CommandLine = stdflag.NewFlagSet("yamn", stdflag.ExitOnError)
		os.Args = []string{"yamn", "--dir", dir, "--config", cfgFile, "-R"}
		main()
		os.Exit(0)
	}

	run := func(t *testing.T, mode, dir, stdin string) int {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestReadMailTempFail$")
		cmd.Env = append(os.Environ(), "YAMN_READ_MAIL_CHILD="+mode, "YAMN_READ_MAIL_DIR="+dir)
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		out, err := cmd.CombinedOutput()
		if err == nil {
			return 0
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		t.Fatalf("%s: unexpected error %v:\n%s", mode, err, out)
		return -1
	}

	// Maildir delivery fails (a regular file where Maildir should be).
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Maildir"), []byte("not a dir"), 0600); err != nil {
		t.Fatal(err)
	}
	if code := run(t, "maildir-err", dir, "From: a@b\n\nhi\n"); code != 75 {
		t.Errorf("maildir failure exit status = %d, want 75", code)
	}

	// Stdin read error.
	dir = t.TempDir()
	if code := run(t, "stdin-err", dir, ""); code != 75 {
		t.Errorf("stdin read error exit status = %d, want 75", code)
	}

	// Valid mail succeeds with exit 0.
	dir = t.TempDir()
	for _, sub := range []string{"tmp", "new", "cur"} {
		if err := os.MkdirAll(filepath.Join(dir, "Maildir", sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if code := run(t, "ok", dir, "From: a@b\n\nhi\n"); code != 0 {
		t.Errorf("valid mail exit status = %d, want 0", code)
	}

	// Partial mbox failure (e.g. second message hits ENOSPC) also exits 75.
	if small := os.Getenv("YAMN_SMALL_MAILDIR"); small != "" {
		for _, sub := range []string{"tmp", "new", "cur"} {
			if err := os.MkdirAll(filepath.Join(small, "Maildir", sub), 0700); err != nil {
				t.Fatal(err)
			}
		}
		mbox := "From a@b Mon Jan  1 00:00:00 2026\nFrom: a@b\n\n" + strings.Repeat("x", 16<<10) + "\n" +
			"From a@b Mon Jan  1 00:00:01 2026\nFrom: a@b\n\n" + strings.Repeat("y", 40<<10) + "\n"
		if code := run(t, "partial-mbox", small, mbox); code != 75 {
			t.Errorf("partial mbox failure exit status = %d, want 75", code)
		}
	}
}
