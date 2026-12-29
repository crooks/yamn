package main

import (
	"bytes"
	stdflag "flag"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// linkOrCopy puts the program file src at dst.
func linkOrCopy(t *testing.T, src, dst string) {
	t.Helper()
	if os.Link(src, dst) == nil {
		return
	}
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0700)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.Copy(out, in); err == nil {
		err = out.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
}

// TestOmnimixClient runs yamn as OmniMix does, from a directory with
// OmniMix's yamn.cfg, and checks the pool files against what OmniMix accepts
// and the message the exit gets.
func TestOmnimixClient(t *testing.T) {
	if args := os.Getenv("YAMN_OMNIMIX_ARGS"); args != "" {
		stdflag.CommandLine = stdflag.NewFlagSet("yamn", stdflag.ExitOnError)
		os.Args = append([]string{"yamn"}, strings.Fields(args)...)
		main()
		os.Exit(0)
	}
	middle, exit := setupRoundTrip(t)
	dir := t.TempDir()
	home := t.TempDir()
	keyring, err := os.ReadFile(cfg.Files.Pubring)
	if err != nil {
		t.Fatal(err)
	}
	crlf := func(s string) []byte { return []byte(strings.ReplaceAll(s, "\n", "\r\n")) }
	for name, content := range map[string][]byte{
		filepath.Join(dir, "yamn.cfg"): crlf("# yamn.cfg\n# auto-created by the OmniMix proxy server\n\n" +
			"[General]\nLogLevel = trace\nLogToFile = no\n[Mail]\nOutFile = yes\nSMTPRelay = 0.0.0.0\n[Urls]\nFetch = no\n"),
		filepath.Join(dir, "pubring.mix"): crlf(string(keyring)),
		filepath.Join(dir, "om", "1.txt"): crlf("From: Nym <nym@example.invalid>\nTo: alice@example.invalid\nX-No-Archive: yes\nSubject: test\n\nHello\nAlice"),
		// Must not be used.
		filepath.Join(home, "yamn.yml"): []byte("stats:\n    maxlat: -1\n"),
	} {
		os.MkdirAll(filepath.Dir(name), 0700)
		if err := os.WriteFile(name, content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	prog := filepath.Join(dir, "yamn.exe")
	linkOrCopy(t, self, prog)
	cmd := exec.Command(prog, "-test.run=^TestOmnimixClient$")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "HOME="+home, "USERPROFILE="+home, "YAMNCFG=",
		"YAMN_OMNIMIX_ARGS=-m -c 8 -l middle,exit -nodummy om/1.txt")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("yamn failed: %v\n%s%s", err, &stdout, &stderr)
	}
	if stdout.Len() > 0 {
		t.Errorf("Unexpected output: %q", &stdout)
	}

	// OmniMix takes 15 letter names without a dot, and checks these lines.
	entries, err := os.ReadDir(filepath.Join(dir, "pool"))
	if err != nil {
		t.Fatal(err)
	}
	format := regexp.MustCompile(`^Yamn-Pooled-Date: .*\nTo: middle@remailer\.invalid\nFrom: .*\nSubject: .*\n\n` +
		`::\nRemailer-Type: (?i:yamn).*\n\n-----BEGIN REMAILER MESSAGE-----\n20480\n`)
	var packet []byte
	for _, e := range entries {
		content, err := os.ReadFile(filepath.Join(dir, "pool", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if len(e.Name()) != 15 || strings.Contains(e.Name(), ".") {
			t.Errorf("Pool file %q", e.Name())
		}
		if n := bytes.Count(content, []byte("\n")); n != 439 || !format.Match(content) {
			t.Errorf("Pool file of %d lines:\n%.300s", n, content)
		}
		if packet, err = stripArmor(bytes.NewReader(content)); err != nil {
			t.Fatal(err)
		}
	}
	if len(entries) != 8 {
		t.Fatalf("Got %d pool files, want 8 copies", len(entries))
	}

	middlePool := actAs(t, middle, false)
	if err := decodeMsg(packet, middle.secring); err != nil {
		t.Fatal(err)
	}
	if packet, err = stripArmor(bytes.NewReader(poolFiles(t, middlePool, "m")[0])); err != nil {
		t.Fatal(err)
	}
	exitPool := actAs(t, exit, true)
	if err := decodeMsg(packet, exit.secring); err != nil {
		t.Fatal(err)
	}
	got := string(poolFiles(t, exitPool, "m")[0])
	for _, want := range []string{"\nFrom: Nym <nym@example.invalid>\n", "\nX-No-Archive: yes\n", "\nTo: alice@example.invalid\n", "\n\nHello"} {
		if !strings.Contains(got, want) {
			t.Errorf("The exit's message has no %q:\n%q", want, got)
		}
	}
}
