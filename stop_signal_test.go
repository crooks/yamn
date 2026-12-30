package main

import (
	"bufio"
	stdflag "flag"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/crooks/yamn/idlog"
)

// TestDaemonStopSignal checks that a running daemon (-M -D) stops cleanly on
// SIGTERM with exit status 0, logs that it is stopping, closes its databases,
// and does not flush the pool afterwards even when -S is given.
func TestDaemonStopSignal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX signals")
	}
	if dir := os.Getenv("YAMN_STOP_CHILD"); dir != "" {
		cfgFile := filepath.Join(dir, "yamn.yml")
		stdflag.CommandLine = stdflag.NewFlagSet("yamn", stdflag.ExitOnError)
		os.Args = []string{"yamn", "--dir", dir, "--config", cfgFile, "-M", "-D", "-S"}
		main()
		os.Exit(0)
	}

	dir := t.TempDir()
	cfgText := `general:
    loglevel: info
urls:
    fetch: false
remailer:
    name: stoptest
    address: stop@example.invalid
    daemon: true
mail:
    outfile: true
pool:
    size: 5
    min_send: 5
    loop: 120
`
	if err := os.WriteFile(filepath.Join(dir, "yamn.yml"), []byte(cfgText), 0600); err != nil {
		t.Fatal(err)
	}
	poolDir := filepath.Join(dir, "pool")
	if err := os.MkdirAll(poolDir, 0700); err != nil {
		t.Fatal(err)
	}
	poolFile := filepath.Join(poolDir, "m01")
	msg := append(internalHeaderLine(time.Now().UTC().Format(shortdate), nil),
		[]byte("To: alice@example.invalid\n\nkept\n")...)
	if err := os.WriteFile(poolFile, msg, 0600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestDaemonStopSignal$")
	cmd.Env = append(os.Environ(), "YAMN_STOP_CHILD="+dir)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	started := make(chan struct{})
	linesCh := make(chan string, 1)
	go func() {
		var buf strings.Builder
		sc := bufio.NewScanner(stderr)
		signaled := false
		for sc.Scan() {
			line := sc.Text()
			buf.WriteString(line)
			buf.WriteByte('\n')
			if !signaled && strings.Contains(line, "Starting YAMN server:") {
				signaled = true
				close(started)
			}
		}
		linesCh <- buf.String()
	}()

	select {
	case <-started:
	case <-time.After(15 * time.Second):
		cmd.Process.Kill()
		t.Fatalf("daemon did not start in time; stderr:\n%s", <-linesCh)
	}

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		cmd.Process.Kill()
		t.Fatalf("SIGTERM: %v", err)
	}

	waitDone := make(chan error, 1)
	go func() { waitDone <- cmd.Wait() }()
	var waitErr error
	select {
	case waitErr = <-waitDone:
	case <-time.After(15 * time.Second):
		cmd.Process.Kill()
		t.Fatalf("daemon did not exit after SIGTERM; stderr:\n%s", <-linesCh)
	}
	out := <-linesCh
	if waitErr != nil {
		t.Fatalf("daemon exited with %v, want 0;\n%s", waitErr, out)
	}
	if !strings.Contains(strings.ToLower(out), "stopping") {
		t.Errorf("expected stopping info line in log:\n%s", out)
	}
	if strings.Contains(out, "Not flushing the pool") {
		t.Errorf("main should not call poolOutboundSend after daemon loopServer returns:\n%s", out)
	}
	if _, err := os.Stat(poolFile); err != nil {
		t.Errorf("pool file was flushed or removed on shutdown: %v", err)
	}
	if outs := poolFiles(t, poolDir, "outfile-"); len(outs) != 0 {
		t.Errorf("unexpected outfile(s) written on shutdown: %v", outs)
	}

	// Databases must be closed cleanly and reopenable without lock errors.
	id, err := idlog.NewIDLog(filepath.Join(dir, "idlog"), 16)
	if err != nil {
		t.Fatalf("reopen idlog after stop: %v", err)
	}
	id.Close()
	ch, err := OpenChunk(filepath.Join(dir, "chunkdb"))
	if err != nil {
		t.Fatalf("reopen chunkdb after stop: %v", err)
	}
	ch.Close()
}
