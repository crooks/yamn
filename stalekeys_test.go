package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestReimportRemovedNextHop checks that a remailer whose key left
// pubring.mix is no longer accepted as a next hop once the running remailer
// reads the keyring again.
func TestReimportRemovedNextHop(t *testing.T) {
	middle, exit := setupRoundTrip(t)
	if err := checkNextHop(middle.address); err != nil {
		t.Fatal(err)
	}
	// Rewrite the pubring with only the exit's key.
	pubringFile := filepath.Join(flag.Dir, "pubring.mix")
	exitKey, err := os.ReadFile(filepath.Join(flag.Dir, "exit.key.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubringFile, exitKey, 0600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Minute)
	os.Chtimes(pubringFile, future, future)
	if !Pubring.KeyRefresh() {
		t.Fatal("KeyRefresh should see the new pubring")
	}
	if err := Pubring.ImportPubring(); err != nil {
		t.Fatal(err)
	}
	if err := checkNextHop(middle.address); err == nil {
		t.Errorf("%s left pubring.mix but is still a valid next hop", middle.address)
	}
	if err := checkNextHop(exit.address); err != nil {
		t.Error(err)
	}
}

// TestImportStatsClearsDroppedRemailer checks that re-importing mlist2.txt
// clears stats for a remailer that is no longer listed, matching a fresh
// start with the same files, and keeps existing stats if the file is bad.
func TestImportStatsClearsDroppedRemailer(t *testing.T) {
	_, exits := setupRandomExits(t)
	if err := Pubring.ImportStats(); err != nil {
		t.Fatal(err)
	}
	if got := Pubring.Candidates(2, 60, 99, true); len(got) != 2 {
		t.Fatalf("initial candidates = %v, want 2", got)
	}

	// Remove exitb from mlist2.txt and re-import stats without reloading pubring.
	data, err := os.ReadFile(cfg.Files.Mlist2)
	if err != nil {
		t.Fatal(err)
	}
	var keep []string
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, exits[1].name+" ") {
			keep = append(keep, line)
		}
	}
	if err := os.WriteFile(cfg.Files.Mlist2, []byte(strings.Join(keep, "\n")), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Pubring.ImportStats(); err != nil {
		t.Fatal(err)
	}
	got := Pubring.Candidates(2, 60, 99, true)
	if slices.Contains(got, exits[1].address) || !slices.Contains(got, exits[0].address) {
		t.Errorf("after removing %s from stats: candidates = %v, want only %s", exits[1].name, got, exits[0].address)
	}

	// A broken stats file returns an error and leaves current stats intact.
	if err := os.WriteFile(cfg.Files.Mlist2, []byte("not stats\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Pubring.ImportStats(); err == nil {
		t.Fatal("expected error for broken stats file")
	}
	if got := Pubring.Candidates(2, 60, 99, true); !slices.Contains(got, exits[0].address) {
		t.Errorf("broken stats file cleared existing stats: %v", got)
	}
}
