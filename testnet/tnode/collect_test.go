package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestCollectKeys checks that the hub's pubring.mix is made from the
// nodes' key.txt, that a node that doesn't answer keeps its last entry,
// and that an unchanged keyring isn't rewritten.
func TestCollectKeys(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "pubring.mix")
	nodes := map[string]Node{
		"11101": {Name: "11101", Addr: "10.0.0.1:2525"},
		"11102": {Name: "11102", Addr: "10.0.0.2:2525"},
		"11103": {Name: "11103", Addr: "10.0.0.3:2525"},
	}
	served := map[string]string{
		"http://10.0.0.1:8080/key.txt": testKey("11101", "E", 1),
		"http://10.0.0.2:8080/key.txt": testKey("11102", "M", 2),
	}
	var asked []string
	get := func(url string) ([]byte, error) {
		asked = append(asked, url)
		if k, ok := served[url]; ok {
			return []byte(k), nil
		}
		return nil, errors.New("connection refused")
	}
	if err := collectKeys(dir, nodes, "8080", get); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(file)
	if string(b) != testKey("11101", "E", 1)+testKey("11102", "M", 2) {
		t.Fatalf("pubring.mix:\n%s", b)
	}
	if len(asked) != 3 {
		t.Errorf("asked %q", asked)
	}

	// 11101 rotates its key, 11102 is down: it keeps its entry.
	served["http://10.0.0.1:8080/key.txt"] = testKey("11101", "E", 9)
	delete(served, "http://10.0.0.2:8080/key.txt")
	if err := collectKeys(dir, nodes, "8080", get); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(file)
	if string(b) != testKey("11101", "E", 9)+testKey("11102", "M", 2) {
		t.Fatalf("after a rotation, with 11102 down:\n%s", b)
	}
	if names := pubringNames(b); strings.Join(names, ",") != "11101,11102" {
		t.Errorf("names %v", names)
	}

	// Nothing changed: the file isn't rewritten (yamn re-imports on a new
	// mtime).
	past := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(file, past, past); err != nil {
		t.Fatal(err)
	}
	if err := collectKeys(dir, nodes, "8080", get); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(file); err != nil || !fi.ModTime().Equal(past) {
		t.Errorf("unchanged keyring rewritten: %v %v", fi.ModTime(), err)
	}

	// No node answers and there is no keyring: an error, no file.
	empty := t.TempDir()
	if err := collectKeys(empty, nodes, "8080", func(string) ([]byte, error) { return nil, errors.New("down") }); err == nil {
		t.Error("no error without any key")
	}
	if _, err := os.Stat(filepath.Join(empty, "pubring.mix")); err == nil {
		t.Error("an empty pubring.mix was written")
	}
}

// TestWWWCollectSelf checks that tnode www binds its listening socket before
// starting the collector, so a hub collecting its own /key.txt succeeds on
// startup.
func TestWWWCollectSelf(t *testing.T) {
	if dir := os.Getenv("TNODE_WWW_DIR"); dir != "" {
		wwwMain([]string{
			"-listen", "127.0.0.1:0",
			"-nodes", filepath.Join(dir, "nodes.txt"),
			"-serve", "/key.txt=" + filepath.Join(dir, "key.txt"),
			"-serve", "/=" + filepath.Join(dir, "www"),
			"-collect", filepath.Join(dir, "www"),
			"-mlist2", filepath.Join(dir, "www"),
		})
		os.Exit(0)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "key.txt"), []byte(testKey("11101", "E", 1)), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nodes.txt"), []byte("11101 127.0.0.1:2525 exit,hub\n"), 0644); err != nil {
		t.Fatal(err)
	}
	wwwDir := filepath.Join(dir, "www")
	if err := os.MkdirAll(wwwDir, 0755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestWWWCollectSelf$")
	cmd.Env = append(os.Environ(), "TNODE_WWW_DIR="+dir)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		pub, perr := os.ReadFile(filepath.Join(wwwDir, "pubring.mix"))
		stats, serr := os.ReadFile(filepath.Join(wwwDir, "mlist2.txt"))
		if perr == nil && serr == nil && strings.Contains(string(pub), "11101") && strings.Contains(string(stats), "11101") {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("hub did not collect its own key into pubring.mix and mlist2.txt")
}
