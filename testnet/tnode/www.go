package main

import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const statsEvery = 30 * time.Minute

func wwwMain(args []string) {
	fs := flag.NewFlagSet("www", flag.ExitOnError)
	listen := fs.String("listen", ":8080", "address to listen on")
	serve := mapFlag{}
	fs.Var(serve, "serve", "url path=directory, or path=file for a path without a trailing /, repeatable (e.g. /=www, /key.txt=remailer/key.txt)")
	mlist2 := fs.String("mlist2", "", "directory whose pubring.mix gets a perfect mlist2.txt next to it, every 30 minutes")
	collect := fs.String("collect", "", "directory whose pubring.mix is collected from the key.txt every node serves at /key.txt, every 30 minutes (before -mlist2)")
	nodesFile := fs.String("nodes", "nodes.txt", "nodes table: only these nodes may connect")
	var allow listFlag
	fs.Var(&allow, "allow", "also accept connections from this address or prefix, repeatable (the nodes and loopback always may)")
	fs.Parse(args)
	if len(serve) == 0 {
		log.Fatal("nothing to serve: give -serve path=directory")
	}
	nodes, al, err := loadAllow(*nodesFile, "2525", allow)
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	for path, target := range serve {
		if !strings.HasPrefix(path, "/") {
			log.Fatalf("-serve %s: the path must start with /", path)
		}
		if strings.HasSuffix(path, "/") {
			mux.Handle(path, http.StripPrefix(path, http.FileServer(http.Dir(target))))
		} else {
			mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) { http.ServeFile(w, r, target) })
		}
		log.Printf("serving %s at %s", target, path)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		log.Fatalf("-listen %s: %v", *listen, err)
	}
	if *mlist2 != "" || *collect != "" {
		go func() {
			for {
				if *collect != "" {
					if err := collectKeys(*collect, nodes, port, getKey); err != nil {
						log.Printf("collect: %v", err)
					}
				}
				if *mlist2 != "" {
					if err := writeMlist2(*mlist2, time.Now()); err != nil {
						log.Printf("mlist2: %v", err)
					}
				}
				time.Sleep(statsEvery)
			}
		}()
	}
	log.Printf("www listening on %s", ln.Addr())
	log.Fatal(serveWWW(ln, al, mux))
}

// serveWWW serves h on ln to the clients al allows; others are
// disconnected as soon as they connect.
func serveWWW(ln net.Listener, al *allowList, h http.Handler) error {
	srv := &http.Server{
		Handler:           logRequests(h),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	return srv.Serve(allowListener{Listener: ln, allow: al, what: "www"})
}

func logRequests(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("%s %q from %s", r.Method, r.URL.Path, r.RemoteAddr)
		h.ServeHTTP(w, r)
	})
}

// pubringNames returns the remailer names in a pubring.mix: the first
// field of each key header (name address keyid version caps from until).
func pubringNames(data []byte) []string {
	var names []string
	seen := make(map[string]bool)
	s := bufio.NewScanner(bytes.NewReader(data))
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) == 7 && strings.Contains(f[1], "@") && !seen[f[0]] {
			seen[f[0]] = true
			names = append(names, f[0])
		}
	}
	sort.Strings(names)
	return names
}

// mlist2For returns an mlist2.txt that lists every name as perfect, with
// a latency of 5 minutes: inside yamn's default stats.minlat (2) and
// stats.maxlat (60), so every remailer can be picked for a chain.
func mlist2For(names []string, now time.Time) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "Stats-Version: 2.0\nGenerated: %s\n", now.UTC().Format("Mon 02 Jan 2006 15:04:05 GMT"))
	b.WriteString("Mixmaster    Latent-Hist   Latent  Uptime-Hist   Uptime  Options\n")
	b.WriteString("------------------------------------------------------------------------\n")
	for _, n := range names {
		fmt.Fprintf(&b, "%-12s %s  %6s   %s  %5.1f%%\n", n, "000000000000", ":05", "++++++++++++", 100.0)
	}
	b.WriteString("\n")
	return b.Bytes()
}

// writeMlist2 writes dir/mlist2.txt for the remailers in dir/pubring.mix.
func writeMlist2(dir string, now time.Time) error {
	data, err := os.ReadFile(filepath.Join(dir, "pubring.mix"))
	if err != nil {
		return err
	}
	names := pubringNames(data)
	if len(names) == 0 {
		return fmt.Errorf("no remailers in %s", filepath.Join(dir, "pubring.mix"))
	}
	if err := writeAtomic(filepath.Join(dir, "mlist2.txt"), mlist2For(names, now)); err != nil {
		return err
	}
	return os.Chmod(filepath.Join(dir, "mlist2.txt"), 0644)
}

// keyClient fetches the nodes' key.txt.
var keyClient = &http.Client{Timeout: 10 * time.Second}

// getKey returns the body of url, at most 64 KiB.
func getKey(url string) ([]byte, error) {
	resp, err := keyClient.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64<<10))
}

// keyBlocks splits a pubring.mix or key.txt into its entries, by remailer
// name: the header line through the End line.
func keyBlocks(data []byte) map[string]string {
	blocks := make(map[string]string)
	var name string
	var b strings.Builder
	s := bufio.NewScanner(bytes.NewReader(data))
	for s.Scan() {
		line := s.Text()
		if f := strings.Fields(line); len(f) == 7 && strings.Contains(f[1], "@") {
			name = f[0]
			b.Reset()
		}
		if name == "" {
			continue
		}
		b.WriteString(line + "\n")
		if line == "-----End Mix Key-----" {
			blocks[name] = b.String()
			name = ""
		}
	}
	return blocks
}

// collectKeys writes dir/pubring.mix from the key.txt each node serves at
// /key.txt on port, so the hub's keyring follows the nodes' key rotations.
// The remailers are named after their nodes; one that doesn't answer keeps
// its entry from the last pubring.mix, so a restart doesn't drop it.  The
// file is only rewritten when it changes.
func collectKeys(dir string, nodes map[string]Node, port string, get func(string) ([]byte, error)) error {
	file := filepath.Join(dir, "pubring.mix")
	old, err := os.ReadFile(file)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	prev := keyBlocks(old)
	names := make([]string, 0, len(nodes))
	for name := range nodes {
		names = append(names, name)
	}
	sort.Strings(names)
	var b bytes.Buffer
	var missing []string
	for _, name := range names {
		host, _, _ := net.SplitHostPort(nodes[name].Addr)
		data, err := get("http://" + net.JoinHostPort(host, port) + "/key.txt")
		block, ok := keyBlocks(data)[name]
		if err != nil || !ok {
			missing = append(missing, name)
			if block, ok = prev[name]; !ok {
				continue
			}
		}
		b.WriteString(block + "\n")
	}
	if len(missing) > 0 {
		log.Printf("collect: no key.txt from %s", strings.Join(missing, ", "))
	}
	if b.Len() == 0 {
		return fmt.Errorf("no keys collected for %s", file)
	}
	if bytes.Equal(b.Bytes(), old) {
		return nil
	}
	if err := writeAtomic(file, b.Bytes()); err != nil {
		return err
	}
	log.Printf("collect: wrote %s with %d keys", file, len(keyBlocks(b.Bytes())))
	return os.Chmod(file, 0644)
}
