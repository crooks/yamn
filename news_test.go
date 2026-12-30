package main

import (
	"bufio"
	"crypto/sha256"
	"fmt"
	"net"
	"net/textproto"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeNNTP serves POSTs, as a server in transit mode until MODE READER, and
// answers them with final.  It
// returns the address and the articles it got.
func fakeNNTP(t *testing.T, final *string) (string, chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got := make(chan string, 10)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			c := textproto.NewConn(conn)
			c.PrintfLine("201 no posting yet")
			reader := false
			for {
				line, err := c.ReadLine()
				if err != nil {
					break
				}
				switch {
				case line == "MODE READER":
					reader = true
					c.PrintfLine("200 reader")
				case line == "POST" && !reader:
					c.PrintfLine("401 MODE-READER")
				case line == "AUTHINFO USER nopass":
					c.PrintfLine("281 ok")
				case strings.HasPrefix(line, "AUTHINFO USER "):
					c.PrintfLine("381 password")
				case line == "AUTHINFO PASS secret":
					c.PrintfLine("281 ok")
				case line == "POST":
					c.PrintfLine("340 send it")
					b, err := c.ReadDotBytes()
					if err != nil {
						break
					}
					// Read before the test gets the article: it then
					// changes the reply.
					answer := *final
					got <- string(b)
					if answer == "" {
						c.Close()
						continue
					}
					c.PrintfLine("%s", answer)
				default:
					c.PrintfLine("500 what")
				}
			}
			c.Close()
		}
	}()
	return ln.Addr().String(), got
}

func setupNews(t *testing.T, final *string) chan string {
	t.Helper()
	setupTestConfig(t)
	addr, got := fakeNNTP(t, final)
	cfg.News.Server = addr
	cfg.News.TLS = false
	cfg.News.Username, cfg.News.Password = "poster", "secret"
	cfg.News.Groups = []string{"alt.*", "!alt.binaries.*"}
	cfg.News.MaxCrossposts = 2
	return got
}

// postFile runs mailPoolFile on a pool file holding msg.
func postFile(t *testing.T, msg string) (bool, error) {
	t.Helper()
	return postFileAs(t, "m1", msg)
}

func postFileAs(t *testing.T, file, msg string) (bool, error) {
	t.Helper()
	name := filepath.Join(t.TempDir(), file)
	if err := os.WriteFile(name, []byte(msg), 0600); err != nil {
		t.Fatal(err)
	}
	return mailPoolFile(name)
}

func TestNewsPost(t *testing.T) {
	final := "240 posted"
	got := setupNews(t, &final)
	cfg.Mail.AllowHeaders = []string{"Control", "Approved"}
	msg := "Newsgroups: alt.test, alt.privacy.anon-server\nSubject: hi\n" +
		"Control: cancel <x@y>\nApproved: me@example.org\n\nbody\n.\nend\n"
	var ids []string
	// The second is the first one's name after a failed delivery.
	for _, name := range []string{"m1", "d1-1"} {
		del, err := postFileAs(t, name, msg)
		if err != nil || !del {
			t.Fatalf("del=%v err=%v", del, err)
		}
		h, err := textproto.NewReader(bufio.NewReader(strings.NewReader(<-got))).ReadMIMEHeader()
		if err != nil {
			t.Fatal(err)
		}
		if g := h.Get("Newsgroups"); g != "alt.test,alt.privacy.anon-server" {
			t.Errorf("Newsgroups: %q", g)
		}
		if h.Get("From") == "" || h.Get("Date") == "" || h.Get("Control") != "" || h.Get("Approved") != "" {
			t.Errorf("headers: %v", h)
		}
		ids = append(ids, h.Get("Message-Id"))
	}
	if ids[0] == "" || ids[0] != ids[1] {
		t.Errorf("a retry needs the same Message-ID: %q", ids)
	}
	if want := fmt.Sprintf("<%x@", sha256.Sum256([]byte("m1\n"+msg)))[:33]; !strings.HasPrefix(ids[0], want) {
		t.Errorf("Message-ID %s, want %s..., as in the versions before", ids[0], want)
	}
	if _, err := postFileAs(t, "m2", msg); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(<-got, ids[0]) {
		t.Error("the same text in another pool file needs its own Message-ID")
	}
}

func TestNewsRefused(t *testing.T) {
	final := "240 posted"
	got := setupNews(t, &final)
	cfg.News.MaxSize = 1
	for name, msg := range map[string]string{
		"group":       "Newsgroups: comp.lang.go\n\nx\n",
		"one of two":  "Newsgroups: alt.test,alt.binaries.x\n\nx\n",
		"crossposts":  "Newsgroups: alt.a,alt.b,alt.c\n\nx\n",
		"followup":    "Newsgroups: alt.a\nFollowup-To: comp.lang.go\n\nx\n",
		"two headers": "Newsgroups: alt.a\nNewsgroups: alt.b\n\nx\n",
		"cmsg":        "Newsgroups: alt.a\nSubject: cmsg cancel <x@y>\n\nx\n",
		"2 subjects":  "Newsgroups: alt.a\nSubject: hi\nSubject: cmsg cancel <x@y>\n\nx\n",
		"size":        "Newsgroups: alt.a\n\n" + strings.Repeat("x", 2000) + "\n",
		// 1023 bytes until the last line gets its CR LF.
		"unended": "Newsgroups: alt.a\n\n" + strings.Repeat("x", 1023),
		// Under 1 kB until the line ends become CR LF.
		"size as sent": "Newsgroups: alt.a\n\n" + strings.Repeat("\n", 700),
	} {
		if del, err := postFile(t, msg); err == nil || !del {
			t.Errorf("%s: del=%v err=%v", name, del, err)
		}
	}
	if len(got) != 0 {
		t.Errorf("%d refused articles reached the server", len(got))
	}
}

// TestNewsInvalidRecipient checks that a mail isn't posted because none of
// its addresses is valid.
func TestNewsInvalidRecipient(t *testing.T) {
	final := "240 posted"
	got := setupNews(t, &final)
	for _, h := range []string{"To: bob@[192.0.2.1]", "Cc: bob@exa_mple.org", "Bcc: bob@", "To: <bob@example.org", "To: bob"} {
		del, err := postFile(t, h+"\nNewsgroups: alt.test\nSubject: hi\n\nprivate\n")
		if err == nil || !del {
			t.Errorf("%s: del=%v err=%v, want it dropped with an error", h, del, err)
		}
	}
	select {
	case a := <-got:
		t.Errorf("posted: %q", a)
	default:
	}
	// A To without an address, as some programs write it, still posts.
	if _, err := postFile(t, "To: undisclosed-recipients:;\nNewsgroups: alt.test\nSubject: hi\n\nbody\n"); err != nil {
		t.Error(err)
	}
}

func TestNewsErrorsAndDailyLimit(t *testing.T) {
	final := "436 try later"
	got := setupNews(t, &final)
	cfg.News.MaxPerDay = 1
	msg := "Newsgroups: alt.test\n\nx\n"
	if del, err := postFile(t, msg); err == nil || del {
		t.Fatalf("temporary error: del=%v err=%v", del, err)
	}
	<-got
	final = "441 rejected"
	if del, err := postFile(t, msg); err == nil || !del {
		t.Fatalf("rejection: del=%v err=%v", del, err)
	}
	<-got
	// Neither failure counts.
	final = "240 posted"
	if del, err := postFile(t, msg); err != nil || !del {
		t.Fatalf("post: del=%v err=%v", del, err)
	}
	<-got
	// Over the limit the pool run keeps the file.
	cfg.Files.Pooldir = t.TempDir()
	name := filepath.Join(cfg.Files.Pooldir, "m2")
	if err := os.WriteFile(name, []byte(msg), 0600); err != nil {
		t.Fatal(err)
	}
	emailPoolFile("m2")
	if _, err := os.Stat(filepath.Join(cfg.Files.Pooldir, "d1-2")); err != nil || len(got) != 0 {
		t.Errorf("over the limit the file waits: err=%v, %d posted", err, len(got))
	}
	// However long it has waited, its next try comes as soon as a new one's.
	if err := os.Rename(filepath.Join(cfg.Files.Pooldir, "d1-2"), filepath.Join(cfg.Files.Pooldir, "d9-2")); err != nil {
		t.Fatal(err)
	}
	sendPoolFiles([]string{"d9-2"}, 0)
	if left := poolFilesNames(t, cfg.Files.Pooldir, ""); !slices.Equal(left, []string{"d1-2"}) {
		t.Errorf("the pool has %q, want d1-2", left)
	}
}

func TestNewsReplies(t *testing.T) {
	final := "240 posted"
	got := setupNews(t, &final)
	msg := "Newsgroups: alt.test\n\nx\n"
	cfg.News.Username = "nopass"
	if del, err := postFile(t, msg); err != nil || !del {
		t.Fatalf("281 after the user name: del=%v err=%v", del, err)
	}
	<-got
	final = "secretbody"
	_, err := postFile(t, msg)
	if err == nil || strings.Contains(err.Error(), "secretbody") {
		t.Errorf("the server's text must not be in the error: %v", err)
	}
	<-got
	// A lost or garbled reply may mean posted, so it stays counted.
	cfg.News.MaxPerDay = 1
	for _, reply := range []string{"", "240-and more"} {
		cfg.Files.NewsCount = filepath.Join(t.TempDir(), "count")
		final = reply
		if del, err := postFile(t, msg); err == nil || del {
			t.Fatalf("reply %q: del=%v err=%v", reply, del, err)
		}
		<-got
		final = "240 posted"
		if _, err := postFile(t, msg); err == nil || len(got) != 0 {
			t.Errorf("reply %q: the post should have used up the limit: %v", reply, err)
		}
	}
}

// TestNewsGroupsCost checks that repeated groups are removed, and that a
// message with a very long Newsgroups header doesn't keep the exit busy.
func TestNewsGroupsCost(t *testing.T) {
	if got := newsGroups("alt.a, alt.b,,alt.a ,alt.c"); !slices.Equal(got, []string{"alt.a", "alt.b", "alt.c"}) {
		t.Errorf("got %q", got)
	}
	var b strings.Builder
	for i := range 200000 {
		fmt.Fprintf(&b, "%06d,", i)
	}
	start := time.Now()
	if n := len(newsGroups(b.String())); n != 200000 {
		t.Errorf("%d groups, want 200000", n)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("splitting 200000 groups took %s", d)
	}
}
