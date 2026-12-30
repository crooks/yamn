// Posting exit messages to Usenet: an exit with news.server set posts a
// message that has a Newsgroups header and no mail recipient.

package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/mail"
	"net/textproto"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Masterminds/log-go"
)

// newsDropHeaders never reach the news server, whatever mail.allow_headers
// says: they control the server or claim an authority the sender hasn't got.
var newsDropHeaders = []string{
	"Control", "Also-Control", "Supersedes", "Replaces", "Approved",
	"Path", "Xref", "Injection-Info", "Injection-Date",
}

// newsGroups splits a Newsgroups or Followup-To value into group names.
func newsGroups(value string) (groups []string) {
	seen := make(map[string]bool) // A message can name very many groups
	for _, g := range strings.Split(value, ",") {
		if g = strings.TrimSpace(g); g != "" && !seen[g] {
			seen[g] = true
			groups = append(groups, g)
		}
	}
	return
}

// newsGroupAllowed reports whether news.groups allows posting to group.  The
// last pattern that matches decides; one starting with "!" forbids.
func newsGroupAllowed(group string) (allowed bool) {
	for _, c := range group {
		if !isAlnum(c) && !strings.ContainsRune("+-_.", c) {
			return false
		}
	}
	for _, p := range cfg.News.Groups {
		p, forbid := strings.CutPrefix(p, "!")
		if ok, _ := path.Match(p, group); ok {
			allowed = !forbid
		}
	}
	return
}

// newsArticle turns the headers of an exit message into those of an article,
// or says why it can't be posted.  The errors are safe to log.
func newsArticle(h mail.Header) error {
	for _, k := range []string{"Newsgroups", "Followup-To"} {
		values, ok := h[k]
		if !ok {
			continue
		}
		if len(values) != 1 {
			return safeErrorf("more than one %s header", k)
		}
		groups := newsGroups(values[0])
		if k == "Followup-To" && len(groups) == 1 && groups[0] == "poster" {
			continue
		}
		if len(groups) == 0 {
			return safeErrorf("empty %s header", k)
		}
		if limit := cfg.News.MaxCrossposts; limit > 0 && len(groups) > limit {
			return safeErrorf("%d groups in %s exceed news.max_crossposts of %d", len(groups), k, limit)
		}
		for _, g := range groups {
			if !newsGroupAllowed(g) {
				return safeErrorf("a group in %s isn't allowed", k)
			}
		}
		h[k] = []string{strings.Join(groups, ",")}
	}
	for _, k := range newsDropHeaders {
		delete(h, k)
	}
	for _, k := range []string{"To", "Cc", "Bcc"} {
		delete(h, k)
	}
	if len(h["Subject"]) > 1 {
		return safeErrorf("more than one Subject header")
	}
	subject := strings.TrimSpace(h.Get("Subject"))
	if subject == "" {
		h["Subject"] = []string{"(no subject)"}
	}
	// Old servers take such a subject as a control message.
	if strings.HasPrefix(strings.ToLower(subject), "cmsg ") {
		return safeErrorf("a subject starting with \"cmsg \" is a control message")
	}
	return nil
}

// poolMessageID derives the Message-ID from the pool file, so that a retry
// after a lost reply can't post the article a second time.  The file's first
// name, whose random part a retry keeps, keeps apart two messages that are
// otherwise the same.
func poolMessageID(filename string, content []byte) string {
	_, random := splitPoolName(filepath.Base(filename))
	sum := sha256.Sum256(append([]byte("m"+random+"\n"), content...))
	return fmt.Sprintf("<%x@%s>", sum[:16], mailDomain())
}

// errNewsLimit keeps an article that came after news.max_per_day others.
var errNewsLimit = safeErrorf("news.max_per_day is reached")

// newsLimitDay is the last day on which the limit was reached and logged.
var newsLimitDay atomic.Value

// postPoolMessage posts the pool file filename, parsed as msg, to the news
// server.  delFlag says whether the file is done with.
func postPoolMessage(filename string, content []byte, msg *mail.Message) (delFlag bool, err error) {
	if aerr := newsArticle(msg.Header); aerr != nil {
		return true, safeErrorf("%s: not posting: %w", filename, aerr)
	}
	msg.Header["Message-Id"] = []string{poolMessageID(filename, content)}
	article := assemble(*msg)
	// The size as sent, with CR LF line ends.
	size := len(article) + bytes.Count(article, []byte("\n")) - bytes.Count(article, []byte("\r\n"))
	if !bytes.HasSuffix(article, []byte("\n")) {
		size += 2 // the DotWriter ends the last line
	}
	if limit := cfg.News.MaxSize * 1024; limit > 0 && size > limit {
		return true, safeErrorf("%s: not posting: the article exceeds news.max_size of %d kB", filename, cfg.News.MaxSize)
	}
	day, ok, err := newsCountAdd("", 1)
	if err != nil {
		return false, safeErrorf("%s: not posting: %w", filename, err)
	}
	if !ok {
		if newsLimitDay.Swap(day) != day {
			log.Warnf("news.max_per_day of %d is reached: more articles wait for the next day (UTC)", cfg.News.MaxPerDay)
		}
		return false, errNewsLimit
	}
	maybePosted, err := nntpPost(article)
	if err != nil {
		// An article the server may have taken stays counted.
		if !maybePosted {
			if _, _, cerr := newsCountAdd(day, -1); cerr != nil {
				log.Warnf("Saving the news post count: %s", cerr)
			}
		}
		return errors.Is(err, errPermanent), safeErrorf("%s: posting failed: %w", filename, err)
	}
	log.Tracef("%s: posted", filename)
	return true, nil
}

var newsCountLock sync.Mutex

// newsCountAdd adds n to the number of articles posted on day, kept in
// files.news_count, and returns that day.  An empty day means today (UTC),
// read under the lock so that a count never goes back to an earlier day.  It
// adds nothing and returns false if that would exceed news.max_per_day.  A
// count taken back after the day has changed is ignored.
func newsCountAdd(day string, n int) (string, bool, error) {
	if cfg.News.MaxPerDay <= 0 {
		return day, true, nil
	}
	newsCountLock.Lock()
	defer newsCountLock.Unlock()
	if day == "" {
		// No spaces: the file is read back with Sscan.
		day = time.Now().UTC().Format("20060102")
	}
	count := 0
	b, err := os.ReadFile(cfg.Files.NewsCount)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return day, false, err
	default:
		var stored string
		var c int
		if _, err := fmt.Sscan(string(b), &stored, &c); err == nil {
			if stored == day {
				count = c
			} else if n < 0 {
				return day, true, nil
			}
		}
	}
	if n > 0 && count+n > cfg.News.MaxPerDay {
		return day, false, nil
	}
	tmp := cfg.Files.NewsCount + ".tmp"
	if err := os.WriteFile(tmp, fmt.Appendf(nil, "%s %d\n", day, max(0, count+n)), 0600); err != nil {
		return day, false, err
	}
	return day, true, os.Rename(tmp, cfg.Files.NewsCount)
}

// maxNewsReplies is the most bytes read from the news server in one post.
const maxNewsReplies = 64 << 10

// nntpPost posts article to news.server (RFC 3977, RFC 4643).  An error
// marked errPermanent means the server refused the article itself.  With an
// error, maybePosted says the article was sent and no reply came, so the
// server may have taken it.  The errors carry the server's reply code, never
// its text, which may quote the article.
func nntpPost(article []byte) (maybePosted bool, err error) {
	host, _, err := net.SplitHostPort(cfg.News.Server)
	if err != nil {
		return false, safeErrorf("news.server: %w", err)
	}
	var conn net.Conn
	if isOnion(host) {
		conn, err = torDial(cfg.Mail.TorSocks, cfg.News.Server, smtpTimeout)
	} else {
		conn, err = net.DialTimeout("tcp", cfg.News.Server, smtpTimeout)
	}
	if err != nil {
		return false, safeErrorf("connecting to the news server: %w", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(smtpTimeout)); err != nil {
		return false, safeErrorf("news server: %w", err)
	}
	if cfg.News.TLS {
		conn = tls.Client(conn, &tls.Config{
			ServerName:         host,
			RootCAs:            smtpRootCAs,
			InsecureSkipVerify: secureTransport(host),
		})
	}
	// Limit what a server can make textproto hold in memory.
	c := textproto.NewConn(struct {
		io.Reader
		io.Writer
		io.Closer
	}{io.LimitReader(conn, maxNewsReplies), conn, conn})

	// reply reads a response and checks its code.
	reply := func(step string, want int) (int, error) {
		code, _, err := c.ReadCodeLine(want)
		if err != nil {
			if code != 0 {
				return code, safeErrorf("news server: %s: reply %d", step, code)
			}
			// A ProtocolError quotes the line.
			var perr textproto.ProtocolError
			if errors.As(err, &perr) {
				return 0, safeErrorf("news server: %s: malformed reply", step)
			}
			return 0, safeErrorf("news server: %s: %w", step, err)
		}
		return code, nil
	}
	send := func(step string, want int, format string, args ...any) (int, error) {
		if err := c.PrintfLine(format, args...); err != nil {
			return 0, safeErrorf("news server: %s: %w", step, err)
		}
		return reply(step, want)
	}

	// 200 and 201 (no posting until logged in) both greet.
	if _, err := reply("greeting", 20); err != nil {
		return false, err
	}
	// A server in transit mode takes POST only after this; others may
	// answer anything.
	if _, err := send("MODE READER", 0, "MODE READER"); err != nil {
		return false, err
	}
	if cfg.News.Username != "" {
		// 281: the name was enough (RFC 4643), else 381 asks for more.
		code, err := send("user name", 0, "AUTHINFO USER %s", cfg.News.Username)
		if err != nil {
			return false, err
		}
		switch code {
		case 281:
		case 381:
			if _, err := send("password", 281, "AUTHINFO PASS %s", cfg.News.Password); err != nil {
				return false, err
			}
		default:
			return false, safeErrorf("news server: user name: reply %d", code)
		}
	}
	if _, err := send("POST", 340, "POST"); err != nil {
		return false, err
	}
	w := c.DotWriter()
	// Only Close sends the final ".", so the server can't have the article.
	if _, err := w.Write(article); err != nil {
		return false, safeErrorf("news server: sending the article: %w", err)
	}
	if err := w.Close(); err != nil {
		return true, safeErrorf("news server: sending the article: %w", err)
	}
	code, err := reply("article", 240)
	if err != nil {
		// 441: posting failed, a duplicate Message-ID included.
		if code == 441 {
			return false, safeErrorf("%w: %w", errPermanent, err)
		}
		// Only a 4xx or 5xx reply says the server didn't take it.
		return code < 400, err
	}
	// The article is posted; a failing QUIT changes nothing.
	_ = c.PrintfLine("QUIT")
	return false, nil
}
