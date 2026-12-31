package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Masterminds/log-go"
)

// foldHeader returns the header line for name and val.  A line longer than
// 998 characters, which mail servers can refuse (RFC 5322, 2.1.1), is folded
// before its spaces into lines of up to 78 characters where they allow it.
func foldHeader(name, val string) string {
	line := name + ": " + val
	if len(line) <= 998 {
		return line
	}
	var out strings.Builder
	col := 0
	for i, word := range strings.Split(line, " ") {
		// The first word of the value stays on the line with the name.
		if i > 1 && word != "" && col+1+len(word) > 78 {
			out.WriteString("\n")
			col = 0
		}
		if i > 0 {
			out.WriteString(" ")
			col++
		}
		out.WriteString(word)
		col += len(word)
	}
	return out.String()
}

func assemble(msg mail.Message) []byte {
	buf := new(bytes.Buffer)
	for h := range msg.Header {
		if strings.HasPrefix(h, "Yamn-") {
			log.Errorf("Ignoring internal mail header in assemble phase: %s", h)
			continue
		}
		// Keep every value of a header that occurs more than once.
		for _, v := range msg.Header[h] {
			buf.WriteString(foldHeader(h, v) + "\n")
		}
	}
	buf.WriteString("\n")
	body, _ := io.ReadAll(msg.Body)
	buf.Write(fixBareCR(body))
	return buf.Bytes()
}

// fixBareCR turns every CR in b that isn't followed by LF into LF, in
// place.  A lone CR isn't a line end to Go's SMTP client, so "\r.\r" would
// reach the server unescaped, and some servers take that as the end of
// DATA.  As an LF it's sent as CRLF, and a leading dot gets escaped.
func fixBareCR(b []byte) []byte {
	for i, c := range b {
		if c == '\r' && (i+1 == len(b) || b[i+1] != '\n') {
			b[i] = '\n'
		}
	}
	return b
}

// badHeader returns the name of the first header in h with a CR or NUL in
// its name or value, or "" if there is none.  net/mail keeps a lone CR in
// both, and a receiver that takes it as a line end would see a header the
// exit never filtered (e.g. "Reply-To: x@example\rFrom: ...").
func badHeader(h mail.Header) string {
	for k, values := range h {
		if strings.ContainsAny(k, "\r\x00") {
			return k
		}
		for _, v := range values {
			if strings.ContainsAny(v, "\r\x00") {
				return k
			}
		}
	}
	return ""
}

// headToAddy parses a header containing email addresses.  Every occurrence
// of the header is read, not only the first.  Addresses that fail
// validRecipient are skipped.
func headToAddy(h mail.Header, header string) (addys []string) {
	// They are counted, not logged one by one: a small message can have
	// thousands, and is read again for every try.
	unreadable, invalid := 0, 0
	for _, v := range h[header] {
		addyList, err := mail.ParseAddressList(v)
		if err != nil {
			unreadable++
			continue
		}
		for _, addy := range addyList {
			if !validRecipient(addy.Address) {
				invalid++
				continue
			}
			addys = append(addys, addy.Address)
		}
	}
	if unreadable > 0 {
		log.Warnf("Failed to parse %d %s header(s)", unreadable, header)
	}
	if invalid > 0 {
		log.Warnf("Ignoring %d invalid address(es) in the %s header", invalid, header)
	}
	return
}

// maxHeaderBytes is how long the headers of a message can be together: far
// more than any mail needs, and parsing takes many times that in memory.
const maxHeaderBytes = 64 << 10

// headerLen returns the length of a message's headers.
func headerLen(message []byte) int {
	n := len(message)
	for _, end := range []string{"\n\n", "\n\r\n"} {
		if i := bytes.Index(message, []byte(end)); i >= 0 {
			n = min(n, i)
		}
	}
	return n
}

// namesRecipient reports whether a To, Cc or Bcc header names anyone, be it
// with an invalid address or none.  An empty group such as
// "undisclosed-recipients:;" doesn't.
func namesRecipient(h mail.Header) bool {
	for _, k := range []string{"To", "Cc", "Bcc"} {
		for _, v := range h[k] {
			list, err := mail.ParseAddressList(v)
			if strings.TrimSpace(v) != "" && (err != nil || len(list) > 0) {
				return true
			}
		}
	}
	return false
}

// validRecipient reports whether addy is a plain ASCII address that is safe
// to pass to RCPT TO and to match against the block list: one "@", a
// dot-atom local part and a host name.  mail.ParseAddress returns a quoted
// local part without its quotes, so it could carry "<", ">" or spaces (and
// with them ESMTP parameters) into the RCPT command.  Source routes ("%",
// "!"), address literals and a trailing dot are refused too, as they would
// get past the destination block list.
func validRecipient(addy string) bool {
	local, domain, ok := strings.Cut(addy, "@")
	if !ok || len(local) > 64 || len(addy) > 254 {
		return false
	}
	for _, atom := range strings.Split(local, ".") {
		if atom == "" || strings.IndexFunc(atom, func(c rune) bool { return !isAtext(c) }) >= 0 {
			return false
		}
	}
	if thisMachine(strings.ToLower(domain)) {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		if strings.IndexFunc(label, func(c rune) bool { return !isAlnum(c) && c != '-' }) >= 0 {
			return false
		}
	}
	return true
}

// thisMachine reports whether domain, in lower case, names the machine yamn
// runs on: its own mail server trusts a local client more than others.
// Besides localhost these are the names that common /etc/hosts files have,
// "localhost" in any domain, which many domains point to 127.0.0.1, and
// loopback addresses, also in the forms some resolvers take ("127.1").
func thisMachine(domain string) bool {
	labels := strings.Split(domain, ".")
	first, last := labels[0], labels[len(labels)-1]
	switch first {
	case "localhost", "localhost4", "localhost6", "ip6-localhost", "ip6-loopback":
		return true
	}
	if strings.Trim(last, "0123456789") == "" || strings.HasPrefix(last, "0x") {
		ip := net.ParseIP(domain)
		return ip == nil || ip.IsLoopback() || ip.IsUnspecified()
	}
	return last == "localhost"
}

// isAlnum reports whether c is an ASCII letter or digit.
func isAlnum(c rune) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// isAtext reports whether c may appear in a dot-atom (RFC 5322 atext),
// leaving out "%" and "!", which some MTAs treat as routing.
func isAtext(c rune) bool {
	return isAlnum(c) || strings.ContainsRune("#$&'*+-/=?^_`{|}~", c)
}

// exitHeaders lists the headers passed through from a pooled message to the
// recipient, as canonical header keys.  All others are dropped, so headers
// that identify the sender (User-Agent, X-Mailer, ...) or forge the origin
// (Sender, Resent-*, ...) never reach the recipient.  Content-* headers are
// allowed too, and operators can allow more with mail.allow_headers.  From,
// Date and Message-Id are set by the remailer itself.
var exitHeaders = map[string]bool{
	"To":           true,
	"Cc":           true,
	"Subject":      true,
	"Reply-To":     true,
	"In-Reply-To":  true,
	"References":   true,
	"Newsgroups":   true,
	"Followup-To":  true,
	"Mime-Version": true,
	"X-No-Archive": true,
	"From":         true,
	"Date":         true,
	"Message-Id":   true,
}

// extraAllowedHeaders returns the headers allowed by mail.allow_headers, as
// canonical header keys.
func extraAllowedHeaders() map[string]bool {
	extra := make(map[string]bool)
	for _, k := range cfg.Mail.AllowHeaders {
		extra[textproto.CanonicalMIMEHeaderKey(k)] = true
	}
	return extra
}

// headerAllowed reports whether header key k may reach the recipient: it's
// on the built-in list, in extra (from extraAllowedHeaders) or a Content-*
// header.
func headerAllowed(k string, extra map[string]bool) bool {
	return exitHeaders[k] || extra[k] || strings.HasPrefix(k, "Content-")
}

// passedHeaders returns, sorted, the headers an exit passes on from a
// message, for the remailer-conf reply.  Date and Message-Id are replaced by
// the exit's own, and so is From unless custom_from is set.
func passedHeaders() (names []string) {
	set := extraAllowedHeaders()
	for k := range exitHeaders {
		set[k] = true
	}
	delete(set, "Date")
	delete(set, "Message-Id")
	if !cfg.Mail.CustomFrom {
		delete(set, "From")
	}
	for k := range set {
		names = append(names, k)
	}
	names = append(names, "Content-*")
	slices.Sort(names)
	return
}

// filterHeaders removes every header from h that isn't allowed to reach the
// recipient.
func filterHeaders(h mail.Header) {
	extra := extraAllowedHeaders()
	for k := range h {
		if headerAllowed(k, extra) {
			continue
		}
		log.Tracef("Dropping header: %s", k)
		delete(h, k)
	}
}

// blockEntry returns the entry in a line of the destination block list, in
// lower case: its first word, or "" for a blank line or a comment.
func blockEntry(line string) string {
	words := strings.Fields(strings.ToLower(line))
	if len(words) == 0 || strings.HasPrefix(words[0], "#") {
		return ""
	}
	return words[0]
}

// readDestBlock reads the destination block list.  Each line holds a full
// address or "@domain".  A missing file is an empty list.  See destBlocked for
// how the entries match.
func readDestBlock(filename string) (map[string]bool, error) {
	list := make(map[string]bool)
	content, err := os.ReadFile(filename)
	if os.IsNotExist(err) {
		return list, nil
	}
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(content), "\n") {
		if entry := blockEntry(line); entry != "" {
			list[entry] = true
		}
	}
	return list, nil
}

// uselessBlocks returns the numbers of the lines in the destination block list
// that match no address, such as a domain without an "@" or a pattern of
// Mixmaster.
func uselessBlocks(filename string) (lines []int) {
	content, _ := os.ReadFile(filename)
	for i, line := range strings.Split(string(content), "\n") {
		entry := blockEntry(line)
		addy := entry
		if domain, ok := strings.CutPrefix(entry, "@"); ok {
			addy = "x@" + strings.TrimPrefix(domain, "*.")
		}
		if entry != "" && !validRecipient(addy) {
			lines = append(lines, i+1)
		}
	}
	return
}

// onionBase returns the base "<v3>.onion" host for a .onion subdomain, or
// ("", false) when domain is not a .onion subdomain.  domain must be lower
// case.
func onionBase(domain string) (string, bool) {
	if base, ok := strings.CutSuffix(domain, ".onion"); ok {
		if i := strings.LastIndexByte(base, '.'); i >= 0 && i+1 < len(base) {
			return base[i+1:] + ".onion", true
		}
	}
	return "", false
}

// destBlocked reports whether addy matches the block list: the full address,
// "@domain" for exactly that domain, or "@*.domain" for any subdomain of it
// ("@*.example.com" blocks "a.example.com" and "a.b.example.com", but not
// "example.com").  For a local part with "+tag" the bare mailbox is checked
// too, and for a .onion subdomain its base .onion host is checked too.
// Source routes ("%") and address literals never get here: headToAddy drops
// them (see validRecipient).
func destBlocked(list map[string]bool, addy string) bool {
	addy = strings.ToLower(addy)
	if list[addy] {
		return true
	}
	at := strings.LastIndex(addy, "@")
	if at < 0 {
		return false
	}
	local, domain := addy[:at], addy[at+1:]
	locals := []string{local}
	if base, _, ok := strings.Cut(local, "+"); ok && base != "" {
		locals = append(locals, base)
	}
	domains := []string{domain}
	if base, ok := onionBase(domain); ok {
		domains = append(domains, base)
	}
	for _, d := range domains {
		if list["@"+d] {
			return true
		}
		for _, l := range locals {
			if list[l+"@"+d] {
				return true
			}
		}
	}
	for d := domain; ; {
		i := strings.Index(d, ".")
		if i < 0 {
			return false
		}
		d = d[i+1:]
		if list["@*."+d] {
			return true
		}
	}
}

// uniqueAddresses returns addresses without duplicates, keeping the first
// spelling.  Case is ignored, as in the block list, so "Bob@Example.com"
// and "bob@example.com" get one copy.
func uniqueAddresses(addresses []string) (u []string) {
	seen := make(map[string]bool)
	for _, v := range addresses {
		k := strings.ToLower(v)
		if !seen[k] {
			seen[k] = true
			u = append(u, v)
		}
	}
	return
}

type emailAddress struct {
	name   string
	domain string
}

// splitAddress splits an email address into its component parts
func splitEmailAddress(addy string) (e emailAddress, err error) {
	// Email addresses must have '@' signs in them.
	if !strings.Contains(addy, "@") {
		err = fmt.Errorf("%s: Email address contains no '@'", addy)
		return
	}
	components := strings.Split(addy, "@")
	if len(components) != 2 {
		err = fmt.Errorf("%s: Malformed email address", addy)
		return
	}
	e.name = components[0]
	e.domain = components[1]
	return
}

// errPermanent marks a delivery failure that retrying won't fix: the
// recipient's server rejected the message with a 5xx reply, or the domain
// doesn't accept mail.  Such pool files are deleted instead of being retried
// until pool.max_age; there's nobody to bounce them to.
var errPermanent = errors.New("permanent delivery failure")

// isPermanentSMTP reports whether err is a 5xx SMTP reply.
func isPermanentSMTP(err error) bool {
	var tpErr *textproto.Error
	return errors.As(err, &tpErr) && tpErr.Code >= 500 && tpErr.Code <= 599
}

// permanentFor reports whether a 5xx reply means the message can never be
// delivered.  From the recipient's own mail server (direct MX) it does.
// From the configured relay, only an address error (enhanced status 5.1.x,
// e.g. "5.1.1 no such user") does, unless it's about the sender (5.1.7 and
// 5.1.8), which is the same for all mails.  Other 5xx replies from the relay, such
// as "5.7.1 relaying denied" or a missing login, usually mean the relay or
// yamn is misconfigured; dropping the mail would hide that, so it's kept
// and retried like before.
func permanentFor(err error, directMX bool) bool {
	if !isPermanentSMTP(err) {
		return false
	}
	if directMX {
		return true
	}
	var tpErr *textproto.Error
	if !errors.As(err, &tpErr) {
		return false
	}
	// The code can end with its line, and some replies have no text.
	words := append(strings.Fields(tpErr.Msg), "")
	return strings.HasPrefix(words[0], "5.1.") && words[0] != "5.1.7" && words[0] != "5.1.8"
}

// isNotFound reports whether err is a DNS lookup that found no records
// (NXDOMAIN, or no records of that type).
func isNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

// isOnion reports whether host is a Tor .onion name, in any case and with or
// without the trailing dot.  Go's resolver doesn't look these up (RFC 7686);
// yamn reaches them only through mail.tor_socks.
func isOnion(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return host == "onion" || strings.HasSuffix(host, ".onion")
}

// fullName marks host as a complete DNS name, with a dot at its end.  Without
// it the resolver goes on with the machine's search domains when the name
// itself gives no answer: a DNS failure of the recipient's domain then looks
// as if it didn't exist, and its mail is deleted, or the mail goes to a host
// in the search domain.  Names without a dot may need the search domain.
func fullName(host string) string {
	if !strings.Contains(host, ".") || strings.HasSuffix(host, ".") || net.ParseIP(host) != nil {
		return host
	}
	return host + "."
}

// DNS lookups for direct MX delivery, at most dnsTimeout each.  Tests replace
// them.
var (
	lookupMX = func(domain string) ([]*net.MX, error) {
		ctx, cancel := context.WithTimeout(context.Background(), dnsTimeout)
		defer cancel()
		return net.DefaultResolver.LookupMX(ctx, fullName(domain))
	}
	lookupHost = func(host string) ([]string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), dnsTimeout)
		defer cancel()
		return net.DefaultResolver.LookupHost(ctx, fullName(host))
	}
)

const dnsTimeout = 30 * time.Second

// mxLookup returns the usable MX hosts for a given email address, in order
// of preference.  An error marked errPermanent means the domain doesn't
// accept mail; other errors (SERVFAIL, timeouts) are temporary.
func mxLookup(email string) (relays []string, err error) {
	emailParts, err := splitEmailAddress(email)
	if err != nil {
		// Failed to ascertain domain name from email address
		err = fmt.Errorf("%w: %w", errPermanent, err)
		return
	}
	domain := emailParts.domain
	if isOnion(domain) {
		// Never looked up in DNS: that would fail as if DNS were down
		// (the message would be retried until pool.max_age), and tell
		// the resolver which onion service gets mail.
		switch {
		case !onionDelivery():
			err = fmt.Errorf("%w: %s is a .onion domain, which can't be reached without mail.tor_socks", errPermanent, domain)
		case !validOnion(domain):
			err = fmt.Errorf("%w: %s isn't a valid v3 .onion address", errPermanent, domain)
		default:
			// The onion service is its own mail server.
			relays = []string{strings.ToLower(strings.TrimSuffix(domain, "."))}
		}
		return
	}
	mxRecords, err := lookupMX(domain)
	if err != nil {
		if !isNotFound(err) {
			err = fmt.Errorf("MX lookup for %s failed: %w", domain, err)
			return
		}
		// No MX records: the domain's own address is its implicit MX
		// (RFC 5321, 5.1), if it has one.
		if _, err = lookupHost(domain); err != nil {
			if isNotFound(err) {
				err = fmt.Errorf("%w: %s has no MX or address records", errPermanent, domain)
			} else {
				err = fmt.Errorf("address lookup for %s failed: %w", domain, err)
			}
			return
		}
		log.Tracef("No MX records for %s. Using hostname.", domain)
		return []string{domain}, nil
	}
	for _, mx := range mxRecords {
		if mx.Host == "." {
			// A null MX (RFC 7505): the domain accepts no mail.
			continue
		}
		if isOnion(mx.Host) && !(onionDelivery() && validOnion(mx.Host)) {
			// Unreachable without Tor; find another.
			continue
		}
		host := strings.TrimSuffix(mx.Host, ".")
		if !slices.Contains(relays, host) {
			relays = append(relays, host)
		}
	}
	if len(relays) == 0 {
		// Having MX records rules out the implicit MX.
		err = fmt.Errorf("%w: no usable MX for %s (null MX, or .onion without mail.tor_socks)", errPermanent, domain)
		return
	}
	log.Tracef(
		"DNS lookup: Hostname=%s, MX=%s",
		emailParts.domain,
		strings.Join(relays, ","),
	)
	return
}

// parseFrom takes a mail address of the format Name <name@foo> and validates
// it.  If custom From headers are not allowed, it will be tweaked to conform
// with the Remailer's configuration.
func parseFrom(h mail.Header) []string {
	// mail.Address.String quotes and encodes the display name, so a name
	// can't pose as an address (e.g. "Bank <security@bank.example>").
	defaultFrom := []string{(&mail.Address{
		Name:    cfg.Mail.OutboundName,
		Address: cfg.Mail.OutboundAddy,
	}).String()}
	from, err := h.AddressList("From")
	if err != nil || len(from) == 0 {
		// The supplied address is invalid or missing.  Use defaults instead.
		return defaultFrom
	}
	if cfg.Mail.CustomFrom {
		// Accept whatever was provided (it's already been validated by
		// AddressList).
		return []string{from[0].String()}
	}
	// A name with an "@" would show as an address in most mail programs
	// ("security@bank.example" <remailer@exit>), so it isn't used.
	if len(from[0].Name) == 0 || strings.Contains(from[0].Name, "@") {
		return defaultFrom
	}
	return []string{(&mail.Address{
		Name:    from[0].Name,
		Address: cfg.Mail.OutboundAddy,
	}).String()}
}

// poolFileAge returns how many days ago a pool file was written.  The date is
// read from the first line only, where writeInternalHeader puts it, so the
// sender's data that follows can't change it (a plaintext starting with a
// space used to continue the header).  If the line is missing or its date
// doesn't parse, the file's modification time is used, so every file expires
// after pool.max_age days.
func poolFileAge(filename string, content []byte) int {
	if line, _, ok := parseInternalHeader(content); ok {
		date, err := time.Parse(shortdate, line)
		if err == nil {
			return daysAgo(date)
		}
		log.Warnf("%s: Failed to parse Yamn-Pooled-Date, using the file time: %s", filename, err)
	} else {
		// Legacy condition.  All current versions apply this header.
		log.Warnf("%s: No Yamn-Pooled-Date header, using the file time", filename)
	}
	info, err := os.Stat(filename)
	if err != nil {
		return 0
	}
	return daysAgo(info.ModTime())
}

// Read a file from the outbound pool and mail it
func mailPoolFile(filename string) (delFlag bool, err error) {
	// This flag implies that, by default, we don't delete pool messages
	delFlag = false

	content, err := os.ReadFile(filename)
	if err != nil {
		log.Errorf("Failed to read file for mailing: %s", err)
		return
	}
	age := poolFileAge(filename, content)
	if age > cfg.Pool.MaxAge {
		// The message has expired.  Give up trying to send it, and delete it:
		// we don't want to retain old messages forever.
		return true, safeErrorf("%s: older than %d days", filename, cfg.Pool.MaxAge)
	}
	if age > 0 {
		log.Tracef("Mailing pooled file that's %d days old.", age)
	}

	// The message follows the internal header line.
	message := stripInternalHeader(content)
	if n := headerLen(message); n > maxHeaderBytes {
		return true, safeErrorf("%s: its headers have %d bytes, more than %d", filename, n, maxHeaderBytes)
	}
	msg, err := mail.ReadMessage(bytes.NewReader(message))
	if err != nil {
		// The parser's error can quote a header line, a recipient's.
		log.Errorf("%s: the message can't be parsed, dropping it", filename)
		log.Tracef("%s: %s", filename, err)
		// If we can't process it, it'll never get sent.  Mark for delete.
		delFlag = true
		return
	}
	if h := badHeader(msg.Header); h != "" {
		err = safeErrorf("%s: refusing to mail a header with a CR or NUL in it", filename)
		log.Tracef("%s: the %q header has a CR or NUL", filename, h)
		delFlag = true
		return
	}
	// The sender can't set internal headers.
	delete(msg.Header, "Yamn-Pooled-Date")

	// Add some required headers to the message.
	msg.Header["Date"] = []string{time.Now().UTC().Format(rfc5322date)}
	msg.Header["Message-Id"] = []string{messageID()}
	if flag.Remailer {
		// Each try has the same one, so that a mail2news gateway that gets a
		// message twice, because its reply was lost, posts it once.
		msg.Header["Message-Id"] = []string{poolMessageID(filename, message)}
	}
	msg.Header["From"] = parseFrom(msg.Header)
	sendTo := headToAddy(msg.Header, "To")
	sendTo = append(sendTo, headToAddy(msg.Header, "Cc")...)
	// Bcc recipients get the message, but the Bcc header itself is removed
	// by filterHeaders below so other recipients don't see them.
	sendTo = uniqueAddresses(append(sendTo, headToAddy(msg.Header, "Bcc")...))
	mailed := namesRecipient(msg.Header)
	filterHeaders(msg.Header)
	// With news.server set, a message for nobody by mail but with a Newsgroups
	// header is posted.  A mail whose recipients are all invalid isn't: it may
	// be private.
	if len(sendTo) == 0 && !mailed && cfg.News.Server != "" && msg.Header.Get("Newsgroups") != "" {
		return postPoolMessage(filename, content, msg)
	}
	if len(sendTo) == 0 {
		err = safeErrorf("%s: No email recipients found", filename)
		// No point in repeatedly trying to resend a malformed file.
		delFlag = true
		return
	}
	// Remove recipients who asked not to receive mail from this remailer.
	// The list is read for every message, so edits apply immediately.  If
	// it can't be read, keep the message in the pool rather than risk
	// mailing a blocked recipient.
	blockList, err := readDestBlock(cfg.Files.DestBlock)
	if err != nil {
		err = safeErrorf("%s: unable to read destination block list: %w", filename, err)
		return
	}
	var allowed []string
	for _, addy := range sendTo {
		if destBlocked(blockList, addy) {
			log.Tracef("%s: recipient %s is on the destination block list", filename, addy)
			continue
		}
		allowed = append(allowed, addy)
	}
	if n := len(sendTo) - len(allowed); n > 0 {
		log.Infof("%s: %d recipient(s) are on the destination block list", filename, n)
	}
	if len(allowed) == 0 {
		err = safeErrorf("%s: all recipients are on the destination block list", filename)
		delFlag = true
		return
	}
	sendTo = allowed
	// Limit the fan-out of a single anonymous message.
	if limit := cfg.Mail.MaxRecipients; limit > 0 && len(sendTo) > limit {
		err = safeErrorf("%s: %d recipients exceed max_recipients of %d", filename, len(sendTo), limit)
		delFlag = true
		return
	}
	// Skip the recipients an earlier run already finished.
	date, alreadyDone, _ := parseInternalHeader(content)
	todo := withoutAddresses(sendTo, alreadyDone)
	if len(todo) == 0 {
		log.Infof("%s: every recipient was done with by an earlier run", filename)
		return
	}
	// The mix waits for a message's first attempt.
	limit := smtpTimeout
	if failures, _ := splitPoolName(filepath.Base(filename)); failures == 0 {
		limit = min(limit, firstTimeout)
	}
	// Temporary errors keep the file for the next pool run.  Permanent
	// ones delete it: retrying won't help.
	done, err := mailRecipients(assemble(*msg), todo, limit)
	if len(done) >= len(todo) {
		if errors.Is(err, errPermanent) {
			delFlag = true
		}
		return
	}
	if len(done) > 0 {
		// Some recipients have it.  Note them in the file, so the next
		// run only sends to the others.
		if date == "" {
			date = time.Now().UTC().Format(shortdate)
		}
		werr := writePoolFileAs(filename,
			internalHeaderLine(date, append(alreadyDone, done...)),
			stripInternalHeader(content))
		if werr != nil {
			log.Errorf("%s: noting the done recipients failed, a retry sends to them again: %s", filename, werr)
		}
	}
	return
}

// withoutAddresses returns the addresses in all that aren't in remove,
// ignoring case.
func withoutAddresses(all, remove []string) (left []string) {
	skip := make(map[string]bool)
	for _, a := range remove {
		skip[strings.ToLower(a)] = true
	}
	for _, a := range all {
		if !skip[strings.ToLower(a)] {
			left = append(left, a)
		}
	}
	return
}

// mailBytes mails payload to sendTo and reports whether that worked; see
// mailRecipients.
func mailBytes(payload []byte, sendTo []string) error {
	_, err := mailRecipients(payload, sendTo, smtpTimeout)
	return err
}

// mailRecipients mails payload to sendTo with the configured method, and
// returns the recipients that are done with: those that got the message and
// those refused for good.  The error is nil when every recipient is done and
// at least one got it, errPermanent when every recipient is done and none
// got it, and a temporary error when some recipients still need a try.  The
// pipe and outfile methods give no result per recipient, so for them it's
// all or nothing.  limit is the time direct MX delivery may take.
func mailRecipients(payload []byte, sendTo []string, limit time.Duration) (done []string, err error) {
	log.Tracef("Message recipients are: %s", strings.Join(sendTo, ","))
	switch {
	case cfg.Mail.Outfile:
		var filename string
		if filename, err = writePoolFile("outfile-", payload); err != nil {
			log.Warnf("Outfile write failed: %s", err)
			return
		}
		log.Tracef("Wrote output to %s", filename)
		done = sendTo
	case strings.TrimSpace(cfg.Mail.Pipe) != "":
		if err = execSend(payload, cfg.Mail.Pipe, sendTo); err != nil {
			log.Warn("Email pipe failed")
			return
		}
		done = sendTo
	case usesSMTPRelay():
		done, err = relaySend(payload, sendTo, limit)
	default:
		done, err = mxSend(payload, sendTo, limit)
	}
	return
}

// usesSMTPRelay reports whether mail goes to smtp_relay: with sendmail, or
// when mx_relay is off (and neither outfile nor pipe is set).
func usesSMTPRelay() bool {
	if cfg.Mail.Outfile || strings.TrimSpace(cfg.Mail.Pipe) != "" {
		return false
	}
	return cfg.Mail.Sendmail || !cfg.Mail.MXRelay
}

// relaySend mails payload to sendTo through smtp_relay.  Recipients at
// .onion domains go straight to their onion service instead, as the relay
// most likely can't reach them (and might look the name up in DNS):
// through mail.tor_socks, or without it refused for good, as yamn(1) says.
// It returns like mailRecipients.
func relaySend(payload []byte, sendTo []string, limit time.Duration) (done []string, err error) {
	var viaRelay, onion []string
	for _, a := range sendTo {
		if isOnion(a[strings.LastIndex(a, "@")+1:]) {
			onion = append(onion, a)
		} else {
			viaRelay = append(viaRelay, a)
		}
	}
	if len(onion) == 0 {
		return smtpSend(cfg.Mail.SMTPRelay, cfg.Mail.SMTPPort, false, payload, sendTo)
	}
	var relayErr error
	if len(viaRelay) > 0 {
		done, relayErr = smtpSend(cfg.Mail.SMTPRelay, cfg.Mail.SMTPPort, false, payload, viaRelay)
	}
	d, onionErr := mxSend(payload, onion, limit)
	done = append(done, d...)
	temporary := func(e error) bool { return e != nil && !errors.Is(e, errPermanent) }
	switch {
	case temporary(relayErr) || temporary(onionErr):
		// Not wrapped: some recipients still need a try.
		err = &pendingError{len(sendTo) - len(done), len(sendTo), errors.Join(relayErr, onionErr)}
	case len(viaRelay) == 0:
		err = onionErr
	case relayErr != nil && onionErr != nil:
		err = fmt.Errorf("%w: no recipient got the message: %w", errPermanent, errors.Join(relayErr, onionErr))
	case relayErr != nil || onionErr != nil:
		refused := errors.Join(relayErr, onionErr)
		log.Infof("Delivered, but some recipients were refused: %s", logBrief(refused))
		log.Tracef("Refused recipients: %s", refused)
	}
	return
}

// maxMXHosts is the most MX hosts mxSend tries for one domain in a single
// delivery attempt.
const maxMXHosts = 3

// errNoTime keeps the recipients for whom an attempt has no time left.
var errNoTime = safeErrorf("no time left in this attempt")

// noFurther says why a delivery can't go on until end, or returns nil.
func noFurther(end time.Time) error {
	switch {
	case stopping():
		return errStopping
	case !time.Now().Before(end):
		return errNoTime
	}
	return nil
}

// share returns when the first of n equal parts of the time until end ends.
func share(end time.Time, n int) time.Time {
	return time.Now().Add(time.Until(end) / time.Duration(n))
}

// mxSend delivers payload to the MX hosts of each recipient domain in turn,
// with separate SMTP sessions for each domain, so every server only learns
// its own recipients.  It returns like mailRecipients.
//
// The attempt ends after about limit, however many domains there are.
// Each gets an equal share of the time left, and so do a domain's MX hosts:
// servers that never answer can't hold up the pool for longer, nor keep the
// others from their mail.
func mxSend(payload []byte, sendTo []string, limit time.Duration) (done []string, err error) {
	var errs []error
	delivered, pending := false, false
	groups := groupByDomain(sendTo)
	end := time.Now().Add(limit)
	for n, group := range groups {
		if cause := noFurther(end); cause != nil {
			pending = true
			errs = append(errs, cause)
			break
		}
		deadline := share(end, len(groups)-n)
		mxs, lerr := mxLookup(group[0])
		if lerr != nil {
			log.Warnf("MX lookup failed: %s", logBrief(lerr))
			log.Trace(lerr)
			errs = append(errs, lerr)
			if errors.Is(lerr, errPermanent) {
				done = append(done, group...)
			} else {
				pending = true
			}
			continue
		}
		if len(mxs) > maxMXHosts {
			mxs = mxs[:maxMXHosts]
		}
		todo := group
		var lastErr error
		for i, mx := range mxs {
			if cause := noFurther(deadline); cause != nil {
				if lastErr == nil {
					lastErr = cause
				}
				break
			}
			log.Tracef("Doing direct relay for %s to %s:25.", strings.Join(todo, ","), mx)
			d, serr := smtpSendBy(share(deadline, len(mxs)-i), mx, "25", true, payload, todo)
			done = append(done, d...)
			todo = withoutAddresses(todo, d)
			if serr == nil {
				delivered = true
				lastErr = nil
				break
			}
			lastErr = serr
			// Some recipients got it, and others were deferred.
			var pe *pendingError
			if errors.As(serr, &pe) && !errors.Is(pe.causes, errPermanent) {
				delivered = true
			}
			if errors.Is(serr, errPermanent) || len(todo) == 0 {
				break
			}
		}
		if lastErr != nil {
			errs = append(errs, lastErr)
			if !errors.Is(lastErr, errPermanent) {
				pending = true
			}
		}
	}
	switch {
	case pending:
		// Not wrapped: some of errs may be errPermanent, but the
		// message isn't done with.
		err = &pendingError{len(sendTo) - len(done), len(sendTo), errors.Join(errs...)}
	case !delivered:
		err = fmt.Errorf("%w: no recipient got the message: %w", errPermanent, errors.Join(errs...))
	case len(errs) > 0:
		refused := errors.Join(errs...)
		log.Infof("Delivered, but some recipients were refused: %s", logBrief(refused))
		log.Tracef("Refused recipients: %s", refused)
	}
	return
}

// groupByDomain splits addresses into groups with the same domain (ignoring
// case), in the order the domains first appear.
func groupByDomain(addresses []string) (groups [][]string) {
	index := make(map[string]int)
	for _, a := range addresses {
		d := strings.ToLower(a[strings.LastIndex(a, "@")+1:])
		i, ok := index[d]
		if !ok {
			i = len(groups)
			index[d] = i
			groups = append(groups, nil)
		}
		groups[i] = append(groups[i], a)
	}
	return
}

// pipeReadsHeaders reports whether the pipe command has sendmail's -t
// option (alone or as in -ti or -it), which takes the recipients from the
// headers rather than from execSend's arguments.
func pipeReadsHeaders(execCmd string) bool {
	fields := strings.Fields(execCmd)
	for i := 1; i < len(fields); i++ {
		f := fields[i]
		if f == "--" {
			break
		}
		if len(f) > 1 && f[0] == '-' && strings.Trim(f[1:], "it") == "" && strings.Contains(f, "t") {
			return true
		}
	}
	return false
}

// execSend pipes mail to an external command (e.g. "/usr/sbin/sendmail -i").
// The recipients are added as arguments after "--", so they can't be read
// as options.  They are the ones left after the block list, and include
// Bcc, which is no longer in the headers.
//
// A command with -t gets no recipient arguments, as before: it takes them
// from the headers, and sendmail-like MTAs differ in what they do with
// arguments given together with -t (Exim and Sendmail remove them from the
// recipients).  Setups shared with upstream yamn, which always needs -t,
// keep working that way; nagOperator warns that the block list and Bcc
// don't apply then.
func execSend(payload []byte, execCmd string, sendTo []string) (err error) {
	args := strings.Fields(execCmd)
	if len(args) == 0 {
		return errors.New("mail.pipe has no command")
	}
	if !pipeReadsHeaders(execCmd) {
		if args[len(args)-1] != "--" {
			args = append(args, "--")
		}
		args = append(args, sendTo...)
	}
	// A command that hangs would stall the outbound pool, so it's killed
	// after pipeTimeout.  The message stays in the pool and is tried again.
	ctx, cancel := context.WithTimeout(context.Background(), pipeTimeout)
	defer cancel()
	sendmail := exec.CommandContext(ctx, args[0], args[1:]...)
	sendmail.Stdin = bytes.NewReader(payload)
	sendmail.Stdout = os.Stdout
	sendmail.Stderr = os.Stderr
	err = sendmail.Run()
	if ctx.Err() != nil {
		err = fmt.Errorf("killed after %s: %w", pipeTimeout, ctx.Err())
	}
	if err != nil {
		log.Errorf("%s: %s", execCmd, err)
	}
	return
}

// pipeTimeout is how long the mail.pipe command may run.  Tests shorten it.
var pipeTimeout = 5 * time.Minute

// isLoopbackHost reports whether host is the local machine, where mail
// travels without leaving the host and plaintext SMTP is acceptable.
func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// smtpRootCAs overrides the system certificate pool when verifying SMTP
// servers.  It is nil (use the system pool) except in tests.
var smtpRootCAs *x509.CertPool

// SMTP timeouts.  smtpTimeout bounds the delivery of a message to its
// recipients' servers (or to the relay), so slow or tarpitting ones cannot
// stall the outbound pool for longer than that.  With direct MX, where
// anyone can name such servers, the first attempt has only firstTimeout.
// They are variables so tests can shorten them.
var (
	smtpDialTimeout = 30 * time.Second
	smtpTimeout     = 5 * time.Minute
	firstTimeout    = time.Minute
)

// smtpDial opens the TCP connection to an SMTP server.  Tests replace it.
var smtpDial = func(network, address string) (net.Conn, error) {
	// The name of the relay is the operator's, who may count on a search
	// domain.
	if host, port, err := net.SplitHostPort(address); err == nil && host != cfg.Mail.SMTPRelay {
		address = net.JoinHostPort(fullName(host), port)
	}
	return net.DialTimeout(network, address, smtpDialTimeout)
}

// smtpTLSConfig returns the TLS settings for an SMTP connection to host.  The
// configured relay is always verified, as the SMTP password may be sent to
// it.  Direct deliveries to a recipient's MX use opportunistic TLS (any
// certificate is accepted, as most MTAs do) unless require_tls is set.  A
// relay on the local machine is not verified either, as its traffic never
// leaves the host, nor is a .onion host (see secureTransport).
func smtpTLSConfig(host string, directMX bool) *tls.Config {
	return &tls.Config{
		ServerName:         host,
		RootCAs:            smtpRootCAs,
		InsecureSkipVerify: secureTransport(host) || (directMX && !cfg.Mail.RequireTLS),
	}
}

// secureTransport reports whether the connection to host is protected
// without TLS: on the local machine, or to a .onion host, where Tor
// encrypts the connection end to end and the address is the service's
// public key.  Onion mail servers mostly have self-signed certificates, so
// TLS adds nothing there.
func secureTransport(host string) bool {
	return isLoopbackHost(host) || isOnion(host)
}

// maxSMTPReplies caps the bytes smtpSend reads in one session, including
// the TLS handshake after STARTTLS.
const maxSMTPReplies = 1 << 20

// limitConn is a net.Conn whose Read stops after a fixed number of bytes.
type limitConn struct {
	net.Conn
	r io.Reader
}

func (c *limitConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

// smtpSend delivers payload to sendTo through the SMTP server at relay:port.
// directMX is true when relay is the recipients' MX rather than the
// configured relay.  It returns the recipients that are done with, and an
// error, as mailRecipients does.  A recipient refused with a 5xx reply is
// done with (from the configured relay, only an address error; see
// permanentFor), one deferred with a 4xx reply isn't, and the message goes
// to the accepted ones either way.  A failure before the recipients (network,
// TLS, login, MAIL FROM) or a 5xx relay refusal such as "relaying denied"
// leaves every recipient to do that wasn't refused for good before it.
func smtpSend(relay, port string, directMX bool, payload []byte, sendTo []string) (done []string, err error) {
	return smtpSendBy(time.Now().Add(smtpTimeout), relay, port, directMX, payload, sendTo)
}

// smtpSendBy is smtpSend with a session that ends at deadline at the latest.
func smtpSendBy(deadline time.Time, relay, port string, directMX bool, payload []byte, sendTo []string) (done []string, err error) {
	serverAddr := net.JoinHostPort(relay, port)

	var conn net.Conn
	switch {
	case !isOnion(relay):
		conn, err = smtpDial("tcp", serverAddr)
	case onionDelivery():
		conn, err = onionDial(serverAddr, min(torDialTimeout, time.Until(deadline)))
	default:
		// Only smtp_relay can get here; mxLookup skips .onion hosts.
		err = errors.New("a .onion host needs mail.tor_socks")
	}
	if err != nil {
		smtpConnLog(log.Warnf, "Dial", serverAddr, directMX, err)
		return
	}
	// Closing the connection also covers every early return below.  After a
	// successful QUIT it's already closed and this is a no-op.
	defer conn.Close()
	// The deadline also applies through the TLS layer after STARTTLS, as
	// that wraps this connection.
	if err = conn.SetDeadline(deadline); err != nil {
		return
	}
	conn = &limitConn{Conn: conn, r: io.LimitReader(conn, maxSMTPReplies)}

	client, err := smtp.NewClient(conn, relay)
	if err != nil {
		smtpConnLog(log.Warnf, "SMTP connection", serverAddr, directMX, err)
		return
	}
	// net/smtp would say "EHLO localhost", which many servers count
	// against the sender.
	if err = client.Hello(mailDomain()); err != nil {
		smtpConnLog(log.Warnf, "SMTP EHLO", serverAddr, directMX, err)
		return
	}
	// Test if the remote MTA supports STARTTLS.  require_tls implies
	// usetls: without STARTTLS, every delivery would fail.
	useTLS := cfg.Mail.UseTLS || cfg.Mail.RequireTLS
	ok, _ := client.Extension("STARTTLS")
	if ok && useTLS {
		if err = client.StartTLS(smtpTLSConfig(relay, directMX)); err != nil {
			smtpConnLog(log.Warnf, "STARTTLS", serverAddr, directMX, err)
			return
		}
	} else if !ok && isOnion(relay) {
		log.Tracef("%s does not offer STARTTLS. Tor encrypts the connection.", serverAddr)
	} else if cfg.Mail.RequireTLS {
		err = fmt.Errorf("%s: %w", serverAddr, errNoTLS)
		smtpLog(log.Warnf, "Delivery", serverAddr, directMX, err)
		return
	} else if !ok && useTLS && !directMX && !isLoopbackHost(relay) {
		// The configured relay is expected to offer STARTTLS.  If it
		// doesn't, it's misconfigured or STARTTLS was stripped in
		// transit, so don't fall back to plaintext.
		err = fmt.Errorf("%s: %w", serverAddr, errRelayNoTLS)
		smtpLog(log.Warnf, "Delivery", serverAddr, directMX, err)
		return
	} else if !ok {
		log.Infof("%s does not offer STARTTLS. Sending without TLS.", serverFor(serverAddr, directMX))
		log.Tracef("%s does not offer STARTTLS.", serverAddr)
	}
	// If AUTH is supported and a UserID and Password are configured, try to
	// authenticate to the remote MTA.  Credentials are only ever sent to the
	// configured relay, never to a recipient's MX.
	ok, _ = client.Extension("AUTH")
	if ok && !directMX && cfg.Mail.Username != "" && cfg.Mail.Password != "" {
		auth := smtp.PlainAuth(
			"",
			cfg.Mail.Username,
			cfg.Mail.Password,
			cfg.Mail.SMTPRelay,
		)
		// net/smtp's PlainAuth only permits plaintext auth to "localhost",
		// "127.0.0.1", or "::1"; wrap it for .onion relays and other
		// loopback addresses (e.g. 127.0.0.2 in 127.0.0.0/8).
		if isOnion(relay) || isLoopbackHost(relay) {
			auth = onionAuth{auth}
		}
		if err = client.Auth(auth); err != nil {
			smtpConnLog(log.Warnf, "SMTP AUTH", serverAddr, directMX, err)
			return
		}
	}
	// Remailer.Address is a legacy setting as clients may also need to
	// set the sender address if their ISPs MTA demands it's valid.
	// TODO remove cfg.Remailer.Address in a later version (27/04/2015)
	var sender string
	if cfg.Mail.Sender != "" {
		sender = cfg.Mail.Sender
	} else {
		sender = cfg.Remailer.Address
	}
	// A 5xx reply to MAIL FROM usually means the sender address or the relay
	// is misconfigured, so it's not treated as permanent.
	if err = mailFrom(client, sender); err != nil {
		smtpConnLog(log.Warnf, "SMTP MAIL FROM", serverAddr, directMX, err)
		return
	}

	var accepted, refused, deferred []string
	var lastErr error
	for _, addr := range sendTo {
		rerr := client.Rcpt(addr)
		switch {
		case rerr == nil:
			accepted = append(accepted, addr)
		case permanentFor(rerr, directMX):
			smtpLog(log.Infof, "Recipient rejected:", serverAddr, directMX, rerr)
			refused = append(refused, addr)
			lastErr = rerr
		case isTemporarySMTP(rerr):
			smtpLog(log.Infof, "Recipient deferred:", serverAddr, directMX, rerr)
			deferred = append(deferred, addr)
			lastErr = rerr
		default:
			// A network error, or the relay refusing to relay.
			smtpLog(log.Warnf, "SMTP RCPT", serverAddr, directMX, rerr)
			return refused, rerr
		}
	}
	if len(accepted) == 0 {
		if len(deferred) > 0 {
			err = fmt.Errorf("%s: no recipient accepted the message yet: %w", serverAddr, lastErr)
		} else {
			err = fmt.Errorf("%w: every recipient was rejected: %w", errPermanent, lastErr)
		}
		smtpLog(log.Warnf, "Delivery", serverAddr, directMX, err)
		return refused, err
	}

	done = refused
	err = smtpData(client, payload, func() {
		// A server that has the message, but is cut off before its reply,
		// gets it again later: leave it some time however late it is.
		if least := time.Now().Add(min(firstTimeout, smtpTimeout)); deadline.Before(least) {
			conn.SetDeadline(least)
		}
	})
	switch {
	case err == nil:
		done = append(done, accepted...)
		// The message has been accepted at this point.  A failed QUIT
		// must not be reported as a failed delivery, or the message
		// would be sent again.
		if qerr := client.Quit(); qerr != nil {
			log.Tracef("SMTP QUIT failed after delivery: Server=%s, Error=%s", serverAddr, qerr)
		}
	case permanentFor(err, directMX):
		done = append(done, accepted...)
		err = fmt.Errorf("%w: message rejected: %w", errPermanent, err)
		smtpLog(log.Warnf, "SMTP DATA", serverAddr, directMX, err)
	default:
		smtpLog(log.Warnf, "SMTP DATA", serverAddr, directMX, err)
		return done, err
	}
	if len(deferred) > 0 {
		// Not wrapped, even after a 5xx to DATA: the deferred
		// recipients still need a try.
		err = &pendingError{len(deferred), len(sendTo), errors.Join(lastErr, err)}
	}
	return done, err
}

// mailFrom tells the server the sender.  client.Mail also asks for SMTPUTF8 if
// the server has it.  Only a sender with other letters than ASCII needs that, and
// a server that took a message with UTF-8 in a header that way, in the Subject say, has to return it if the
// next one doesn't have SMTPUTF8: to the exit, so nobody hears of it.  Without
// the request, servers pass such headers on as they are.
func mailFrom(client *smtp.Client, sender string) error {
	if strings.ContainsAny(sender, "\r\n") {
		return errors.New("the sender's address has a line break in it")
	}
	if strings.ContainsFunc(sender, func(r rune) bool { return r > '~' }) {
		return client.Mail(sender)
	}
	body := ""
	if ok, _ := client.Extension("8BITMIME"); ok {
		body = " BODY=8BITMIME"
	}
	id, err := client.Text.Cmd("MAIL FROM:<%s>%s", sender, body)
	if err != nil {
		return err
	}
	client.Text.StartResponse(id)
	defer client.Text.EndResponse(id)
	_, _, err = client.Text.ReadResponse(250)
	return err
}

// smtpData sends the message after the recipients have been accepted.  It
// calls ready when the server is ready for it.
func smtpData(client *smtp.Client, payload []byte, ready func()) error {
	w, err := client.Data()
	if err != nil {
		return err
	}
	ready()
	if _, err = w.Write(payload); err != nil {
		return err
	}
	return w.Close()
}

// isTemporarySMTP reports whether err is a 4xx SMTP reply.
func isTemporarySMTP(err error) bool {
	var tpErr *textproto.Error
	return errors.As(err, &tpErr) && tpErr.Code >= 400 && tpErr.Code <= 499
}

// sendmail delivers through the configured relay only (no direct MX
// delivery), with the same TLS policy and timeouts as smtpSend, which
// also logs what failed.
func sendmail(payload []byte, sendTo []string) error {
	_, err := smtpSend(cfg.Mail.SMTPRelay, cfg.Mail.SMTPPort, false, payload, sendTo)
	return err
}
