package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Masterminds/log-go"
	"github.com/crooks/yamn/crandom"
	"github.com/crooks/yamn/linebreaker"
	"github.com/dchest/blake2s"
	//"github.com/codahale/blake2"
)

// daysAgo takes a timestamp and returns an integer of its age in days.
func daysAgo(date time.Time) (days int) {
	age := time.Since(date)
	days = int(age.Hours() / 24)
	return
}

// IsMemberStr tests for the membership of a string in a slice
func IsMemberStr(s string, slice []string) bool {
	for _, n := range slice {
		if n == s {
			return true
		}
	}
	return false
}

// readdir returns a list of files in a specified directory that begin with
// the specified prefix.
func readDir(path, prefix string) (files []string, err error) {
	fi, err := os.ReadDir(path) // no stat per file, unlike ioutil.ReadDir
	if err != nil {
		return
	}
	for _, f := range fi {
		if !f.IsDir() && strings.HasPrefix(f.Name(), prefix) {
			files = append(files, f.Name())
		}
	}
	return
}

// messageID returns an RFC compliant Message-ID for use in message
// construction.  Its time is UTC, like the Date yamn sets, so neither shows
// the remailer's time zone.
func messageID() (datestr string) {
	dateComponent := time.Now().UTC().Format("20060102.150405")
	randomComponent := hex.EncodeToString(crandom.Randbytes(4))
	datestr = fmt.Sprintf(
		"<%s.%s@%s>",
		dateComponent,
		randomComponent,
		mailDomain(),
	)
	return
}

// mailDomain returns the domain yamn names itself by in Message-IDs and in
// the SMTP EHLO: mail.message_domain if set, else the domain of
// remailer.address.
func mailDomain() string {
	if validMessageDomain(cfg.Mail.MessageDomain) {
		return cfg.Mail.MessageDomain
	}
	if _, d, ok := strings.Cut(cfg.Remailer.Address, "@"); ok && validMessageDomain(d) {
		return d
	}
	return "yamn.invalid"
}

// validMessageDomain reports whether d can be used as the domain part of a
// Message-ID: not empty and without characters that would break the header.
func validMessageDomain(d string) bool {
	return d != "" && !strings.ContainsAny(d, " \t\r\n<>@\"(),;:[]\\")
}

// lenCheck verifies that a slice is of a specified length
func lenCheck(got, expected int) (err error) {
	if got != expected {
		err = fmt.Errorf("incorrect length: Expected=%d, Got=%d", expected, got)
		log.Info(err)
	}
	return
}

// bufLenCheck verifies that a given buffer length is of a specified length
func bufLenCheck(buflen, length int) (err error) {
	if buflen != length {
		err = fmt.Errorf("incorrect buffer length: Wanted=%d, Got=%d", length, buflen)
		log.Info(err)
	}
	return
}

// Return the time when filename was last modified
func fileTime(filename string) (t time.Time, err error) {
	info, err := os.Stat(filename)
	if err != nil {
		return
	}
	t = info.ModTime()
	return
}

const (
	httpTimeout      = 30 * time.Second
	maxDownloadBytes = 4 * 1024 * 1024 // pubring/mlist2 are a few KB
)

// httpGet retrieves url and stores it in filename
//
// If validate is not nil, the downloaded content must pass it.  The file is
// written to a temporary file next to filename and renamed over it, so a
// failed download or write never replaces a working file.
func httpGet(url, filename string, validate func([]byte) error) (err error) {
	content, err := download(url, maxDownloadBytes)
	if err != nil {
		return
	}
	if validate != nil {
		if err = validate(content); err != nil {
			return fmt.Errorf("%s: downloaded file rejected: %w", url, err)
		}
	}
	return writeFileAtomic(filename, content, 0644)
}

// downloadTransport is http.DefaultTransport with key shares every server
// takes.  By default Go 1.27.5 sends X25519MLKEM768 and P-384 key shares in
// its first ClientHello, and some servers (echolot.virebent.art) refuse a
// hello without an X25519 share instead of asking for another one.  Without
// the P-256 and P-384 hybrids and P-521 in the list (Go ignores its order),
// it sends X25519MLKEM768 and X25519; P-256 and P-384 stay for the rest.
var downloadTransport = func() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = proxyForAll(http.ProxyFromEnvironment)
	t.TLSClientConfig = &tls.Config{
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384},
	}
	return t
}()

// proxyForAll returns a Transport.Proxy function that takes env's proxy for
// https URLs (HTTPS_PROXY) for http ones too, unless env has another for those
// (HTTP_PROXY).  Whoever sets only the first, to download through Tor, would
// fetch the files of an http pinger from their own address.
func proxyForAll(env func(*http.Request) (*url.URL, error)) func(*http.Request) (*url.URL, error) {
	return func(req *http.Request) (*url.URL, error) {
		proxy, err := env(req)
		if proxy == nil && err == nil && req.URL.Scheme == "http" {
			u := *req.URL
			u.Scheme = "https"
			if u.Port() == "" {
				u.Host = net.JoinHostPort(u.Hostname(), "80") // for NO_PROXY
			}
			return env(&http.Request{URL: &u})
		}
		return proxy, err
	}
}

// download returns the content of url, which must be at most limit bytes.
func download(url string, limit int) (content []byte, err error) {
	client := &http.Client{Transport: downloadTransport, Timeout: httpTimeout, CheckRedirect: noDowngrade}
	res, err := client.Get(url)
	if err != nil {
		return
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return nil, fmt.Errorf("%s: %s", url, res.Status)
	}
	// Read one byte past the limit so an oversized file can be detected
	content, err = io.ReadAll(io.LimitReader(res.Body, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(content) > limit {
		return nil, fmt.Errorf("%s: exceeds %d byte download limit", url, limit)
	}
	return content, nil
}

// noDowngrade is an http.Client CheckRedirect that refuses redirects from
// https to plain http.  Like the default, it stops after 10 redirects.
func noDowngrade(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	for _, v := range via {
		if v.URL.Scheme == "https" && req.URL.Scheme != "https" {
			return fmt.Errorf("refusing redirect from https to %s", req.URL.Redacted())
		}
	}
	return nil
}

// writeFileAtomic writes content to a temporary file in filename's directory
// and renames it over filename, so readers never see a partial file.
func writeFileAtomic(filename string, content []byte, perm os.FileMode) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(filename), filepath.Base(filename)+".tmp*")
	if err != nil {
		return
	}
	defer func() {
		if err != nil {
			os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(content); err != nil {
		tmp.Close()
		return
	}
	if err = tmp.Close(); err != nil {
		return
	}
	if err = os.Chmod(tmp.Name(), perm); err != nil {
		return
	}
	return os.Rename(tmp.Name(), filename)
}

// isPath returns True if a given file or directory exists
func isPath(path string) (bool, error) {
	var err error
	_, err = os.Stat(path)
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, err
}

// assertExists panics if a given file or dir doesn't exist
func assertIsPath(path string) {
	testPath, err := isPath(path)
	if err != nil {
		// Some error occurred other than the path not existing
		panic(err)
	}
	if !testPath {
		// Arghh, the path doesn't exist!
		err = fmt.Errorf("assertion failure: path %s does not exist", path)
		panic(err)
	}
}

// sPopBytes returns n bytes from the start of a slice
func sPopBytes(sp *[]byte, n int) (pop []byte, err error) {
	s := *sp
	if len(s) < n {
		err = fmt.Errorf("cannot pop %d bytes from slice of %d", n, len(s))
		return
	}
	pop = s[:n]
	s = s[n:]
	*sp = s
	return
}

// ePopBytes returns n bytes from the end of a slice
func ePopBytes(sp *[]byte, n int) (pop []byte, err error) {
	s := *sp
	if len(s) < n {
		err = fmt.Errorf("cannot pop %d bytes from slice of %d", n, len(s))
		return
	}
	pop = s[len(s)-n:]
	s = s[:len(s)-n]
	*sp = s
	return
}

// popstr takes a pointer to a string slice and pops the last element
func popstr(s *[]string) (element string) {
	slice := *s
	element, slice = slice[len(slice)-1], slice[:len(slice)-1]
	*s = slice
	return
}

// writeInternalHeader inserts a Yamn internal header containing the pooled
// date, for performing expiry on old messages.  It's UTC, like the dates in
// the packets.
func writeInternalHeader(w io.Writer) {
	dateHeader := fmt.Sprintf(
		"Yamn-Pooled-Date: %s\n",
		time.Now().UTC().Format(shortdate),
	)
	w.Write([]byte(dateHeader))
}

func writeMailHeaders(w io.Writer, sendTo string) {
	w.Write([]byte(fmt.Sprintf("To: %s\n", sendTo)))
	w.Write([]byte(fmt.Sprintf("From: %s\n", cfg.Remailer.Address)))
	w.Write([]byte(fmt.Sprintf("Subject: yamn-%s\n", upstreamVersion)))
	w.Write([]byte("\n"))
}

// wrap64 writes a byte payload as wrapped base64 to an io.writer
func wrap64(writer io.Writer, b []byte, wrap int) {
	breaker := linebreaker.NewLineBreaker(writer, wrap)
	b64 := base64.NewEncoder(base64.StdEncoding, breaker)
	b64.Write(b)
	b64.Close()
	breaker.Close()
}

// armor converts a plain-byte Yamn message to a Base64 armored message with
// cutmarks and header fields.
func armor(w io.Writer, payload []byte) {
	err := lenCheck(len(payload), messageBytes)
	if err != nil {
		panic(err)
	}
	w.Write([]byte("::\n"))
	w.Write([]byte(fmt.Sprintf("Remailer-Type: yamn-%s\n\n", upstreamVersion)))
	w.Write([]byte("-----BEGIN REMAILER MESSAGE-----\n"))
	// Write message length
	w.Write([]byte(strconv.Itoa(len(payload)) + "\n"))
	//digest := blake2.New(&blake2.Config{Size: 16})
	digest, err := blake2s.New(nil)
	if err != nil {
		panic(err)
	}
	digest.Write(payload)
	// Write message digest
	w.Write([]byte(hex.EncodeToString(digest.Sum(nil)) + "\n"))
	// Write the payload to the base64 wrapper
	wrap64(w, payload, base64LineWrap)
	w.Write([]byte("\n-----END REMAILER MESSAGE-----\n"))
}

// stripArmor takes a Mixmaster formatted message from an ioreader and
// returns its payload as a byte slice
func stripArmor(reader io.Reader) (payload []byte, err error) {
	scanner := bufio.NewScanner(reader)
	scanPhase := 0
	b64 := new(bytes.Buffer)
	var statedLen int
	var payloadDigest []byte
	/* Scan phases are:
	0	Expecting ::
	1 Expecting Begin cutmarks
	2 Expecting size
	3	Expecting hash
	4 In payload and checking for End cutmark
	5 Got End cutmark
	*/
	// A yamn packet is always messageBytes long: stop collecting base64
	// once there is more than that, rather than holding a message of any
	// size in memory (twice, with the decoded copy).
	maxB64 := base64.StdEncoding.EncodedLen(messageBytes)
scan:
	for scanner.Scan() {
		line := scanner.Text()
		switch scanPhase {
		case 0:
			// Expecting ::\n
			if line == "::" {
				scanPhase = 1
				continue
			}
		case 1:
			// Expecting Begin cutmarks
			if line == "-----BEGIN REMAILER MESSAGE-----" {
				scanPhase = 2
			}
		case 2:
			// Expecting size
			statedLen, err = strconv.Atoi(line)
			if err != nil {
				err = fmt.Errorf("unable to extract payload size from %s", line)
				return
			}
			scanPhase = 3
		case 3:
			if len(line) != 64 {
				err = fmt.Errorf("expected 64 digit Hex encoded Hash, got %d bytes", len(line))
				return
			}
			payloadDigest, err = hex.DecodeString(line)
			if err != nil {
				err = errors.New("unable to decode Hex hash on payload")
				return
			}
			scanPhase = 4
		case 4:
			if line == "-----END REMAILER MESSAGE-----" {
				scanPhase = 5
				// Nothing after the End cutmark is needed.
				break scan
			}
			if b64.Len()+len(line) > maxB64 {
				err = fmt.Errorf("payload longer than a yamn packet (over %d base64 bytes)", maxB64)
				return
			}
			b64.WriteString(line)
		} // End of switch
	} // End of file scan
	// A read error after the End cutmark doesn't matter: the packet is
	// complete.
	if serr := scanner.Err(); serr != nil && scanPhase != 5 {
		err = fmt.Errorf("reading message: %w", serr)
		return
	}
	switch scanPhase {
	case 0:
		err = errors.New("no :: found on message")
		return
	case 1:
		err = errors.New("no Begin cutmarks found on message")
		return
	case 2:
		err = errors.New("no payload size after the Begin cutmarks")
		return
	case 3:
		err = errors.New("no payload hash after the Begin cutmarks")
		return
	case 4:
		err = errors.New("no End cutmarks found on message")
		return
	}
	payload = make([]byte, base64.StdEncoding.DecodedLen(b64.Len()))
	payloadLen, err := base64.StdEncoding.Decode(payload, b64.Bytes())
	if err != nil {
		return
	}
	// Tuncate payload to the number of decoded bytes
	payload = payload[0:payloadLen]
	// Validate payload length against stated length.
	if statedLen != payloadLen {
		err = fmt.Errorf("payload size doesn't match stated size. Stated=%d, Got=%d", statedLen, payloadLen)
		return
	}
	// Validate payload length against packet format.
	if payloadLen != messageBytes {
		err = fmt.Errorf("payload size doesn't match stated size. Wanted=%d, Got=%d", messageBytes, payloadLen)
		return
	}
	//digest := blake2.New(&blake2.Config{Size: 16})
	digest, err := blake2s.New(nil)
	if err != nil {
		panic(err)
	}
	digest.Write(payload)
	if !bytes.Equal(digest.Sum(nil), payloadDigest) {
		err = errors.New("incorrect payload digest during dearmor")
		return
	}
	return
}
