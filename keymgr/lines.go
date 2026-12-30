package keymgr

import (
	"bufio"
	"bytes"
	"io"
)

// maxLine is the longest line the keyring and stats readers take.  No
// valid line comes near it.
const maxLine = bufio.MaxScanTokenSize

// lineScanner returns a scanner for the lines of r that skips a line over
// maxLine bytes, as a whole, instead of failing: a bufio.Scanner stops
// with ErrTooLong, so one long entry in a pinger's file would make the
// whole file unusable.  *skipped counts the lines skipped.
func lineScanner(r io.Reader) (scanner *bufio.Scanner, skipped *int) {
	skipped = new(int)
	skipping := false
	split := func(data []byte, atEOF bool) (int, []byte, error) {
		if skipping {
			// Discard up to the end of the long line, so its tail
			// isn't read as a line of its own.
			if i := bytes.IndexByte(data, '\n'); i >= 0 {
				skipping = false
				return i + 1, nil, nil
			}
			return len(data), nil, nil
		}
		advance, token, err := bufio.ScanLines(data, atEOF)
		if advance == 0 && token == nil && err == nil && len(data) >= maxLine {
			// The buffer is full and holds no line end.
			skipping = true
			*skipped++
			return len(data), nil, nil
		}
		return advance, token, err
	}
	scanner = bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 4096), maxLine)
	scanner.Split(split)
	return scanner, skipped
}

// Limits for what a pinger can make every import read, keep and report.
const (
	maxKeys     = 1000 // keys in a keyring, rows in the stats
	maxPins     = 5000 // remailers that are pinned, and held changes
	maxField    = 64   // bytes in a key's version or capabilities
	maxWarnings = 20   // problems reported per file
)

// atMost returns warn for the first maxWarnings problems of a file.
func atMost(warn warnFunc) warnFunc {
	n := 0
	return func(format string, a ...any) {
		n++
		switch {
		case n <= maxWarnings:
			warn(format, a...)
		case n == maxWarnings+1:
			warn("More problems aren't shown")
		}
	}
}

// validField reports whether s, a key's version or capabilities, is short
// and printable: it ends up in the merged keyring and in replies to
// remailer-conf.
func validField(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return false
		}
	}
	return len(s) <= maxField
}

// warnSkipped reports the lines lineScanner skipped in the file name.
func warnSkipped(warn warnFunc, name string, skipped *int) {
	if *skipped > 0 {
		warn("%s: %d line(s) over %d bytes skipped", name, *skipped, maxLine)
	}
}
