package config

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// omnimixMark is in the comment that starts the yamn.cfg OmniMix writes.
const omnimixMark = "created by the omnimix"

// programDir returns the directory of the running program, or "" if it's
// unknown.  Tests replace it.
var programDir = func() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	return filepath.Dir(exe)
}

// omnimixConfig returns the path of the yamn.cfg OmniMix keeps next to its
// yamn.exe, or "" if there is none.  OmniMix, a Windows mail proxy, can't be
// told to pass --dir or --config.  Whoever can write to the program's
// directory can replace the program as well, so unlike the current directory
// it is safe to look there.  Any other yamn.cfg (yamn's own format before
// 0.2.5) isn't used.
func omnimixConfig() string {
	dir := programDir()
	if dir == "" {
		return ""
	}
	name := filepath.Join(dir, "yamn.cfg")
	data, err := os.ReadFile(name)
	if err != nil {
		return ""
	}
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		if line != "" && line[0] != '#' && line[0] != ';' {
			break // the comment at the top is over
		}
		if strings.Contains(strings.ToLower(line), omnimixMark) {
			return name
		}
	}
	return ""
}

// parseOmnimix reads OmniMix's yamn.cfg into c: "[Section]" lines and
// "Name = value" lines, in any case, with # or ; comments.  An unknown option
// gives a warning, a bad value an error.
func (c *Config) parseOmnimix(name string, data []byte) error {
	// OmniMix downloads the keyring and stats itself, over Tor.  Its Urls
	// section only says so, and nothing in it can turn downloads on.
	c.Urls.Fetch = false
	var unused string
	options := map[string]any{
		"general.loglevel":  &c.General.Loglevel,
		"general.logtofile": &c.General.LogToFile,
		"stats.minrel":      &c.Stats.Minrel,
		"stats.relfinal":    &c.Stats.Relfinal,
		"stats.minlat":      &c.Stats.Minlat,
		"stats.maxlat":      &c.Stats.Maxlat,
		"stats.distance":    &c.Stats.Distance,
		"mail.outfile":      &c.Mail.Outfile,
		"mail.smtprelay":    &c.Mail.SMTPRelay,
		"mail.mxrelay":      &c.Mail.MXRelay,
		"urls.fetch":        &unused,
		"urls.mlist2":       &unused,
		"urls.pubring":      &unused,
	}
	section := ""
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; scanner.Scan(); n++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' && line[len(line)-1] == ']' {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		option, value, ok := strings.Cut(line, "=")
		if !ok {
			return fmt.Errorf("%s, line %d: no \"Name = value\"", name, n)
		}
		option = section + "." + strings.ToLower(strings.TrimSpace(option))
		value = strings.TrimSpace(value)
		var err error
		switch p := options[option].(type) {
		case *string:
			*p = value
		case *int:
			*p, err = strconv.Atoi(value)
		case *float32:
			var f float64
			f, err = strconv.ParseFloat(value, 32)
			*p = float32(f)
		case *bool:
			switch strings.ToLower(value) {
			case "yes", "true", "on", "1":
				*p = true
			case "no", "false", "off", "0":
				*p = false
			default:
				err = fmt.Errorf("%q is not yes or no", value)
			}
		default:
			c.Warnings = append(c.Warnings, fmt.Sprintf("%s, line %d: unknown option %q, ignored", name, n, option))
		}
		if err != nil {
			return fmt.Errorf("%s, line %d: %s: %w", name, n, option, err)
		}
	}
	return scanner.Err()
}
