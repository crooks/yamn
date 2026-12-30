package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testOmnimixCfg = "# yamn.cfg\r\n" +
	"# auto-created by the OmniMix proxy server\r\n" +
	"\r\n" +
	"[General]\r\nLogLevel  = trace\r\nLogToFile = no\r\n\r\n" +
	"[Stats]\r\nMinRel    = 95.0\r\nRelFinal  = 97.0\r\nMinLat    = 0\r\nMaxLat    = 180\r\nDistance  = 4\r\n\r\n" +
	"[Mail]\r\nOutFile   = yes\r\nSMTPRelay = 0.0.0.0\r\n\r\n" +
	"[Urls]\r\nFetch     = no\r\nMList2    = https://www.nowhere.invalid/a\r\nPubRing   = https://www.nowhere.invalid/b"

// setProgramDir makes a temporary directory the program's, with content as
// its yamn.cfg.
func setProgramDir(t *testing.T, content string) (dir string) {
	t.Helper()
	dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "yamn.cfg"), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	old := programDir
	programDir = func() string { return dir }
	t.Cleanup(func() { programDir = old })
	return
}

// TestOmnimixConfig checks that the yamn.cfg OmniMix writes next to the
// program is used, ahead of $YAMNCFG and ~/yamn.yml.
func TestOmnimixConfig(t *testing.T) {
	_, home := isolateConfigLookup(t)
	writeConfigFile(t, filepath.Join(home, "yamn.yml"))
	t.Setenv("YAMNCFG", writeConfigFile(t, filepath.Join(t.TempDir(), "env.yml")))
	dir := setProgramDir(t, testOmnimixCfg)
	f := &Flags{}
	c, err := f.ParseConfig()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, "yamn.cfg"); c.Files.Config != want {
		t.Fatalf("Config file: got %q, want %q", c.Files.Config, want)
	}
	if len(c.Warnings) > 0 || len(c.PathWarnings()) > 0 {
		t.Errorf("Unexpected warnings: %q %q", c.Warnings, c.PathWarnings())
	}
	if c.Urls.Fetch {
		t.Error("urls.fetch should be off")
	}
	if !f.KeepHeaders {
		t.Error("The headers from OmniMix should be kept")
	}
	if want := filepath.Join(dir, "pool"); c.Files.Pooldir != want {
		t.Errorf("Pool: got %q, want %q", c.Files.Pooldir, want)
	}
	if g := c.General; g.Loglevel != "trace" || g.LogToFile {
		t.Errorf("General: got %+v", g)
	}
	if s := c.Stats; s.Minrel != 95 || s.Relfinal != 97 || s.Minlat != 0 || s.Maxlat != 180 || s.Distance != 4 {
		t.Errorf("Stats: got %+v", s)
	}
	if !c.Mail.Outfile || c.Mail.SMTPRelay != "0.0.0.0" {
		t.Errorf("Mail: got %+v", c.Mail)
	}
}

// TestOmnimixConfigNotUsed checks that --dir and --config win, and that a
// yamn.cfg of another origin is ignored.
func TestOmnimixConfigNotUsed(t *testing.T) {
	_, home := isolateConfigLookup(t)
	homeCfg := writeConfigFile(t, filepath.Join(home, "yamn.yml"))
	setProgramDir(t, testOmnimixCfg)
	other := writeConfigFile(t, filepath.Join(t.TempDir(), "other.yml"))
	for _, tt := range []struct {
		f    *Flags
		want string
	}{{&Flags{Config: other}, other}, {&Flags{Dir: t.TempDir()}, homeCfg}} {
		c, err := tt.f.ParseConfig()
		if err != nil || c.Files.Config != tt.want || tt.f.KeepHeaders {
			t.Errorf("%+v: got config %q, %v; want %q", tt.f, c.Files.Config, err, tt.want)
		}
	}
	setProgramDir(t, "# Not for OmniMix\n[Urls]\nFetch = no\n# created by the OmniMix proxy server\n")
	if got, err := (&Flags{}).findConfig(); err != nil || got != homeCfg {
		t.Errorf("Another yamn.cfg: got %q, %v; want %q", got, err, homeCfg)
	}
}

// TestOmnimixConfigValues checks bad values and unknown options, and that
// the file can't turn downloads on.
func TestOmnimixConfigValues(t *testing.T) {
	isolateConfigLookup(t)
	const mark = "# auto-created by the OmniMix proxy server\n"
	for _, bad := range []string{"[Mail]\nOutFile = maybe\n", "[Stats]\nMaxLat = 1h\n", "[Stats]\nMinRel\n", "[Stats]\nMinRel = 101\n"} {
		setProgramDir(t, mark+bad)
		if _, err := (&Flags{}).ParseConfig(); err == nil {
			t.Errorf("%q should be an error", bad)
		}
	}
	setProgramDir(t, mark+"[Urls]\nFetch = yes\n[Stats]\nMinRell = 90\n")
	c, err := (&Flags{}).ParseConfig()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Warnings) != 1 || !strings.Contains(c.Warnings[0], `"stats.minrell"`) {
		t.Errorf("Expected a warning about stats.minrell, got %q", c.Warnings)
	}
	if c.Urls.Fetch {
		t.Error("urls.fetch should stay off")
	}
	// A relay the user added by hand isn't used while mx_relay is on.
	setProgramDir(t, mark+"[Mail]\nSMTPRelay = smtp.example.org\n")
	if c, err = (&Flags{}).ParseConfig(); err != nil || len(c.Warnings) != 1 || !strings.Contains(c.Warnings[0], "mx_relay") {
		t.Errorf("Relay not used: error %v, warnings %q", err, c.Warnings)
	}
	setProgramDir(t, mark+"[Mail]\nSMTPRelay = smtp.example.org\nMXRelay = no\n")
	if c, err = (&Flags{}).ParseConfig(); err != nil || len(c.Warnings) != 0 || c.Mail.MXRelay {
		t.Errorf("MXRelay = no: error %v, warnings %q, mx_relay %v", err, c.Warnings, c.Mail.MXRelay)
	}
}
