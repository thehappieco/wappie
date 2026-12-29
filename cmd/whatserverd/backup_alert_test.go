package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"whatserver2/internal/backupalert"
	"whatserver2/internal/config"
	"whatserver2/internal/migrate"
	"whatserver2/internal/pgtest"
)

// backup-alert says what it did in one line and ends in 0 for each of its
// outcomes, and in 1 for a mail that did not go or a stamp in the future. The
// mail gets the operator's address, the copy's time and the clock.
func TestBackupAlertCommand(t *testing.T) {
	cfg := alertConfig(t.TempDir())
	now := time.Date(2027, 1, 5, 0, 10, 0, 0, time.UTC)
	const day = 24 * time.Hour
	type mail struct {
		to          string
		newest, now time.Time
	}
	var sent []mail
	send := func(_ context.Context, to string, newest, now time.Time) error {
		sent = append(sent, mail{to, newest, now})
		return nil
	}
	refuse := func(context.Context, string, time.Time, time.Time) error { return errors.New("mailer: refused") }
	for _, tc := range []struct {
		name        string
		newest, now time.Time
		send        func(context.Context, string, time.Time, time.Time) error
		code        int
		says        string
		mailed      bool
	}{
		{"fresh", now.Add(-6*day - time.Hour), now, send, 0, "backup-alert: the newest off-host copy is 6 days old\n", false},
		{"a day old", now.Add(-day), now, send, 0, "backup-alert: the newest off-host copy is 1 day old\n", false},
		{"in the future", now.Add(2 * time.Hour), now, send, 1, "backup-alert: the stamp 2027-01-05T02:10:00Z is in the future", false},
		{"not sent", now.Add(-9 * day), now, refuse, 1, "backup-alert: mailer: refused", false},
		{"late", now.Add(-9 * day), now, send, 0, "backup-alert: sent, the newest is 9 days old\n", true},
		{"late again", now.Add(-9 * day), now.Add(time.Hour), send, 0, "backup-alert: late, already mailed in the last 23 hours\n", false},
		{"none", time.Time{}, now.Add(day), send, 0, "backup-alert: sent, no off-host copy is known\n", true},
	} {
		var out bytes.Buffer
		sent = nil
		err := runBackupAlert(context.Background(), cfg, tc.newest, tc.now, tc.send, &out)
		said := out.String()
		if err != nil {
			said += err.Error()
		}
		var want []mail
		if tc.mailed {
			want = []mail{{"ops@example.test", tc.newest, tc.now}}
		}
		if exitStatus(err) != tc.code || said != tc.says || !slices.Equal(sent, want) {
			t.Errorf("%s: exit %d, mails %v: %s", tc.name, exitStatus(err), sent, said)
		}
	}
}

// With the mail off it ends in 1, a fresh copy too, and writes nothing.
func TestBackupAlertRefusesWithTheMailOff(t *testing.T) {
	now := time.Now()
	for says, change := range map[string]func(*config.Config){
		"WS_SECURITY_ALERT_EMAIL": func(c *config.Config) { c.Platform.AlertEmail = "" },
		"WS_SMTP_ADDR":            func(c *config.Config) { c.Signup.SMTP.Address = "" },
		"WS_DELETION_LEDGER":      func(c *config.Config) { c.Deletion.Ledger = "" },
	} {
		dir := t.TempDir()
		cfg := alertConfig(dir)
		change(&cfg)
		err := runBackupAlert(context.Background(), cfg, now, now, nil, &bytes.Buffer{})
		if exitStatus(err) != 1 || !strings.Contains(err.Error(), "refused, ") || !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v", says, err)
		}
		if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
			t.Errorf("%s: files %v, %v", says, files, err)
		}
	}
}

// Bad arguments end in 2, and never as an unknown command: the prune takes
// that for a release that has no backup-alert.
func TestBackupAlertArguments(t *testing.T) {
	for _, line := range []string{
		"", "-newest", "-newest=", "-none -newest 20261227T052000Z", "-none 20261227T052000Z", "20261227T052000Z", "-newer 20261227T052000Z",
		"-newest 2026-12-27T05:20:00Z", "-newest 20261227T052000", "-newest 20261227T052000.5Z", "-newest 20261332T052000Z", "-h",
	} {
		err := runCommand(append([]string{"backup-alert"}, strings.Fields(line)...), func(serveOptions) error { return errors.New("served") })
		if exitStatus(err) != exitUsage || errors.As(err, new(usageError)) || !strings.HasPrefix(err.Error(), "backup-alert: ") {
			t.Errorf("%q: %v", line, err)
		}
	}
	for line, want := range map[string]time.Time{
		"-none":                    {},
		"-newest 20261227T052000Z": time.Date(2026, 12, 27, 5, 20, 0, 0, time.UTC),
	} {
		if got, err := backupAlertArgs(strings.Fields(line)); err != nil || !got.Equal(want) {
			t.Errorf("%q: %s, %v", line, got, err)
		}
	}
}

// The command reads its configuration from the environment, and the age from
// this server's clock.
func TestBackupAlertReadsItsConfiguration(t *testing.T) {
	commandEnv(t, pgtest.Fresh(t, migrate.Run), filepath.Join(t.TempDir(), "deletions.ledger"))
	err := runCommand([]string{"backup-alert", "-none"}, func(serveOptions) error { return errors.New("served") })
	if exitStatus(err) != 1 || !strings.Contains(err.Error(), "backup-alert: refused, no operator address") {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"WS_PLATFORM_ISSUER": "https://id.example.test", "WS_PLATFORM_CLIENT_ID": "wappie", "WS_APP_URL": "https://wappie.example.test",
		"WS_SMTP_ADDR": "smtp.example.test:587", "WS_MAIL_FROM": "wappie@example.test", "WS_SECURITY_ALERT_EMAIL": "ops@example.test",
	} {
		t.Setenv(name, value)
	}
	var out bytes.Buffer
	stamp := time.Now().UTC().Add(-36 * time.Hour).Format(backupStamp)
	if err := backupAlert([]string{"-newest", stamp}, &out); err != nil || out.String() != "backup-alert: the newest off-host copy is 1 day old\n" {
		t.Fatalf("%s: %v", out.String(), err)
	}
}

// docs/deployment.md says the command's times, files and lines as the code
// has them.
func TestBackupAlertMatchesTheDocs(t *testing.T) {
	b, err := os.ReadFile("../../docs/deployment.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.Join(strings.Fields(string(b)), " ")
	window := strconv.Itoa(int(backupalert.Window / time.Hour))
	for _, s := range []string{
		"over " + strconv.Itoa(int(backupalert.LateAfter/(24*time.Hour))) + " days old",
		"at most once per " + window + " hours",
		"`backup-alert: late, already mailed in the last " + window + " hours`",
		"`" + backupalert.StateFile + "`", "`" + strings.TrimSuffix(backupalert.StateFile, ".json") + ".lock`",
		"`Wappie backup: the off-host copy is N days old`", "`Wappie backup: no off-host copy is known`",
		"`backup-alert: sent, no off-host copy is known`",
	} {
		if !strings.Contains(doc, s) {
			t.Errorf("docs/deployment.md does not say %q", s)
		}
	}
}
