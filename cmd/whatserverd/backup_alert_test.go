package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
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
// outcomes, and in 1 for a mail that did not go or a stamp in the future.
func TestBackupAlertCommand(t *testing.T) {
	cfg := alertConfig(t.TempDir())
	now := time.Date(2027, 1, 5, 0, 10, 0, 0, time.UTC)
	const day = 24 * time.Hour
	var to []string
	send := func(_ context.Context, addr string, _, _ time.Time) error { to = append(to, addr); return nil }
	refuse := func(context.Context, string, time.Time, time.Time) error { return errors.New("mailer: refused") }
	for _, tc := range []struct {
		name        string
		newest, now time.Time
		send        func(context.Context, string, time.Time, time.Time) error
		code        int
		says        string
		mails       int
	}{
		{"fresh", now.Add(-6*day - time.Hour), now, send, 0, "backup-alert: the newest off-host copy is 6 days old\n", 0},
		{"a day old", now.Add(-day), now, send, 0, "backup-alert: the newest off-host copy is 1 day old\n", 0},
		{"in the future", now.Add(2 * time.Hour), now, send, 1, "backup-alert: the stamp 2027-01-05T02:10:00Z is in the future", 0},
		{"not sent", now.Add(-9 * day), now, refuse, 1, "backup-alert: mailer: refused", 0},
		{"late", now.Add(-9 * day), now, send, 0, "backup-alert: sent, the newest is 9 days old\n", 1},
		{"late again", now.Add(-9 * day), now.Add(time.Hour), send, 0, "backup-alert: late, already mailed in the last 23 hours\n", 1},
		{"none", time.Time{}, now.Add(day), send, 0, "backup-alert: sent, no off-host copy is known\n", 2},
	} {
		var out bytes.Buffer
		err := runBackupAlert(context.Background(), cfg, tc.newest, tc.now, tc.send, &out)
		said := out.String()
		if err != nil {
			said += err.Error()
		}
		if exitStatus(err) != tc.code || said != tc.says || len(to) != tc.mails {
			t.Errorf("%s: exit %d, %d mails: %s", tc.name, exitStatus(err), len(to), said)
		}
	}
	for _, addr := range to {
		if addr != "ops@example.test" {
			t.Errorf("mailed to %s", addr)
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

// The command reads its configuration from the environment.
func TestBackupAlertReadsItsConfiguration(t *testing.T) {
	commandEnv(t, pgtest.Fresh(t, migrate.Run), filepath.Join(t.TempDir(), "deletions.ledger"))
	err := runCommand([]string{"backup-alert", "-none"}, func(serveOptions) error { return errors.New("served") })
	if exitStatus(err) != 1 || !strings.Contains(err.Error(), "backup-alert: refused, no operator address") {
		t.Fatal(err)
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
