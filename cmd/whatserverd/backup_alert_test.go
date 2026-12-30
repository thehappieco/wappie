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
	"whatserver2/internal/mailer"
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
		late        bool
		host        mailer.BackupHost
	}
	var sent []mail
	send := func(_ context.Context, to string, newest, now time.Time, late bool, host mailer.BackupHost) error {
		sent = append(sent, mail{to, newest, now, late, host})
		return nil
	}
	refuse := func(context.Context, string, time.Time, time.Time, bool, mailer.BackupHost) error {
		return errors.New("mailer: refused")
	}
	host := mailer.BackupHost{Missed: now.Add(-43 * time.Hour)}
	for _, tc := range []struct {
		name        string
		newest, now time.Time
		host        mailer.BackupHost
		send        func(context.Context, string, time.Time, time.Time, bool, mailer.BackupHost) error
		code        int
		says        string
		mailed      bool
	}{
		{"fresh", now.Add(-6*day - time.Hour), now, mailer.BackupHost{}, send, 0, "backup-alert: the newest off-host copy is 6 days old\n", false},
		{"a day old", now.Add(-day), now, mailer.BackupHost{}, send, 0, "backup-alert: the newest off-host copy is 1 day old\n", false},
		{"in the future", now.Add(2 * time.Hour), now, host, send, 1, "backup-alert: the stamp 2027-01-05T02:10:00Z is in the future", false},
		{"not sent", now.Add(-9 * day), now, mailer.BackupHost{}, refuse, 1, "backup-alert: mailer: refused", false},
		{"late", now.Add(-9 * day), now, mailer.BackupHost{}, send, 0, "backup-alert: sent, the newest is 9 days old\n", true},
		{"late again", now.Add(-9 * day), now.Add(time.Hour), mailer.BackupHost{}, send, 0, "backup-alert: late, already mailed in the last 23 hours\n", false},
		{"none", time.Time{}, now.Add(day), mailer.BackupHost{}, send, 0, "backup-alert: sent, no off-host copy is known\n", true},
		{"missed, mailed today", now, now.Add(day), host, send, 0, "backup-alert: a copy did not go off the host, already mailed in the last 23 hours\n", false},
		{"missed", now.Add(day), now.Add(2 * day), host, send, 0, "backup-alert: sent, a copy did not go off the host\n", true},
		{"low", now.Add(2 * day), now.Add(3 * day), mailer.BackupHost{Low: true}, send, 0, "backup-alert: sent, the disk has little room for copies\n", true},
		{"both", now.Add(3 * day), now.Add(4 * day), mailer.BackupHost{Missed: now, Low: true}, send, 0,
			"backup-alert: sent, a copy did not go off the host and the disk has little room for copies\n", true},
		{"late and missed", now.Add(-4 * day), now.Add(5 * day), host, send, 0, "backup-alert: sent, the newest is 9 days old\n", true},
	} {
		var out bytes.Buffer
		sent = nil
		err := runBackupAlert(context.Background(), cfg, tc.newest, tc.host, tc.now, tc.send, &out)
		said := out.String()
		if err != nil {
			said += err.Error()
		}
		var want []mail
		if tc.mailed {
			want = []mail{{"ops@example.test", tc.newest, tc.now, tc.newest.IsZero() || tc.now.Sub(tc.newest) > backupalert.LateAfter, tc.host}}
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
		err := runBackupAlert(context.Background(), cfg, now, mailer.BackupHost{}, now, nil, &bytes.Buffer{})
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
		"-missed none", "-none -missed", "-none -missed=", "-none -missed x", "-none -missed 20261227T052000",
	} {
		err := runCommand(append([]string{"backup-alert"}, strings.Fields(line)...), func(serveOptions) error { return errors.New("served") })
		if exitStatus(err) != exitUsage || errors.As(err, new(usageError)) || !strings.HasPrefix(err.Error(), "backup-alert: ") {
			t.Errorf("%q: %v", line, err)
		}
	}
	at := time.Date(2026, 12, 27, 5, 20, 0, 0, time.UTC)
	for line, want := range map[string]struct {
		newest time.Time
		host   mailer.BackupHost
	}{
		"-none":                                      {},
		"-newest 20261227T052000Z":                   {newest: at},
		"-newest 20261227T052000Z -missed none":      {newest: at},
		"-none -missed 20261227T052000Z -low":        {host: mailer.BackupHost{Missed: at, Low: true}},
		"-newest 20261227T052000Z -missed none -low": {newest: at, host: mailer.BackupHost{Low: true}},
	} {
		if got, host, err := backupAlertArgs(strings.Fields(line)); err != nil || got != want.newest || host != want.host {
			t.Errorf("%q: %s, %v, %v", line, got, host, err)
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
		"`backup-alert: sent, " + hostSays(mailer.BackupHost{Missed: time.Now()}) + "`", "`backup-alert: sent, " + hostSays(mailer.BackupHost{Low: true}) + "`",
		"`Wappie backup: a copy did not go off the host`", "`Wappie backup: the disk has little room for copies`",
	} {
		if !strings.Contains(doc, s) {
			t.Errorf("docs/deployment.md does not say %q", s)
		}
	}
}
