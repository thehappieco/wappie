package mailer

import (
	"context"
	"html"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"whatserver2/internal/config"
)

// The backup-age alert says the copy's time and age, or that none is known,
// each other reason the host gives, and where to look; every plain line is one of those.
func TestBackupAlertEmail(t *testing.T) {
	const server = "https://app.example.test"
	at := time.Date(2027, 1, 5, 0, 10, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, subject string
		newest        time.Time
		late          bool
		host          BackupHost
		lines         []string
	}{
		{"late", "Wappie backup: the off-host copy is 8 days old", time.Date(2026, 12, 27, 2, 20, 0, 0, time.FixedZone("x", -3*3600)), true, BackupHost{},
			[]string{"newest off-host copy: 2026-12-27T05:20:00Z", "age: 8 days"}},
		{"none", "Wappie backup: no off-host copy is known", time.Time{}, true, BackupHost{}, []string{"newest off-host copy: none known"}},
		{"missed", "Wappie backup: a copy did not go off the host", at.Add(-30 * time.Hour), false, BackupHost{Missed: at.Add(-43 * time.Hour)},
			[]string{"newest off-host copy: 2027-01-03T18:10:00Z", "age: 1 day", "copy that did not go: 2027-01-03T05:10:00Z"}},
		{"low", "Wappie backup: the disk has little room for copies", at.Add(-50 * time.Hour), false, BackupHost{Low: true},
			[]string{"newest off-host copy: 2027-01-02T22:10:00Z", "age: 2 days", "room for two more weekly copies: no"}},
		{"all", "Wappie backup: the off-host copy is 9 days old", at.Add(-9 * 24 * time.Hour), true, BackupHost{Missed: at.Add(-43 * time.Hour), Low: true},
			[]string{"newest off-host copy: 2026-12-27T00:10:00Z", "age: 9 days", "copy that did not go: 2027-01-03T05:10:00Z", "room for two more weekly copies: no"}},
	} {
		model, err := backupAlertEmail(server, tc.newest, at, tc.late, tc.host)
		if err != nil {
			t.Fatal(err)
		}
		subject, plain, page := readerAlertParts(t, model)
		if subject != tc.subject {
			t.Errorf("%s: subject %q", tc.name, subject)
		}
		want := append(slices.Clone(tc.lines), "server: "+server, "time: 2027-01-05T00:10:00Z",
			"Where to look, on the host: journalctl --namespace=+wappie -u wappie-backup -u wappie-backup-push", backupAlertFooter)
		lines := strings.Split(plain, "\n")
		for _, w := range want {
			if !slices.Contains(lines, w) || !strings.Contains(html.UnescapeString(page), w) {
				t.Errorf("%s: no line %q in:\n%s\n%s", tc.name, w, plain, page)
			}
		}
		for _, line := range lines {
			if !slices.Contains(append(want, model.Text, ""), line) {
				t.Errorf("%s: unexpected line %q", tc.name, line)
			}
		}
	}
	if _, err := backupAlertEmail("https://x\r\nBcc: y", at, at, true, BackupHost{}); err == nil {
		t.Error("a header was accepted")
	}
}

// A backup-age alert the mail server refuses is an error: the state file
// would else say it was mailed.
func TestBackupAlertRefusedIsAnError(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close() //nolint:errcheck // ends the accept
	reached := make(chan struct{}, 1)
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		reached <- struct{}{}
		c.Close() //nolint:errcheck,gosec // the refusal
	}()
	s := Sender{Config: config.SMTP{Address: listener.Addr().String(), TLSMode: "starttls", From: "a@example.test"}, AppURL: "https://app.example.test"}
	if err := s.BackupAlert(context.Background(), "ops@example.test", time.Time{}, time.Now(), true, BackupHost{}); err == nil {
		t.Error("a mail the server refused was sent")
	}
	select {
	case <-reached:
	default:
		t.Fatal("the mail server was not reached")
	}
}
