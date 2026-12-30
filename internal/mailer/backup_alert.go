package mailer

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"
)

// The backup-age alert (docs/deployment.md, "Backup-age alert"): the newest
// backup off the host is too old, or none is known; a backup on the host did
// not go off it, though a newer one did; or the host's disk has little room
// for more. To the operator's address alone, with the backups' times, the age
// and where to look: never a bucket or a path on the host.

// backupAlertLook is where the operator looks first: Wappie's own journal and
// the host's, so it is right on a host that has only the second.
const backupAlertLook = "Where to look, on the host: journalctl --namespace=+wappie -u wappie-backup -u wappie-backup-push"

const backupAlertFooter = "Times are UTC. This mail names no bucket, file or key."

// BackupHost is what the host says of its own disk beside the newest copy's
// age.
type BackupHost struct {
	// Missed is when a copy was taken that is on the host, whole or cut, and
	// will not go off it any more; zero when there is none.
	Missed time.Time
	// Low: the disk has no room for two more weekly copies.
	Low bool
}

// Any reports whether there is something to tell.
func (h BackupHost) Any() bool { return !h.Missed.IsZero() || h.Low }

// BackupAlert sends the backup-age alert to one address: the newest copy was
// taken at newest, and is that old at now. A zero newest is no known copy.
// late says whether that is a reason of this mail; host is the other.
func (s Sender) BackupAlert(ctx context.Context, to string, newest, now time.Time, late bool, host BackupHost) error {
	model, err := backupAlertEmail(s.AppURL, newest, now, late, host)
	if err != nil {
		return err
	}
	return s.send(ctx, to, model)
}

// backupAlertEmail builds the backup-age alert, laid out as a number alert.
// The subject is the gravest of its reasons; the text says each.
func backupAlertEmail(server string, newest, now time.Time, late bool, host BackupHost) (numberAlert, error) {
	if strings.ContainsAny(server, "\r\n") {
		return numberAlert{}, errors.New("mailer: invalid server URL")
	}
	m := numberAlert{Server: server, Footer: backupAlertFooter, Time: utc(now), Advice: []string{backupAlertLook}}
	const again = " If the host is lost, so is everything newer than its last copy. This mail comes again every day until a new copy is known."
	age := strconv.Itoa(int(now.Sub(newest)/(24*time.Hour))) + " days"
	if age == "1 days" {
		age = "1 day"
	}
	lines := []string{"newest off-host copy: " + utc(newest), "age: " + age}
	var text []string
	say := func(subject, what string) {
		if m.Subject == "" {
			m.Subject = "Wappie backup: " + subject
		}
		text = append(text, what)
	}
	switch {
	case newest.IsZero():
		lines = []string{"newest off-host copy: none known"}
		say("no off-host copy is known", "No backup is known to be whole off the host."+again)
	case late:
		say("the off-host copy is "+age+" old", "The newest backup known to be whole off the host is "+age+" old. One goes every week, so a copy did not go."+again)
	}
	if !host.Missed.IsZero() {
		lines = append(lines, "copy that did not go: "+utc(host.Missed))
		say("a copy did not go off the host", "A backup taken on the host did not go off it, and will not any more. It keeps its room on the disk until it is 89 days old, or is removed by hand if it was cut. This mail comes every day until that backup is 8 days old.")
	}
	if host.Low {
		lines = append(lines, "room for two more weekly copies: no")
		say("the disk has little room for copies", "The host's disk has no room for two more weekly backups. When it has none for one, the weekly backup is skipped. This mail comes every day while it is so.")
	}
	m.Text, m.Numbers = strings.Join(text, " "), [][]string{lines}
	return m, nil
}
