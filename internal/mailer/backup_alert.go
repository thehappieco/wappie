package mailer

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"
)

// The backup-age alert (docs/deployment.md, "Backup-age alert"): the newest
// backup off the host is too old, or none is known. To the operator's address
// alone, with the backup's time, its age and where to look: never a bucket or
// a path on the host.

// backupAlertLook is where the operator looks first: Wappie's own journal and
// the host's, so it is right on a host that has only the second.
const backupAlertLook = "Where to look, on the host: journalctl --namespace=+wappie -u wappie-backup -u wappie-backup-push"

const backupAlertFooter = "Times are UTC. This mail names no bucket, file or key."

// BackupAlert sends the backup-age alert to one address: the newest copy was
// taken at newest, and is that old at now. A zero newest is no known copy.
func (s Sender) BackupAlert(ctx context.Context, to string, newest, now time.Time) error {
	model, err := backupAlertEmail(s.AppURL, newest, now)
	if err != nil {
		return err
	}
	return s.send(ctx, to, model)
}

// backupAlertEmail builds the backup-age alert, laid out as a number alert.
func backupAlertEmail(server string, newest, now time.Time) (numberAlert, error) {
	if strings.ContainsAny(server, "\r\n") {
		return numberAlert{}, errors.New("mailer: invalid server URL")
	}
	m := numberAlert{Server: server, Footer: backupAlertFooter, Time: utc(now), Advice: []string{backupAlertLook}}
	const again = " If the host is lost, so is everything newer than its last copy. This mail comes again every day until a new copy is known."
	if newest.IsZero() {
		m.Subject = "Wappie backup: no off-host copy is known"
		m.Text = "No backup is known to be whole off the host." + again
		m.Numbers = [][]string{{"newest off-host copy: none known"}}
		return m, nil
	}
	age := strconv.Itoa(int(now.Sub(newest)/(24*time.Hour))) + " days"
	m.Subject = "Wappie backup: the off-host copy is " + age + " old"
	m.Text = "The newest backup known to be whole off the host is " + age + " old. One goes every week, so a copy did not go." + again
	m.Numbers = [][]string{{"newest off-host copy: " + utc(newest), "age: " + age}}
	return m, nil
}
