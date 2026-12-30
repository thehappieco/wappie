package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"whatserver2/internal/backupalert"
	"whatserver2/internal/config"
	"whatserver2/internal/mailer"
)

// backupStamp is how the host's scripts name a backup: the UTC time it was
// taken.
const backupStamp = "20060102T150405Z"

// backupAlert is whatserverd backup-alert (docs/deployment.md, "Backup-age
// alert"): the host's prune says when the newest off-host copy was taken, and
// a late one is mailed to the operator, at most once per
// backupalert.Window. The same mail tells what else the prune says of the
// copies on the host: one that did not go off it, and a disk with little room.
// It opens no database.
func backupAlert(args []string, out io.Writer) error {
	newest, host, err := backupAlertArgs(args)
	if err != nil {
		return err
	}
	if err := config.LoadDotEnv(".env"); err != nil {
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	sender := mailer.Sender{Config: cfg.Signup.SMTP, AppURL: cfg.Signup.AppURL}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return runBackupAlert(ctx, cfg, newest, host, time.Now(), sender.BackupAlert, out)
}

// backupAlertArgs reads the command line: when the newest copy was taken, or
// zero for -none, and what else the host tells. A bad one is no usageError:
// the prune takes "unknown command" for a release that has no backup-alert,
// and stays quiet. The host's prune also reads "flag provided but not defined:
// -missed" as a release of before -missed.
func backupAlertArgs(args []string) (time.Time, mailer.BackupHost, error) {
	fs := flag.NewFlagSet("backup-alert", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	stamp := fs.String("newest", "", "when the newest off-host copy was taken")
	none := fs.Bool("none", false, "no off-host copy is known")
	missed := fs.String("missed", "none", "when a copy was taken that did not go off the host, or none")
	low := fs.Bool("low", false, "the disk has no room for two more weekly copies")
	bad := func(format string, args ...any) (time.Time, mailer.BackupHost, error) {
		return time.Time{}, mailer.BackupHost{}, exitError{code: exitUsage, err: fmt.Errorf("backup-alert: "+format, args...)}
	}
	if err := fs.Parse(args); err != nil {
		return bad("%w", err)
	}
	if fs.NArg() != 0 {
		return bad("unknown argument %q", fs.Arg(0))
	}
	if *none == (*stamp != "") {
		return bad("needs -newest STAMP or -none, and not both")
	}
	host := mailer.BackupHost{Low: *low}
	var newest time.Time
	for _, one := range []struct {
		name, text string
		skip       bool
		to         *time.Time
	}{{"-newest", *stamp, *none, &newest}, {"-missed", *missed, *missed == "none", &host.Missed}} {
		if one.skip {
			continue
		}
		// Written back, since Parse also takes a fraction of a second.
		at, err := time.Parse(backupStamp, one.text)
		if err != nil || at.Format(backupStamp) != one.text {
			return bad("%s %q is not a stamp such as 20261227T052000Z", one.name, one.text)
		}
		*one.to = at
	}
	return newest, host, nil
}

// runBackupAlert is backup-alert with its configuration, clock and mail
// given. It refuses with the mail off, late copy or not, so that the prune
// says so before a mail is needed.
func runBackupAlert(ctx context.Context, cfg config.Config, newest time.Time, host mailer.BackupHost, now time.Time,
	send func(ctx context.Context, to string, newest, now time.Time, late bool, host mailer.BackupHost) error, out io.Writer) error {
	if reason := readerAlertsOff(cfg); reason != "" {
		return exitError{code: 1, err: errors.New("backup-alert: refused, " + reason)}
	}
	late := newest.IsZero() || now.Sub(newest) > backupalert.LateAfter
	did, err := backupalert.Check(ctx, readerAlertsDir(cfg), newest, now, host.Any(), func(ctx context.Context) error {
		return send(ctx, cfg.Platform.AlertEmail, newest, now, late, host)
	})
	if err != nil {
		return exitError{code: 1, err: fmt.Errorf("backup-alert: %w", err)}
	}
	age := fmt.Sprintf("%d days", int(now.Sub(newest)/(24*time.Hour)))
	if age == "1 days" {
		age = "1 day"
	}
	var line string
	switch {
	case did == backupalert.OnTime:
		line = "the newest off-host copy is " + age + " old"
	case did == backupalert.AlreadyMailed && !late:
		line = fmt.Sprintf("%s, already mailed in the last %d hours", hostSays(host), int(backupalert.Window/time.Hour))
	case did == backupalert.AlreadyMailed:
		line = fmt.Sprintf("late, already mailed in the last %d hours", int(backupalert.Window/time.Hour))
	case !late:
		line = "sent, " + hostSays(host)
	case newest.IsZero():
		line = "sent, no off-host copy is known"
	default:
		line = "sent, the newest is " + age + " old"
	}
	//nolint:errcheck // what had to be mailed is; the line is a courtesy
	fmt.Fprintln(out, "backup-alert: "+line)
	return nil
}

// hostSays is what the prune's line says of the reasons beside the age.
func hostSays(h mailer.BackupHost) string {
	switch {
	case h.Missed.IsZero():
		return "the disk has little room for copies"
	case h.Low:
		return "a copy did not go off the host and the disk has little room for copies"
	default:
		return "a copy did not go off the host"
	}
}
