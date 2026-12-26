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
// backupalert.Window. It opens no database.
func backupAlert(args []string, out io.Writer) error {
	newest, err := backupAlertArgs(args)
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
	return runBackupAlert(ctx, cfg, newest, time.Now(), sender.BackupAlert, out)
}

// backupAlertArgs reads the command line: when the newest copy was taken, or
// zero for -none. A bad one is no usageError: the prune takes "unknown
// command" for a release that has no backup-alert, and stays quiet.
func backupAlertArgs(args []string) (time.Time, error) {
	fs := flag.NewFlagSet("backup-alert", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	stamp := fs.String("newest", "", "when the newest off-host copy was taken")
	none := fs.Bool("none", false, "no off-host copy is known")
	bad := func(format string, args ...any) (time.Time, error) {
		return time.Time{}, exitError{code: exitUsage, err: fmt.Errorf("backup-alert: "+format, args...)}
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
	if *none {
		return time.Time{}, nil
	}
	// Written back, since Parse also takes a fraction of a second.
	newest, err := time.Parse(backupStamp, *stamp)
	if err != nil || newest.Format(backupStamp) != *stamp {
		return bad("-newest %q is not a stamp such as 20261227T052000Z", *stamp)
	}
	return newest, nil
}

// runBackupAlert is backup-alert with its configuration, clock and mail
// given. It refuses with the mail off, late copy or not, so that the prune
// says so before a mail is needed.
func runBackupAlert(ctx context.Context, cfg config.Config, newest, now time.Time,
	send func(ctx context.Context, to string, newest, now time.Time) error, out io.Writer) error {
	if reason := readerAlertsOff(cfg); reason != "" {
		return exitError{code: 1, err: errors.New("backup-alert: refused, " + reason)}
	}
	did, err := backupalert.Check(ctx, readerAlertsDir(cfg), newest, now, func(ctx context.Context) error {
		return send(ctx, cfg.Platform.AlertEmail, newest, now)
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
	case did == backupalert.AlreadyMailed:
		line = fmt.Sprintf("late, already mailed in the last %d hours", int(backupalert.Window/time.Hour))
	case newest.IsZero():
		line = "sent, no off-host copy is known"
	default:
		line = "sent, the newest is " + age + " old"
	}
	//nolint:errcheck // what had to be mailed is; the line is a courtesy
	fmt.Fprintln(out, "backup-alert: "+line)
	return nil
}
