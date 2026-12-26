package main

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"whatserver2/internal/closingalert"
	"whatserver2/internal/config"
	"whatserver2/internal/mailer"
	"whatserver2/internal/store"
)

// The contract closing alerts (docs/deployment.md, "Contract closing
// alerts"): built as the contract hold alerts are, and kept in the same
// directory. They look at the closings in every mode, so one that stands
// still at observe is mailed too.

// closingAlertEvery is how often the closings are looked at, and
// closingAlertRead bounds one look.
const (
	closingAlertEvery = time.Minute
	closingAlertRead  = 30 * time.Second
)

// closingAlerts builds the contract closing alerts over c, or nil, and logs
// once which: "contract closing alerts on" or "contract closing alerts off"
// with why.
func closingAlerts(cfg config.Config, c *store.Contract, lg *slog.Logger) *closingalert.Alerts {
	if reason := readerAlertsOff(cfg); reason != "" {
		lg.Info("contract closing alerts off", "reason", reason)
		return nil
	}
	sender := mailer.Sender{Config: cfg.Signup.SMTP, AppURL: cfg.Signup.AppURL}
	to, tools := cfg.Platform.AlertEmail, newClosingTools(cfg)
	alerts := &closingalert.Alerts{
		Dir: readerAlertsDir(cfg), Log: lg,
		Look: func(ctx context.Context, r store.ClosingRow, early bool) (closingalert.Look, error) {
			return tools.alertLook(ctx, c, r, early)
		},
		Held: c.HeldNumbers,
		Mail: func(ctx context.Context, kind string, a mailer.ClosingAlert) error {
			return sender.ClosingAlert(ctx, to, kind, a)
		},
	}
	lg.Info("contract closing alerts on", "dir", alerts.Dir)
	return alerts
}

// alertLook is what a mail says of r's blockers. An early one also names
// billing, files and holds of a closing that is not recorded, which has no
// blockers of its own.
func (t closingTools) alertLook(ctx context.Context, c *store.Contract, r store.ClosingRow, early bool) (closingalert.Look, error) {
	d, err := t.look(ctx, c, r.Sub)
	if err != nil {
		return closingalert.Look{}, err
	}
	blockers := d.Blockers
	if early {
		blockers = closingBlocksEarly(blockers)
		for _, more := range []struct {
			is bool
			b  store.ClosingBlocker
		}{
			{len(d.Billing) > 0, store.BlockerBillingLive},
			{d.files != nil && d.files.Left > 0 || d.noBucket(), store.BlockerFilesLeft},
			{len(d.Holds) > 0, store.BlockerHoldOpen},
		} {
			if more.is && !slices.Contains(blockers, more.b) {
				blockers = append(blockers, more.b)
			}
		}
	}
	out := closingalert.Look{FilesUnknown: d.filesErr != nil, NoBucket: d.noBucket(), Hold: len(d.Holds) > 0}
	for _, b := range blockers {
		out.Blockers = append(out.Blockers, string(b))
	}
	if d.PurgeDueAt != nil {
		now, err := clock(ctx, c)
		if err != nil {
			return closingalert.Look{}, err
		}
		for _, n := range d.Sooner(now, *d.PurgeDueAt) {
			out.Sooner = append(out.Sooner, mailer.ClosingAlertNumber{ID: n.ID.String(), Purge: *n.PurgeAfter})
		}
	}
	return out, nil
}

// startClosingAlerts starts the look at the closings, when the alerts are on.
func (a *app) startClosingAlerts(ctx context.Context) {
	c := store.NewContract(a.pools.API)
	alerts := closingAlerts(a.cfg, c, a.log)
	if alerts == nil {
		return
	}
	a.spawn(ctx, "closing alerts", func(ctx context.Context) { watchClosings(ctx, c, alerts, closingAlertEvery) })
}

// watchClosings hands alerts every closing, the ended ones too, now and
// every every, until ctx ends. A look that cannot read them says so, once
// for a run of them, and leaves the alerts as they are: a closing that could
// not be read is never taken for one that is gone.
func watchClosings(ctx context.Context, c *store.Contract, alerts *closingalert.Alerts, every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	failing := false
	for {
		look, cancel := context.WithTimeout(ctx, closingAlertRead)
		list, err := c.ClosingRows(look)
		cancel()
		switch {
		case ctx.Err() != nil:
			return
		case err == nil:
			failing = false
			alerts.Observe(ctx, list, time.Now())
		case !failing:
			failing = true
			alerts.Log.Warn("contract closing alerts: could not read the closings", "event", "closing_alert", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
