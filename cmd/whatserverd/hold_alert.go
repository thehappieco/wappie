package main

import (
	"context"
	"log/slog"
	"time"

	"whatserver2/internal/config"
	"whatserver2/internal/holdalert"
	"whatserver2/internal/mailer"
	"whatserver2/internal/store"
)

// The contract hold alerts (docs/deployment.md, "Contract hold alerts"):
// built as the number offline alerts are, and kept in the same directory.
// They look at the holds in every mode, so one still alerts after the way
// back to observe.

// holdAlertEvery is how often the holds are looked at.
const holdAlertEvery = time.Minute

// holdAlerts builds the contract hold alerts, or nil, and logs once which:
// "contract hold alerts on" or "contract hold alerts off" with why.
func holdAlerts(cfg config.Config, lg *slog.Logger) *holdalert.Alerts {
	if reason := readerAlertsOff(cfg); reason != "" {
		lg.Info("contract hold alerts off", "reason", reason)
		return nil
	}
	sender := mailer.Sender{Config: cfg.Signup.SMTP, AppURL: cfg.Signup.AppURL}
	to := cfg.Platform.AlertEmail
	alerts := &holdalert.Alerts{
		Dir: readerAlertsDir(cfg), Log: lg,
		Mail: func(ctx context.Context, kind string, holds []mailer.HoldAlert) error {
			return sender.HoldAlert(ctx, to, kind, holds)
		},
	}
	lg.Info("contract hold alerts on", "dir", alerts.Dir)
	return alerts
}

// startHoldAlerts starts the look at the holds, when the alerts are on.
func (a *app) startHoldAlerts(ctx context.Context) {
	alerts := holdAlerts(a.cfg, a.log)
	if alerts == nil {
		return
	}
	a.spawn(ctx, "hold alerts", func(ctx context.Context) {
		watchHolds(ctx, store.NewContract(a.pools.API), alerts, holdAlertEvery)
	})
}

// watchHolds hands alerts every hold, the ended ones too, now and every
// every, until ctx ends. A look that cannot read them says so, once for a
// run of them, and leaves the alerts as they are.
func watchHolds(ctx context.Context, c *store.Contract, alerts *holdalert.Alerts, every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	failing := false
	for {
		holds, err := c.Holds(ctx, false)
		switch {
		case ctx.Err() != nil:
			return
		case err == nil:
			failing = false
			alerts.Observe(ctx, holds, time.Now())
		case !failing:
			failing = true
			alerts.Log.Warn("contract hold alerts: could not read the holds", "event", "hold_alert", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
