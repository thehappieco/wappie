package main

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"time"

	"whatserver2/internal/config"
	"whatserver2/internal/mailer"
	"whatserver2/internal/numalert"
	"whatserver2/internal/store"
	"whatserver2/internal/wa"
)

// The number offline alerts (docs/deployment.md, "Number offline alerts"):
// built, as the reader clock alerts are, when an operator address
// (WS_SECURITY_ALERT_EMAIL), a mail server and a state directory are
// configured, and kept in the same directory, the deletion ledger's. The
// supervisor hands them each of its passes.

// numberOfflineAlerts builds the number offline alerts, or nil, and logs
// once which: "number offline alerts on" or "number offline alerts off"
// with why.
func numberOfflineAlerts(cfg config.Config, lg *slog.Logger) *numalert.Alerts {
	if reason := readerAlertsOff(cfg); reason != "" {
		lg.Info("number offline alerts off", "reason", reason)
		return nil
	}
	sender := mailer.Sender{Config: cfg.Signup.SMTP, AppURL: cfg.Signup.AppURL}
	to, after := cfg.Platform.AlertEmail, cfg.NumberOfflineAlertAfter
	alerts := &numalert.Alerts{
		Dir: readerAlertsDir(cfg), After: after, Log: lg,
		Mail: func(ctx context.Context, kind string, nums []mailer.NumberAlert) error {
			if kind == mailer.NumberAlertOnline {
				return sender.NumberOnlineAlert(ctx, to, nums)
			}
			return sender.NumberOfflineAlert(ctx, to, after, nums)
		},
	}
	lg.Info("number offline alerts on", "after", after.String(), "dir", alerts.Dir)
	return alerts
}

// observeNumbers hands one supervisor pass to the number offline alerts.
func (a *app) observeNumbers(ctx context.Context, listed map[string]tenantList, stopped map[string]bool, elsewhere map[string]bool) {
	if a.numberAlerts == nil {
		return
	}
	pass := numberPass(listed, stopped, elsewhere, func(id string) (liveDevice, bool) {
		dev, ok := a.registry.Get(id)
		if !ok {
			return nil, false
		}
		return dev, true
	})
	a.numberAlerts.Observe(ctx, pass, time.Now())
}

// liveDevice is what the alerts read of a device this process holds.
type liveDevice interface {
	IsConnected() bool
	Status() wa.Status
}

// numberPass is one pass as the number offline alerts see it, apart from
// the I/O around it.
//
// listed is every active workspace's devices.List of this pass, which
// leaves out deleted numbers; stopped the workspaces whose capture is
// stopped (a storage stop), whose numbers are stopped on purpose; elsewhere
// the numbers whose last claim found their lock held by another process;
// get the devices this process holds.
//
// A live number is one Wappie is supposed to keep connected: listed, not
// paused, paired at least once (it has an identity) and not new, its
// workspace capturing. A logged-out or banned number is live: it is not
// syncing, and needs somebody. It is online while this process holds it
// with an authenticated, connected client, or while another process holds
// its lock and its row says online.
func numberPass(listed map[string]tenantList, stopped, elsewhere map[string]bool, get func(id string) (liveDevice, bool)) numalert.Pass {
	pass := numalert.Pass{Unread: map[string]bool{}}
	for tenant, list := range listed {
		if list.err != nil {
			pass.Unread[tenant] = true
			continue
		}
		if stopped[tenant] {
			continue
		}
		for _, d := range list.devices {
			if d.Paused || !d.Identity.Known() || d.Status == wa.StatusNew {
				continue
			}
			n := numalert.Number{Device: d.ID, Tenant: tenant}
			dev, held := get(d.ID)
			switch {
			case held:
				n.Online = dev.IsConnected()
				status := dev.Status()
				if status == wa.StatusNew {
					// No event yet since this process started it: the row
					// still says what the number last did, a 405 before a
					// restart among others.
					status = d.Status
				}
				n.State, n.Reason = numberState(d, status, true)
			default:
				n.Online = elsewhere[d.ID] && d.Status == wa.StatusOnline
				n.State, n.Reason = numberState(d, d.Status, false)
			}
			pass.Numbers = append(pass.Numbers, n)
		}
	}
	return pass
}

// numberState is the state and the reason an alert names for a number not
// online: status, this process's when it holds the number (unless it has
// had no event yet) and the row's otherwise, and a fixed word for why, read from the row's status reason
// when the row says the same status. Nothing of the row is passed on as
// text.
func numberState(d store.Device, status wa.Status, held bool) (string, string) {
	why := ""
	if status == d.Status {
		why = d.StatusReason
	}
	switch status {
	case wa.StatusLoggedOut:
		if strings.HasPrefix(why, "session missing") {
			return string(status), "session_missing"
		}
		return string(status), "logged_out"
	case wa.StatusBanned:
		return string(status), "banned"
	case wa.StatusPairing:
		if !held {
			return string(status), "not_connected"
		}
		return string(status), "connecting"
	case wa.StatusOffline, wa.StatusOnline:
		switch {
		case why == "client version rejected by the server":
			return string(status), "client_outdated"
		case why == "replaced by another session":
			return string(status), "replaced"
		case !held:
			return string(status), "not_connected"
		default:
			return string(status), "disconnected"
		}
	}
	if !slices.Contains(mailer.NumberAlertStates, string(status)) {
		// Not a status the mail may name; never one the schema allows.
		status = wa.StatusOffline
	}
	if !held {
		return string(status), "not_connected"
	}
	return string(status), "unknown"
}
