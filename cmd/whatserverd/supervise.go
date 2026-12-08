package main

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"whatserver2/internal/store"
	"whatserver2/internal/wa"
)

// superviseDevices keeps trying to hold every device that should be held.
//
// resumeDevices runs once, at boot, and that turned out to be one attempt too
// few. A restart overlaps: the outgoing process releases its device locks at
// the very end of shutdown, after the HTTP drain, while the incoming one asks
// for them milliseconds into boot. The new process loses the race, logs "device
// is supervised by another instance" — which is true for about a second — and
// then never asks again.
//
// What that costs is the exact failure the resume file's own comment warns
// about: the device row still says online, the health checks are green, the
// browser reconnects happily, and no message has arrived for hours. It happened
// on this installation, and nothing in the system said so.
//
// So supervision is a loop rather than a moment. It is also what finally makes
// the rolling-deploy comment true: the instance that lost the lock picks the
// device up when the winner exits, instead of leaving it unheld until somebody
// notices and restarts.
func (a *app) superviseDevices(ctx context.Context) {
	// Long enough that a rolling deploy does not thrash, short enough that a
	// lost race costs seconds rather than a working day.
	const interval = 30 * time.Second

	// How often each device has failed, so one that cannot connect is retried
	// less and less rather than every tick forever. Local to the loop: only
	// this goroutine touches it, and a restart should try again promptly
	// because a restart is usually somebody fixing whatever was wrong.
	attempts := map[string]int{}
	// The numbers whose last claim found their lock held by another
	// process, for the number offline alerts: such a number is online when
	// its row says so.
	elsewhere := map[string]bool{}

	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.claimUnheldDevices(ctx, attempts, elsewhere)
		}
	}
}

// claimUnheldDevices is one pass: start anything that should be running here
// and is not, let go of what should not, and hand what the pass saw to the
// number offline alerts.
func (a *app) claimUnheldDevices(ctx context.Context, attempts map[string]int, elsewhere map[string]bool) {
	tenants, err := a.listTenantIDs(ctx)
	if err != nil {
		a.log.Error("supervise: list tenants", "error", err)
		return
	}

	// Taken before the lists, so a start or a reservation made after them is
	// never in it, and never released by this pass.
	snapshot := a.registry.Held()
	held := map[string]bool{}
	for _, h := range snapshot {
		held[h.ID] = true
	}

	listed := map[string]tenantList{}
	// capture is each listed workspace's capture check, for the number
	// offline alerts: a storage stop stops its numbers on purpose, and any
	// other failure leaves them unread.
	capture := map[string]error{}
	for _, tenant := range tenants {
		devices, err := a.devices.List(ctx, tenant.String())
		listed[tenant.String()] = tenantList{devices: devices, err: err}
		if err != nil {
			a.log.Error("supervise: listing devices failed", "tenant", tenant, "error", err)
			continue
		}
		if err := a.checkCapture(ctx, tenant.String()); err != nil {
			capture[tenant.String()] = err
			for _, d := range devices {
				if held[d.ID] {
					a.registry.Stop(ctx, d.ID)
				}
			}
			continue
		}
		for _, d := range needsClaim(devices, held) {
			a.claim(ctx, tenant.String(), d, attempts, elsewhere)
		}
	}
	// A workspace that is not active captures nothing: a suspended one
	// today, a closed team once the contract applies closures (the plan's
	// DB16). Its numbers are in no list, since only active workspaces are
	// listed, so they are named here. A failed read names none.
	inactive, err := a.inactiveTenants(ctx)
	if err != nil {
		a.log.Error("supervise: list inactive workspaces", "error", err)
	}
	for _, r := range toRelease(snapshot, listed, inactive) {
		a.releaseHeld(ctx, r.HeldDevice, r.why)
	}
	a.observeNumbers(ctx, listed, capture, elsewhere)
}

// inactiveTenants is every workspace whose status is not active. tenants
// carries no row-level security (0001).
func (a *app) inactiveTenants(ctx context.Context) (map[string]bool, error) {
	rows, err := a.pools.API.Query(ctx, `SELECT id FROM tenants WHERE status <> 'active'`)
	if err != nil {
		return nil, fmt.Errorf("list inactive tenants: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, fmt.Errorf("list inactive tenants: %w", err)
	}
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		out[id.String()] = true
	}
	return out, nil
}

// tenantList is one workspace's devices.List this tick, or its failure.
type tenantList struct {
	devices []store.Device
	err     error
}

// releasing is a held device to let go of, and why.
type releasing struct {
	wa.HeldDevice
	why string
}

// toRelease picks the devices this process holds and should not: held,
// while its workspace is not active (inactive, read this tick), or while its
// workspace's list, which succeeded this tick, does not show it live and
// unpaused (it was paused, deleted and so hidden, or moved out).
//
// Separated from the I/O for the same reason as needsClaim, and with the
// same two opposite mistakes. A client left running keeps the device lock,
// so a deletion's logout elsewhere waits on it, and it keeps relaying
// presence and typing for a number nobody may read, or capturing for a
// workspace that is suspended or closed. Releasing on a list that failed
// would stop every running number of the workspace over one transient
// error, so a failed list releases nothing, and a failed read of the
// inactive workspaces (nil) names none; and neither releases a reservation
// with no device yet, or a client a deletion is logging out here, which the
// deletion stops itself.
//
// A relink's pairing that has not linked yet stays while its row is
// listed, paused or not: its number stays logged out, and maybe paused,
// until the attach, which refuses a pause made since. A held number whose
// row is logged out or banned is a stopped client left holding the device
// lock, and goes.
func toRelease(held []wa.HeldDevice, listed map[string]tenantList, inactive map[string]bool) []releasing {
	var out []releasing
	for _, h := range held {
		if h.Reserved || h.Unlinking {
			continue
		}
		if inactive[h.TenantID] {
			out = append(out, releasing{h, "its workspace is not active"})
			continue
		}
		list, ok := listed[h.TenantID]
		if !ok || list.err != nil {
			continue
		}
		i := slices.IndexFunc(list.devices, func(d store.Device) bool { return d.ID == h.ID })
		switch {
		case i < 0:
			out = append(out, releasing{h, "no longer live and unpaused here"})
		case h.Relinking:
		case list.devices[i].Paused:
			out = append(out, releasing{h, "no longer live and unpaused here"})
		case list.devices[i].Status.Terminal():
			out = append(out, releasing{h, "logged out or banned"})
		}
	}
	return out
}

// release stops a number this process holds and forgets its pipeline, unless
// a deletion is logging it out here.
func (a *app) release(ctx context.Context, deviceID, why string) {
	if a.registry == nil || a.registry.Unlinking(deviceID) {
		return
	}
	if _, held := a.registry.Get(deviceID); !held {
		return
	}
	a.log.Info("supervise: releasing a number", "device", deviceID, "reason", why)
	a.registry.Stop(context.WithoutCancel(ctx), deviceID)
	a.forget(deviceID)
}

// releaseHeld is release for the tick's decision on its snapshot: it stops
// the entry the snapshot saw only, so one that replaced it since, such as
// a relink's pairing in place of a stopped, logged-out hold, stays.
func (a *app) releaseHeld(ctx context.Context, h wa.HeldDevice, why string) {
	if a.registry == nil || a.registry.Unlinking(h.ID) {
		return
	}
	if !a.registry.StopHeld(context.WithoutCancel(ctx), h) {
		return
	}
	a.log.Info("supervise: released a number", "device", h.ID, "reason", why)
	a.forget(h.ID)
}

func (a *app) forget(deviceID string) {
	if id, err := uuid.Parse(deviceID); err == nil && a.router != nil {
		a.router.Forget(id)
	}
}

// needsClaim picks the devices this process should be holding and is not.
//
// Separated from the I/O around it because it is the whole of the decision, and
// because the two mistakes it can make are opposite and both bad: claiming a
// device that is already supervised burns a lock attempt every tick, and
// skipping one that is not is precisely the bug this file exists to fix.
func needsClaim(devices []store.Device, held map[string]bool) []store.Device {
	var out []store.Device
	for _, d := range devices {
		if held[d.ID] || !shouldResume(d) {
			continue
		}
		out = append(out, d)
	}
	return out
}

func (a *app) claim(ctx context.Context, tenant string, d store.Device, attempts map[string]int, elsewhere map[string]bool) {
	// Exponential in the number of consecutive failures, so a device that is
	// simply gone costs one attempt every few minutes rather than one every
	// thirty seconds for the life of the process.
	if n := attempts[d.ID]; n > 0 {
		skip := 1 << min(n, 4) // 2, 4, 8, 16 ticks
		//nolint:gosec // G404: scheduling jitter, not a security decision
		if rand.IntN(skip) != 0 {
			return
		}
	}

	mode, err := wa.ParseReceiptMode(string(d.ReceiptMode))
	if err != nil {
		a.log.Error("supervise: bad receipt mode in the database",
			"device", d.ID, "value", d.ReceiptMode, "error", err)
		return
	}
	policy := wa.ReceiptPolicy{Mode: mode, Recorder: a.recordReceipt}

	_, err = a.registry.StartExisting(ctx, tenant, d.ID, policy, d.Identity.PN, d.Identity.LID)
	elsewhere[d.ID] = errors.Is(err, wa.ErrAlreadyRunning)
	if !elsewhere[d.ID] {
		delete(elsewhere, d.ID)
	}
	switch {
	case err == nil:
		// A pause can race the network connection after the list was read.
		// Recheck once connected before considering this device supervised.
		current, readErr := a.devices.Get(ctx, tenant, d.ID)
		if readErr != nil || current.Paused {
			a.registry.Stop(context.WithoutCancel(ctx), d.ID)
			return
		}
		delete(attempts, d.ID)
		a.log.Info("device picked up", "device", d.ID, "identity", d.Identity.String())
	case errors.Is(err, wa.ErrAlreadyRunning):
		// Another instance holds it, or this one is mid-start. Neither is a
		// failure, and neither is worth a log line every thirty seconds.
		attempts[d.ID]++
	case errors.Is(err, wa.ErrNoSession):
		// Terminal: no amount of retrying brings a deleted session back. Say so
		// in the row, which also stops shouldResume returning it again.
		a.log.Warn("device session is gone; it must be paired again",
			"device", d.ID, "identity", d.Identity.String())
		if err := a.devices.SetStatus(ctx, tenant, d.ID, wa.StatusLoggedOut,
			"session missing"); err != nil {
			a.log.Error("supervise: could not record the lost session", "device", d.ID, "error", err)
		}
	default:
		attempts[d.ID]++
		a.log.Error("supervise: could not start device",
			"device", d.ID, "attempt", attempts[d.ID], "error", err)
	}
}
