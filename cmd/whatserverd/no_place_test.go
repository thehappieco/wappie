package main

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	waStore "go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/store/sqlstore"
	"go.mau.fi/whatsmeow/types"
	waLog "go.mau.fi/whatsmeow/util/log"

	"whatserver2/internal/pg"
	"whatserver2/internal/store"
	"whatserver2/internal/wa"
	"whatserver2/internal/wa/fakewa"
)

// A recovered number that waits for a place never dials: not while it waits,
// in this process or a new one, and not when a place appears, until a person
// resumes it. The number that already syncs is left alone, over the plan too.
func TestAWaitingNumberIsNeverDialed(t *testing.T) {
	ctx := context.Background()
	w := newJanitorWorld(t, nil)
	limit := func(max int) {
		t.Helper()
		if err := pg.InTenantTx(ctx, w.pool, w.tenant.String(), func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO workspace_capacity (tenant_id, max_devices) VALUES ($1, $2)
				ON CONFLICT (tenant_id) DO UPDATE SET max_devices = excluded.max_devices`, w.tenant, max)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	live, err := w.devices.Create(ctx, w.tenant.String(), "n", wa.ModePassive)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.devices.SetIdentity(ctx, w.tenant.String(), live.ID, wa.Identity{PN: types.NewJID("5511977776660", types.DefaultUserServer)}); err != nil {
		t.Fatal(err)
	}
	if err := w.devices.SetStatus(ctx, w.tenant.String(), live.ID, wa.StatusOnline, ""); err != nil {
		t.Fatal(err)
	}
	// Its session is left, so nothing but its pause keeps it from dialing.
	waiting, _ := w.deleted(t, 1)
	limit(1)
	r, err := w.devices.Recover(ctx, w.tenant, w.owner, waiting)
	if err != nil || r.Place != store.PlaceWaiting || r.Status == wa.StatusLoggedOut {
		t.Fatalf("the recovery: %+v %v", r, err)
	}

	registry := func() *wa.Registry {
		t.Helper()
		reg, err := wa.NewRegistry(wa.RegistryConfig{Container: &sqlstore.Container{}, Store: w.devices, Log: slog.New(slog.DiscardHandler),
			LoadSession: func(context.Context, types.JID) (*waStore.Device, error) { return &waStore.Device{}, nil },
			NewClient:   func(*waStore.Device, waLog.Logger) wa.Client { return fakewa.New() }})
		if err != nil {
			t.Fatal(err)
		}
		return reg
	}
	passes := func(step string, reg *wa.Registry, want map[uuid.UUID]bool) {
		t.Helper()
		w.app.registry = reg
		for range 2 {
			w.app.claimUnheldDevices(ctx, map[string]int{}, map[string]bool{})
		}
		for id, held := range want {
			if _, got := reg.Get(id.String()); got != held {
				t.Fatalf("%s: %s held %v, want %v", step, id, got, held)
			}
		}
	}
	liveID := uuid.MustParse(live.ID)
	only := map[uuid.UUID]bool{liveID: true, waiting: false}
	first := registry()
	passes("while it waits", first, only)
	limit(0)
	passes("the plan lowered", first, only)
	first.StopAll(ctx)
	second := registry()
	defer func() { second.StopAll(context.WithoutCancel(ctx)) }()
	passes("after a restart", second, only)
	if err := w.devices.SetPaused(ctx, w.tenant.String(), waiting.String(), false); !errors.Is(err, store.ErrCapacity) {
		t.Fatalf("a resume with no place = %v", err)
	}
	limit(2)
	passes("a place appeared", second, only)
	if err := w.devices.SetPaused(ctx, w.tenant.String(), waiting.String(), false); err != nil {
		t.Fatal(err)
	}
	passes("resumed", second, map[uuid.UUID]bool{liveID: true, waiting: true})
}
