package membership

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	kc "github.com/thehappieco/kit/contract"
	"github.com/thehappieco/kit/contract/contracttest"

	"whatserver2/internal/membership/membershiptest"
	"whatserver2/internal/store"
)

// Wappie Cloud's share of the settings part in the leader (R7): the
// installations section it sends of Cloud's documents, the stand-in, the
// wappie-cloud rows it answers only while Cloud is stale or off, and the
// whole round trip through the fake platform with a test Cloud.

// cloudKinds are Wappie Cloud's kinds, as its documents accept them.
var cloudKinds = []string{kc.OpInstallationAdd, kc.OpInstallationRename, kc.OpLicenceRelease}

// cloudTimes are settingsTimes with the Cloud look and wait shortened.
func cloudTimes() SettingsConfig {
	cfg := settingsTimes()
	cfg.CloudLook, cfg.CloudWait = 100*time.Millisecond, 100*time.Millisecond
	return cfg
}

// cloudAt sets Wappie Cloud's switch to mode and its heartbeat ago before
// the database's clock.
func (w *world) cloudAt(t *testing.T, mode string, ago time.Duration) {
	t.Helper()
	w.exec(context.Background(), t, `UPDATE contract_cloud_state SET mode = $1, beat_at = clock_timestamp() - $2::interval`, mode, ago)
}

// cloudDoc is an installations document Cloud would store: the data of
// installs, and Cloud's three kinds.
func cloudDoc(t *testing.T, installs ...kc.Installation) store.CloudSection {
	t.Helper()
	capacity := int64(5)
	data, err := encodeData(kc.InstallationsSettings{Licences: kc.Licences{Used: 0, Capacity: &capacity}, HostedNumbers: 1,
		Installations: append([]kc.Installation{}, installs...), Bindings: []kc.Binding{}})
	if err != nil {
		t.Fatal(err)
	}
	return store.CloudSection{Accepts: append([]string{}, cloudKinds...), Data: data}
}

// measure stores doc as Cloud's measurement of ws.
func (w *world) measure(t *testing.T, ws uuid.UUID, doc store.CloudSection) store.CloudMeasure {
	t.Helper()
	m, ok, err := w.contract.MeasureCloudSection(context.Background(), ws, func(context.Context, pgx.Tx, uuid.UUID) (store.CloudSection, error) {
		return doc, nil
	})
	if err != nil || !ok {
		t.Fatalf("Cloud's measurement: %v %v", ok, err)
	}
	return m
}

// installationsKept is the installations section of ws the fake keeps.
func (w *world) installationsKept(ws uuid.UUID) (kc.SettingsDoc, bool) {
	return w.fake.Settings("wappie", ws.String(), kc.SectionInstallations)
}

// keptWith waits until the fake keeps an installations section of ws above
// seq whose accepts are want's.
func (w *world) keptWith(t *testing.T, ws uuid.UUID, seq int64, what string, want []string) kc.SettingsDoc {
	t.Helper()
	var doc kc.SettingsDoc
	eventually(t, soon, what, func() bool {
		var ok bool
		doc, ok = w.installationsKept(ws)
		return ok && doc.StateSeq > seq && doc.Accepts != nil && fmt.Sprint(doc.Accepts) == fmt.Sprint(want)
	})
	if doc.Producer != kc.ProducerWappieCloud || doc.SnapshotSeq != nil {
		t.Fatalf("%s: the envelope %+v", what, doc)
	}
	return doc
}

// TestInstallationsDoc: the document the leader sends of Cloud's is the
// kit's, of producer wappie-cloud with no snapshot_seq, its accepts
// Cloud's only for Cloud's own document in the mode on; and every
// installations case of wire-settings.json, rebuilt from what Cloud
// stores, is the vector byte for byte (JCS), and passes sectionRule
// exactly when the vector is valid: "Wappie Cloud's installations, with no
// snapshot_seq" among them.
func TestInstallationsDoc(t *testing.T) {
	ws := uuid.New()
	read := store.ContractCloudSection{State: store.CloudSectionDoc, Workspace: ws, Seq: 1791892800000,
		MeasuredAt: time.Date(2026, 10, 13, 12, 0, 0, 0, time.UTC), Accepts: cloudKinds, Data: cloudDoc(t).Data}
	for _, c := range []struct {
		state   store.CloudSectionState
		mode    string
		accepts int
	}{
		{store.CloudSectionDoc, store.SettingsOn, 3}, {store.CloudSectionDoc, store.SettingsRead, 0},
		{store.CloudSectionStandIn, store.SettingsOn, 0}, {store.CloudSectionStandIn, store.SettingsRead, 0},
	} {
		r := read
		r.State = c.state
		doc := installationsDoc(r, c.mode)
		if why, rule := sectionRule(doc); why != "" {
			t.Fatalf("%d in %s: %s %v", c.state, c.mode, why, rule)
		}
		if doc.Accepts == nil || len(doc.Accepts) != c.accepts || doc.SnapshotSeq != nil || doc.Producer != kc.ProducerWappieCloud ||
			doc.Section != kc.SectionInstallations || doc.WorkspaceID != ws.String() || doc.StateSeq != read.Seq {
			t.Fatalf("%d in %s: %+v", c.state, c.mode, doc)
		}
	}

	var v struct {
		Sections []struct {
			Name  string          `json:"name"`
			Value json.RawMessage `json:"value"`
			Valid bool            `json:"valid"`
		} `json:"sections"`
	}
	readVectors(t, "wire-settings.json", &v)
	n, named := 0, false
	for _, c := range v.Sections {
		var head struct {
			App         string          `json:"app"`
			Section     string          `json:"section"`
			WorkspaceID string          `json:"workspace_id"`
			StateSeq    int64           `json:"state_seq"`
			MeasuredAt  string          `json:"measured_at"`
			Truncated   bool            `json:"truncated"`
			Accepts     []string        `json:"accepts"`
			Data        json.RawMessage `json:"data"`
		}
		if json.Unmarshal(c.Value, &head) != nil || head.App != App || head.Section != kc.SectionInstallations {
			continue
		}
		ws, err := uuid.Parse(head.WorkspaceID)
		measured, terr := time.Parse(time.RFC3339Nano, head.MeasuredAt)
		if err != nil || terr != nil {
			continue
		}
		doc := installationsDoc(store.ContractCloudSection{State: store.CloudSectionDoc, Workspace: ws, Seq: head.StateSeq,
			MeasuredAt: measured, Truncated: head.Truncated, Accepts: head.Accepts, Data: head.Data}, store.SettingsOn)
		body, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		same := canonical(t, body) == canonical(t, c.Value)
		why, _ := sectionRule(doc)
		switch {
		case c.Valid && (!same || why != ""):
			t.Errorf("%s: rebuilt %s (%q), the vector %s", c.Name, body, why, c.Value)
		case !c.Valid && same && why == "":
			t.Errorf("%s: an invalid vector passes sectionRule", c.Name)
		}
		if c.Valid {
			n++
		}
		named = named || c.Name == "Wappie Cloud's installations, with no snapshot_seq" && c.Valid
	}
	if n == 0 || !named {
		t.Fatalf("%d valid installations cases; the named one found: %v", n, named)
	}
}

// TestInstallationsAccepts: the leader sends Cloud's document, at Cloud's
// seq, with Cloud's three kinds only while the settings mode is on, Cloud
// is on and its heartbeat is fresh; [] in read; a stand-in with [] (its
// data Cloud's last, at a seq above it) once Cloud's heartbeat is 121 s
// old by the database's clock, or Cloud is switched off; back on, nothing
// until Cloud measures again, whose document then outranks the stand-in.
// With no Cloud document nothing is ever sent.
func TestInstallationsAccepts(t *testing.T) {
	w := newSnapshotWorld(t)
	ctx := context.Background()
	w.settingsOn(t, store.SettingsOn)
	w.cloudAt(t, store.CloudOn, 0)
	logs := &membershiptest.Logs{}
	run(t, w.settingsLeader(w.members, logs, cloudTimes()))
	eventually(t, soon, "the first numbers section", func() bool { return len(w.sectionsAccepted(w.team)) > 0 })
	// A refusal makes the section's row with no Cloud document: nothing goes.
	id := w.take(t, row{kind: kc.OpLicenceRelease, ws: &w.home, actor: w.sub, target: `{"row":"bind_1"}`})
	w.cloudAt(t, store.CloudOff, 0)
	eventually(t, soon, "the release refused", func() bool {
		r, ok := w.ledgerRow(t, id.String())
		return ok && r.code == kc.CodeKindNotAccepted
	})
	time.Sleep(300 * time.Millisecond)
	if _, ok := w.installationsKept(w.home); ok {
		t.Fatal("an installations section with no document of Cloud's went")
	}

	w.cloudAt(t, store.CloudOn, 0)
	m := w.measure(t, w.team, cloudDoc(t))
	doc := w.keptWith(t, w.team, 0, "Cloud's document, on", cloudKinds)
	if doc.StateSeq != m.Seq || !doc.MeasuredAt.Equal(m.MeasuredAt) {
		t.Fatalf("Cloud's document at %d measured %v; Cloud's at %d measured %v", doc.StateSeq, doc.MeasuredAt.Time, m.Seq, m.MeasuredAt)
	}
	// The section settles: it is not sent again and again.
	n := len(w.fake.Sections(w.team.String()))
	time.Sleep(500 * time.Millisecond)
	installations := 0
	for _, s := range w.fake.Sections(w.team.String())[n:] {
		if s.Section == kc.SectionInstallations {
			installations++
		}
	}
	if installations > 1 {
		t.Fatalf("%d installations sections in half a second with nothing changed", installations)
	}

	w.settingsOn(t, store.SettingsRead)
	m = w.measure(t, w.team, cloudDoc(t))
	w.keptWith(t, w.team, m.Seq-1, "Cloud's document, read", []string{})
	w.settingsOn(t, store.SettingsOn)
	m = w.measure(t, w.team, cloudDoc(t))
	w.keptWith(t, w.team, m.Seq-1, "Cloud's document, on again", cloudKinds)

	// Stale by the database's clock: the sender's look makes it due.
	w.cloudAt(t, store.CloudOn, 121*time.Second)
	stand := w.keptWith(t, w.team, m.Seq, "the stand-in, Cloud stale", []string{})
	var standData, cloudData any
	if json.Unmarshal(stand.Data, &standData) != nil || json.Unmarshal(cloudDoc(t).Data, &cloudData) != nil ||
		fmt.Sprint(standData) != fmt.Sprint(cloudData) || !stand.MeasuredAt.Equal(m.MeasuredAt) {
		t.Fatalf("the stand-in's data %s measured %v; Cloud's measured %v", stand.Data, stand.MeasuredAt.Time, m.MeasuredAt)
	}
	if len(logs.Lines("contract: Wappie Cloud went stale; its installations sections go with accepts []")) == 0 {
		t.Fatalf("no line of Cloud gone stale:\n%s", logs.String())
	}

	// Fresh again, its document below the stand-in: nothing goes until
	// Cloud measures again.
	w.cloudAt(t, store.CloudOn, 0)
	if err := w.contract.SectionsDue(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	if kept, _ := w.installationsKept(w.team); kept.StateSeq != stand.StateSeq {
		t.Fatalf("a document went while Cloud's was below the stand-in: %d, the stand-in %d", kept.StateSeq, stand.StateSeq)
	}
	m = w.measure(t, w.team, cloudDoc(t))
	if m.Seq <= stand.StateSeq {
		t.Fatalf("Cloud's measurement at %d, the stand-in at %d", m.Seq, stand.StateSeq)
	}
	w.keptWith(t, w.team, stand.StateSeq, "Cloud back outranks the stand-in", cloudKinds)

	// The switch off: the stand-in at once.
	before, _ := w.installationsKept(w.team)
	if ch, err := w.contract.SetCloudMode(ctx, store.CloudOff, true); err != nil || !ch.Changed {
		t.Fatalf("the switch: %+v %v", ch, err)
	}
	w.keptWith(t, w.team, before.StateSeq, "the stand-in, Cloud off", []string{})
}

// TestInstallationsLocalInvalid: a document of Cloud's the kit refuses is
// never sent: recorded local_invalid, with one ERROR however many tries.
func TestInstallationsLocalInvalid(t *testing.T) {
	w := newSnapshotWorld(t)
	ctx := context.Background()
	w.settingsOn(t, store.SettingsOn)
	w.cloudAt(t, store.CloudOn, 0)
	logs := &membershiptest.Logs{}
	run(t, w.settingsLeader(w.members, logs, cloudTimes()))
	eventually(t, soon, "the first numbers section", func() bool { return len(w.sectionsAccepted(w.team)) > 0 })
	bad := cloudDoc(t)
	bad.Accepts = []string{kc.OpItemRename}
	w.measure(t, w.team, bad)
	eventually(t, soon, "two tries recorded", func() bool {
		var tries int
		var class string
		err := w.pool.QueryRow(ctx, `SELECT tries, coalesce(error, '') FROM contract_sections WHERE workspace_id = $1
			AND section = 'installations'`, w.team).Scan(&tries, &class)
		return err == nil && tries >= 2 && class == "local_invalid:invalid"
	})
	if n := len(logs.Lines("contract: a workspace's installations section is not sent: Wappie would not send it")); n != 1 {
		t.Fatalf("%d ERRORs:\n%s", n, logs.String())
	}
	if _, ok := w.installationsKept(w.team); ok {
		t.Fatal("a document the kit refuses went")
	}
	if s := w.state(t); s.ErrorClass != store.ContractErrorSectionInvalid {
		t.Fatalf("the ERROR recorded: %q", s.ErrorClass)
	}
}

// TestInstallationsRowsWait: a wappie-cloud row is the leader's only while
// Cloud is stale or off: fresh, NextCommand skips it and CloudStaleAt is
// its heartbeat's 120 s; delivered again (a licence.release, a tightening)
// it waits whatever Cloud's state (and holds back its workspace's later
// rows), and the leader's R0 writes nothing for it; stale, it is answered kind_not_accepted at the seq it was judged on,
// claimed by the leader. The Wappie rows run as before.
func TestInstallationsRowsWait(t *testing.T) {
	w := newSnapshotWorld(t)
	ctx := context.Background()
	logs := &membershiptest.Logs{}
	sw := w.executorOf(t, store.SettingsOn, logs)
	w.cloudAt(t, store.CloudOn, 0)
	docs := map[uuid.UUID]int64{w.sub: w.version(t, w.sub)}
	release := row{kind: kc.OpLicenceRelease, ws: &w.team, actor: w.sub, target: `{"row":"bind_1"}`, docs: docs}
	// Delivered again, in the other workspace: it holds back the later
	// rows of its own workspace and producer, as any open row.
	again := release
	again.again, again.ws = true, &w.home
	againID := w.take(t, again)
	id := w.take(t, release)
	if _, ok, err := w.contract.NextCommand(ctx); err != nil || ok {
		t.Fatalf("a Cloud row while Cloud is fresh: %v %v", ok, err)
	}
	at, now, ok, err := w.contract.CloudStaleAt(ctx)
	if err != nil || !ok || at.Sub(now) <= 110*time.Second || at.Sub(now) > 120*time.Second {
		t.Fatalf("Cloud stale at %v, now %v: %v %v", at, now, ok, err)
	}
	cmd := store.ContractCommand{ID: againID, Again: true}
	cmd.Producer, cmd.Kind, cmd.Workspace = store.ProducerWappieCloud, kc.OpLicenceRelease, &w.home
	w.cloudAt(t, store.CloudOn, 121*time.Second)
	if !sw.runCommand(ctx, cmd) {
		t.Fatal("R0 recorded nothing")
	}
	if r, _ := w.ledgerRow(t, againID.String()); r.outcome != "" {
		t.Fatalf("a row delivered again answered while Cloud is stale: %+v", r)
	}
	if _, _, ok, err := w.contract.CloudStaleAt(ctx); err != nil || ok {
		t.Fatalf("Cloud stale: a stale time %v %v", ok, err)
	}
	next, ok, err := w.contract.NextCommand(ctx)
	if err != nil || !ok || next.ID != id {
		t.Fatalf("the next row, Cloud stale: %v %v %v", next.ID, ok, err)
	}
	if !sw.runCommand(ctx, next) {
		t.Fatal("R0 recorded nothing")
	}
	r, _ := w.ledgerRow(t, id.String())
	var claimed string
	if err := w.pool.QueryRow(ctx, `SELECT coalesce(claimed_by, '') FROM contract_commands WHERE id = $1`, id).Scan(&claimed); err != nil {
		t.Fatal(err)
	}
	if r.outcome != store.CommandRefused || r.code != kc.CodeKindNotAccepted || r.stateSeq == nil || claimed != store.ProducerWappie {
		t.Fatalf("the release, Cloud stale: %+v claimed by %q", r, claimed)
	}
	if _, ok, err := w.contract.NextCommand(ctx); err != nil || ok {
		t.Fatalf("the row delivered again is the leader's: %v %v", ok, err)
	}
	if len(logs.Lines("contract: a command was refused", "kind="+kc.OpLicenceRelease, "at=R0")) != 1 {
		t.Fatalf("the log:\n%s", logs.String())
	}
}

// TestExecutorWakesWhenCloudGoesStale: with the executor's idle a minute,
// a wappie-cloud row taken while Cloud is fresh, its heartbeat 117 s old
// by the database's clock, is answered within seconds of Cloud going stale:
// the executor wakes at the heartbeat's 120 s.
func TestExecutorWakesWhenCloudGoesStale(t *testing.T) {
	w := newSnapshotWorld(t)
	w.settingsOn(t, store.SettingsOn)
	cfg := cloudTimes()
	cfg.Idle = time.Minute
	w.cloudAt(t, store.CloudOn, 117*time.Second)
	id := w.take(t, row{kind: kc.OpLicenceRelease, ws: &w.team, actor: w.sub, target: `{"row":"bind_1"}`,
		docs: map[uuid.UUID]int64{w.sub: w.version(t, w.sub)}})
	run(t, w.settingsLeader(w.members, &membershiptest.Logs{}, cfg))
	eventually(t, 20*time.Second, "the row answered once Cloud is stale", func() bool {
		r, ok := w.ledgerRow(t, id.String())
		return ok && r.code == kc.CodeKindNotAccepted
	})
}

// TestExecutorWakesOnCloudOff: with the executor's idle a minute, a
// wappie-cloud row taken while Cloud is fresh (its heartbeat now, so the
// executor would wake only at its 120 s) is answered kind_not_accepted
// within seconds of the switch off: the mode notice "cloud" kicks the
// executor.
func TestExecutorWakesOnCloudOff(t *testing.T) {
	w := newSnapshotWorld(t)
	ctx := context.Background()
	w.settingsOn(t, store.SettingsOn)
	cfg := cloudTimes()
	cfg.Idle = time.Minute
	if _, err := w.contract.SetCloudMode(ctx, store.CloudOn, true); err != nil {
		t.Fatal(err)
	}
	w.cloudAt(t, store.CloudOn, 0)
	id := w.take(t, row{kind: kc.OpLicenceRelease, ws: &w.team, actor: w.sub, target: `{"row":"bind_1"}`,
		docs: map[uuid.UUID]int64{w.sub: w.version(t, w.sub)}})
	run(t, w.settingsLeader(w.members, &membershiptest.Logs{}, cfg))
	eventually(t, soon, "the first numbers section", func() bool { return len(w.sectionsAccepted(w.team)) > 0 })
	// The executor has looked and waits: the row is Cloud's while it is
	// fresh.
	time.Sleep(300 * time.Millisecond)
	if r, ok := w.ledgerRow(t, id.String()); !ok || r.outcome != "" {
		t.Fatalf("the row answered while Cloud is fresh: %+v %v", r, ok)
	}
	if _, err := w.contract.SetCloudMode(ctx, store.CloudOff, true); err != nil {
		t.Fatal(err)
	}
	eventually(t, 10*time.Second, "the row answered once Cloud is off", func() bool {
		r, ok := w.ledgerRow(t, id.String())
		return ok && r.code == kc.CodeKindNotAccepted
	})
}

// TestInstallationsCloudBackMeasures: Cloud stale, the stand-in goes with
// accepts []; Cloud fresh again with no restart and nothing else due, the
// sender's look makes the section due, the leader tells Cloud to measure
// ("i:" and the workspace), and Cloud's measurement on that notice brings
// its kinds back, within seconds rather than at the section cadence.
func TestInstallationsCloudBackMeasures(t *testing.T) {
	w := newSnapshotWorld(t)
	ctx := context.Background()
	w.settingsOn(t, store.SettingsOn)
	w.cloudAt(t, store.CloudOn, 0)
	logs := &membershiptest.Logs{}
	run(t, w.settingsLeader(w.members, logs, cloudTimes()))
	eventually(t, soon, "the first numbers section", func() bool { return len(w.sectionsAccepted(w.team)) > 0 })
	m := w.measure(t, w.team, cloudDoc(t))
	w.keptWith(t, w.team, m.Seq-1, "Cloud's document", cloudKinds)

	// Cloud's measurer: it measures the workspace on the leader's notice.
	conn, err := pgx.ConnectConfig(ctx, w.pool.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `LISTEN `+store.ContractSettingsChannel); err != nil {
		t.Fatal(err)
	}
	doc := cloudDoc(t)
	lctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	var measured atomic.Int64
	go func() {
		defer close(done)
		for {
			n, err := conn.WaitForNotification(lctx)
			if err != nil {
				return
			}
			if n.Payload != store.CloudMeasurePrefix+w.team.String() {
				continue
			}
			if _, ok, err := w.contract.MeasureCloudSection(lctx, w.team, func(context.Context, pgx.Tx, uuid.UUID) (store.CloudSection, error) {
				return doc, nil
			}); err == nil && ok {
				measured.Add(1)
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		_ = conn.Close(ctx) //nolint:errcheck // a test's listener
	})

	w.cloudAt(t, store.CloudOn, 121*time.Second)
	stand := w.keptWith(t, w.team, m.Seq, "the stand-in, Cloud stale", []string{})
	w.cloudAt(t, store.CloudOn, 0)
	back := w.keptWith(t, w.team, stand.StateSeq, "Cloud's kinds back, Cloud fresh again", cloudKinds)
	if measured.Load() == 0 {
		t.Fatalf("Cloud's document at %d above the stand-in at %d, but Cloud never measured on a notice", back.StateSeq, stand.StateSeq)
	}
	if len(logs.Lines("contract: Wappie Cloud is fresh again; its installations sections are measured again")) == 0 {
		t.Fatalf("no line of Cloud fresh again:\n%s", logs.String())
	}
}

// otherSections are the sections beside installations that production
// sends too, all of them the leader's own.
var otherSections = []string{kc.SectionIntegrations, kc.SectionMCP, kc.SectionNumbers}

// dueAtOnce makes the sections of ws due at one instant, and with stale
// Wappie Cloud's heartbeat 121 s old in the same statement: the sender
// never sees one without the others. Locked in key order, as the store's;
// 0052's trigger wakes the sender at once.
func (w *world) dueAtOnce(t *testing.T, ws uuid.UUID, stale bool, sections ...string) {
	t.Helper()
	tag, err := w.pool.Exec(context.Background(), `WITH beat AS (UPDATE contract_cloud_state
			SET beat_at = clock_timestamp() - interval '121 seconds' WHERE $3)
		UPDATE contract_sections s SET due_at = now() FROM (SELECT workspace_id, section FROM contract_sections
			WHERE workspace_id = $1 AND section = ANY ($2) ORDER BY workspace_id, section FOR UPDATE) l
		WHERE s.workspace_id = l.workspace_id AND s.section = l.section`, ws, sections, stale)
	if err != nil || tag.RowsAffected() != int64(len(sections)) {
		t.Fatalf("%d of %v made due: %v", tag.RowsAffected(), sections, err)
	}
}

// settleSections waits until each of the sections of ws was accepted since
// it was last made due, with no failure and no park: its next is the
// hourly one.
func (w *world) settleSections(t *testing.T, what string, ws uuid.UUID, sections ...string) {
	t.Helper()
	eventually(t, soon, what, func() bool {
		var n int
		err := w.pool.QueryRow(context.Background(), `SELECT count(*) FROM contract_sections WHERE workspace_id = $1
			AND section = ANY ($2) AND ok_at IS NOT NULL AND due_at > clock_timestamp() + interval '10 minutes'
			AND tries = 0 AND error IS NULL AND parked_at IS NULL`, ws, sections).Scan(&n)
		return err == nil && n == len(sections)
	})
}

// cloudStored is the document contract_cloud_sections holds of ws, and
// the seq its section's row is at.
func (w *world) cloudStored(t *testing.T, ws uuid.UUID) (doc store.CloudSection, m store.CloudMeasure, stateSeq int64) {
	t.Helper()
	if err := w.pool.QueryRow(context.Background(), `SELECT d.doc_seq, d.measured_at, d.truncated, d.accepts, d.data, s.state_seq
		FROM contract_cloud_sections d JOIN contract_sections s USING (workspace_id, section)
		WHERE d.workspace_id = $1 AND d.section = 'installations'`, ws).
		Scan(&m.Seq, &m.MeasuredAt, &doc.Truncated, &doc.Accepts, &doc.Data, &stateSeq); err != nil {
		t.Fatal(err)
	}
	return doc, m, stateSeq
}

// TestInstallationsStandInWithEverySectionDue: the leader sends every
// section this binary renders, as production's does, and all four of a
// workspace are due at one instant as Cloud goes stale: the stand-in goes
// with accepts [], and the other three go too. Cloud fresh again, and not
// measured yet, the installations section waits without holding the other
// three back, due again meanwhile; Cloud's measurement on the leader's
// notice brings its kinds back. Stale for longer, the four due again once
// the leader has seen it, all four go again. Stale once more with all four
// due, Cloud measures while the stand-in's PUT is on its way: the
// stand-in, recorded after, leaves the newer document and its seq alone,
// and that document goes next. Throughout, the other three say what they
// said before, and no section goes below a seq it went at.
func TestInstallationsStandInWithEverySectionDue(t *testing.T) {
	w := newSnapshotWorld(t)
	ctx := context.Background()
	w.settingsOn(t, store.SettingsOn)
	if _, err := w.contract.SetAssistants(ctx, store.AssistantsOn, true); err != nil {
		t.Fatal(err)
	}
	every := append([]string{kc.SectionInstallations}, otherSections...)
	cfg := cloudTimes()
	// The sections the binary renders, not a test's own choice.
	cfg.sections = nil
	cfg.Assistants = mcpOn()
	// Long beside a send: the first stale spell below ends before a look,
	// so only the stand-in that went tells the leader of it.
	cfg.CloudLook = time.Second
	if picks := cfg.picks(); len(picks) != len(every) {
		t.Fatalf("the leader sends %v, the test knows %v", picks, every)
	}
	w.cloudAt(t, store.CloudOn, 0)
	m := w.measure(t, w.team, cloudDoc(t))
	logs := &membershiptest.Logs{}
	run(t, w.settingsLeader(w.members, logs, cfg))
	w.settleSections(t, "the four sections settled, Cloud fresh", w.team, every...)
	w.keptWith(t, w.team, m.Seq-1, "Cloud's document", cloudKinds)

	kept := func(section string) kc.SettingsDoc {
		t.Helper()
		doc, ok := w.fake.Settings("wappie", w.team.String(), section)
		if !ok {
			t.Fatalf("the fake keeps no %s section", section)
		}
		return doc
	}
	first, last := map[string]kc.SettingsDoc{}, map[string]int64{}
	for _, section := range otherSections {
		first[section] = kept(section)
		last[section] = first[section].StateSeq
		if len(first[section].Accepts) == 0 {
			t.Fatalf("the %s section accepts nothing: the test would not see it lose its kinds", section)
		}
	}
	// same reports whether doc says what its section first said.
	same := func(doc kc.SettingsDoc) bool {
		was := first[doc.Section]
		return doc.Producer == was.Producer && doc.Truncated == was.Truncated && fmt.Sprint(doc.Accepts) == fmt.Sprint(was.Accepts) &&
			canonical(t, doc.Data) == canonical(t, was.Data)
	}
	// othersWent checks that the other three went again, and say what they
	// said.
	othersWent := func(what string) {
		t.Helper()
		w.settleSections(t, what, w.team, otherSections...)
		for _, section := range otherSections {
			doc := kept(section)
			if doc.StateSeq <= last[section] {
				t.Fatalf("%s: the %s section still at %d", what, section, doc.StateSeq)
			}
			last[section] = doc.StateSeq
			if !same(doc) {
				t.Fatalf("%s: the %s section accepts %v, data %s; it accepted %v, data %s", what, section, doc.Accepts, doc.Data,
					first[section].Accepts, first[section].Data)
			}
		}
	}

	// Cloud stale, the four due at once.
	w.dueAtOnce(t, w.team, true, every...)
	stand := w.keptWith(t, w.team, m.Seq, "the stand-in, Cloud stale", []string{})
	if canonical(t, stand.Data) != canonical(t, cloudDoc(t).Data) || !stand.MeasuredAt.Equal(m.MeasuredAt) {
		t.Fatalf("the stand-in's data %s measured %v; Cloud's measured %v", stand.Data, stand.MeasuredAt.Time, m.MeasuredAt)
	}
	othersWent("the other three, Cloud stale")
	w.settleSections(t, "the stand-in settled", w.team, kc.SectionInstallations)
	if doc, at, _ := w.cloudStored(t, w.team); at.Seq != m.Seq || !at.MeasuredAt.Equal(m.MeasuredAt) ||
		fmt.Sprint(doc.Accepts) != fmt.Sprint(cloudKinds) {
		t.Fatalf("Cloud's document after the stand-in accepts %v at %+v, was at %+v", doc.Accepts, at, m)
	}

	// Cloud fresh again: the leader asks for a measurement, and until it
	// comes the section waits, and only it.
	conn, err := pgx.ConnectConfig(ctx, w.pool.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(ctx) }) //nolint:errcheck // a test's listener
	if _, err := conn.Exec(ctx, `LISTEN `+store.ContractSettingsChannel); err != nil {
		t.Fatal(err)
	}
	w.cloudAt(t, store.CloudOn, 0)
	asked, cancel := context.WithTimeout(ctx, soon)
	defer cancel()
	for {
		n, err := conn.WaitForNotification(asked)
		if err != nil {
			t.Fatalf("Cloud never asked to measure: %v", err)
		}
		if n.Payload == store.CloudMeasurePrefix+w.team.String() {
			break
		}
	}
	w.dueAtOnce(t, w.team, false, otherSections...)
	othersWent("the other three, the installations section waiting")
	if doc, _ := w.installationsKept(w.team); doc.StateSeq < stand.StateSeq || len(doc.Accepts) != 0 {
		t.Fatalf("before Cloud measured, the installations section at %d accepts %v; the stand-in was at %d", doc.StateSeq, doc.Accepts, stand.StateSeq)
	}
	m = w.measure(t, w.team, cloudDoc(t))
	back := w.keptWith(t, w.team, stand.StateSeq, "Cloud's kinds back, Cloud fresh again", cloudKinds)
	if back.StateSeq != m.Seq {
		t.Fatalf("Cloud back at %d, measured at %d", back.StateSeq, m.Seq)
	}
	w.settleSections(t, "the four sections settled, Cloud back", w.team, every...)

	// A stale spell the leader has seen, as production's long ones: the
	// one above ends before its look. The other three, due again once it
	// knows Cloud stale, go all the same.
	const wentStale = "contract: Wappie Cloud went stale; its installations sections go with accepts []"
	eventually(t, soon, "the leader sees Cloud fresh", func() bool {
		return len(logs.Lines("contract: Wappie Cloud is fresh again; its installations sections are measured again")) > 0
	})
	seen := len(logs.Lines(wentStale))
	w.dueAtOnce(t, w.team, true, every...)
	eventually(t, soon, "the leader sees Cloud stale", func() bool { return len(logs.Lines(wentStale)) > seen })
	w.dueAtOnce(t, w.team, false, every...)
	othersWent("the other three, the leader knowing Cloud stale")
	w.settleSections(t, "the stand-in settled, the leader knowing Cloud stale", w.team, kc.SectionInstallations)
	stand = w.keptWith(t, w.team, m.Seq, "the stand-in, the leader knowing Cloud stale", []string{})
	w.cloudAt(t, store.CloudOn, 0)
	m = w.measure(t, w.team, cloudDoc(t))
	w.keptWith(t, w.team, stand.StateSeq, "Cloud's kinds back once more", cloudKinds)
	w.settleSections(t, "the four sections settled, Cloud back once more", w.team, every...)

	// Stale again, the four due at once, and Cloud beats and measures
	// another document with the stand-in's PUT on its way: the one sender
	// has taken the stand-in's seq, above Cloud's document, and nothing
	// else goes before it.
	name := "Matriz"
	newer := cloudDoc(t, kc.Installation{ID: "inst_1", Name: &name, Origin: "https://wappie.example.com",
		CreatedAt: kc.T(time.Now().UTC().Truncate(time.Second))})
	type measured struct {
		stand int64
		store.CloudMeasure
		err error
	}
	raced := make(chan measured, 1)
	var once sync.Once
	w.fake.Before(contracttest.CallSettings, func(ws string) {
		if ws != w.team.String() {
			return
		}
		var r measured
		var over bool
		if err := w.pool.QueryRow(ctx, `SELECT s.state_seq, s.state_seq > d.doc_seq FROM contract_sections s
			JOIN contract_cloud_sections d USING (workspace_id, section) WHERE s.workspace_id = $1 AND s.section = 'installations'`,
			w.team).Scan(&r.stand, &over); err == nil && !over {
			return
		} else if err != nil {
			r.err = err
		}
		once.Do(func() {
			if r.err == nil {
				r.err = w.contract.CloudBeat(ctx, "test")
			}
			if r.err == nil {
				var ok bool
				r.CloudMeasure, ok, r.err = w.contract.MeasureCloudSection(ctx, w.team,
					func(context.Context, pgx.Tx, uuid.UUID) (store.CloudSection, error) { return newer, nil })
				if r.err == nil && !ok {
					r.err = errors.New("the workspace is not recorded")
				}
			}
			raced <- r
		})
	})
	w.dueAtOnce(t, w.team, true, every...)
	var race measured
	select {
	case race = <-raced:
	case <-time.After(soon):
		t.Fatal("no stand-in went, Cloud stale again")
	}
	if race.err != nil || race.stand <= m.Seq || race.Seq <= race.stand {
		t.Fatalf("Cloud's measurement %+v with the stand-in on its way at %d, Cloud's last at %d: %v", race.CloudMeasure, race.stand, m.Seq, race.err)
	}
	doc := w.keptWith(t, w.team, race.stand, "the document measured with the stand-in on its way", cloudKinds)
	if doc.StateSeq != race.Seq || canonical(t, doc.Data) != canonical(t, newer.Data) {
		t.Fatalf("the section at %d says %s; Cloud measured at %d %s", doc.StateSeq, doc.Data, race.Seq, newer.Data)
	}
	othersWent("the other three, Cloud measuring meanwhile")
	w.settleSections(t, "the four sections settled at the end", w.team, every...)
	if doc, at, seq := w.cloudStored(t, w.team); at.Seq != race.Seq || seq != race.Seq || !at.MeasuredAt.Equal(race.MeasuredAt) ||
		fmt.Sprint(doc.Accepts) != fmt.Sprint(cloudKinds) || canonical(t, doc.Data) != canonical(t, newer.Data) {
		t.Fatalf("Cloud's document at the end accepts %v, data %s at %+v, its section at %d; measured at %+v", doc.Accepts, doc.Data,
			at, seq, race.CloudMeasure)
	}

	// All that went, in order: the raced stand-in among it, no section
	// ever below a seq it went at, and each of the other three always
	// saying what it said, not only in the document kept.
	went, sentStand := map[string]int64{}, false
	for _, s := range w.fake.Sections(w.team.String()) {
		if s.StateSeq < went[s.Section] {
			t.Fatalf("the %s section went at %d after %d", s.Section, s.StateSeq, went[s.Section])
		}
		went[s.Section] = s.StateSeq
		var doc kc.SettingsDoc
		if err := json.Unmarshal(s.Body, &doc); err != nil {
			t.Fatal(err)
		}
		if s.Section == kc.SectionInstallations {
			sentStand = sentStand || s.StateSeq == race.stand && s.Status == http.StatusOK && doc.Accepts != nil && len(doc.Accepts) == 0
		} else if s.StateSeq > first[s.Section].StateSeq && !same(doc) {
			t.Fatalf("the %s section went at %d with accepts %v, data %s", s.Section, s.StateSeq, doc.Accepts, doc.Data)
		}
	}
	if !sentStand {
		t.Fatalf("the stand-in at %d never reached the platform with accepts []", race.stand)
	}
}

// testCloud is Wappie Cloud as the end to end runs it: its heartbeat, its
// runner of the ledger's wappie-cloud rows (R1 to R3, then the act, its
// document rendered in the act's transaction), and its installations in
// memory.
type testCloud struct {
	w     *snapshotWorld
	alive atomic.Bool
	// idles counts the runner's turns that found it not alive.
	idles atomic.Int64
	mu    sync.Mutex
	inst  []kc.Installation
	ran   []string
}

// stop makes Cloud not alive and waits for a turn of its runner that saw
// it: no turn that found it alive runs any more, so it neither beats nor
// takes a row after.
func (tc *testCloud) stop(t *testing.T) {
	t.Helper()
	tc.alive.Store(false)
	base := tc.idles.Load()
	eventually(t, soon, "Cloud's runner idle", func() bool { return tc.idles.Load() > base })
}

func (tc *testCloud) render(context.Context, pgx.Tx, uuid.UUID) (store.CloudSection, error) {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	capacity := int64(5)
	data, err := encodeData(kc.InstallationsSettings{Licences: kc.Licences{Capacity: &capacity}, HostedNumbers: 1,
		Installations: append([]kc.Installation{}, tc.inst...), Bindings: []kc.Binding{}})
	return store.CloudSection{Accepts: append([]string{}, cloudKinds...), Data: data}, err
}

// run beats and runs rows while alive, until ctx ends.
func (tc *testCloud) run(ctx context.Context, t *testing.T) {
	c := tc.w.contract
	for ctx.Err() == nil {
		time.Sleep(20 * time.Millisecond)
		if !tc.alive.Load() {
			tc.idles.Add(1)
			continue
		}
		if err := c.CloudBeat(ctx, "test"); err != nil {
			continue
		}
		cmd, ok, err := c.NextCloudCommand(ctx)
		if err != nil || !ok {
			continue
		}
		j, err := c.JudgeCloudCommand(ctx, cmd)
		if err != nil {
			continue
		}
		if j.Refusal != nil {
			_ = c.RefuseCloudCommand(ctx, cmd.ID, *j.Refusal, store.ProducerWappieCloud) //nolint:errcheck // tried again
			continue
		}
		_, err = c.CloudAct(ctx, j.Run, func(context.Context, pgx.Tx) (store.CommandResult, error) {
			tc.mu.Lock()
			defer tc.mu.Unlock()
			if cmd.Kind == kc.OpInstallationAdd {
				var p struct {
					Origin string  `json:"origin"`
					Name   *string `json:"name"`
				}
				if err := json.Unmarshal(cmd.Params, &p); err != nil {
					return store.CommandResult{}, err
				}
				tc.inst = append(tc.inst, kc.Installation{ID: fmt.Sprintf("inst_%d", len(tc.inst)+1), Name: p.Name, Origin: p.Origin,
					CreatedAt: kc.T(time.Now().UTC().Truncate(time.Second))})
			}
			tc.ran = append(tc.ran, cmd.Kind)
			return store.CommandResult{Outcome: store.CommandRan}, nil
		}, tc.render)
		if err != nil && !errors.Is(err, store.ErrCommandFinished) && ctx.Err() == nil {
			t.Errorf("Cloud's act: %v", err)
		}
	}
}

// TestInstallationsEndToEnd: the console adds an installation; the leader
// takes it into the ledger and leaves it to Cloud, which runs it; the
// result is posted, and the installations section at a seq at or above
// the result's lists the installation. Cloud stops: a release the console
// issued meanwhile is answered kind_not_accepted, and the stand-in goes
// with accepts []. Cloud comes back and measures: its document outranks
// the stand-in, with Cloud's kinds again.
func TestInstallationsEndToEnd(t *testing.T) {
	w := newSnapshotWorld(t)
	ctx := context.Background()
	w.settingsOn(t, store.SettingsOn)
	if _, err := w.contract.SetCloudMode(ctx, store.CloudOn, true); err != nil {
		t.Fatal(err)
	}
	tc := &testCloud{w: w}
	tc.alive.Store(true)
	cctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		tc.run(cctx, t)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	eventually(t, soon, "Cloud's first beat", func() bool {
		fresh, err := w.contract.CloudFresh(ctx)
		return err == nil && fresh
	})
	logs := &membershiptest.Logs{}
	run(t, w.settingsLeader(w.members, logs, cloudTimes()))
	eventually(t, soon, "the first numbers section", func() bool { return len(w.sectionsAccepted(w.team)) > 0 })
	if _, ok, err := w.contract.MeasureCloudSection(ctx, w.team, tc.render); err != nil || !ok {
		t.Fatalf("Cloud's first measurement: %v %v", ok, err)
	}
	first := w.keptWith(t, w.team, 0, "Cloud's first document", cloudKinds)

	add, err := w.fake.IssueCommand("wappie", contracttest.CommandSpec{Kind: kc.OpInstallationAdd, Workspace: w.team.String(),
		Actor: w.sub.String(), Params: json.RawMessage(`{"origin":"https://wappie.example.com","name":"Matriz"}`)})
	if err != nil {
		t.Fatal(err)
	}
	var res kc.CommandResult
	eventually(t, soon, "the add's result posted", func() bool {
		var ok bool
		res, ok = w.fake.CommandResult("wappie", add)
		return ok
	})
	if res.Outcome != kc.OutcomeRan || res.StateSeq == nil || *res.StateSeq <= first.StateSeq {
		t.Fatalf("the add's result: %+v, Cloud's first document at %d", res, first.StateSeq)
	}
	var claimed string
	if err := w.pool.QueryRow(ctx, `SELECT coalesce(claimed_by, '') FROM contract_commands WHERE id = $1`, add).Scan(&claimed); err != nil ||
		claimed != store.ProducerWappieCloud {
		t.Fatalf("the add claimed by %q: %v", claimed, err)
	}
	listed := w.keptWith(t, w.team, *res.StateSeq-1, "the section showing the add", cloudKinds)
	var data kc.InstallationsSettings
	if err := kc.DecodeStrict(listed.Data, &data); err != nil || len(data.Installations) != 1 ||
		data.Installations[0].Origin != "https://wappie.example.com" {
		t.Fatalf("the section at %d after the add at %d: %s %v", listed.StateSeq, *res.StateSeq, listed.Data, err)
	}

	// Cloud stops: its heartbeat goes past 120 s by the database's clock.
	tc.stop(t)
	release, err := w.fake.IssueCommand("wappie", contracttest.CommandSpec{Kind: kc.OpLicenceRelease, Workspace: w.team.String(),
		Actor: w.sub.String(), Target: kc.CommandTarget{Row: "bind_1"}})
	if err != nil {
		t.Fatal(err)
	}
	w.cloudAt(t, store.CloudOn, 121*time.Second)
	eventually(t, soon, "the release's result posted", func() bool {
		var ok bool
		res, ok = w.fake.CommandResult("wappie", release)
		return ok
	})
	if res.Outcome != kc.OutcomeRefused || res.Code == nil || *res.Code != kc.CodeKindNotAccepted || res.StateSeq == nil {
		t.Fatalf("the release's result, Cloud stopped: %+v", res)
	}
	stand := w.keptWith(t, w.team, listed.StateSeq, "the stand-in, Cloud stopped", []string{})
	if canonical(t, stand.Data) != canonical(t, listed.Data) {
		t.Fatalf("the stand-in's data %s, Cloud's last %s", stand.Data, listed.Data)
	}
	tc.mu.Lock()
	ranRelease := fmt.Sprint(tc.ran)
	tc.mu.Unlock()
	if ranRelease != fmt.Sprint([]string{kc.OpInstallationAdd}) {
		t.Fatalf("Cloud ran %s", ranRelease)
	}

	// Cloud comes back and measures: its document outranks the stand-in.
	tc.alive.Store(true)
	eventually(t, soon, "Cloud fresh again", func() bool {
		fresh, err := w.contract.CloudFresh(ctx)
		return err == nil && fresh
	})
	m, ok, err := w.contract.MeasureCloudSection(ctx, w.team, tc.render)
	if err != nil || !ok || m.Seq <= stand.StateSeq {
		t.Fatalf("Cloud's measurement %+v %v %v, the stand-in at %d", m, ok, err, stand.StateSeq)
	}
	if back := w.keptWith(t, w.team, stand.StateSeq, "Cloud back", cloudKinds); back.StateSeq < m.Seq {
		t.Fatalf("Cloud back at %d, measured at %d", back.StateSeq, m.Seq)
	}
}
