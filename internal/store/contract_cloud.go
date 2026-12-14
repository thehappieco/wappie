package store

import (
	"context"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/pg"
)

// Wappie Cloud's share of the settings part (R7; migration 0055). The
// leader stays the only contract client: it takes every command into the
// ledger (contract_commands.go), posts every result and PUTs every section.
// Wappie Cloud (wappie-billing, which imports this package and never the
// SDK) runs its three kinds from the same ledger, measures the
// installations section into contract_cloud_sections, and beats every 30
// s. Freshness is judged in SQL only, on the database's clock
// (cloudFreshSQL): never against a process's time.Now.
//
// Every answer to a wappie-cloud row, from either side, is written in one
// transaction that takes the workspace's record first (actSeqTx for an
// act, FOR UPDATE for a refusal), claims the row by compare-and-set on its
// having no result and no claim of the other side, and finishes it through
// finishCommandTx's compare-and-set: the record serialises Cloud and the
// leader per workspace, so exactly one of them answers, and no claim
// exists without its answer.
//
// Lock order (one order; the billing REST never takes the record):
//   - Cloud's act: contract_workspaces (actSeqTx), the ledger row, its
//     wseq memory (wappie-cloud), contract_cloud_state (FOR KEY SHARE: the
//     switch waits for it, the heartbeat does not), tenants, then what the
//     act's body locks (memberships, Cloud's tables),
//     contract_cloud_sections, contract_sections.
//   - Cloud's measurement: REPEATABLE READ, its first statement taking the
//     seq on the record as NumbersOf does, then contract_cloud_state (FOR
//     KEY SHARE: it measures only while on), contract_sections,
//     contract_cloud_sections.
//   - The leader's stand-in: actSeqTx, then contract_sections.
//   - A refusal: RefuseCommand's order (the record FOR UPDATE, the row,
//     the wseq memory, contract_sections).
//   - The switch: contract_cloud_state, then contract_sections; nothing
//     but Cloud's act (above) locks contract_cloud_state besides (the
//     heartbeat updates it alone).

// SectionInstallations is Wappie Cloud's section (S 14.2), which 0052
// already allows.
const SectionInstallations = "installations"

// The Cloud switch's modes (contract_cloud_state.mode).
const (
	// CloudOff: the leader answers every wappie-cloud row
	// kind_not_accepted, but one delivered again, which waits, and sends a
	// stand-in of Cloud's last document with accepts [].
	CloudOff = "off"
	// CloudOn: Wappie Cloud runs its kinds and its documents go as they
	// are, while its heartbeat is fresh.
	CloudOn = "on"
)

// ContractCloudChannel carries "cmd" when a wappie-cloud row is taken or
// delivered again (0055's contract_commands_cloud): Wappie Cloud's runner
// looks at once.
const ContractCloudChannel = "wappie_contract_cloud"

// CloudFreshFor is how long a heartbeat keeps Wappie Cloud fresh, on the
// database's clock (cloudFreshSQL's interval).
const CloudFreshFor = 120 * time.Second

// CloudAgainCheck is how long an open wappie-cloud row delivered again,
// or any while Cloud is fresh, may wait for Wappie Cloud before
// CloudStatus counts it (--check warns).
const CloudAgainCheck = 5 * time.Minute

// CloudBehindRetry is memberships_behind's retry_after, in seconds, as the
// leader's (R2).
const CloudBehindRetry = 5

// cloudVersionMax is contract_cloud_state.version's bound, in bytes.
const cloudVersionMax = 64

// cloudFreshSQL holds while Wappie Cloud is on and beat within
// CloudFreshFor, judged on the database's clock only.
const cloudFreshSQL = `EXISTS (SELECT 1 FROM contract_cloud_state
	WHERE mode = 'on' AND beat_at > clock_timestamp() - interval '120 seconds')`

var (
	// ErrCloudMode is a mode the switch does not know.
	ErrCloudMode = errors.New("store: the cloud mode is off or on")
	// ErrNotCloudCommand is a row that is not a wappie-cloud row of a
	// workspace: Cloud never answers it.
	ErrNotCloudCommand = errors.New("store: the command is not a wappie-cloud row")
	// ErrCommandUnreadable is a row whose decoded fields cannot be read:
	// ValidateIn passed at take, so it is Wappie's bug, answered
	// invalid_command.
	ErrCommandUnreadable = errors.New("store: a command's fields cannot be read")
	// ErrCloudCommandWaits is a wappie-cloud row the leader must not
	// answer now: Cloud is fresh, or the row was delivered again and waits
	// for Cloud; or one Cloud must not answer with the retry it judged, as
	// it was delivered again meanwhile (RefuseCloudCommand). It is an ErrCommandFinished for the leader's executor, so
	// a caller that counts that as no failure counts this too.
	ErrCloudCommandWaits = fmt.Errorf("%w: it is Wappie Cloud's to answer", ErrCommandFinished)
	// ErrCloudNoDocument is what a render returns for a document it would
	// not store (it fails the kit's check): an act then writes its result
	// and drops the stored document, which no longer shows what is (a
	// stand-in of it at a seq above the act's would break DS3), so nothing
	// goes until Cloud's next measurement; a measurement stores nothing.
	ErrCloudNoDocument = errors.New("store: no installations document to store")
	// ErrCloudOff is a measurement while the switch is off: nothing is
	// measured or stored, so no installations section goes before an
	// operator first turns Cloud on (0055), and after a switch off the last
	// document stays for the leader's stand-in.
	ErrCloudOff = errors.New("store: Wappie Cloud is off; nothing is measured")
)

// CloudMode reads the switch.
func (c *Contract) CloudMode(ctx context.Context) (string, error) {
	var mode string
	err := c.pool.QueryRow(ctx, `SELECT mode FROM contract_cloud_state`).Scan(&mode)
	return mode, err
}

// CloudModeChange is what a switch of the Cloud mode did.
type CloudModeChange struct {
	From, To string
	// Changed: the mode was another.
	Changed bool
}

// SetCloudMode switches Wappie Cloud on or off in one transaction: the
// switch's row, then every installations section due now (off: the
// stand-in with accepts [] goes at once; on: Cloud's own document), and a
// "cloud" notice on the mode channel. It refuses unless platformTold: the
// platform reads the section's accepts as what Wappie runs.
func (c *Contract) SetCloudMode(ctx context.Context, mode string, platformTold bool) (CloudModeChange, error) {
	if mode != CloudOff && mode != CloudOn {
		return CloudModeChange{}, ErrCloudMode
	}
	if !platformTold {
		return CloudModeChange{}, ErrSettingsTellPlatform
	}
	var out CloudModeChange
	err := retryDeadlock(ctx, func() error {
		return pg.InTx(ctx, c.pool, func(tx pgx.Tx) error {
			var from string
			if err := tx.QueryRow(ctx, `SELECT mode FROM contract_cloud_state FOR UPDATE`).Scan(&from); err != nil {
				return err
			}
			out = CloudModeChange{From: from, To: mode}
			if from == mode {
				return nil
			}
			out.Changed = true
			if _, err := tx.Exec(ctx, `UPDATE contract_cloud_state SET mode = $1, updated_at = clock_timestamp()`, mode); err != nil {
				return err
			}
			if err := cloudSectionsDueTx(ctx, tx); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `SELECT pg_notify($1, 'cloud')`, ContractModeChannel)
			return err
		})
	})
	return out, err
}

// cloudSectionsDueTx makes every installations section that has a Cloud
// document due now (0052's trigger wakes the leader's sender), its park
// kept, locked in key order as lockSectionsSQL does.
func cloudSectionsDueTx(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `UPDATE contract_sections s SET due_at = clock_timestamp()
		FROM (`+lockSectionsSQL(`section = 'installations' AND EXISTS (SELECT 1 FROM contract_cloud_sections d
			WHERE d.workspace_id = contract_sections.workspace_id AND d.section = contract_sections.section)`)+`) l
		WHERE s.workspace_id = l.workspace_id AND s.section = l.section`)
	return err
}

// CloudSectionsDue makes every installations section that has a Cloud
// document due now: what the leader's sender does when it sees Cloud go
// from fresh to stale, so the stand-in with accepts [] goes at once.
func (c *Contract) CloudSectionsDue(ctx context.Context) error {
	return retryDeadlock(ctx, func() error {
		return pg.InTx(ctx, c.pool, func(tx pgx.Tx) error { return cloudSectionsDueTx(ctx, tx) })
	})
}

// CloudBeat is Wappie Cloud's heartbeat: beat_at on the database's clock,
// and the version it runs (cut to 64 bytes on a rune's boundary).
func (c *Contract) CloudBeat(ctx context.Context, version string) error {
	for len(version) > cloudVersionMax {
		_, size := utf8.DecodeLastRuneInString(version)
		version = version[:len(version)-size]
	}
	_, err := c.pool.Exec(ctx, `UPDATE contract_cloud_state SET beat_at = clock_timestamp(), version = $1`, version)
	return err
}

// ContractCloudStatus is what contract cloud status and --check read of
// Wappie Cloud, every time on the database's clock.
type ContractCloudStatus struct {
	Mode    string
	BeatAt  *time.Time
	Version string
	// UpdatedAt is when the switch last changed.
	UpdatedAt time.Time
	// Now is the database's clock; Fresh is cloudFreshSQL's verdict at it,
	// and StaleAt when a fresh Cloud goes stale with no further beat (nil
	// with no beat).
	Now     time.Time
	Fresh   bool
	StaleAt *time.Time
	// Documents counts the workspaces with a Cloud document.
	Documents int
	// AgainWaiting counts the open wappie-cloud rows delivered again and
	// taken more than CloudAgainCheck ago (--check warns: they wait for
	// Cloud).
	AgainWaiting int
	// Unanswered counts, while Cloud is fresh, the open wappie-cloud rows
	// not delivered again and taken more than CloudAgainCheck ago: the
	// leader leaves them to a fresh Cloud, whose runner answers each within
	// seconds, so one that old says the runner is not running (--check
	// warns).
	Unanswered int
	// Parked counts the installations sections parked.
	Parked int
}

// CloudStatus reads Wappie Cloud's state.
func (c *Contract) CloudStatus(ctx context.Context) (ContractCloudStatus, error) {
	var s ContractCloudStatus
	err := c.pool.QueryRow(ctx, `SELECT mode, beat_at, coalesce(version, ''), updated_at, clock_timestamp(), `+cloudFreshSQL+`,
		beat_at + interval '120 seconds',
		(SELECT count(*) FROM contract_cloud_sections),
		(SELECT count(*) FROM contract_commands c WHERE c.producer = 'wappie-cloud' AND c.again AND c.outcome IS NULL
		   AND c.`+commandLive+` AND c.taken_at < clock_timestamp() - $1::interval),
		(SELECT count(*) FROM contract_commands c WHERE `+cloudFreshSQL+` AND c.producer = 'wappie-cloud' AND NOT c.again
		   AND c.outcome IS NULL AND c.`+commandLive+` AND c.taken_at < clock_timestamp() - $1::interval),
		(SELECT count(*) FROM contract_sections WHERE section = 'installations' AND parked_at IS NOT NULL)
		FROM contract_cloud_state`, CloudAgainCheck).Scan(&s.Mode, &s.BeatAt, &s.Version, &s.UpdatedAt, &s.Now, &s.Fresh, &s.StaleAt,
		&s.Documents, &s.AgainWaiting, &s.Unanswered, &s.Parked)
	return s, err
}

// CloudJudgement is JudgeCloudCommand's verdict on a wappie-cloud row.
type CloudJudgement struct {
	// Refusal is the first of R1 to R3 that fails (Outcome refused, its
	// code, retry_after for R2), nil when the row may run; RefuseCloudCommand
	// fills the seq it was judged on. Rule names it: R1, R2 or R3.
	Refusal *CommandResult
	Rule    string
	// Run is the row as CloudAct runs it, set when Refusal is nil.
	Run ContractRun
}

// JudgeCloudCommand is R1 to R3 for a wappie-cloud row, as the leader
// judges its own (internal/membership's runCommand), on CommandFacts: R1
// its actor followed with a document and linked to a local account
// (not_held), R2 every document it was drawn from applied
// (memberships_behind, retry_after CloudBehindRetry), R3 the workspace
// recorded, Wappie's, and open (not_found, team_closed). R0 (the modes)
// is the caller's. ErrNotCloudCommand for a row that is not a
// wappie-cloud row of a workspace; ErrCommandUnreadable for one whose
// based_on.docs cannot be read.
func (c *Contract) JudgeCloudCommand(ctx context.Context, cmd ContractCommand) (CloudJudgement, error) {
	if cmd.Producer != ProducerWappieCloud || cmd.Workspace == nil {
		return CloudJudgement{}, ErrNotCloudCommand
	}
	docs, err := BasedOnDocs(cmd.BasedOnDocs)
	if err != nil {
		return CloudJudgement{}, fmt.Errorf("%w: %w", ErrCommandUnreadable, err)
	}
	subs := make([]uuid.UUID, 0, len(docs))
	for sub := range docs {
		subs = append(subs, sub)
	}
	facts, err := c.CommandFacts(ctx, cmd.Actor, subs, cmd.Workspace)
	if err != nil {
		return CloudJudgement{}, err
	}
	refuse := func(rule, code string) (CloudJudgement, error) {
		r := CommandResult{Outcome: CommandRefused, Code: code}
		if code == kc.CodeMembershipsBehind {
			r.RetryAfter = CloudBehindRetry
		}
		return CloudJudgement{Refusal: &r, Rule: rule}, nil
	}
	if facts.User == nil || !facts.Followed {
		return refuse("R1", kc.CodeNotHeld)
	}
	for sub, v := range docs {
		if facts.Versions[sub] < v {
			return refuse("R2", kc.CodeMembershipsBehind)
		}
	}
	switch {
	case !facts.Recorded, !facts.Local:
		return refuse("R3", kc.CodeNotFound)
	case facts.Status == "closed":
		return refuse("R3", kc.CodeTeamClosed)
	}
	return CloudJudgement{Run: ContractRun{ID: cmd.ID, Workspace: *cmd.Workspace, Sub: cmd.Actor, User: *facts.User}}, nil
}

// NextCloudCommand reads the first wappie-cloud row Wappie Cloud may run
// now, in take order (one at a time per workspace, in wseq order, as the
// leader's), never one the leader claimed; false when none is.
func (c *Contract) NextCloudCommand(ctx context.Context) (ContractCommand, bool, error) {
	cmd, err := scanCommand(c.pool.QueryRow(ctx, `SELECT `+commandColumns+` FROM contract_commands c
		WHERE c.producer = 'wappie-cloud' AND c.claimed_by IS DISTINCT FROM 'wappie' AND `+openCommandSQL+`
		  AND (c.run_after IS NULL OR c.run_after <= clock_timestamp())
		ORDER BY c.take_seq LIMIT 1`))
	if errors.Is(err, pgx.ErrNoRows) {
		return ContractCommand{}, false, nil
	}
	return cmd, err == nil, err
}

// claimCloudCommandTx claims a wappie-cloud row for by, in the answer's
// transaction after the workspace's record: the row must still have no
// result, be within its 30 days, and not be the other side's
// (ErrCommandFinished otherwise). It reports whether the row was
// delivered again, and whether Cloud is fresh, as the claim saw them.
func claimCloudCommandTx(ctx context.Context, tx pgx.Tx, id uuid.UUID, by string) (again, fresh bool, err error) {
	other := ProducerWappie
	if by == ProducerWappie {
		other = ProducerWappieCloud
	}
	err = tx.QueryRow(ctx, `UPDATE contract_commands c SET claimed_by = $2
		WHERE c.id = $1 AND c.producer = 'wappie-cloud' AND c.outcome IS NULL AND c.`+commandLive+`
		  AND c.claimed_by IS DISTINCT FROM $3
		RETURNING c.again, `+cloudFreshSQL, id, by, other).Scan(&again, &fresh)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, ErrCommandFinished
	}
	return again, fresh, err
}

// CloudSection is an installations document as Wappie Cloud renders it:
// the data (the kit's InstallationsSettings, encoded), whether a list went
// empty with truncated, and the kinds it accepts.
type CloudSection struct {
	Truncated bool
	Accepts   []string
	Data      []byte
}

// CloudRender renders workspace's installations document in tx, with the
// tenant's row-level security scope set. It returns ErrCloudNoDocument for
// a document it would not store.
type CloudRender func(ctx context.Context, tx pgx.Tx, workspace uuid.UUID) (CloudSection, error)

// CloudBody is a Cloud act's own part, in its transaction after the
// tenants row: its result, ran or refused with a code (and detail); the
// seq is the act's.
type CloudBody func(ctx context.Context, tx pgx.Tx) (CommandResult, error)

// storeCloudDocumentTx stores doc as workspace's Cloud document at seq,
// measured at measured.
func storeCloudDocumentTx(ctx context.Context, tx pgx.Tx, workspace uuid.UUID, seq int64, measured time.Time, doc CloudSection) error {
	if len(doc.Data) == 0 {
		return errors.New("store: an installations document with no data")
	}
	accepts := doc.Accepts
	if accepts == nil {
		accepts = []string{}
	}
	_, err := tx.Exec(ctx, `INSERT INTO contract_cloud_sections (workspace_id, section, doc_seq, measured_at, truncated, accepts, data)
		VALUES ($1, 'installations', $2, $3, $4, $5, $6)
		ON CONFLICT (workspace_id, section) DO UPDATE SET doc_seq = excluded.doc_seq, measured_at = excluded.measured_at,
		  truncated = excluded.truncated, accepts = excluded.accepts, data = excluded.data`,
		workspace, seq, measured, doc.Truncated, accepts, doc.Data)
	return err
}

// CloudAct runs one of Wappie Cloud's acts in one transaction in
// numbersAct's order: the record (the act's seq), the ledger row claimed
// for wappie-cloud, the wseq memory of wappie-cloud, the switch FOR KEY
// SHARE (the mode is read again under the lock SetCloudMode waits for:
// off, the row is kind_not_accepted before body, as the leader answers it,
// but one delivered again, which waits for Cloud whatever the switch,
// runs), the workspace's tenants row (not_found when Wappie has no
// workspace of that id; a team the record holds closed is team_closed
// before body), then body, then the result at the act's seq, then the
// document rendered in the same transaction and stored at that seq, and
// the installations section at that seq due now (a parked one for one
// try), so any document at or above the result's seq shows the act (DS3);
// last a notice "r" on the settings channel, so the leader posts the
// result at once. ErrCommandFinished when the row has its result, or the
// leader claimed it; ErrNotFound for a workspace not recorded. A render's
// ErrCloudNoDocument drops the stored document (no stand-in of a document
// that does not show the act), and the result is written.
func (c *Contract) CloudAct(ctx context.Context, run ContractRun, body CloudBody, render CloudRender) (ContractAct, error) {
	var out ContractAct
	err := retryDeadlock(ctx, func() error {
		out = ContractAct{}
		return pg.InTx(ctx, c.pool, func(tx pgx.Tx) error {
			seq, err := actSeqTx(ctx, tx, run.Workspace)
			if err != nil {
				return err
			}
			again, _, err := claimCloudCommandTx(ctx, tx, run.ID, ProducerWappieCloud)
			if err != nil {
				return err
			}
			if err := lockWSeqTx(ctx, tx, run.Workspace, ProducerWappieCloud); err != nil {
				return err
			}
			var mode string
			if err := tx.QueryRow(ctx, `SELECT mode FROM contract_cloud_state FOR KEY SHARE`).Scan(&mode); err != nil {
				return err
			}
			var status string
			if err := tx.QueryRow(ctx, `SELECT coalesce(status, '') FROM contract_workspaces WHERE workspace_id = $1`,
				run.Workspace).Scan(&status); err != nil {
				return err
			}
			if err := scope(ctx, tx, run.Workspace, uuid.Nil); err != nil {
				return err
			}
			tag, err := tx.Exec(ctx, `SELECT 1 FROM tenants WHERE id = $1 FOR UPDATE`, run.Workspace)
			if err != nil {
				return err
			}
			r := CommandResult{Outcome: CommandRefused, Code: kc.CodeNotFound}
			switch {
			case mode != CloudOn && !again:
				r.Code = kc.CodeKindNotAccepted
			case tag.RowsAffected() == 0:
			case status == "closed":
				r.Code = kc.CodeTeamClosed
			default:
				if r, err = body(ctx, tx); err != nil {
					return err
				}
				if r.Outcome != CommandRan && r.Outcome != CommandRefused {
					return fmt.Errorf("store: a Cloud act's outcome %q", r.Outcome)
				}
			}
			r.StateSeq = &seq
			out = ContractAct{Result: r, Seq: seq}
			if err := finishCommandTx(ctx, tx, run.ID, r); err != nil {
				return err
			}
			doc, err := render(ctx, tx, run.Workspace)
			switch {
			case errors.Is(err, ErrCloudNoDocument):
				if _, err := tx.Exec(ctx, `DELETE FROM contract_cloud_sections WHERE workspace_id = $1 AND section = 'installations'`,
					run.Workspace); err != nil {
					return err
				}
			case err != nil:
				return err
			default:
				var measured time.Time
				if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&measured); err != nil {
					return err
				}
				if err := storeCloudDocumentTx(ctx, tx, run.Workspace, seq, measured, doc); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `INSERT INTO contract_sections (workspace_id, section, state_seq) VALUES ($1, 'installations', $2)
					ON CONFLICT (workspace_id, section) DO UPDATE SET state_seq = excluded.state_seq, due_at = clock_timestamp(),
					  parked_at = NULL`, run.Workspace, seq); err != nil {
					return err
				}
			}
			_, err = tx.Exec(ctx, `SELECT pg_notify($1, 'r')`, ContractSettingsChannel)
			return err
		})
	})
	return out, err
}

// RefuseCloudCommand answers a wappie-cloud row with a refusal for by
// (ProducerWappie, the leader; ProducerWappieCloud, Cloud) in its own
// transaction, in RefuseCommand's order: the workspace's record FOR
// UPDATE, then the row claimed for by (ErrCommandFinished when it has its
// result or the other side claimed it), the result at the judged seq
// (max(sections_seq, snapshot_seq, 1), unless r carries one), and the
// installations section due now (a parked one for one try). For the
// leader it checks again, inside the transaction, that Cloud is stale or
// off and that the row was not delivered again: else ErrCloudCommandWaits,
// and nothing is written. For Cloud it checks the row's again as the claim
// reads it, not as the caller read it before: a row delivered again
// meanwhile is never answered with a retry (a code of the retry class for
// its kind, as kc.CommandRefusalClass says): ErrCloudCommandWaits, nothing
// written, and the caller lets it wait. ErrNotCloudCommand for a row of
// another producer.
func (c *Contract) RefuseCloudCommand(ctx context.Context, id uuid.UUID, r CommandResult, by string) error {
	if by != ProducerWappie && by != ProducerWappieCloud {
		return fmt.Errorf("store: a refusal by %q", by)
	}
	r.Outcome = CommandRefused
	return retryDeadlock(ctx, func() error {
		r := r
		return pg.InTx(ctx, c.pool, func(tx pgx.Tx) error {
			var workspace *uuid.UUID
			var producer, kind string
			err := tx.QueryRow(ctx, `SELECT workspace_id, producer, kind FROM contract_commands WHERE id = $1`, id).Scan(&workspace, &producer, &kind)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrCommandFinished
			}
			if err != nil {
				return err
			}
			if producer != ProducerWappieCloud || workspace == nil {
				return ErrNotCloudCommand
			}
			judged, recorded := int64(1), true
			err = tx.QueryRow(ctx, `SELECT greatest(sections_seq, snapshot_seq, 1) FROM contract_workspaces
				WHERE workspace_id = $1 FOR UPDATE`, *workspace).Scan(&judged)
			switch {
			case errors.Is(err, pgx.ErrNoRows):
				recorded = false
			case err != nil:
				return err
			}
			again, fresh, err := claimCloudCommandTx(ctx, tx, id, by)
			if err != nil {
				return err
			}
			if by == ProducerWappie && (again || fresh) || by == ProducerWappieCloud && again && cloudRetry(kind, r.Code) {
				return ErrCloudCommandWaits
			}
			if r.StateSeq == nil && r.Code != CommandExpired && r.Code != CommandInvalid {
				r.StateSeq = &judged
			}
			if err := finishCommandTx(ctx, tx, id, r); err != nil {
				return err
			}
			if !recorded {
				return nil
			}
			_, err = tx.Exec(ctx, `INSERT INTO contract_sections (workspace_id, section) VALUES ($1, 'installations')
				ON CONFLICT (workspace_id, section) DO UPDATE SET due_at = clock_timestamp(), parked_at = NULL`, *workspace)
			return err
		})
	})
}

// cloudRetry reports whether code, answered for kind (a wappie-cloud
// kind of the app wappie), is a retry: what a row delivered again must
// never be answered with (the spec's 14.8).
func cloudRetry(kind, code string) bool {
	k, known := kc.CommandKindOf("wappie", kind)
	return kc.CommandRefusalClass(code, !known || k.Tightening) == kc.ClassRetry
}

// CloudMeasure is a Cloud document as MeasureCloudSection stored it.
type CloudMeasure struct {
	Seq        int64
	MeasuredAt time.Time
}

// MeasureCloudSection renders workspace's installations document and
// stores it, in one REPEATABLE READ transaction whose first statement
// takes its seq under the record's lock, as NumbersOf does: an act holding
// the record makes it wait, and it then fails with a serialization error
// and runs again with a snapshot that sees the act at a higher seq; an act
// that comes after it waits for it and takes a higher seq. So a document
// at or above a result's seq shows it (DS3), and Cloud's next measurement
// outranks a stand-in the leader sent meanwhile. The installations section
// takes the seq and is due now (a parked one stays parked). False when the
// workspace is not recorded. A render's error, ErrCloudNoDocument
// included, stores nothing. ErrCloudOff, with nothing written, while the
// switch is off: read first, and again FOR KEY SHARE after the record (as
// CloudAct reads it), so a switch waits for a measurement under way.
func (c *Contract) MeasureCloudSection(ctx context.Context, workspace uuid.UUID, render CloudRender) (CloudMeasure, bool, error) {
	var out CloudMeasure
	var ok bool
	if mode, err := c.CloudMode(ctx); err != nil || mode != CloudOn {
		if err == nil {
			err = ErrCloudOff
		}
		return out, false, err
	}
	err := retrySerialization(ctx, func() error {
		out, ok = CloudMeasure{}, false
		return pgx.BeginTxFunc(ctx, c.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
			err := tx.QueryRow(ctx, `WITH now AS (SELECT clock_timestamp() AS t)
				UPDATE contract_workspaces w SET sections_seq = greatest(`+clockMillisSQL+`, w.sections_seq + 1, w.snapshot_seq + 1)
				FROM now WHERE w.workspace_id = $1 RETURNING w.sections_seq, now.t`, workspace).Scan(&out.Seq, &out.MeasuredAt)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			var mode string
			if err := tx.QueryRow(ctx, `SELECT mode FROM contract_cloud_state FOR KEY SHARE`).Scan(&mode); err != nil {
				return err
			}
			if mode != CloudOn {
				return ErrCloudOff
			}
			if _, err := tx.Exec(ctx, `INSERT INTO contract_sections (workspace_id, section, state_seq) VALUES ($1, 'installations', $2)
				ON CONFLICT (workspace_id, section) DO UPDATE SET state_seq = excluded.state_seq,
				  due_at = CASE WHEN contract_sections.parked_at IS NULL THEN clock_timestamp() ELSE contract_sections.due_at END`,
				workspace, out.Seq); err != nil {
				return err
			}
			if err := scope(ctx, tx, workspace, uuid.Nil); err != nil {
				return err
			}
			doc, err := render(ctx, tx, workspace)
			if err != nil {
				return err
			}
			if err := storeCloudDocumentTx(ctx, tx, workspace, out.Seq, out.MeasuredAt, doc); err != nil {
				return err
			}
			ok = true
			return nil
		})
	})
	if err != nil {
		ok = false
	}
	return out, ok, err
}

// CloudSectionState is what the leader does with a workspace's
// installations section (CloudSectionOf).
type CloudSectionState int

const (
	// CloudSectionNone: Wappie Cloud never stored a document of it, and
	// nothing is sent (README 14.2: counts nobody measured would be drawn
	// as facts).
	CloudSectionNone CloudSectionState = iota
	// CloudSectionDoc: Cloud is fresh; its stored document goes as it is,
	// at its seq.
	CloudSectionDoc
	// CloudSectionStandIn: Cloud is stale or off; its last document's data
	// goes with accepts [], at a fresh seq of the leader's.
	CloudSectionStandIn
	// CloudSectionWait: Cloud is fresh but its document is below the
	// section's seq (Cloud is back after a stand-in): nothing goes yet;
	// Cloud was told to measure.
	CloudSectionWait
)

// ContractCloudSection is a workspace's installations document as the
// leader sends it.
type ContractCloudSection struct {
	State     CloudSectionState
	Workspace uuid.UUID
	// Seq is the section's state_seq to send it at: the document's for
	// CloudSectionDoc, the stand-in's own for CloudSectionStandIn.
	Seq        int64
	MeasuredAt time.Time
	Truncated  bool
	// Accepts are the stored document's, [] for a stand-in.
	Accepts []string
	Data    []byte
	// ReadAt is the database's clock when the leader read it, in every
	// state: what the sender records the outcome as measured at
	// (SectionSent's due time set since), and what it puts off a section
	// with nothing to send by (SectionDeferred).
	ReadAt time.Time
}

// errCloudNone rolls back a stand-in's seq when there is no document.
var errCloudNone = errors.New("store: no Cloud document")

// CloudSectionOf decides the leader's installations document of
// workspace (R7's table): with no Cloud document, none; with Cloud fresh,
// its document when it is at the section's seq, else wait (and a notice
// CloudMeasurePrefix and workspace on the settings channel, which Cloud's
// measurer reads);
// with Cloud stale or off, a stand-in: the record's next seq taken first
// (actSeqTx, so an act holding the record is waited for and its document
// read, and an act after it takes a higher seq: DS3), Cloud's last data,
// truncated and measured_at with accepts [], and the section's state_seq
// set to that seq, so the stand-in outranks Cloud's last document and
// Cloud's next measurement outranks the stand-in.
func (c *Contract) CloudSectionOf(ctx context.Context, workspace uuid.UUID) (ContractCloudSection, error) {
	var out ContractCloudSection
	err := retryDeadlock(ctx, func() error {
		out = ContractCloudSection{Workspace: workspace}
		var readAt time.Time
		err := pg.InTx(ctx, c.pool, func(tx pgx.Tx) error {
			var fresh bool
			if err := tx.QueryRow(ctx, `SELECT `+cloudFreshSQL+`, clock_timestamp()`).Scan(&fresh, &readAt); err != nil {
				return err
			}
			if fresh {
				var docSeq, stateSeq int64
				err := tx.QueryRow(ctx, `SELECT d.doc_seq, coalesce(s.state_seq, 0), d.measured_at, d.truncated, d.accepts, d.data
					FROM contract_cloud_sections d LEFT JOIN contract_sections s ON s.workspace_id = d.workspace_id AND s.section = d.section
					WHERE d.workspace_id = $1 AND d.section = 'installations'`, workspace).
					Scan(&docSeq, &stateSeq, &out.MeasuredAt, &out.Truncated, &out.Accepts, &out.Data)
				switch {
				case errors.Is(err, pgx.ErrNoRows):
					return errCloudNone
				case err != nil:
					return err
				case docSeq == stateSeq:
					out.State, out.Seq = CloudSectionDoc, docSeq
					return nil
				}
				out = ContractCloudSection{Workspace: workspace, State: CloudSectionWait}
				_, err = tx.Exec(ctx, `SELECT pg_notify($1, $2)`, ContractSettingsChannel, CloudMeasurePrefix+workspace.String())
				return err
			}
			seq, err := actSeqTx(ctx, tx, workspace)
			if errors.Is(err, ErrNotFound) {
				return errCloudNone
			}
			if err != nil {
				return err
			}
			err = tx.QueryRow(ctx, `SELECT measured_at, truncated, data FROM contract_cloud_sections
				WHERE workspace_id = $1 AND section = 'installations'`, workspace).Scan(&out.MeasuredAt, &out.Truncated, &out.Data)
			if errors.Is(err, pgx.ErrNoRows) {
				return errCloudNone
			}
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO contract_sections (workspace_id, section, state_seq) VALUES ($1, 'installations', $2)
				ON CONFLICT (workspace_id, section) DO UPDATE SET state_seq = excluded.state_seq`, workspace, seq); err != nil {
				return err
			}
			out.State, out.Seq, out.Accepts = CloudSectionStandIn, seq, []string{}
			return nil
		})
		if errors.Is(err, errCloudNone) {
			out, err = ContractCloudSection{Workspace: workspace, State: CloudSectionNone}, nil
		}
		out.ReadAt = readAt
		return err
	})
	return out, err
}

// CloudMeasurePrefix starts the settings channel's notice that asks Wappie
// Cloud to measure a workspace again ("i:" and its id): CloudSectionOf's,
// when Cloud's document is below the section's seq. The leader's sender
// takes no section of it, so the wait never makes a numbers section due.
const CloudMeasurePrefix = "i:"

// CloudFresh reports whether Wappie Cloud is fresh (on, and beat within
// CloudFreshFor), on the database's clock: the leader's sender looks every
// few seconds, and makes the installations sections due when Cloud goes
// stale.
func (c *Contract) CloudFresh(ctx context.Context) (bool, error) {
	var fresh bool
	err := c.pool.QueryRow(ctx, `SELECT `+cloudFreshSQL).Scan(&fresh)
	return fresh, err
}

// CloudStaleAt is when Wappie Cloud goes stale with no further beat
// (beat_at plus CloudFreshFor), with the database's clock, while an open
// wappie-cloud row waits for that (Cloud fresh; the row neither claimed
// nor delivered again): the leader's executor wakes then to answer it.
// False when no row waits so.
func (c *Contract) CloudStaleAt(ctx context.Context) (at, now time.Time, ok bool, err error) {
	var next *time.Time
	err = c.pool.QueryRow(ctx, `SELECT CASE WHEN `+cloudFreshSQL+` AND EXISTS (SELECT 1 FROM contract_commands c
			WHERE c.producer = 'wappie-cloud' AND c.outcome IS NULL AND c.claimed_by IS NULL AND NOT c.again AND c.`+commandLive+`)
		THEN (SELECT beat_at + interval '120 seconds' FROM contract_cloud_state) END, clock_timestamp()`).Scan(&next, &now)
	if err != nil || next == nil {
		return time.Time{}, now, false, err
	}
	return *next, now, true, nil
}

// SectionDeferred puts workspace's section, read due at state_seq seq,
// off by wait from now, counting no try and recording no outcome: what
// the leader's sender does with an installations section it has nothing
// to send of yet (no Cloud document, or Cloud's below the section's seq).
// A section made due again, or given another seq, after read (the
// database's clock when the sender read it) keeps that.
func (c *Contract) SectionDeferred(ctx context.Context, workspace uuid.UUID, section string, seq int64, read time.Time,
	wait time.Duration) error {
	_, err := c.pool.Exec(ctx, `UPDATE contract_sections SET due_at = clock_timestamp() + $5::interval
		WHERE workspace_id = $1 AND section = $2 AND state_seq = $3 AND due_at <= $4`, workspace, section, seq, read, wait)
	return err
}
