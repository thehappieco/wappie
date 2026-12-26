package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"whatserver2/internal/membership"
	"whatserver2/internal/store"
)

// whatserverd contract apply and ask (DS62), and how these and the
// operator's commands (contract_operator.go) run: as contract status does,
// with the database alone. None applies a document; the one that switches to
// enforce is contract mode's (contract_status.go).

// The exit statuses of these commands: 0 done or already so, 1 a failure.
const (
	// exitUsage: bad arguments.
	exitUsage = 2
	// exitRefused: refused, and nothing changed.
	exitRefused = 3
)

// contractRun is a command whose arguments are read already.
type contractRun func(ctx context.Context, c *store.Contract, out io.Writer) error

// contractOperations are the commands that run so, each with the reading
// of its arguments, which opens nothing.
var contractOperations = map[string]func(args []string) (contractRun, error){
	"apply":    applyArgs,
	"ask":      askArgs,
	"holds":    holdsArgs,
	"member":   memberArgs,
	"account":  accountArgs,
	"team":     teamArgs,
	"services": servicesArgs,
	"snapshot": snapshotArgs,

	"recovery-notice": recoveryNoticeArgs,
}

// contractOperate runs contractOperations' command args names.
func contractOperate(args []string, out io.Writer) error {
	run, err := contractOperations[args[0]](args[1:])
	if err != nil {
		return err
	}
	return runCurrent(run, out)
}

// runCurrent runs run on the configured database, which it never migrates.
func runCurrent(run contractRun, out io.Writer) error {
	ctx := context.Background()
	a, closeAll, err := setupCurrent(ctx)
	if err != nil {
		return err
	}
	defer closeAll()
	return run(ctx, store.NewContract(a.pools.API), out)
}

// badArgs is a command line one of these commands does not take.
func badArgs(name, format string, args ...any) error {
	return exitError{code: exitUsage, err: fmt.Errorf("contract "+name+": "+format, args...)}
}

// refuse is a refusal: nothing changed.
func refuse(name, format string, args ...any) error {
	return exitError{code: exitRefused, err: fmt.Errorf("contract "+name+": "+format, args...)}
}

// refusal turns an error of the store's that refuses name's command into
// its exit status and words, those of texts first.
func refusal(name string, err error, texts map[error]string) error {
	for of, text := range texts {
		if errors.Is(err, of) {
			return refuse(name, "%s", text)
		}
	}
	var r *store.OperatorRefusal
	switch {
	case errors.As(err, &r):
		return refuse(name, "%s", r.Text)
	case errors.Is(err, store.ErrApplyBusy):
		return refuse(name, "busy; try again in a minute")
	}
	return err
}

// operatorArgs reads name's flags, as define makes them. Every argument is
// a flag.
func operatorArgs(name string, args []string, define func(fs *flag.FlagSet)) error {
	fs := flag.NewFlagSet("contract "+name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	define(fs)
	if err := fs.Parse(args); err != nil {
		return badArgs(name, "%w", err)
	}
	if fs.NArg() != 0 {
		return badArgs(name, "unknown argument %q", fs.Arg(0))
	}
	return nil
}

// idFlag is a flag that takes an id: Nil until it is given.
func idFlag(fs *flag.FlagSet, name, usage string) *uuid.UUID {
	id := new(uuid.UUID)
	fs.Func(name, usage, func(s string) error {
		v, err := uuid.Parse(s)
		if err == nil && v == uuid.Nil {
			err = errors.New("the zero id")
		}
		*id = v
		return err
	})
	return id
}

// operatorName is what -by takes: a short name, never an address.
var operatorName = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,39}$`)

// byFlag is the -by of a command that writes.
func byFlag(fs *flag.FlagSet) *string {
	return fs.String("by", "", "the operator's name, recorded with what changes")
}

func needBy(name, by string) error {
	if !operatorName.MatchString(by) {
		return badArgs(name, "-by NAME is needed: a short name (%s), never an address", operatorName)
	}
	return nil
}

// planTimeout bounds a dry run, which goes over every person.
const planTimeout = 5 * time.Minute

// applyArgs is contract apply -dry-run [-sub S] | -read HEX -by NAME.
func applyArgs(args []string) (contractRun, error) {
	const name = "apply"
	var dry *bool
	var sub *uuid.UUID
	var read, by *string
	err := operatorArgs(name, args, func(fs *flag.FlagSet) {
		dry = fs.Bool("dry-run", false, "print what a first pass at enforce would do, and write nothing")
		sub = idFlag(fs, "sub", "with -dry-run: one person only, as things are now")
		read = fs.String("read", "", "at enforce: the digest of the dry run that was read, after the platform was restored")
		by = byFlag(fs)
	})
	if err != nil {
		return nil, err
	}
	if *dry == (*read != "") {
		return nil, badArgs(name, "one of -dry-run and -read is needed")
	}
	if *dry {
		if *by != "" {
			return nil, badArgs(name, "a dry run writes nothing, and takes no -by")
		}
		return func(ctx context.Context, c *store.Contract, out io.Writer) error {
			return contractDryRun(ctx, c, *sub, out)
		}, nil
	}
	if *sub != uuid.Nil {
		return nil, badArgs(name, "-read takes no -sub: the whole dry run is read")
	}
	digest, err := digestArg(*read)
	if err != nil {
		return nil, badArgs(name, "%w", err)
	}
	if err := needBy(name, *by); err != nil {
		return nil, err
	}
	return func(ctx context.Context, c *store.Contract, out io.Writer) error {
		return contractRead(ctx, c, digest, *by, out)
	}, nil
}

// digestArg reads a digest as a dry run prints it.
func digestArg(s string) ([32]byte, error) {
	var d [32]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(d) {
		return d, errors.New("the digest is the 64 hexadecimal characters a dry run ends with")
	}
	copy(d[:], b)
	return d, nil
}

// contractDryRun prints the plan of everyone, or of sub alone.
func contractDryRun(ctx context.Context, c *store.Contract, sub uuid.UUID, out io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, planTimeout)
	defer cancel()
	if sub == uuid.Nil {
		plan, err := c.PlanAll(ctx)
		if err != nil {
			return err
		}
		return printPlan(plan, true, out)
	}
	if held, err := c.Held(ctx, sub); err != nil {
		return err
	} else if !held {
		return refuse("apply", "no such person")
	}
	plan, err := c.PlanAccount(ctx, sub)
	if err != nil {
		return err
	}
	return printPlan(plan, false, out)
}

// printPlan prints a plan's lines, its totals and, of a whole one, its
// digest.
func printPlan(plan store.ApplyPlan, whole bool, out io.Writer) error {
	w := &lines{w: out}
	for _, line := range plan.Lines() {
		w.f("%s", line)
	}
	generation := "none"
	if plan.Generation != nil {
		generation = plan.Generation.String()
	}
	w.f("generation %s confirmed=%t", generation, plan.Confirmed)
	people, actions, held, findings := plan.Counts()
	w.f("%d people, %d actions, %d held, %d findings", people, actions, held, findings)
	if whole {
		w.f("digest %x", plan.Digest())
	}
	return w.err
}

// planRefusal is refusal for name's command that takes a dry run's digest:
// every reason it is not ready for, or the dry run as it is now.
func planRefusal(name string, err error, out io.Writer) error {
	var not *store.EnforceRefusal
	if !errors.As(err, &not) {
		return refusal(name, err, map[error]string{store.ErrApplyBusy: "busy; try again in a minute; nothing changed"})
	}
	if not.Plan == nil {
		return refuse(name, "not ready: %s; nothing changed", strings.Join(not.Reasons, ", "))
	}
	if err := printPlan(*not.Plan, true, out); err != nil {
		return err
	}
	return refuse(name, "this is no longer the dry run of that digest, but the one above; nothing changed")
}

// contractRead records that the dry run of digest was read.
func contractRead(ctx context.Context, c *store.Contract, digest [32]byte, by string, out io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, planTimeout)
	defer cancel()
	if err := c.MarkPlanRead(ctx, digest, by); err != nil {
		return planRefusal("apply", err, out)
	}
	w := &lines{w: out}
	w.f("read: digest %x", digest)
	w.f("the server's next pass gives back what is held of whoever the documents list")
	return w.err
}

// askWait is how long contract ask waits by default, and askPoll how often
// it looks.
const (
	askWait = 2 * time.Minute
	askPoll = 200 * time.Millisecond
)

// askArgs is contract ask [-wait D].
func askArgs(args []string) (contractRun, error) {
	const name = "ask"
	var wait *time.Duration
	err := operatorArgs(name, args, func(fs *flag.FlagSet) {
		wait = fs.Duration("wait", askWait, "how long to wait for every answer")
	})
	if err != nil {
		return nil, err
	}
	if *wait <= 0 {
		return nil, badArgs(name, "-wait must be longer than nothing")
	}
	return func(ctx context.Context, c *store.Contract, out io.Writer) error {
		return contractAsk(ctx, c, *wait, out)
	}, nil
}

// contractAsk has the leader ask the platform about every held sub, and
// waits until each answered since, with the document stored here. Only the
// time of the answer counts: fresh_at moves for a lower version too, and
// published_through for nobody's answer.
func contractAsk(ctx context.Context, c *store.Contract, wait time.Duration, out io.Writer) error {
	state, err := c.State(ctx)
	if err != nil {
		return err
	}
	if !state.On() {
		return refuse("ask", "the contract is off; nobody asks the platform")
	}
	_, since, err := c.Answers(ctx)
	if err != nil {
		return err
	}
	if err := c.Wake(ctx, membership.AskAll); err != nil {
		return err
	}
	w := &lines{w: out}
	behind := map[uuid.UUID]bool{}
	var waiting []uuid.UUID
	asked := 0
	_, err = askedUntil(ctx, wait, func() (bool, error) {
		answers, _, err := c.Answers(ctx)
		if err != nil {
			return false, err
		}
		waiting, asked = nil, len(answers)
		for _, a := range answers {
			switch {
			case a.At == nil || a.At.Before(since):
				waiting = append(waiting, a.Sub)
			case !a.Agrees && !behind[a.Sub]:
				behind[a.Sub] = true
				w.f("behind: sub %s answers version %s, stored %s", a.Sub, version(a.Version), version(a.Stored))
			}
		}
		return len(waiting) == 0, w.err
	})
	if err != nil {
		return err
	}
	for _, sub := range waiting {
		w.f("waiting: sub %s has not answered", sub)
	}
	w.f("asked %d, answered %d", asked, asked-len(waiting))
	if w.err == nil && len(waiting)+len(behind) > 0 {
		return exitError{code: 1}
	}
	return w.err
}

func version(v *int64) string {
	if v == nil {
		return "none"
	}
	return fmt.Sprint(*v)
}

// askedUntil looks every askPoll until done says so, and reports false once
// wait is over.
func askedUntil(ctx context.Context, wait time.Duration, done func() (bool, error)) (bool, error) {
	over := time.NewTimer(wait)
	defer over.Stop()
	tick := time.NewTicker(askPoll)
	defer tick.Stop()
	for {
		if ok, err := done(); ok || err != nil {
			return ok, err
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-over.C:
			// A last look: the answer may have come since the one before.
			return done()
		case <-tick.C:
		}
	}
}
