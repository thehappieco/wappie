package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"whatserver2/internal/mailer"
	"whatserver2/internal/membership"
	"whatserver2/internal/store"
)

// whatserverd contract holds, member, account, team and services (DS63):
// what an operator does by hand beside the contract. They need the database
// alone, so they work with the server stopped; only a hold's release needs
// the running server and an answer of the platform. Each prints ids, times
// and counts, never an address, a name or a number.

// operatorTimeout bounds each of them.
const operatorTimeout = 2 * time.Minute

// bounded is run with operatorTimeout over it.
func bounded(run contractRun) contractRun {
	return func(ctx context.Context, c *store.Contract, out io.Writer) error {
		ctx, cancel := context.WithTimeout(ctx, operatorTimeout)
		defer cancel()
		return run(ctx, c, out)
	}
}

// numbers is n numbers in words.
func numbers[N int | int64](n N) string {
	if n == 1 {
		return "1 number"
	}
	return fmt.Sprintf("%d numbers", n)
}

// age is how long before now t was, in its largest unit, or never.
func age(now time.Time, t *time.Time) string {
	if t == nil {
		return "never"
	}
	d := max(now.Sub(*t), 0)
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	case d >= time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	case d >= time.Minute:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	}
	return fmt.Sprintf("%ds ago", int(d.Seconds()))
}

// holdsArgs is contract holds [-all] [-sub S] | told H | lift H | release H.
func holdsArgs(args []string) (contractRun, error) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		var all *bool
		var sub *uuid.UUID
		if err := operatorArgs("holds", args, func(fs *flag.FlagSet) {
			all = fs.Bool("all", false, "the ended holds too")
			sub = idFlag(fs, "sub", "one person's only")
		}); err != nil {
			return nil, err
		}
		return bounded(func(ctx context.Context, c *store.Contract, out io.Writer) error {
			return listHolds(ctx, c, *sub, *all, out)
		}), nil
	}
	name := "holds " + args[0]
	if !slices.Contains([]string{"told", "lift", "release"}, args[0]) {
		return nil, badArgs("holds", "unknown argument %q", args[0])
	}
	if len(args) < 2 {
		return nil, badArgs(name, "the hold's id is needed")
	}
	id, err := uuid.Parse(args[1])
	if err != nil {
		return nil, badArgs(name, "%q is no hold's id", args[1])
	}
	var by *string
	unreadable := new(int)
	if err := operatorArgs(name, args[2:], func(fs *flag.FlagSet) {
		by = byFlag(fs)
		if args[0] == "release" {
			unreadable = fs.Int("unreadable", -1, "how many numbers nobody will be able to read afterwards")
		}
	}); err != nil {
		return nil, err
	}
	if args[0] == "release" && *unreadable == -1 {
		return bounded(func(ctx context.Context, c *store.Contract, out io.Writer) error { return showRelease(ctx, c, id, out) }), nil
	}
	if *unreadable < 0 {
		return nil, badArgs(name, "-unreadable is a count")
	}
	if err := needBy(name, *by); err != nil {
		return nil, err
	}
	return bounded(func(ctx context.Context, c *store.Contract, out io.Writer) error {
		switch args[0] {
		case "told":
			return tellHold(ctx, c, id, *by, out)
		case "lift":
			return liftHold(ctx, c, id, *by, out)
		}
		return releaseHold(ctx, c, id, *unreadable, *by, out)
	}), nil
}

// listHolds prints the open holds, or all of them, the oldest first, each
// with its numbers, and after them what the documents cannot tell of an open
// one. With sub they are that person's alone, and that there is no open one
// is said, with the mode when it is one that holds nothing.
func listHolds(ctx context.Context, c *store.Contract, sub uuid.UUID, all bool, out io.Writer) error {
	holds, err := c.Holds(ctx, !all)
	if err != nil {
		return err
	}
	mode := store.ContractEnforce
	if sub != uuid.Nil {
		holds = slices.DeleteFunc(holds, func(h store.Hold) bool { return h.Sub != sub })
		state, err := c.State(ctx)
		if err != nil {
			return err
		}
		mode = state.Mode
	}
	subs := make([]uuid.UUID, 0, len(holds)+1)
	for _, h := range holds {
		subs = append(subs, h.Sub)
	}
	answers, now, err := c.Answers(ctx, append(subs, uuid.Nil)...)
	if err != nil {
		return err
	}
	answered := map[uuid.UUID]*time.Time{}
	for _, a := range answers {
		answered[a.Sub] = a.At
	}
	w, open := &lines{w: out}, false
	for _, h := range holds {
		user, by, ended := "none", "document", ""
		if h.User != nil {
			user = h.User.String()
		}
		if h.Operator != "" {
			by = h.Operator
		}
		if h.ClosedAt != nil {
			ended = fmt.Sprintf(" ended=%s as=%s", age(now, h.ClosedAt), h.ClosedAs)
		}
		w.f("hold %s workspace=%s sub=%s user=%s role=%s for=%s numbers=%d grants=%d saved_ai_keys=%d opened=%s by=%s told=%s answered=%s%s", h.ID, h.Workspace, h.Sub,
			user, h.Role, h.Reasons(), h.Numbers, h.Grants, h.SavedKeys, age(now, &h.OpenedAt), by, age(now, h.ToldAt), age(now, answered[h.Sub]), ended)
		if h.ClosedAt != nil {
			continue
		}
		open = true
		kept, err := c.HoldNumbers(ctx, h.ID)
		if err != nil {
			return err
		}
		for _, n := range kept {
			w.f("  %s %s", n.ID, heldNumber(n))
		}
		if h.Covered {
			w.f("  covered by its rows; ask one of them to open an old message before releasing")
		}
	}
	if open {
		w.f("%s", mailer.HoldRemovedAnyway)
	} else if sub != uuid.Nil {
		w.f("no open hold for sub %s", sub)
	}
	if mode != store.ContractEnforce {
		w.f("the mode is %s: no document is applied, so none holds a removal", mode)
	}
	return w.err
}

// heldNumber is what a release would do to one number.
func heldNumber(n store.HoldNumber) string {
	var also []string
	for _, id := range n.AlsoIn {
		also = append(also, "also in hold "+id.String())
	}
	switch {
	case n.Unreadable:
		return strings.Join(append([]string{"unreadable"}, also...), ", ")
	case len(also) > 0:
		return strings.Join(also, ", ")
	}
	return "another person can read it"
}

// holdRefusals are the words of a hold's refusals.
var holdRefusals = map[error]string{
	store.ErrNotFound:      "no such hold",
	store.ErrHoldNotOpen:   "this hold ended already",
	store.ErrHoldNotListed: "the document still removes them; go back to observe, or ask the platform",
	store.ErrHoldListed:    "the platform now answers something else; the hold stays",
	store.ErrHoldNoAnswer:  "no fresh answer from the platform; the hold stays",
	store.ErrHoldUnsettled: "the generation is not confirmed, or its dry run was not read (contract apply -read); the hold stays",
}

// tellHold records that the platform was told of a hold.
func tellHold(ctx context.Context, c *store.Contract, id uuid.UUID, by string, out io.Writer) error {
	w := &lines{w: out}
	err := c.HoldTold(ctx, id, by)
	if errors.Is(err, store.ErrHoldTold) {
		w.f("already told of hold %s; nothing changed", id)
		return w.err
	}
	if err != nil {
		return refusal("holds told", err, holdRefusals)
	}
	w.f("told of hold %s", id)
	return w.err
}

// liftHold puts the held person back.
func liftHold(ctx context.Context, c *store.Contract, id uuid.UUID, by string, out io.Writer) error {
	e, err := c.LiftHold(ctx, id, by)
	if err != nil {
		return refusal("holds lift", err, holdRefusals)
	}
	w := &lines{w: out}
	w.f("lifted hold %s workspace=%s sub=%s user=%s: back with their flags and %d keys", id, e.Hold.Workspace, e.Hold.Sub, e.Hold.User, e.Restored)
	w.f("sessions, API keys and assistants do not come back")
	if state, err := c.State(ctx); err == nil && !state.Enforcing() {
		w.f("while the platform's document leaves them out, the dry run lists them as lost")
	}
	return w.err
}

// showRelease says what a release would destroy, and changes nothing.
func showRelease(ctx context.Context, c *store.Contract, id uuid.UUID, out io.Writer) error {
	holds, err := c.Holds(ctx, false)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(holds, func(h store.Hold) bool { return h.ID == id })
	switch {
	case i < 0:
		return refusal("holds release", store.ErrNotFound, holdRefusals)
	case holds[i].ClosedAt != nil:
		return refusal("holds release", store.ErrHoldNotOpen, holdRefusals)
	}
	kept, err := c.HoldNumbers(ctx, id)
	if err != nil {
		return err
	}
	w := &lines{w: out}
	w.f("a release of hold %s deletes %d keys of %s and %d saved AI keys for good; nothing undoes it", id, holds[i].Grants, numbers(len(kept)),
		holds[i].SavedKeys)
	lost := 0
	for _, n := range kept {
		if n.Unreadable {
			lost++
			w.f("  %s nobody will be able to read what only these keys open; with no reader left, its capture stops", n.ID)
		} else {
			w.f("  %s %s", n.ID, heldNumber(n))
		}
	}
	if holds[i].Covered {
		w.f("covered by its rows; ask one of them to open an old message before releasing")
	}
	if w.err != nil {
		return w.err
	}
	return refuse("holds release", "nothing changed; to go on: contract holds release %s -unreadable %d -by NAME", id, lost)
}

// releaseAnswerWait is how long a release waits for the platform's answer.
var releaseAnswerWait = 30 * time.Second

// releaseHold deletes what a hold keeps, once the platform answered anew
// that the person is out.
func releaseHold(ctx context.Context, c *store.Contract, id uuid.UUID, unreadable int, by string, out io.Writer) error {
	const name = "holds release"
	holds, err := c.Holds(ctx, false)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(holds, func(h store.Hold) bool { return h.ID == id })
	switch {
	case i < 0:
		return refusal(name, store.ErrNotFound, holdRefusals)
	case holds[i].ClosedAt != nil:
		return refusal(name, store.ErrHoldNotOpen, holdRefusals)
	}
	sub := holds[i].Sub
	_, since, err := c.Answers(ctx, sub)
	if err != nil {
		return err
	}
	if err := c.Wake(ctx, membership.AskFor(sub)); err != nil {
		return err
	}
	var answer store.AccountAnswer
	came, err := askedUntil(ctx, releaseAnswerWait, func() (bool, error) {
		answers, _, err := c.Answers(ctx, sub)
		if err != nil {
			return false, err
		}
		answer = answers[0]
		return answer.At != nil && !answer.At.Before(since), nil
	})
	switch {
	case err != nil:
		return err
	case !came:
		// Long after a closing the platform answers not_found for ever.
		outlived, err := c.HoldOutlived(ctx, id)
		if err != nil {
			return err
		}
		if !outlived {
			return refusal(name, store.ErrHoldNoAnswer, holdRefusals)
		}
	case !answer.Agrees:
		return refusal(name, store.ErrHoldListed, holdRefusals)
	}
	e, err := c.ReleaseHold(ctx, id, by, unreadable)
	if errors.Is(err, store.ErrHoldCount) {
		kept, nerr := c.HoldNumbers(ctx, id)
		if nerr != nil {
			return nerr
		}
		lost := 0
		for _, n := range kept {
			if n.Unreadable {
				lost++
			}
		}
		return refuse(name, "%s would become unreadable, not %d; the hold stays", numbers(lost), unreadable)
	}
	if err != nil {
		return refusal(name, err, holdRefusals)
	}
	w := &lines{w: out}
	w.f("released hold %s workspace=%s sub=%s: its keys are deleted", id, e.Hold.Workspace, sub)
	for _, n := range e.Paused {
		w.f("  %s capture stopped: nobody can read it", n)
	}
	for _, n := range e.StillHeld {
		w.f("  %s capture goes on: another open hold keeps its key", n)
	}
	return w.err
}

// memberArgs is contract member remove -workspace W (-sub S | -user U).
func memberArgs(args []string) (contractRun, error) {
	const name = "member remove"
	if len(args) == 0 || args[0] != "remove" {
		return nil, badArgs("member", "remove is what it does")
	}
	var workspace, sub, user *uuid.UUID
	var by *string
	var dry *bool
	if err := operatorArgs(name, args[1:], func(fs *flag.FlagSet) {
		workspace = idFlag(fs, "workspace", "the team")
		sub = idFlag(fs, "sub", "the person, by sub")
		user = idFlag(fs, "user", "a person with no sub, by account")
		dry = fs.Bool("dry-run", false, "print what would go, and write nothing")
		by = byFlag(fs)
	}); err != nil {
		return nil, err
	}
	if *workspace == uuid.Nil || (*sub == uuid.Nil) == (*user == uuid.Nil) {
		return nil, badArgs(name, "-workspace and one of -sub and -user are needed")
	}
	if *dry {
		return bounded(func(ctx context.Context, c *store.Contract, out io.Writer) error {
			r, err := c.PlanRemoval(ctx, *workspace, *sub, *user)
			if err != nil {
				return refusal(name, err, nil)
			}
			w := &lines{w: out}
			w.f("%s", r.Actions[0].Line())
			return w.err
		}), nil
	}
	if err := needBy(name, *by); err != nil {
		return nil, err
	}
	return bounded(func(ctx context.Context, c *store.Contract, out io.Writer) error {
		remove := func() (store.ApplyResult, error) { return c.RemovePerson(ctx, *workspace, *sub, *by) }
		if *sub == uuid.Nil {
			remove = func() (store.ApplyResult, error) { return c.RemoveUnlinked(ctx, *workspace, *user, *by) }
		}
		r, err := remove()
		if err != nil {
			return refusal(name, err, nil)
		}
		w := &lines{w: out}
		lost := r.Actions[0]
		w.f("%s", lost.Line())
		if lost.Hold == uuid.Nil {
			w.f("removed")
			return w.err
		}
		w.f("removed, held: hold %s for %s, %s", lost.Hold, lost.Reason, numbers(lost.Count))
		w.f("tell the platform, then run: contract holds told %s -by %s", lost.Hold, *by)
		return w.err
	}), nil
}

// liftOrAdopt reads group's lift or adopt, with the id its flag key names.
func liftOrAdopt(group, key string, args []string) (act string, id uuid.UUID, by string, err error) {
	if len(args) == 0 || args[0] != "lift" && args[0] != "adopt" {
		return "", id, "", badArgs(group, "lift or adopt is needed")
	}
	name := group + " " + args[0]
	var got *uuid.UUID
	var who *string
	if err := operatorArgs(name, args[1:], func(fs *flag.FlagSet) {
		got = idFlag(fs, key, "the "+group)
		who = byFlag(fs)
	}); err != nil {
		return "", id, "", err
	}
	if *got == uuid.Nil {
		return "", id, "", badArgs(name, "-%s is needed", key)
	}
	return args[0], *got, *who, needBy(name, *who)
}

// accountArgs is contract account lift|adopt -sub S.
func accountArgs(args []string) (contractRun, error) {
	act, sub, by, err := liftOrAdopt("account", "sub", args)
	if err != nil {
		return nil, err
	}
	if act == "adopt" {
		return bounded(func(ctx context.Context, c *store.Contract, out io.Writer) error {
			if err := c.AdoptSuspension(ctx, sub, by); err != nil {
				return refusal("account adopt", err, map[error]string{store.ErrNotFound: "no such person",
					store.ErrNotByDocument: "not disabled by a document"})
			}
			w := &lines{w: out}
			w.f("adopted: account sub=%s stays disabled, and no document lifts it", sub)
			return w.err
		}), nil
	}
	return bounded(func(ctx context.Context, c *store.Contract, out io.Writer) error {
		w := &lines{w: out}
		err := c.LiftSuspension(ctx, sub, by)
		if errors.Is(err, store.ErrNotSuspended) {
			w.f("already active: account sub=%s; nothing changed", sub)
			return w.err
		}
		if err != nil {
			return refusal("account lift", err, map[error]string{store.ErrNotFound: "no such person",
				store.ErrClosingOpen:    "their account is closing; contract closings cancel " + sub.String() + " undoes that",
				store.ErrStillSuspended: "the platform's document still says disabled or closed; go back to observe, or ask the platform"})
		}
		w.f("lifted: account sub=%s is active", sub)
		w.f("they sign in again: sessions, API keys and assistants do not come back")
		at, err := c.UnprovenEnable(ctx, sub)
		if err != nil {
			return err
		}
		if at != nil {
			w.f("the platform's document lacks the disable we saw at %s; ask the platform before relying on this", stamp(*at))
		}
		return w.err
	}), nil
}

// teamArgs is contract team lift|adopt -workspace W.
func teamArgs(args []string) (contractRun, error) {
	act, workspace, by, err := liftOrAdopt("team", "workspace", args)
	if err != nil {
		return nil, err
	}
	if act == "adopt" {
		return bounded(func(ctx context.Context, c *store.Contract, out io.Writer) error {
			if err := c.AdoptTeamSuspension(ctx, workspace, by); err != nil {
				return refusal("team adopt", err, map[error]string{store.ErrNotFound: "no such team",
					store.ErrNotByDocument: "not suspended by a document", store.ErrNotSuspended: "not suspended by a document"})
			}
			w := &lines{w: out}
			w.f("adopted: team workspace=%s stays suspended, and no document reopens it", workspace)
			return w.err
		}), nil
	}
	return bounded(func(ctx context.Context, c *store.Contract, out io.Writer) error {
		w := &lines{w: out}
		err := c.LiftTeamSuspension(ctx, workspace, by)
		if errors.Is(err, store.ErrNotSuspended) {
			w.f("already active: team workspace=%s; nothing changed", workspace)
			return w.err
		}
		if err != nil {
			return refusal("team lift", err, map[error]string{store.ErrNotFound: "no such team",
				store.ErrStillSuspended: "the platform still says closed; go back to observe, or ask the platform"})
		}
		w.f("lifted: team workspace=%s is active", workspace)
		return w.err
	}), nil
}

// servicesArgs is contract services | services end | services inviter.
func servicesArgs(args []string) (contractRun, error) {
	if len(args) == 0 {
		return bounded(listServices), nil
	}
	name := "services " + args[0]
	if args[0] != "end" && args[0] != "inviter" {
		return nil, badArgs("services", "unknown argument %q", args[0])
	}
	var workspace, user *uuid.UUID
	var by *string
	sub, confirmed, none := new(uuid.UUID), new(bool), new(bool)
	if err := operatorArgs(name, args[1:], func(fs *flag.FlagSet) {
		workspace = idFlag(fs, "workspace", "the workspace")
		user = idFlag(fs, "user", "the service account")
		by = byFlag(fs)
		if args[0] == "end" {
			confirmed = fs.Bool("confirmed", false, "a person opened an old message of each of its numbers")
			return
		}
		sub = idFlag(fs, "sub", "who invited it")
		none = fs.Bool("none", false, "the operator invited it")
	}); err != nil {
		return nil, err
	}
	if *workspace == uuid.Nil || *user == uuid.Nil {
		return nil, badArgs(name, "-workspace and -user are needed")
	}
	if args[0] == "inviter" && (*sub == uuid.Nil) != *none {
		return nil, badArgs(name, "one of -sub and -none is needed")
	}
	if args[0] == "inviter" || *confirmed || *by != "" {
		if err := needBy(name, *by); err != nil {
			return nil, err
		}
	}
	if args[0] == "end" {
		return bounded(func(ctx context.Context, c *store.Contract, out io.Writer) error {
			return endService(ctx, c, *workspace, *user, *confirmed, *by, out)
		}), nil
	}
	return bounded(func(ctx context.Context, c *store.Contract, out io.Writer) error {
		var who *uuid.UUID
		said := "the operator"
		if *sub != uuid.Nil {
			who, said = sub, "sub="+sub.String()
		}
		if err := c.SetServiceInviter(ctx, *workspace, *user, who, *by); err != nil {
			return refusal(name, err, nil)
		}
		w := &lines{w: out}
		w.f("inviter of the service account workspace=%s user=%s: %s", *workspace, *user, said)
		if who != nil {
			w.f("a recovery of theirs since the invitation stops it, with the next pass at enforce")
		}
		return w.err
	}), nil
}

// listServices prints the service accounts that wait for an operator: the
// kept ones, and those with no known inviter.
func listServices(ctx context.Context, c *store.Contract, out io.Writer) error {
	kept, err := c.KeptServices(ctx)
	if err != nil {
		return err
	}
	unknown, err := c.UnknownInviters(ctx)
	if err != nil {
		return err
	}
	_, now, err := c.Answers(ctx, uuid.Nil)
	if err != nil {
		return err
	}
	w := &lines{w: out}
	for _, k := range kept {
		state := "still needed: nobody else holds every key it keeps"
		if k.CanEnd {
			state = "a person holds every key it keeps, by their rows"
		}
		sub := k.Sub.String()
		if k.Sub == uuid.Nil {
			sub = "forgotten"
		}
		w.f("kept workspace=%s user=%s sub=%s kept=%s numbers=%d %s", k.Workspace, k.User, sub, age(now, &k.KeptAt), len(k.Numbers), state)
	}
	for _, u := range unknown {
		w.f("inviter_unknown workspace=%s user=%s keys=%d", u.Workspace, u.User, u.Keys)
	}
	return w.err
}

// endService ends a kept service account once confirmed, and says before
// that what goes.
func endService(ctx context.Context, c *store.Contract, workspace, user uuid.UUID, confirmed bool, by string, out io.Writer) error {
	const name = "services end"
	texts := map[error]string{store.ErrNotFound: "not a kept service account",
		store.ErrServiceStillNeeded: "a number it keeps the key of has no active person with that key; give one the key first"}
	kept, err := c.KeptServices(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(kept, func(k store.KeptService) bool { return k.Workspace == workspace && k.User == user })
	switch {
	case i < 0:
		return refusal(name, store.ErrNotFound, texts)
	case !kept[i].CanEnd:
		return refusal(name, store.ErrServiceStillNeeded, texts)
	}
	w := &lines{w: out}
	if confirmed {
		if err := c.EndKeptService(ctx, workspace, user, by); err != nil {
			return refusal(name, err, texts)
		}
		w.f("ended: service account workspace=%s user=%s, with its keys", workspace, user)
		return w.err
	}
	w.f("the service account workspace=%s user=%s goes for good, with its keys of %s:", workspace, user, numbers(len(kept[i].Numbers)))
	for _, n := range kept[i].Numbers {
		w.f("  %s", n)
	}
	w.f("first ask a person who has the key to open an old message of each")
	if w.err != nil {
		return w.err
	}
	return refuse(name, "nothing changed; to go on, run it again with -confirmed -by NAME")
}
