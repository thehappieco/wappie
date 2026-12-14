package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"whatserver2/internal/store"
)

// whatserverd contract cloud (R7; docs/contract.md, "Wappie Cloud's
// installations section"): the switch of Wappie Cloud's share of the
// settings part, which the leader and Wappie Cloud both read from the
// database, and the operator's view of it. Neither calls the platform.
// --check's Cloud findings are contract status --check's too.

// contractCloudCommand is contract cloud on|off --platform-told and status
// [--check].
func contractCloudCommand(args []string, out io.Writer) error {
	if len(args) == 0 {
		return usageError{arg: "contract cloud"}
	}
	verb, rest := args[0], args[1:]
	fs := flag.NewFlagSet("contract cloud "+verb, flag.ContinueOnError)
	var told, check *bool
	switch verb {
	case store.CloudOff, store.CloudOn:
		told = fs.Bool("platform-told", false, "the platform was told: it reads the installations section's accepts as what Wappie runs")
	case "status":
		check = fs.Bool("check", false, "exit 1 with one line per finding")
	default:
		return usageError{arg: "contract cloud " + strings.Join(args, " ")}
	}
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usageError{arg: "contract cloud " + strings.Join(args, " ")}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	a, closeAll, err := setupCurrent(ctx)
	if err != nil {
		return err
	}
	defer closeAll()
	c := store.NewContract(a.pools.API)
	if check != nil {
		return contractCloudStatus(ctx, c, *check, out)
	}
	return contractCloudMode(ctx, c, verb, *told, out)
}

// contractCloudMode switches Wappie Cloud on or off and says what the
// switch did, or why it refused: either way needs --platform-told (exit
// exitTellPlatform), and a refusal changes nothing.
func contractCloudMode(ctx context.Context, c *store.Contract, mode string, told bool, out io.Writer) error {
	change, err := c.SetCloudMode(ctx, mode, told)
	switch {
	case errors.Is(err, store.ErrSettingsTellPlatform):
		return exitError{code: exitTellPlatform, err: errors.New("contract cloud: the platform reads the installations section's " +
			"accepts as what Wappie runs: tell it first, then run this again with --platform-told; nothing changed")}
	case err != nil:
		return err
	}
	w := &lines{w: out}
	if !change.Changed {
		w.f("contract cloud: already %s; nothing changed", change.To)
		return w.err
	}
	w.f("contract cloud: %s -> %s", change.From, change.To)
	if change.To == store.CloudOn {
		w.f("Wappie Cloud runs installation.add, installation.rename and licence.release while its heartbeat is fresh; " +
			"every installations section with a document is due now")
	} else {
		w.f("the leader answers Wappie Cloud's kinds kind_not_accepted (one delivered again waits for Cloud) and sends " +
			"a stand-in with accepts []: every installations section with a document is due now")
	}
	return w.err
}

// contractCloudStatus prints Wappie Cloud's state and, with check, its
// findings, and then returns exit status 1 when there is any.
func contractCloudStatus(ctx context.Context, c *store.Contract, check bool, out io.Writer) error {
	st, err := c.CloudStatus(ctx)
	if err != nil {
		return err
	}
	w := &lines{w: out}
	cloudLines(w, st)
	if w.err != nil || !check {
		return w.err
	}
	found := cloudFindings(st)
	for _, f := range found {
		w.f("finding: %s", f)
	}
	if w.err != nil {
		return w.err
	}
	if len(found) > 0 {
		return exitError{code: 1}
	}
	return nil
}

// cloudLines are Wappie Cloud's lines of contract cloud status and
// contract status.
func cloudLines(w *lines, st store.ContractCloudStatus) {
	fresh := "stale"
	if st.Fresh {
		fresh = "fresh until " + stamp(*st.StaleAt)
	}
	version := st.Version
	if version == "" {
		version = "unknown"
	}
	w.f("cloud: %s (since %s), heartbeat %s (%s), version %s", st.Mode, stamp(st.UpdatedAt), ago(st.Now, st.BeatAt), fresh, version)
	w.f("cloud: documents %d, delivered again and waiting over %d minutes %d, unanswered while fresh over %d minutes %d, installations sections parked %d",
		st.Documents, int(store.CloudAgainCheck/time.Minute), st.AgainWaiting, int(store.CloudAgainCheck/time.Minute), st.Unanswered, st.Parked)
}

// cloudFindings are --check's lines of Wappie Cloud's share: Cloud on with
// a heartbeat that is not fresh, rows delivered again that wait for
// Cloud, and rows a fresh Cloud has not answered. A parked installations section is the settings part's finding
// (settingsFindings), as any section's.
func cloudFindings(st store.ContractCloudStatus) []string {
	var out []string
	if st.Mode == store.CloudOn && !st.Fresh {
		out = append(out, fmt.Sprintf("Wappie Cloud is on but its heartbeat was last %s: the leader answers its kinds "+
			"kind_not_accepted and sends its installations sections with accepts [] (look at wappie-billing)", ago(st.Now, st.BeatAt)))
	}
	if st.AgainWaiting > 0 {
		out = append(out, fmt.Sprintf("%d wappie-cloud commands delivered again have waited over %d minutes for Wappie Cloud: "+
			"the leader never answers them", st.AgainWaiting, int(store.CloudAgainCheck/time.Minute)))
	}
	if st.Unanswered > 0 {
		out = append(out, fmt.Sprintf("%d wappie-cloud commands have had no answer for over %d minutes while Wappie Cloud is fresh: "+
			"its runner is not answering them, and the leader leaves them to it (look at wappie-billing)", st.Unanswered,
			int(store.CloudAgainCheck/time.Minute)))
	}
	return out
}
