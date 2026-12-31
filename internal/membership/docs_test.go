package membership

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/membership/membershiptest"
	"whatserver2/internal/numberacts"
	"whatserver2/internal/wa"
)

var spoken = membershiptest.Spoken

// timingsElsewhere are the rows of docs/contract.md's Timings table that
// other packages set and check: cmd/whatserverd's TestContractDocsMatchTheCode
// (its own timings, the store's and the kit's), and wsapi's and mcpauth's
// docs tests (the hot paths). Every other row must be this package's.
var timingsElsewhere = []string{
	"fresh", "backup fresh", "clock skew", "orphan", "heartbeat", "long-poll", "snapshot not found", "event not found",
	"event expiry", "call timeout", "feed grace", "check feed", "check snapshot", "check published", "check errors",
	"check round", "check parked", "check events", "check apply", "closing late", "check closing", "check cancelled",
	"check forgotten", "hot path", "hot path bound",
	"section not found", "run backoff", "ledger", "check commands", "check results", "check taken", "check section",
	"person not found", "resume repair", "check person", "start bound", "failed start wait",
	"check entitlements feed", "check acknowledgement", "check GET", "check freshness", "check usage", "usage kept",
	"cloud fresh", "check cloud again", "check assistants again", "integrations ended",
	"connections ended", "activity window",
	"check token feed", "check token published", "check token held", "check token acks", "check token usage", "check token commit",
	"stop record lock",
}

// docs/contract.md's timings and limits that this package sets (the rest
// are the packages' of timingsElsewhere): each row must be the code's, and
// every row is checked by one package or another.
func TestContractTimingsMatchTheDocs(t *testing.T) {
	b, err := os.ReadFile("../../docs/contract.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	rows := membershiptest.Timings(t, "../../docs/contract.md")
	span := func(least, most time.Duration) string { return spoken(least) + " to " + spoken(most) }
	ours := map[string]string{
		"call bound":   spoken(callBound),
		"mode cache":   spoken(stateFor),
		"stale retry":  spoken(staleRetry),
		"shared GET":   spoken(flightBound),
		"pace":         spoken(roundPace),
		"sweep":        spoken(sweepEvery),
		"round":        spoken(roundEvery),
		"leader retry": spoken(leaderRetry),
		// The pass that applies the documents (apply_work.go).
		"apply every":      spoken(applyEvery),
		"apply late":       spoken(applyLate),
		"orphan sweep":     spoken(orphanSweepEvery),
		"peer checks":      spoken(peerRetry),
		"feed backoff":     span(feedBackoffMin, feedBackoffMax),
		"feed silent":      spoken(feedSilentAfter),
		"warn":             spoken(warnEvery),
		"round failing":    spoken(roundIncompleteAfter),
		"debounce":         spoken(snapshotDebounce),
		"snapshot":         spoken(snapshotEvery),
		"snapshot backoff": span(snapshotBackoffMin, snapshotBackoffMax),
		"labels":           spoken(labelsEvery),
		"event backoff":    span(eventBackoffMin, eventBackoffMax),
		"event scan":       spoken(eventsScanEvery),
		"load retry":       spoken(loadRetry),
		"load retry for":   spoken(loadRetryFor),
		"load retry late":  spoken(loadRetryLate),
		// The settings part's (settings_work.go).
		"command long-poll":   spoken(time.Duration(SettingsConfig{}.commandWait()) * time.Second),
		"command backoff":     span(commandBackoffMin, commandBackoffMax),
		"reset floor":         spoken(resetFloor),
		"section debounce":    spoken(sectionDebounce),
		"connection debounce": spoken(connectionDebounce),
		"section":             spoken(sectionEvery),
		"section backoff":     span(sectionBackoffMin, sectionBackoffMax),
		"pairing look":        spoken(pairingLook),
		"results backoff":     span(resultsBackoffMin, resultsBackoffMax),
		"settings idle":       spoken(settingsIdle),
		"ledger trim":         spoken(trimEvery),
		"cloud look":          spoken(cloudLook),
		"cloud wait":          spoken(cloudWait),
		// The entitlements part's (entitlements.go).
		"entitlements long-poll": spoken(time.Duration(EntitlementsConfig{}.wait()) * time.Second),
		"entitlements backoff":   span(entBackoffMin, entBackoffMax),
		"entitlements silent":    spoken(entSilentAfter),
		"ack every":              spoken(entAckEvery),
		"ack at least":           spoken(entAckAtLeast),
		"ack failing":            spoken(entAckFailingAfter),
		"GET backoff":            span(entGetBackoffMin, entGetBackoffMax),
		"GET pace":               spoken(entGetPace),
		"timeline look":          spoken(entTimelineEvery),
		"cap look":               spoken(entCapEvery),
		"entitlements idle":      spoken(entIdle),
		// The trial key's and the link check's (trialkey.go, linkcheck.go).
		"trial retry":    spoken(trialRetry),
		"trial poll":     spoken(trialPoll),
		"trial error":    spoken(trialErrorEvery),
		"catch-up daily": spoken(trialDaily),
		"catch-up pace":  spoken(trialPace),
		"link GET wait":  spoken(linkGetWait),
		"move check":     spoken(linkMoveBudget),
		"link fresh":     spoken(linkFreshFor),
		// The usage sender's (usage.go).
		"usage look":     spoken(usageEvery),
		"usage floor":    spoken(usageFloor),
		"usage coalesce": spoken(usageCoalesce),
		"usage backoff":  span(usageBackoffMin, usageBackoffMax),
		"usage invalid":  spoken(usageInvalidRetry),
		"usage crossing": spoken(usageCrossingDeadline),
		"usage after":    spoken(usageAfterDeadline),
		// The commands release's (commands_run.go).
		"behind retry": spoken(behindRetry),
		// The console's relink (kit v0.11.0; numberacts and wa).
		"relink window":  spoken(wa.PairWindow),
		"relink session": spoken(wa.RelinkWindow),
		"QR ahead":       spoken(numberacts.PairingAheadMax),
		"pairing hold":   spoken(kc.PairingHold),
		// The closings of accounts (closings.go).
		"closings every":      spoken(closingEvery),
		"closing ask":         spoken(closingAskIdle),
		"closing step ask":    spoken(closingAskEvery),
		"closing ask backoff": spoken(closingAskMax),
		"closing end":         span(closingEndMin, closingEndMax),
		"closing files":       spoken(closingFilesWait),
		// The token part's (tokens.go).
		"token long-poll":   spoken(time.Duration((&Leader{}).wait()) * time.Second),
		"token backoff":     span(tokenBackoffMin, tokenBackoffMax),
		"token stale start": spoken(tokenStaleAfter),
		"token commit":      spoken(tokenCommitSlow),
		"judge":             spoken(judgeEvery),
		"token ack spacing": spoken(ackSpacing),
		"token ack every":   spoken(ackEvery),
		"token ack backoff": span(ackBackoffMin, ackBackoffMax),
		"token usage":       spoken(tokenUsageEvery),
		"lookup":            spoken(lookupEvery),
		"lookup retry":      spoken(lookupRetry),
		"lookup backoff":    span(lookupRetry, lookupBadMax),
	}
	for name, want := range ours {
		if got := rows[name]; got != want {
			t.Errorf("docs/contract.md's timing %q is %q, the code's is %q", name, got, want)
		}
		if slices.Contains(timingsElsewhere, name) {
			t.Errorf("the timing %q is this package's and another's", name)
		}
	}
	for name := range rows {
		if _, mine := ours[name]; !mine && !slices.Contains(timingsElsewhere, name) {
			t.Errorf("docs/contract.md's timing %q is checked by no test", name)
		}
	}
	for _, name := range timingsElsewhere {
		if _, ok := rows[name]; !ok {
			t.Errorf("docs/contract.md has no timing %q", name)
		}
	}

	flat := strings.Join(strings.Fields(doc), " ")
	for _, s := range []string{
		fmt.Sprintf("the process's budget (%d a second, bursts of %d)", hookPerSecond, hookBurst),
		fmt.Sprintf("its workspace's (%d a second, bursts of %d)", tenantPerSecond, tenantBurst),
		fmt.Sprintf("at most %d in flight", hookCalls),
		fmt.Sprintf("a %d MiB body", snapshotBodyLimit>>20),
		fmt.Sprintf("%d calls a second", int(time.Second/roundPace)),
	} {
		if !strings.Contains(flat, s) {
			t.Errorf("docs/contract.md does not say %q", s)
		}
	}
	events, err := os.ReadFile("../../docs/contract-events.md")
	if err != nil {
		t.Fatal(err)
	}
	if s := fmt.Sprintf("under %d KiB encoded", eventsBodyLimit>>10); !strings.Contains(strings.Join(strings.Fields(string(events)), " "), s) {
		t.Errorf("docs/contract-events.md does not say %q", s)
	}
}

// TestProbeBusyLinesMatchTheDocs: the lines a probe prints for a busy
// platform, which the installer reads as "try again", are those of
// docs/contract.md's row for their exit status.
func TestProbeBusyLinesMatchTheDocs(t *testing.T) {
	b, err := os.ReadFile("../../docs/contract.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(b), "\n### Checking the secret: contract check\n")
	if !ok {
		t.Fatal("docs/contract.md has no contract check")
	}
	row := ""
	for _, line := range strings.Split(section, "\n") {
		if strings.HasPrefix(line, fmt.Sprintf("| `%d` |", ProbeNoAnswer)) {
			row = line
		}
	}
	secret := membershiptest.Secret(t)
	for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		c := clientOn(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
		}, nil)
		if err := c.Use(secret, ""); err != nil {
			t.Fatal(err)
		}
		res := c.Probe(context.Background(), ProbeBoth)
		if res.Code != ProbeNoAnswer || !strings.Contains(row, "`"+res.Line+"`") {
			t.Errorf("an unsigned %d: %d %q; docs/contract.md's row for exit %d: %q", status, res.Code, res.Line, ProbeNoAnswer, row)
		}
	}
}
