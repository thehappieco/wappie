package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/thehappieco/kit/kms"
	"github.com/thehappieco/kit/kms/awskms"

	"whatserver2/internal/config"
	"whatserver2/internal/membership"
	"whatserver2/internal/store"
)

// The product contract's membership part (decision 0040; docs/contract.md),
// as this binary wires it: the transport to the platform's socket, the
// sealed secret loaded lazily and again on every SIGHUP, and the commands
// an operator and the installer run. This file is the only place the AWS
// SDK enters the server (kms/awskms): internal/membership takes the key as
// a function, so nothing that wappie-cloud imports compiles the SDK.

// socketOwner is the uid the contract socket and its directory must belong
// to: only root makes an entry under /run/platform (README 2). The tests
// serve a fake on a socket of their own.
var socketOwner = 0

// openKMS opens Wappie's key: awskms.New checks with DescribeKey that the
// pinned ARN is an enabled symmetric key for encryption, with the instance
// role's credentials only.
func openKMS(ctx context.Context, region, keyARN string) (kms.Wrapper, error) {
	w, err := awskms.New(ctx, region, keyARN)
	if err != nil {
		return nil, err
	}
	return w, nil
}

// kmsErrorClass is the loader's log word for a failed load (DB22): awskms's
// own refusals by name, then membership.ErrorClass (KMS's error code, a
// timeout, ...), never the error's text, which names ARNs and the account.
func kmsErrorClass(err error) string {
	switch {
	case errors.Is(err, awskms.ErrKeyARN):
		return "key_arn"
	case errors.Is(err, awskms.ErrKeyRefused):
		return "key_refused"
	case errors.Is(err, awskms.ErrUnexpectedResponse):
		return "unexpected_response"
	}
	return membership.ErrorClass(err)
}

// newContractClient is the client on the configured transport, with no
// secret yet.
func newContractClient(cfg config.Contract, log *slog.Logger) *membership.Client {
	if cfg.Socket != "" {
		d := &membership.SocketDialer{Path: cfg.Socket, Owner: socketOwner, Log: log}
		return membership.NewClient(membership.HTTP(d.DialContext), membership.Base, nil)
	}
	d := membership.TCPDialer{Addr: cfg.Addr}
	return membership.NewClient(membership.HTTP(d.DialContext), membership.Base, nil)
}

// startContract builds the contract's sign-in calls (a.members) in every
// configuration, unless setup built them already for the socket's
// freshness hook, and, when a transport is configured, loads the contract's
// secret in the background and again on every SIGHUP, and starts the
// leader (membership.Leader), which follows the feed and runs the round
// and the sweep in whichever process holds the contract's lock, while the
// database says the contract is on. Without one, the calls get no answer
// (fail-static: only a new account is refused, once the contract was
// observed), and a SIGHUP is said and ignored: serve takes SIGHUP in every
// configuration, since Go's default for it is to exit, which systemd
// counts as clean and would not restart (contract-secret capabilities says
// this binary takes it). Nothing here calls the platform; a load reaches
// only KMS. It logs the start line the deploy checks:
// contract: mode=… transport=… secret=….
func (a *app) startContract(ctx context.Context, hup <-chan os.Signal) {
	if a.members == nil && a.pools != nil {
		a.members = &membership.Members{Contract: store.NewContract(a.pools.API), Tokens: store.NewTokens(a.pools.API),
			Log: a.log, Trial: trialKeyConfig(a.cfg.Contract), NoApply: a.maintenance != nil, Ledger: a.exportLedger}
	}
	defer a.logContractStart(ctx)
	if !a.cfg.Contract.Configured() {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-hup:
					a.log.Info("SIGHUP: nothing to reload, the contract has no transport configured")
				}
			}
		}()
		return
	}
	a.contract = newContractClient(a.cfg.Contract, a.log)
	if a.members != nil {
		a.members.Client = a.contract
	}
	a.secrets = &membership.Secrets{Config: a.cfg.Contract, Client: a.contract, OpenWrapper: openKMS, Class: kmsErrorClass, Log: a.log}
	go a.secrets.Watch(ctx, hup)
	go a.secrets.Run(ctx)
	// A maintenance start follows no feed and runs no round or sweep: the
	// leader's work writes. Sign-in still asks the contract through the
	// transport.
	if a.members != nil && a.maintenance == nil {
		a.leader = &membership.Leader{Members: a.members, Pool: a.pools.API, Log: a.log, Settings: a.settingsConfig(),
			Closings: a.closingsConfig()}
		go a.leader.Run(ctx)
	}
}

// closingsConfig is what the leader's closings use of this process: the
// bucket, and whether the purges are on hold.
func (a *app) closingsConfig() membership.ClosingsConfig {
	cfg := membership.ClosingsConfig{Hold: a.cfg.Deletion.PurgeHold}
	// Never a typed nil: with no bucket nobody's files are known.
	if a.blob.Configured() {
		cfg.Files = a.blob
	}
	return cfg
}

// logContractStart logs the contract's start line: the mode the database
// holds (unknown when it cannot be read within seconds), the transport, and
// the secret (loaded, pending, or missing: none installed, or no transport
// to use one). A mode lower than WS_CONTRACT_EXPECTED_MODE is one ERROR, and
// never a reason not to start: the way back passes through it, and a
// restored database can be put right only by a server that runs. At enforce
// a maintenance start, which applies nothing, says how many documents wait.
func (a *app) logContractStart(ctx context.Context) {
	mode := "unknown"
	waiting := 0
	if a.members != nil {
		read, cancel := context.WithTimeout(ctx, 5*time.Second)
		if state, err := a.members.Contract.State(read); err == nil {
			mode = state.Mode
			if a.maintenance != nil && state.Enforcing() {
				if waiting, err = a.members.Contract.CountPendingApply(read); err != nil {
					a.log.Warn("contract: could not count the documents not applied", "error", err)
				}
			}
		}
		cancel()
	}
	secret := "missing"
	if a.secrets != nil {
		secret = a.secrets.State()
	}
	a.log.Info(fmt.Sprintf("contract: mode=%s transport=%s secret=%s", mode, a.cfg.Contract.Transport(), secret))
	if a.cfg.Contract.ModeBelow(mode) {
		// A database restored from before the switch, or a way back that left
		// the setting.
		a.log.Error("contract: the mode is lower than WS_CONTRACT_EXPECTED_MODE", "mode", mode,
			"expected", a.cfg.Contract.ExpectedMode, "see", "docs/deployment.md, Restoring with the contract")
	}
	if waiting > 0 {
		a.log.Warn("contract: a maintenance start applies no document: whoever one of these takes something from is refused at sign-in until the next normal start",
			"waiting", waiting)
	}
}

// contractCommand is whatserverd contract, as the service user runs it
// (systemd-run with the platform-contract group and runtime.env as its
// environment, the release as its working directory). check reads no .env
// and no database; status, diff, mode, settings and tokens read the
// database and never migrate it (contract_status.go, contract_settings.go,
// contract_tokens.go), and so do the operator's commands
// (contract_apply.go, contract_operator.go). mode enforce is the only one
// that puts the contract at enforce.
func contractCommand(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return usageError{arg: "contract"}
	}
	switch args[0] {
	case "check":
		return contractCheck(args[1:], stdout, openKMS)
	case "status":
		return contractStatusCommand(args[1:], stdout)
	case "diff":
		return contractDiffCommand(args[1:], stdout)
	case "mode":
		return contractModeCommand(args[1:], stdout)
	case "settings":
		return contractSettingsCommand(args[1:], stdout)
	case "tokens":
		return contractTokensCommand(args[1:], stdout)
	case "entitlements":
		return contractEntitlementsCommand(args[1:], stdout)
	case "trial-key":
		return contractTrialKeyCommand(args[1:], stdout)
	case "cloud":
		return contractCloudCommand(args[1:], stdout)
	case "assistants":
		return contractAssistantsCommand(args[1:], stdout)
	case "closings":
		return contractClosingsCommand(args[1:], stdout)
	case "apply", "ask", "holds", "member", "account", "team", "services", "snapshot", "recovery-notice":
		return contractOperate(args, stdout)
	}
	return usageError{arg: "contract " + strings.Join(args, " ")}
}

// contractCheck is contract check [--other|--only-current|--only-other]:
// one signed feed request (GET /contract/v1/feed?after=0&wait=0, the check
// of the platform's hand-off), signed and accepted as the flag says. Its
// exit status is the installer's to act on: 0 a signed answer this check
// accepts, 3 an unsigned 401 (the platform refuses the request's secret),
// 4 an answer signed with the secret this check excludes, 5 no answer, 1
// anything else. It loads the secrets itself, as the service user, from the
// files the server reads; it publishes nothing, since it is not the server.
func contractCheck(args []string, stdout io.Writer, open membership.OpenWrapper) error {
	fs := flag.NewFlagSet("contract check", flag.ContinueOnError)
	other := fs.Bool("other", false, "sign with the other secret, accept either (before Wappie's promote)")
	onlyCurrent := fs.Bool("only-current", false, "sign with the current secret, accept only it (before a drop, or a cancel from next)")
	onlyOther := fs.Bool("only-other", false, "sign with the other secret, accept only it (before a cancel from promoted)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usageError{arg: "contract check " + strings.Join(fs.Args(), " ")}
	}
	mode, n := membership.ProbeBoth, 0
	for _, f := range []struct {
		set  bool
		mode membership.ProbeMode
	}{{*other, membership.ProbeOther}, {*onlyCurrent, membership.ProbeOnlyCurrent}, {*onlyOther, membership.ProbeOnlyOther}} {
		if f.set {
			mode, n = f.mode, n+1
		}
	}
	if n > 1 {
		return errors.New("contract check: --other, --only-current and --only-other are exclusive")
	}
	cfg, _, err := config.LoadContract()
	if err != nil {
		return err
	}
	if !cfg.Configured() {
		return errors.New("contract check: no transport is configured (WS_CONTRACT_SOCKET)")
	}
	cfg.LoadedFile = ""
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	client := newContractClient(cfg, log)
	secrets := &membership.Secrets{Config: cfg, Client: client, OpenWrapper: open}
	ctx := context.Background()
	if err := secrets.Load(ctx); err != nil {
		return fmt.Errorf("contract check: the secrets did not load (step %s): %w", secrets.Last().Error, err)
	}
	res := client.Probe(ctx, mode)
	//nolint:errcheck // writing to stdout; the exit status carries the result
	fmt.Fprintln(stdout, res.Line)
	if res.Code != membership.ProbeVerified {
		return exitError{code: res.Code}
	}
	return nil
}
