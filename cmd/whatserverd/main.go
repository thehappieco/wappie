// Command whatserverd is the whatserver2 API server.
//
// Run with no arguments, or with serve, to serve; any other command line it
// does not know is refused. The bootstrap subcommand creates a tenant and
// prints an API key, which is how a fresh installation gets its first
// credential.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/google/uuid"
	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/store/sqlstore"

	"whatserver2/internal/access"
	"whatserver2/internal/aiapi"
	"whatserver2/internal/authapi"
	"whatserver2/internal/blob"
	"whatserver2/internal/bus"
	"whatserver2/internal/calling"
	"whatserver2/internal/config"
	"whatserver2/internal/domain"
	"whatserver2/internal/ingest"
	"whatserver2/internal/ledger"
	"whatserver2/internal/mailer"
	"whatserver2/internal/mcpauth"
	"whatserver2/internal/media"
	"whatserver2/internal/membership"
	"whatserver2/internal/migrate"
	"whatserver2/internal/numalert"
	"whatserver2/internal/obs"
	"whatserver2/internal/pg"
	"whatserver2/internal/ratelimit"
	"whatserver2/internal/relink"
	"whatserver2/internal/restapi"
	"whatserver2/internal/store"
	"whatserver2/internal/wa"
	"whatserver2/internal/webui"
	"whatserver2/internal/wsapi"
)

// stderr is where this program writes what does not go through its logger. A
// unit's stderr is its journal, so it is masked as the log is.
var stderr = obs.Stderr(os.Stderr)

func main() {
	log.SetOutput(stderr)
	os.Exit(exitCode(runCommand(os.Args[1:], serve), stderr))
}

// exitCode prints what a command ended with and returns its exit code.
func exitCode(err error, stderr io.Writer) int {
	var usage usageError
	if errors.As(err, &usage) {
		fmt.Fprintf(stderr, "%v\n\n%s", err, commandList) //nolint:errcheck // nowhere is left to say so
		return 2
	}
	var exit exitError
	if errors.As(err, &exit) {
		if exit.err != nil {
			fmt.Fprintf(stderr, "%v\n", exit.err) //nolint:errcheck // as above
		}
		return exit.code
	}
	if err != nil {
		// The logger may not exist yet if configuration itself failed.
		fmt.Fprintf(stderr, "fatal: %v\n", err) //nolint:errcheck // as above
		return 1
	}
	return 0
}

// commandList is what an unknown command line prints.
const commandList = `usage: whatserverd [serve [-maintenance [-allow NAME]...]]
       whatserverd bootstrap | tenants | key | device-key | invite | reset-archive | storage |
                   retention | erase | reproject | mcp-relay-secret | devices | deletions |
                   reader-alert-test ...
       whatserverd backup-alert -newest STAMP | -none [-missed STAMP|none] [-low]
       whatserverd datacheck [-workspace ID] [-out FILE] [-objects ...] | compare [-expect E] BEFORE AFTER
       whatserverd contract check [--other|--only-current|--only-other] | status [--check] |
                   diff [--tenant T] | mode off|observe |
                   mode enforce -digest HEX -by NAME | settings off|read|on|status |
                   tokens on|off|status |
                   entitlements off|observe|usage|hold|release|status |
                   trial-key init|check --probe|suspend|resume | cloud on|off|status |
                   assistants on|off|status |
                   apply -dry-run [-sub S] | apply -read HEX -by NAME | ask [-wait 2m] |
                   holds [-all] [-sub S] | holds told|lift H -by NAME |
                   holds release H [-unreadable N -by NAME] |
                   member remove -workspace W -sub S|-user U -dry-run|-by NAME |
                   account lift|adopt -sub S -by NAME | team lift|adopt -workspace W -by NAME |
                   services | services end -workspace W -user U [-confirmed -by NAME] |
                   services inviter -workspace W -user U -sub S|-none -by NAME |
                   closings [-all] [-check-rollback] | closings show S |
                   closings approve S [-numbers N -by NAME [-now]] |
                   closings cancel S -by NAME [-partly] | closings restart S -by NAME |
                   snapshot WORKSPACE | recovery-notice on|off [-all]|status|closed -sub S
       whatserverd tokens suspend [-note N] SELECTOR|TOKEN|- | suspend -replay F |
                   lift SELECTOR|TOKEN|- | list | retire-keys -dry-run|-apply -confirm N
       whatserverd contract-secret seal | promote | unpromote | drop | reset | capabilities ...
`

// usageError is a command line whatserverd does not know.
type usageError struct{ arg string }

func (e usageError) Error() string { return fmt.Sprintf("whatserverd: unknown command %q", e.arg) }

// exitError ends a command with an exit status of its own, which a script
// acts on (contract check's 3, 4 and 5; contract-secret seal's 4), and
// prints err, when there is one, on stderr.
type exitError struct {
	code int
	err  error
}

func (e exitError) Error() string {
	if e.err == nil {
		return fmt.Sprintf("exit status %d", e.code)
	}
	return e.err.Error()
}

func (e exitError) Unwrap() error { return e.err }

// runCommand runs the command args name. It serves only with no arguments,
// or with serve and the flags it knows (parseServe): anything else it does
// not know is a usage error, and opens nothing. Serving migrates the
// database, resumes every number and starts the janitor, whose first pass
// purges what is due, so a mistyped command (deletion for deletions, a
// stray -h, -maint for -maintenance) must never fall through to it, least
// of all while a restore has wappie-api stopped.
func runCommand(args []string, serve func(serveOptions) error) error {
	if len(args) == 0 {
		return serve(serveOptions{})
	}
	rest := args[1:]
	switch args[0] {
	case "serve":
		opts, err := parseServe(rest)
		if err != nil {
			return err
		}
		return serve(opts)
	case "bootstrap":
		return bootstrap(rest)
	case "tenants":
		return listTenants()
	case "key":
		return issueKey(rest)
	case "device-key":
		return deviceKey(rest)
	case "invite":
		return issueInvite(rest)
	case "reset-archive":
		return resetArchive(rest)
	case "storage":
		return storageAdmin(rest)
	case "retention":
		return setRetention(rest)
	case "erase":
		return eraseContact(rest)
	case "reproject":
		return reproject(rest)
	case "mcp-relay-secret":
		return mcpRelaySecret(rest, os.Stdin, os.Stdout)
	case "devices":
		return devicesCommand(rest, os.Stdout)
	case "deletions":
		return deletionsCommand(rest, os.Stdout)
	case "contract":
		return contractCommand(rest, os.Stdout)
	case "tokens":
		return tokensCommand(rest, os.Stdin, os.Stdout)
	case "contract-secret":
		return contractSecret(rest, defaultSecretCommand())
	case "reader-alert-test":
		return readerAlertTest(rest, os.Stdout)
	case "backup-alert":
		return backupAlert(rest, os.Stdout)
	case "datacheck":
		return datacheckCommand(rest, os.Stdout, stderr)
	}
	return usageError{arg: strings.Join(args, " ")}
}

// app holds everything the server needs, wired once.
type app struct {
	cfg      config.Config
	log      *slog.Logger
	metrics  *obs.Metrics
	pools    *pg.Pools
	devices  *store.Devices
	apiKeys  *store.APIKeys
	users    *store.Users
	storage  *store.Storage
	keys     *store.Keys
	messages *store.Messages
	receipts *store.Receipts
	contacts *store.Contacts
	unread   *store.Unread
	groups   *store.Groups
	media    *store.Media
	blob     *blob.Store
	worker   *media.Worker
	avatars  *media.AvatarWorker
	retrier  *media.Retrier
	bus      *bus.Bus
	registry *wa.Registry
	// unlinker is the registry, for the janitor's retry of a deletion's
	// logout; a test passes a fake.
	unlinker sessionUnlinker
	router   *ingest.Router
	ws       *wsapi.Server
	// relink links a logged-out number again, from the socket's pair frame
	// and from the console's item.relink alike (decision 0057); relinks are
	// the process's console relinks, which a stop, a deletion, a transfer
	// and the end of leadership cancel. relink is nil without a registry.
	relink   *relink.Service
	relinks  *relink.Running
	calls    *calling.Service
	web      *webui.Handler
	passkeys *authapi.PasskeyProvider
	// platform is sign-in through the identity provider, nil unless
	// WS_PLATFORM_ISSUER is set.
	platform *authapi.PlatformLogin
	// limits bounds sign-in attempts, shared by the HTTP auth endpoints and
	// the websocket hello so a script cannot alternate between the two.
	limits *ratelimit.Auth
	// setups bounds the assistant setups run from the console (a
	// provisional service invitation and the consent, renewal or token it
	// leads to), apart from limits.
	setups *ratelimit.Auth
	// workspaceSessions bounds workspace switches, per account, apart from
	// limits: each entry from the console into another workspace is one.
	workspaceSessions *ratelimit.Auth
	// mcp is the assistant connector's handler, nil unless it is enabled;
	// serve starts its reader health checks.
	mcp *mcpauth.Handler
	// readers reaches mcp's readers for a permission change's ended
	// connections, from the screen and the contract's acts both, which are
	// built before it (DS47).
	readers mcpReaders
	// switches are each workspace's own assistant switches, with the
	// operator's configuration beneath them: every gate on text,
	// attachments, drafts and AI asks them (docs/mcp-enclave.md §19.35).
	switches *mcpauth.WorkspaceSwitches
	// numberAlerts mails the operator about numbers that are not online
	// (docs/deployment.md, "Number offline alerts"), nil when off; begin
	// builds it, and the supervisor's passes feed it.
	numberAlerts *numalert.Alerts
	// ledger is the deletion ledger (WS_DELETION_LEDGER), nil when none is
	// configured: every deletion, recovery, purge and move is appended to
	// it after its commit, and a restore replays it.
	ledger *ledger.File
	// janitor bounds what one maintenance pass spends; zero values are the
	// defaults, and tests set milliseconds.
	janitor janitorLimits
	// purgeTurn rotates where each pass starts its purges, so a large or
	// failing number early in the list cannot use every pass's budget.
	purgeTurn atomic.Uint64
	// compacted is when this process last compacted the ledger.
	compacted time.Time
	// ownNameSteps replace refreshNames' steps: a test's, from serveOptions.
	ownNameSteps []nameStep
	// contract is the client of the platform's product contract, and
	// secrets loads its secret; both nil unless a transport is configured
	// (WS_CONTRACT_SOCKET).
	contract *membership.Client
	secrets  *membership.Secrets
	// members is the contract's part in signing people in, in every
	// serving process (startContract): the mode is the database's, and
	// with no transport every call is no answer, which refuses only new
	// accounts once the contract was observed.
	members *membership.Members
	// leader follows the contract's feed and runs its round and sweep, in
	// the one process of the database that holds the contract's lock; nil
	// unless a transport is configured, and in a maintenance start.
	leader *membership.Leader
	// checker authenticates and authorizes every request of REST, media,
	// upload and the socket, platform tokens included: their switches,
	// failure limits, usage counters and NOTIFY watch are its own
	// (newChecker).
	checker *access.Checker
	// maintenance is a maintenance start's limits (serve -maintenance),
	// nil on a normal start and in every other command.
	maintenance *maintenance
	// started names what serve started beside its listener (begin), in
	// order: nothing in a maintenance start.
	started []string
}

// setup opens every dependency and runs migrations. The returned close
// function tears them down in reverse.
func setup(ctx context.Context, withWA bool) (*app, func(), error) {
	return setupWith(ctx, withWA, true)
}

// setupMaintenance opens what a maintenance start serves with, and changes
// nothing on the way: it refuses a database whose schema is not exactly
// this binary's rather than migrating it, opens whatsmeow's session store
// without upgrading it, checks the bucket without creating it and writes
// no object, and builds no call service.
func setupMaintenance(ctx context.Context, m *maintenance) (*app, func(), error) {
	return setupOpts(ctx, true, false, m)
}

// setupCurrent opens what a command needs without migrating, and refuses a
// database whose schema is not exactly this binary's: the commands that must
// change no schema (a dry run over a restored snapshot, the ledger's export
// before a down-step, an operator's list) use it.
func setupCurrent(ctx context.Context) (*app, func(), error) {
	return setupWith(ctx, false, false)
}

func setupWith(ctx context.Context, withWA, migrations bool) (*app, func(), error) {
	return setupOpts(ctx, withWA, migrations, nil)
}

func setupOpts(ctx context.Context, withWA, migrations bool, maint *maintenance) (*app, func(), error) {
	// Convenience for local development. Real environment variables always
	// take precedence, and a missing file is not an error.
	if err := config.LoadDotEnv(".env"); err != nil {
		return nil, nil, err
	}
	cfg, err := config.Load()
	if err != nil {
		return nil, nil, err
	}
	passkeys, err := authapi.NewPasskeyProvider(cfg.Passkeys)
	if err != nil {
		return nil, nil, fmt.Errorf("passkey configuration: %w", err)
	}
	lg := obs.NewLogger(cfg.Log.Level, cfg.Log.Format)

	pools, err := pg.Open(ctx, cfg.Postgres)
	if err != nil {
		return nil, nil, err
	}
	closers := []func(){pools.Close}
	closeAll := func() {
		for i := len(closers) - 1; i >= 0; i-- {
			closers[i]()
		}
	}

	// Row-level security is the whole of tenant isolation, and a superuser
	// reads through it. Refused in prod; in dev it is said out loud, because
	// the tests would keep passing and nothing else would ever mention it.
	if err := pools.CheckRole(ctx); err != nil {
		if cfg.Env.IsProd() {
			closeAll()
			return nil, nil, err
		}
		lg.Warn("the database role bypasses row-level security; this would be refused in prod",
			"error", err)
	}

	if migrations {
		if err := migrate.Run(ctx, pools.API, lg); err != nil {
			closeAll()
			return nil, nil, err
		}
	} else if err := migrate.RequireCurrent(ctx, pools.API); err != nil {
		closeAll()
		return nil, nil, err
	}

	a := &app{
		cfg: cfg, log: lg, pools: pools, passkeys: passkeys,
		devices:           store.NewDevices(pools.API),
		apiKeys:           store.NewAPIKeys(pools.API),
		users:             store.NewUsers(pools.API),
		storage:           store.NewStorage(pools.API),
		limits:            ratelimit.DefaultAuth(cfg.TrustedProxies),
		setups:            ratelimit.DefaultSetups(cfg.TrustedProxies),
		workspaceSessions: ratelimit.DefaultWorkspaceSessions(cfg.TrustedProxies),
		maintenance:       maint,
	}
	// The contract's part in signing in and its freshness hook, in every
	// configuration: the socket's acts ask it from the first frame
	// (startContract gives it its transport).
	a.members = &membership.Members{Contract: store.NewContract(pools.API), Tokens: store.NewTokens(pools.API), Log: lg,
		Trial: trialKeyConfig(cfg.Contract), NoApply: maint != nil, Ledger: a.exportLedger}
	a.checker = a.newChecker()
	if cfg.Deletion.Ledger != "" {
		a.ledger = &ledger.File{Path: cfg.Deletion.Ledger}
	}
	if err := a.users.SetInviteEncryptionKey(cfg.Signup.InviteEncryptionKey); err != nil {
		closeAll()
		return nil, nil, fmt.Errorf("invitation configuration: %w", err)
	}
	if err := a.users.SetLoginDecoyKey(cfg.LoginDecoyKey); err != nil {
		closeAll()
		return nil, nil, fmt.Errorf("login configuration: %w", err)
	}
	if a.platform, err = authapi.NewPlatformLogin(cfg.Platform, store.NewPlatformPins(pools.API)); err != nil {
		closeAll()
		return nil, nil, fmt.Errorf("platform sign-in configuration: %w", err)
	}
	if a.platform != nil && cfg.Signup.SMTP.Configured() {
		sender := mailer.Sender{Config: cfg.Signup.SMTP, AppURL: cfg.Signup.AppURL}
		a.platform.Alert = sender.AccountKeyChanged
		a.platform.StepUpAlert = sender.StepUpKeyChanged
	}

	// The operator's switches beneath each workspace's own; read before
	// anything asks them, since a server that cannot read them does not know
	// what it may allow. Off, the connector allows nothing and nothing is read.
	a.switches = mcpauth.NewWorkspaceSwitches(store.NewMCPConnections(pools.API), cfg.MCP.WorkspaceDefault, mcpauth.OperatorGates{
		Content: cfg.MCP.ContentAllowed, Media: cfg.MCP.MediaAllowed, Send: cfg.MCP.SendAllowed,
		SendSelf: cfg.MCP.SendSelfAllowed, SendDirect: cfg.MCP.SendDirectAllowed, AI: cfg.MCP.AIAllowed,
	})
	a.switches.Log = lg
	if cfg.MCP.Enabled {
		if err := a.switches.Load(ctx); err != nil {
			closeAll()
			return nil, nil, fmt.Errorf("assistant switches: %w", err)
		}
	}

	if !withWA {
		return a, closeAll, nil
	}
	if len(cfg.LoginDecoyKey) == 0 {
		// Load refuses this in prod. In dev it is said out loud, for the same
		// reason as the role check above.
		lg.Warn("WS_LOGIN_DECOY_KEY_HEX is unset: sign-in challenges for unknown " +
			"addresses change on every restart; this would be refused in prod")
	}

	a.metrics = obs.NewMetrics()
	if err := pools.RegisterCollectors(a.metrics.Registry()); err != nil {
		closeAll()
		return nil, nil, err
	}

	wa.LogSignal(lg)

	// whatsmeow owns the schema of its own tables and runs its own migrations,
	// so it gets its own connection rather than sharing one of ours. Two
	// systems responsible for one database's shape is a bad trade.
	var container *sqlstore.Container
	if maint != nil {
		container, err = wa.OpenContainerAsIs(cfg.Postgres.DSN, lg)
	} else {
		container, err = wa.OpenContainer(ctx, cfg.Postgres.DSN, lg)
	}
	if err != nil {
		closeAll()
		return nil, nil, err
	}
	closers = append(closers, func() {
		if err := container.Close(); err != nil {
			lg.Warn("closing the session store failed", "error", err)
		}
	})

	a.bus = bus.New()
	a.messages = store.NewMessages(pools.API)
	a.receipts = store.NewReceipts(pools.API)
	a.contacts = store.NewContacts(pools.API)
	a.unread = store.NewUnread(pools.API)
	a.groups = store.NewGroups(pools.API)
	a.media = store.NewMedia(pools.API)
	a.keys = store.NewKeys(pools.API)

	// A store that is not configured comes back nil, and every method on it
	// answers ErrNotConfigured. Media then stays queued in the database rather
	// than being dropped, so configuring storage later drains a backlog
	// instead of starting from empty.
	a.blob, err = blob.New(cfg.Storage)
	if err != nil {
		closeAll()
		return nil, nil, err
	}
	if maint != nil {
		// Every holder of a.blob gets this one, so nothing in a
		// maintenance start writes an object, whatever asks.
		a.blob = a.blob.ReadOnly()
	}
	if a.blob.Configured() {
		if err := a.blob.EnsureBucket(ctx, cfg.Storage.Region); err != nil {
			// Failing here rather than on the first attachment: a wrong bucket
			// name or a bad key is a boot-time mistake and should read like
			// one. A store that is merely down is a different mistake with a
			// different fix, and the message says which.
			closeAll()
			return nil, nil, storageBootError(err, cfg.Storage)
		}
	}

	a.retrier = &media.Retrier{
		Messages: a.messages,
		Media:    a.media,
		Devices: func(_ context.Context, _ uuid.UUID, deviceID string) (media.RetryClient, error) {
			dev, running := a.registry.Get(deviceID)
			if !running {
				return nil, errors.New("that device is not connected right now")
			}
			return dev.Client(), nil
		},
		Log: lg,
	}

	a.worker, err = media.New(media.Config{
		Media:   a.media,
		Blob:    a.blob,
		Fetcher: media.NewFetcher(cfg.Storage.MaxMediaBytes, ""),
		Tenants: a.activeTenants,
		Metrics: a.metrics,
		Log:     lg,
	})
	if err != nil {
		closeAll()
		return nil, nil, err
	}
	// The retrier nudges the same queue the download worker drains, so a
	// re-uploaded attachment is fetched without waiting for the next poll.
	a.retrier.Queue = a.worker

	// Declared before the registry so the status callback and the device
	// lookup can reach it, and assigned after, because they refer to each
	// other.
	var (
		ws       *wsapi.Server
		registry *wa.Registry
	)

	// The router resolves a device to its tenant through the registry, which
	// is the only thing that knows what is running in this process.
	router, err := ingest.NewRouter(ingest.RouterConfig{
		Lookup: func(deviceID string) (ingest.DeviceInfo, bool) {
			if registry == nil {
				return ingest.DeviceInfo{}, false
			}
			dev, ok := registry.Get(deviceID)
			if !ok {
				return ingest.DeviceInfo{}, false
			}
			tenant, err := uuid.Parse(dev.TenantID())
			if err != nil {
				return ingest.DeviceInfo{}, false
			}
			id := dev.Identity()
			return ingest.DeviceInfo{
				TenantID: tenant,
				Own:      domain.Address{LID: id.LID, PN: id.PN},
			}, true
		},
		Keys:     a.keys,
		KeyStore: a.keys,
		Messages: a.messages,
		Receipts: a.receipts,
		Contacts: a.contacts,
		Unread:   a.unread,
		Groups:   a.groups,
		Bus:      a.bus,
		Media:    a.worker,
		Retries:  a.retrier,
		Metrics:  a.metrics,
		// The join whatsmeow has been writing all along: group participants are
		// addressed by LID, contacts are keyed by phone number, and without this
		// a group sender matches no contact and shows up with no name.
		Phones: wa.NewLIDMap(container),
		Log:    lg,
	})
	if err != nil {
		closeAll()
		return nil, nil, err
	}

	var attachCalls func(string, string, *whatsmeow.Client) func()
	if cfg.CallsEnabled && maint == nil {
		a.calls = calling.New()
		a.calls.BrowserOrigins = cfg.BrowserOrigins
		attachCalls = a.calls.Attach
	}
	registry, err = wa.NewRegistry(wa.RegistryConfig{
		LinkedDeviceName: cfg.WADeviceName,
		CheckStart:       a.checkCapture,
		OnClient:         attachCalls,
		Container:        container,
		Store:            a.devices,
		Sink:             router,
		Locker:           pg.NewLocker(pools.API),
		Log:              lg,
		WireLog:          cfg.Log.Wire,
		// A 405 looks for a newer WhatsApp Web version (wa.Versions).
		Versions: wa.NewVersions(lg),
		OnStatus: func(tenantID, deviceID string, status wa.Status, reason string) {
			if ws != nil {
				ws.BroadcastDeviceStatus(tenantID, deviceID, string(status), reason)
			}
		},
	})
	if err != nil {
		closeAll()
		return nil, nil, err
	}
	closers = append(closers, func() {
		// Detached from ctx rather than derived from it: teardown runs
		// precisely because ctx was cancelled, and a dead context would make
		// StopAll return before disconnecting anything.
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		registry.StopAll(stopCtx)
	})

	// Built after the router because it seals through it: the router is what
	// holds a tenant's sealer, and a second one here would be a second place
	// that could be given the wrong key. And before the websocket server,
	// which nudges it when a reader meets a face it cannot draw.
	a.avatars, err = media.NewAvatarWorker(media.AvatarConfig{
		Contacts: a.contacts,
		Devices:  a.devices,
		Tenants:  a.activeTenants,
		Clients: func(_ context.Context, _ uuid.UUID, deviceID string) (media.AvatarClient, error) {
			dev, running := registry.Get(deviceID)
			if !running {
				return nil, errors.New("that device is not connected right now")
			}
			return dev.Client(), nil
		},
		Sealer: router,
		Log:    lg,
	})
	if err != nil {
		closeAll()
		return nil, nil, err
	}

	a.relink = &relink.Service{
		Devices: a.devices, Pairer: relink.FromRegistry(registry), LIDs: wa.NewLIDMap(container),
		Receipts: a.recordReceipt, Log: lg, Relinked: a.members.Relinked,
	}
	a.relinks = &relink.Running{}
	ws = wsapi.NewServer(wsapi.Config{
		Storage:        a.storage,
		BrowserOrigins: cfg.BrowserOrigins,
		Calls:          a.calls,
		Keys:           a.apiKeys, Sessions: store.NewUsers(a.pools.API),
		Accounts: store.NewUsers(a.pools.API),
		Devices:  a.devices, Messages: a.messages, Keys2: a.keys,
		Receipts: a.receipts, Unread: a.unread,
		Retrier: a.retrier, Media: a.media, Contacts: a.contacts,
		Avatars:  a.avatars,
		Groups:   a.groups,
		Registry: registry, Bus: a.bus, Router: router, Metrics: a.metrics,
		Blob: a.blob, Pool: pools.API,
		Limits: a.limits, Log: lg, Access: a.checker,
		// Wired whether or not the connector is mounted: a key a
		// connection held never sends or manages here, and a draft is
		// confirmed only while the switches allow it.
		MCP: store.NewMCPConnections(pools.API), MCPSendAllowed: a.switches.Send,
		// A deletion, a recovery and a move are in the ledger as soon as
		// their reply goes.
		ExportLedger: a.exportLedger,
		// Every act README 7.1 gates asks the contract's freshness first;
		// below enforce the verdicts are only logged.
		Membership: a.members,
		// The grant page asks the platform for a token's record by a
		// signed GET when its last one is over a minute old.
		TokenRecords: a.members,
		// A pairing's item.linked, placed_at and link check, and a move's
		// check (E0 slice 19).
		Links: a.members,
		// A grant.revoke that took a person's Read tells the readers of
		// their connections it ended (DS48).
		MCPReaders: &a.readers,
		// "Link again" on a logged-out number (decision 0057), the same
		// service the console's item.relink runs on.
		Relink:  a.relink,
		Relinks: a.relinks,
		// A maintenance start's socket: people only, reads and the
		// declared change's writes; nil on a normal start.
		Maintenance: maint.socket(),
	})

	a.registry, a.unlinker, a.router, a.ws = registry, registry, router, ws
	// What an apply at enforce ends, it ends here: the relinks, the
	// connections' readers and the open sockets of this process. The leader,
	// which applies most, starts only in startContract.
	a.members.Relinks, a.members.Readers, a.members.Sockets = a.relinks, &a.readers, ws
	return a, closeAll, nil
}

// takeHangup makes SIGHUP this process's to handle, delivered on the
// channel it returns, until the function it returns gives it back. Go's
// default for SIGHUP is to exit, which systemd counts as clean and would not
// restart: contract-secret capabilities' "sighup" promises the installer
// that serve calls this before anything else.
func takeHangup() (<-chan os.Signal, func()) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	return hup, func() { signal.Stop(hup) }
}

func serve(opts serveOptions) error {
	// SIGHUP reloads the contract's secret and never stops the process. It
	// is taken before anything else, so a SIGHUP that came before this line
	// would not end capture.
	hup, giveBack := takeHangup()
	defer giveBack()
	// SIGINT and SIGTERM cancel the root context, unwinding everything below.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runServe(ctx, hup, opts, nil)
}

// runServe serves until ctx ends, as opts says: a normal start, or a
// maintenance start (docs/deployment.md, "Maintenance start"). listening,
// when not nil, is given the app and the bound address once the listener
// is up; the tests use it.
func runServe(ctx context.Context, hup <-chan os.Signal, opts serveOptions, listening func(*app, net.Addr)) error {
	var (
		a        *app
		closeAll func()
		err      error
	)
	if opts.maintenance {
		a, closeAll, err = setupMaintenance(ctx, newMaintenance(opts.allow))
	} else {
		a, closeAll, err = setup(ctx, true)
	}
	if err != nil {
		return err
	}
	defer closeAll()
	a.ownNameSteps = opts.nameSteps
	// Before the "starting" line, which the deploy watches for, and never a
	// reason not to start: the export is at least once, so nothing is lost
	// while the file cannot be written, and a refusal would crash-loop the
	// unit and stop every workspace's sync over a file only a restore reads.
	checkDeletionLedger(a.cfg, a.ledger, a.log)
	// The stop record's likewise: a stop is made whether or not its line
	// can be written, and the command says when it cannot.
	checkTokenStopRecord(a.cfg, a.log)
	a.startContract(ctx, hup)
	a.log.Info("starting", "config", a.cfg.String())
	a.logMaintenance()
	logObsoleteSettings(a.cfg, a.log)
	if !a.cfg.Storage.Configured {
		a.log.Warn("object storage is not configured; media features will be unavailable " +
			"(set WS_S3_BUCKET, WS_S3_ACCESS_KEY and WS_S3_SECRET_KEY when you need them)")
	}

	// The browser client is optional. Serving the API without it is a fine
	// deployment, so a missing build is reported once here rather than
	// answering every request with an unexplained 404.
	web, err := webui.New(a.cfg.Web.Dir, a.log)
	switch {
	case err == nil:
		web.ExternalServers = a.cfg.Web.ExternalServers
		// The console reads an AI key's model list from the provider, from
		// the person's browser: only while discovery advertises AI.
		web.AIModelLists = a.advertisedMCP().AI
		// The console connects to the identity provider for its sign-in,
		// and its documents keep the callback's code out of any Referer.
		web.PlatformIssuer = a.cfg.Platform.Issuer
		// And reads the shared shell's data from The Happie Co's console.
		web.PlatformConsole = a.cfg.Platform.ConsoleOrigin
		a.web = web
		a.log.Info("serving the web client", "dir", web.Dir())
	case errors.Is(err, webui.ErrNotBuilt):
		a.log.Info("no web client built; serving the api only",
			"dir", a.cfg.Web.Dir)
	default:
		return err
	}

	if err := a.begin(ctx); err != nil {
		return err
	}

	srv := &http.Server{
		Addr:    a.cfg.HTTPAddr,
		Handler: a.routes(),
		// No ReadTimeout or WriteTimeout on purpose: this process carries
		// long-lived websocket sessions and a write deadline would sever them
		// mid-stream. ReadHeaderTimeout still covers slowloris, which is what
		// a blanket ReadTimeout is usually reached for.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       5 * time.Minute,
		BaseContext:       func(net.Listener) context.Context { return obs.WithLogger(ctx, a.log) },
	}

	// Each attested reader is asked for its health once a minute, so the
	// log shows its image, certificate and policy before anyone asks.
	if a.mcp != nil {
		a.mcp.MonitorReaders(ctx)
		// A revocation an attested reader has not confirmed is sent again
		// every thirty seconds until it is.
		a.mcp.WatchRevocations(ctx)
		// Refusals past a connection's daily cap are counted, and logged
		// once an hour.
		a.mcp.WatchDroppedRefusals(ctx)
		// Each workspace's assistant switches are read again every fifteen
		// seconds, so a change made through another process arrives.
		go a.switches.Watch(ctx)
		// Renewal notices a restart of this server left unsent go within
		// the hour.
		a.mcp.WatchRenewalNotices(ctx)
	}

	errc := make(chan error, 1)
	ln, err := listenPatiently(ctx, a.cfg.HTTPAddr, a.log)
	if err != nil {
		return err
	}

	var probesSrv *http.Server
	if a.cfg.MetricsAddr != "" {
		probesSrv = &http.Server{Addr: a.cfg.MetricsAddr, Handler: a.probesHandler(), ReadHeaderTimeout: 10 * time.Second}
		pln, err := listenPatiently(ctx, a.cfg.MetricsAddr, a.log)
		if err != nil {
			return err
		}
		go func() {
			a.log.Info("metrics and probes listening", "addr", a.cfg.MetricsAddr)
			if err := probesSrv.Serve(pln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errc <- err
			}
		}()
	}

	go func() {
		a.log.Info("http listening", "addr", a.cfg.HTTPAddr)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errc <- err
		}
	}()
	// The read check at every start (DS48), once the listener is bound:
	// the process this one replaces has let go of the port by then, and
	// its sockets are ending. In serve only, and it never fails the start.
	// Not in a maintenance start: it ends connections, a write.
	if a.maintenance == nil {
		a.started = append(a.started, "read check")
		go a.checkReadAtStart(ctx, &a.readers)
	}
	if listening != nil {
		listening(a, ln.Addr())
	}

	select {
	case err := <-errc:
		return fmt.Errorf("http: %w", err)
	case <-ctx.Done():
		a.log.Info("shutting down")
	}

	// Both at once, because a restart is waiting on both and they are
	// independent.
	//
	// The two things a replacement process needs are the TCP port and the
	// devices' advisory locks, and each used to be held hostage by the other.
	// Draining HTTP first meant the locks stayed taken across the drain;
	// stopping devices first meant the port stayed bound while every WhatsApp
	// socket was closed politely. Neither ordering is right, because there is
	// no reason to order them at all.
	//
	// Own contexts, not the root one: it is already cancelled, and a cancelled
	// context makes Shutdown abandon in-flight requests immediately.
	teardown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	var shutdownErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		// Closes the listener first thing, so the port is free within
		// milliseconds even if connections take longer to finish.
		shutdownErr = srv.Shutdown(teardown)
		if probesSrv != nil {
			if err := probesSrv.Shutdown(teardown); err != nil {
				a.log.Warn("could not stop the metrics listener cleanly", "error", err)
			}
		}
	}()
	go func() {
		defer wg.Done()
		a.registry.StopAll(teardown)
	}()
	wg.Wait()

	// What the token counters hold goes before the process does.
	flushCtx, flushCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	if err := a.checkerUse().Flush(flushCtx); err != nil {
		a.log.Warn("could not add the last token usage counts", "error", err)
	}
	flushCancel()
	if shutdownErr != nil {
		a.log.Error("graceful shutdown timed out", "error", shutdownErr)
		return shutdownErr
	}
	a.log.Info("stopped")
	return nil
}

// begin starts what serve runs beside its listener, and names each in
// a.started. A maintenance start starts none of it: no number is resumed
// or supervised, so no WhatsApp session is claimed and no device row
// changes; no attachment is fetched, no picture asked and no history
// ingested, so no object is written; no janitor pass runs and no row is
// backfilled.
func (a *app) begin(ctx context.Context) error {
	if a.maintenance != nil {
		return nil
	}
	// Before serving: a device that is reachable but unsupervised is worse
	// than one that is plainly down, because everything reports healthy while
	// messages quietly stop arriving.
	a.started = append(a.started, "resume")
	if err := a.resumeDevices(ctx); err != nil {
		return err
	}

	// The operator hears when a number stays offline (docs/deployment.md,
	// "Number offline alerts"), a removal is held ("Contract hold alerts") or
	// an account is closing ("Contract closing alerts"); the log says once
	// whether each is on.
	a.numberAlerts = numberOfflineAlerts(a.cfg, a.log)
	a.startHoldAlerts(ctx)
	a.startClosingAlerts(ctx)

	// And keep trying. One attempt at boot is one too few: a restart overlaps
	// with the process it replaces, the new one loses the race for the device
	// lock, and without this it never asks again — leaving a device that
	// reports online while nothing holds its connection.
	a.spawn(ctx, "supervisor", a.superviseDevices)
	// A deletion in any process tells this one at its commit, so it lets go
	// of the number before the next tick.
	a.spawn(ctx, "excluded listener", a.listenExcluded)
	// A token's narrowing in any process wakes this one's token sockets and
	// streams at its commit; their one-second checks are the bound.
	a.spawn(ctx, "token listener", a.listenTokens)
	// The token usage counts go to the database every ten seconds.
	a.spawn(ctx, "token use", a.checkerUse().Run)
	// So do a reset and a new archive key, so ingest seals to the number's
	// key as it is now, with no restart (DS49).
	a.spawn(ctx, "archive key listener", a.listenArchiveKeys)

	// The attachment queue lives in the database, so this starts whether or
	// not anything is waiting and picks up whatever a previous process left.
	a.spawn(ctx, "attachment worker", a.worker.Run)

	// History sync chunks are ingested off the device's event goroutine.
	// whatsmeow dispatches synchronously, so doing it inline would stop a
	// device receiving anything at all for the length of a bootstrap.
	a.spawn(ctx, "history worker", a.router.RunHistory)

	// Retention windows and housekeeping, once an hour. Nothing here runs
	// for a tenant that has not asked for it.
	a.spawn(ctx, "janitor", a.maintain)

	// Chats that predate the identity column get one now. Doing it here rather
	// than in SQL keeps a single implementation of the derivation: a mismatch
	// between a Go version and a SQL version would be silent, and would only
	// surface as names that refuse to open.
	a.started = append(a.started, "chat identity backfill")
	if err := a.backfillChatIdentities(ctx); err != nil {
		return err
	}

	// Beside the listener, not before it: over a minute for one busy number,
	// and nobody could connect for all of it, although the names and groups of
	// the last start are in the archive already.
	a.spawn(ctx, "names and groups", a.refreshNames)
	return nil
}

// refreshNames copies what WhatsApp knows of people and groups into the
// archive, then keeps asking for their pictures: the names first, so that the
// pictures land on rows that mean something, and one step after the other, as
// each reads what the one before it wrote. Every step is idempotent and logs
// its own failures, so a stop in the middle leaves the rest to the next start.
func (a *app) refreshNames(ctx context.Context) {
	began := time.Now()
	for _, step := range a.nameSteps() {
		if ctx.Err() != nil {
			return
		}
		step.run(ctx)
	}
	if ctx.Err() != nil {
		return
	}
	// The line a deploy waits for before it compares contacts and groups.
	a.log.Info("names and groups are up to date", "took_ms", time.Since(began).Milliseconds())

	// Profile pictures. Paced on purpose: each question is a query over the
	// same socket that carries messages.
	a.avatars.Run(ctx)
}

// nameStep is one of refreshNames' steps.
type nameStep struct {
	name string
	run  func(context.Context)
}

// nameSteps are refreshNames' steps, in their order.
func (a *app) nameSteps() []nameStep {
	if a.ownNameSteps != nil {
		return a.ownNameSteps
	}
	return []nameStep{
		{"contact import", a.importContacts},
		{"group sync", a.syncGroups},
		{"group identities", a.seedGroupIdentities},
		// Names before pictures: a group sender addressed by LID matches no
		// contact until this runs, and everything downstream shows them as a
		// stranger. After the groups, whose answer teaches whatsmeow the
		// pairs this reads.
		{"phone number backfill", a.linkPhoneNumbers},
	}
}

// spawn runs run in a goroutine of its own, named in a.started.
func (a *app) spawn(ctx context.Context, name string, run func(context.Context)) {
	a.started = append(a.started, name)
	go run(ctx)
}

// listenPatiently binds the port, waiting out a process that is still letting
// go of it.
//
// `kill $pid && ./bin/whatserverd` is what anybody types, and it races: the old
// process needs a moment to close its listener, and the new one arrives during
// it. Failing there kills the replacement and leaves nothing running at all,
// which is exactly what happened on this installation -- the operator issued a
// restart and ended up with a server that was simply gone.
//
// So it asks again for a few seconds, the same way the device supervisor does,
// and says out loud that it is waiting. A port genuinely held by something else
// still fails, just with an error that names the likely cause.
func listenPatiently(ctx context.Context, addr string, log *slog.Logger) (net.Listener, error) {
	const patience = 15 * time.Second
	deadline := time.Now().Add(patience)
	var cfg net.ListenConfig

	for attempt := 0; ; attempt++ {
		ln, err := cfg.Listen(ctx, "tcp", addr)
		if err == nil {
			return ln, nil
		}
		if !errors.Is(err, syscall.EADDRINUSE) || time.Now().After(deadline) {
			return nil, fmt.Errorf("http: listen %s: %w (is another whatserverd "+
				"still running, or still shutting down?)", addr, err)
		}
		if attempt == 0 {
			log.Info("the address is still in use; waiting for it to be released",
				"addr", addr, "patience", patience)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// probes mounts what an orchestrator asks and a scraper reads. On the public
// mux by default; on a listener of its own when WS_METRICS_ADDR is set, so
// the port clients reach carries nothing about the process.
func (a *app) probes(mux *http.ServeMux) {
	// Liveness never touches a dependency, so a database blip cannot get the
	// container killed and restarted straight into the same blip.
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		//nolint:errcheck // a failed probe write means the prober hung up
		_, _ = w.Write([]byte("ok\n"))
	})

	// Readiness does check dependencies, so a load balancer stops routing here
	// while Postgres is unreachable.
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if err := a.pools.Ping(ctx); err != nil {
			a.log.Warn("readiness check failed", "error", err)
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		//nolint:errcheck // a failed probe write means the prober hung up
		_, _ = w.Write([]byte("ready\n"))
	})

	mux.Handle("GET /metrics", a.metrics.Handler())
}

// probesHandler is the probes' and metrics' own listener (WS_METRICS_ADDR),
// whose every answer carries the maintenance header in a maintenance start:
// the gate does not see this listener.
func (a *app) probesHandler() http.Handler {
	mux := http.NewServeMux()
	a.probes(mux)
	return a.maintenance.marked(mux)
}

// advertisedMCP is what discovery says of the connector: nothing in a
// maintenance start, which mounts none of it.
func (a *app) advertisedMCP() mcpEndpoints {
	if a.maintenance != nil {
		return mcpEndpoints{}
	}
	return advertisedMCP(a.cfg.MCP)
}

// newChecker is the one checker of every transport. Platform tokens read
// the workspaces' own text and attachments switches in SQL, beneath the
// operator's default and deny list, whether or not the connector is on:
// nothing is loaded for them, so nothing can fail to load. A maintenance
// start's takes a person's session only: with no Keys and no Tokens it
// refuses every key and token, and with no Use it writes no usage row.
func (a *app) newChecker() *access.Checker {
	if a.maintenance != nil {
		return &access.Checker{Users: a.users, Log: a.log}
	}
	tokens := store.NewTokens(a.pools.API)
	return &access.Checker{
		Keys: a.apiKeys, Users: a.users, Tokens: tokens,
		Switches: store.TokenSwitches{Default: a.cfg.MCP.WorkspaceDefault, Deny: a.cfg.MCP.DenyTenants},
		Use:      &access.TokenUse{Store: tokens, Log: a.log},
		Limits:   access.NewTokenLimits(a.cfg.TrustedProxies, a.log),
		Watch:    access.NewTokenWatch(),
		Log:      a.log,
	}
}

// routeKeys is the API keys the HTTP routes accept: none in a maintenance
// start, whose REST and attachment routes take a person's session only.
func (a *app) routeKeys() *store.APIKeys {
	if a.maintenance != nil {
		return nil
	}
	return a.apiKeys
}

// authHandler is the sign-up and sign-in routes' handler, with the
// contract's part in every serving process (a.members, startContract).
func (a *app) authHandler() *authapi.Handler {
	h := &authapi.Handler{
		Storage:       a.storage,
		AccessChanged: a.ws.RevalidateAccess,
		Users:         a.users, Keys: a.keys,
		Devices: a.devices, Limits: a.limits, SetupLimits: a.setups, Log: a.log, Passkeys: a.passkeys,
		WorkspaceSessionLimits: a.workspaceSessions,
		PublicSignup:           a.cfg.Signup.Enabled,
		Readers:                &a.readers,
		Platform:               a.platform, LocalLogin: a.cfg.Platform.LocalLogin,
	}
	// Never a typed nil: a nil Membership is the contract's absence.
	if a.members != nil {
		h.Membership, h.Freshness = a.members, a.members
	}
	if a.cfg.Signup.SMTP.Configured() {
		sender := mailer.Sender{Config: a.cfg.Signup.SMTP, AppURL: a.cfg.Signup.AppURL}
		h.SendSignupVerification = sender.SignupVerification
		h.SendWorkspaceInvite = sender.WorkspaceInvite
	}
	return h
}

// mcpReaders tells the readers through the MCP routes' handler, which
// routes builds after the contract's acts, the auth routes and the socket
// server take this: nothing until then, nor in a process without MCP,
// where the readers' re-tell is all there is.
type mcpReaders struct {
	h atomic.Pointer[mcpauth.Handler]
}

func (r *mcpReaders) TellRevoked(ctx context.Context, reader, id string) {
	if h := r.h.Load(); h != nil {
		h.TellRevoked(ctx, reader, id)
	}
}

func (a *app) routes() http.Handler {
	mux := http.NewServeMux()
	mcpServers := a.advertisedMCP()
	platform := a.platform.Discovery(a.cfg.Platform.LocalLogin)
	// A maintenance start takes no token, so it advertises none.
	var tokens *platformTokens
	if a.apiKeys != nil && a.maintenance == nil {
		tokens = &platformTokens{read: a.apiKeys.KeysNarrowed, log: a.log}
	}
	mux.HandleFunc("GET /v1/discovery", discoveryIn(mcpServers, platform, tokens, a.maintenance != nil))
	mux.HandleFunc("GET /.well-known/wappie", discoveryIn(mcpServers, platform, tokens, a.maintenance != nil))
	if a.cfg.MetricsAddr == "" {
		a.probes(mux)
	}

	// Signing up and signing in. Over HTTP because the websocket wants
	// credentials before it opens, and this is where credentials come from.
	a.authHandler().Mount(mux)
	(&restapi.Handler{
		APIKeys: a.routeKeys(), Users: a.users, Keys: a.keys, Devices: a.devices,
		Messages: a.messages, Contacts: a.contacts, Receipts: a.receipts, Log: a.log, Access: a.checker,
		Running: func(deviceID string) bool {
			device, ok := a.registry.Get(deviceID)
			return ok && device.Client().IsConnected()
		},
	}).Mount(mux)

	// The hosted assistant connector: consents, the loopback relay to the
	// reader process on this host and the signed relay to any attested
	// reader, mounted only where a reader runs.
	// The operator hears when an attested reader cannot vouch for its clock
	// (docs/mcp-enclave.md §5.1), with an operator address and a mail
	// server, whatever sign-in through the platform is; the log says once
	// whether it is on.
	clockAlerts := readerClockAlerts(a.cfg, a.log)
	// Never in a maintenance start, whatever WS_MCP_ENABLED says.
	if a.cfg.MCP.Enabled && a.maintenance == nil {
		a.mcp = &mcpauth.Handler{
			Connections: store.NewMCPConnections(a.pools.API), APIKeys: a.apiKeys, Users: a.users,
			Limits: a.limits, SetupLimits: a.setups,
			// The descriptor is read on every render of the consent card,
			// so it gets a budget of its own, per request id rather than
			// per account: the sign-in limit would refuse the sixth reload
			// in a minute for nothing.
			DescriptorLimits: &ratelimit.Auth{
				PerIP: ratelimit.New(60, 20), PerSubject: ratelimit.New(30, 10), Proxies: a.cfg.TrustedProxies,
			},
			RedirectHosts: a.cfg.MCP.RedirectHosts, Log: a.log, OpenAIAppsChallenge: a.cfg.MCP.OpenAIAppsChallenge,
			Attested:       attestedReaders(a.cfg.MCP),
			TrustedProxies: a.cfg.TrustedProxies,
			States:         store.NewMCPReaderStates(a.pools.API),
			// Message text, only inside the enclave, only while the switch
			// is on and only for the workspaces listed; attachments, on top
			// of that, behind their own switch and list.
			// Each answer is the operator's and the workspace's own
			// switch together (docs/mcp-enclave.md §19.35).
			ContentReader:  config.ContentReader,
			ContentAllowed: a.switches.Content,
			MediaAllowed:   a.switches.Media,
			MediaOff:       a.cfg.MCP.MediaOffKinds,
			Workspaces:     a.switches,
			// Sending, on top of content, behind its own switches, list
			// and limits; what it sends goes through the socket's own
			// text send.
			SendAllowed:       a.switches.Send,
			SendSelfAllowed:   a.switches.SendSelf,
			SendDirectAllowed: a.switches.SendDirect,
			SendLimits:        sendLimits(a.cfg.MCP.SendLimits),
			SendText:          mcpSendText(a.ws),
			// AI integrations, on top of attachments, behind their own
			// switch and list; what is off everywhere goes into every
			// status answer.
			AIAllowed:      a.switches.AI,
			AIOffProviders: a.cfg.MCP.AIOffProviders,
			AIOffFeatures:  a.cfg.MCP.AIOffFeatures,
			AI:             store.NewAI(a.pools.API),
			// Any MCP client (docs/mcp-enclave.md §19.21): the switches
			// that refuse untested clients or a tested one, the hosts a
			// registered client may be identified by, the attested live
			// list's budget and the revoke-only link's.
			UnknownAllowed:   a.cfg.MCP.UnknownAllowed(),
			BlockedClients:   a.cfg.MCP.BlockedClients,
			DCRHosts:         a.cfg.MCP.DCRHosts,
			LiveListLimits:   ratelimit.New(mcpauth.LiveListPerMinute, mcpauth.LiveListPerMinute),
			RevokeLinkLimits: &ratelimit.Auth{PerIP: ratelimit.New(30, 10), Proxies: a.cfg.TrustedProxies},
		}
		// Creating, renewing and sending ask the contract's freshness;
		// never a typed nil.
		if a.members != nil {
			a.mcp.Membership = a.members
		}
		// The new-assistant e-mail goes only with a mail server and this
		// server's public origin for its revoke-only link; without them no
		// untested client or token is given text.
		if origin := a.cfg.MCP.NoticeLinkOrigin(a.cfg.Env.IsProd()); origin != "" && a.cfg.Signup.SMTP.Configured() {
			sender := mailer.Sender{Config: a.cfg.Signup.SMTP, AppURL: a.cfg.Signup.AppURL}
			a.mcp.MailNotice, a.mcp.NoticeOrigin = sender.MCPConnected, origin
		} else if a.cfg.MCP.UnknownAllowed() {
			a.log.Warn("untested assistants and tokens may connect, but no new-assistant e-mail can go (WS_SMTP_ADDR, WS_MAIL_FROM and WS_MCP_NOTICE_ORIGIN): text for them is refused")
		}
		a.mcp.ClockAlerts = clockAlerts
		// The renewal notice carries no link, so it needs a mail server and
		// nothing else (docs/mcp-enclave.md §19.35).
		if a.cfg.Signup.SMTP.Configured() {
			sender := mailer.Sender{Config: a.cfg.Signup.SMTP, AppURL: a.cfg.Signup.AppURL}
			a.mcp.MailRenewal = sender.MCPRenewalNotice
		}
		if a.cfg.MCP.Hosted() {
			a.mcp.Reader = mcpauth.NewRelay(a.cfg.MCP.ReaderURL, a.cfg.MCP.RelaySecret)
			a.mcp.PublicOrigin, a.mcp.RelaySecret = a.cfg.MCP.PublicOrigin, a.cfg.MCP.RelaySecret
		}
		a.mcp.Mount(mux)
		a.readers.h.Store(a.mcp)
		// The console's AI routes: a person's keychain, the authorizations,
		// the jobs they ask for, the results and the usage. Off, only what
		// lets a person see and delete what they hold answers.
		(&aiapi.Handler{
			Users: a.users, Connections: a.mcp.Connections, AI: a.mcp.AI, Enabled: a.cfg.MCP.AIEnabled, MCP: a.mcp,
			RequestLimits: a.mcp.DescriptorLimits,
			ProcessLimits: &ratelimit.Auth{PerSubject: ratelimit.New(aiapi.ProcessPerMinute, aiapi.ProcessPerMinute), Proxies: a.cfg.TrustedProxies},
			Log:           a.log,
		}).Mount(mux)
	}

	mux.Handle("/v1/ws", a.ws)
	if a.calls != nil {
		mux.Handle("/v1/calls/media", a.calls)
	}

	// Attachments go over HTTP rather than through the websocket. A two
	// hundred megabyte video framed down the same connection as live messages
	// would stall every other frame behind it and would sit in memory on both
	// ends; here it streams, resumes and caches like any other file. What it
	// streams is ciphertext. An assistant connection's key fetches it only
	// when its consent includes attachments and the switch allows them; the
	// gate is wired whether or not the connector is mounted, so rows left
	// from a time it was stay refused.
	mediaGate := mcpauth.MediaGate(store.NewMCPConnections(a.pools.API), a.switches.Media, a.switches.AI)
	mux.Handle("GET /v1/media/{uid}", &media.Handler{
		Keys: a.routeKeys(), Sessions: store.NewUsers(a.pools.API),
		Media: a.media, Blob: a.blob, Gate: mediaGate, Access: a.checker, Log: a.log,
	})
	mux.Handle("HEAD /v1/media/{uid}", &media.Handler{
		Keys: a.routeKeys(), Sessions: store.NewUsers(a.pools.API),
		Media: a.media, Blob: a.blob, Gate: mediaGate, Access: a.checker, Log: a.log,
	})

	// Sending an attachment is two steps: the bytes come here, and the message
	// that references them goes over the websocket. One step would mean a
	// video framed down the same connection as live messages, stalling
	// everything behind it and sitting in memory on both ends.
	mux.Handle("POST /v1/upload", &media.UploadHandler{
		Storage:  a.storage,
		Keys:     a.routeKeys(),
		Sessions: store.NewUsers(a.pools.API),
		Devices:  a.devices,
		Resolve: func(_ context.Context, _ uuid.UUID, deviceID string) (media.Uploader, error) {
			dev, running := a.registry.Get(deviceID)
			if !running {
				return nil, errors.New("it is not connected right now")
			}
			return dev.Client(), nil
		},
		MaxBytes: a.cfg.Storage.MaxMediaBytes,
		Access:   a.checker,
		Log:      a.log,
	})

	// The web client, and the JSON 404 of the API's prefixes, take only what
	// no route above claims (unrouted), so the client cannot shadow an
	// endpoint nor a removed one answer with the console document. A
	// maintenance start refuses the writes it does not let through before
	// either (maintenance.gate).
	return a.cfg.BrowserOrigins.Wrap(a.maintenance.gate(mux, unrouted(mux, a.web)))
}

// listTenants prints the tenants in this database.
//
// Needed because bootstrap always creates a new tenant, so without a way to see
// what already exists it is easy to end up with several by accident — and then
// wonder why a device paired under one is invisible to a key issued for
// another.
func listTenants() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	a, closeAll, err := setup(ctx, false)
	if err != nil {
		return err
	}
	defer closeAll()

	// tenants and api_keys carry no row-level policy, so they can be read
	// directly. devices does, which is why the count below cannot be a
	// subquery here: without app.tenant_id set the policy hides every row and
	// the count silently comes back zero.
	//
	// Counting per tenant inside a scoped transaction is one query per tenant
	// rather than one overall. For an admin command over a handful of tenants
	// that is the right trade: the alternative is a role with BYPASSRLS, and
	// introducing one of those to make a status listing prettier would put a
	// permanent hole in the isolation model.
	type row struct {
		id, name string
		created  time.Time
		keys     int
	}
	var tenants []row

	rows, err := a.pools.API.Query(ctx, `
		SELECT t.id::text, t.name, t.created_at,
		       (SELECT count(*) FROM api_keys k WHERE k.tenant_id = t.id AND k.revoked_at IS NULL)
		  FROM tenants t ORDER BY t.created_at`)
	if err != nil {
		return fmt.Errorf("list tenants: %w", err)
	}
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.name, &r.created, &r.keys); err != nil {
			rows.Close()
			return err
		}
		tenants = append(tenants, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	//nolint:errcheck // writing to stdout; nothing useful to do on failure
	fmt.Fprintln(w, "ID\tNAME\tDEVICES\tONLINE\tKEYS\tCREATED")
	for _, r := range tenants {
		devices, err := a.devices.List(ctx, r.id)
		if err != nil {
			return fmt.Errorf("count devices for %s: %w", r.id, err)
		}
		online := 0
		for _, d := range devices {
			if d.Status == wa.StatusOnline {
				online++
			}
		}
		//nolint:errcheck // writing to stdout
		fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%d\t%s\n", r.id, r.name, len(devices), online, r.keys,
			r.created.Format("2006-01-02 15:04"))
	}
	return w.Flush()
}

// errCLIKeysNarrowed is the command line's refusal of a general key while
// keys are narrowed (step 7's plan, 7.3).
var errCLIKeysNarrowed = errors.New("this installation takes The Happie Co's API tokens (tokens on, or Wappie's own keys " +
	"were retired): make a token in the platform's console. An installation that leaves the platform for good runs " +
	"0061's down-step first")

// cliKeysGate refuses key and bootstrap while keys are narrowed: the
// token mode on, or the keys retired (store.KeyGate). -self-hosted says
// the operator means an installation off the platform, and is refused
// unless it is one: the contract off, tokens off, and no retirement. It
// never lets a key through that the narrowing refuses.
func cliKeysGate(ctx context.Context, keys *store.APIKeys, selfHosted bool) error {
	g, err := keys.Gate(ctx)
	if err != nil {
		return err
	}
	if selfHosted && !g.OffThePlatform() {
		return fmt.Errorf("-self-hosted: this installation is connected to The Happie Co (contract mode %s, tokens %s, keys retired %t)",
			g.Contract, g.Tokens, g.Retired)
	}
	if g.Narrowed() {
		return errCLIKeysNarrowed
	}
	return nil
}

// issueKey issues an additional API key for an existing tenant.
func issueKey(args []string) error {
	fs := flag.NewFlagSet("key", flag.ContinueOnError)
	tenant := fs.String("tenant", "", "tenant id (required; see: whatserverd tenants)")
	name := fs.String("name", "cli", "label for this key")
	scopeArg := fs.String("scope", "full",
		"what the key may do: read (the archive as ciphertext), send (plus outbound "+
			"messages), full (plus pairing, stopping devices and backfill)")
	selfHosted := fs.Bool("self-hosted", false, "refuse unless this installation is off The Happie Co's platform "+
		"(the contract off, tokens off, keys never retired)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *tenant == "" {
		fs.Usage()
		return errors.New("key: -tenant is required; run \"whatserverd tenants\" to list them")
	}
	scope, err := store.ParseKeyScope(*scopeArg)
	if err != nil {
		return fmt.Errorf("key: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	a, closeAll, err := setup(ctx, false)
	if err != nil {
		return err
	}
	defer closeAll()

	var exists bool
	if err := a.pools.API.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM tenants WHERE id = $1)`, *tenant).Scan(&exists); err != nil {
		return fmt.Errorf("key: look up tenant: %w", err)
	}
	if !exists {
		return fmt.Errorf("key: no tenant %s; run \"whatserverd tenants\" to list them", *tenant)
	}
	if err := cliKeysGate(ctx, a.apiKeys, *selfHosted); err != nil {
		return fmt.Errorf("key: %w", err)
	}

	key, err := a.apiKeys.IssueAsked(ctx, *tenant, *name, scope, nil, nil, nil, nil)
	if errors.Is(err, store.ErrTokensAreThePlatforms) {
		return fmt.Errorf("key: %w", errCLIKeysNarrowed)
	}
	if err != nil {
		return fmt.Errorf("key: %w", err)
	}
	fmt.Printf("api key  %s  (scope %s)\n\nThis key is shown once and cannot be recovered. Store it now.\n", key, scope)
	return nil
}

// bootstrap creates a tenant and prints an API key. Refused with the
// contract at enforce, or when its state cannot be read.
func bootstrap(args []string) error {
	fs := flag.NewFlagSet("bootstrap", flag.ContinueOnError)
	name := fs.String("tenant", "", "tenant name (required)")
	keyName := fs.String("key-name", "bootstrap", "label for the issued API key")
	force := fs.Bool("force", false, "create the tenant even if one with this name exists")
	selfHosted := fs.Bool("self-hosted", false, "refuse unless this installation is off The Happie Co's platform "+
		"(the contract off, tokens off, keys never retired)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" {
		fs.Usage()
		return errors.New("bootstrap: -tenant is required")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	a, closeAll, err := setup(ctx, false)
	if err != nil {
		return err
	}
	defer closeAll()
	// At enforce workspaces come from the platform. There is no row to lock:
	// a tenant made as the contract switches is one no document names, which
	// "whatserverd tenants" shows.
	contract, err := store.NewContract(a.pools.API).State(ctx)
	if err != nil {
		return fmt.Errorf("bootstrap: read the contract's state: %w", err)
	}
	if contract.Enforcing() {
		return errors.New("bootstrap: workspaces come from The Happie Co while the contract is at enforce; create it there")
	}
	// Before the tenant: a refused bootstrap leaves nothing behind.
	if err := cliKeysGate(ctx, a.apiKeys, *selfHosted); err != nil {
		return fmt.Errorf("bootstrap: %w", err)
	}

	// Names are not unique — two real companies may share one — but creating a
	// second tenant with the same name is almost always a mistake reaching for
	// an API key. The key would work and reach nothing, which is a confusing
	// way to find out.
	var existing int
	if err := a.pools.API.QueryRow(ctx,
		`SELECT count(*) FROM tenants WHERE name = $1`, *name).Scan(&existing); err != nil {
		return fmt.Errorf("bootstrap: check for an existing tenant: %w", err)
	}
	if existing > 0 && !*force {
		return fmt.Errorf("bootstrap: a tenant named %q already exists.\n\n"+
			"If you wanted an API key for it, this is not the command:\n\n"+
			"    ./bin/whatserverd tenants              # find its id\n"+
			"    ./bin/whatserverd key -tenant <ID>     # issue a key for it\n\n"+
			"Pass -force to create a second tenant with the same name anyway", *name)
	}

	tenantID, key, err := bootstrapTenant(ctx, a, *name, *keyName)
	if err != nil {
		return fmt.Errorf("bootstrap: %w", err)
	}

	// To stdout, not the logger: this is output, and it is the only time the
	// key exists in readable form. Only its hash is stored.
	fmt.Printf("tenant   %s  (%s)\napi key  %s\n\nThis key is shown once and cannot be recovered. Store it now.\n",
		tenantID, *name, key)
	return nil
}

// bootstrapTenant creates a tenant named name and issues its first key,
// keyName, full scope. Keys narrowed after cliKeysGate (tokens turned on
// in between) refuse the key: the tenant, which has nothing in it yet,
// goes, so a refused bootstrap leaves nothing behind.
func bootstrapTenant(ctx context.Context, a *app, name, keyName string) (tenantID, key string, err error) {
	if err := a.pools.API.QueryRow(ctx,
		`INSERT INTO tenants (name) VALUES ($1) RETURNING id::text`, name).Scan(&tenantID); err != nil {
		return "", "", fmt.Errorf("create tenant: %w", err)
	}
	key, err = a.apiKeys.IssueAsked(ctx, tenantID, keyName, store.ScopeFull, nil, nil, nil, nil)
	if errors.Is(err, store.ErrTokensAreThePlatforms) {
		if _, derr := a.pools.API.Exec(ctx, `DELETE FROM tenants WHERE id = $1`, tenantID); derr != nil {
			return "", "", fmt.Errorf("%w; the tenant %s it made could not be removed: %w", errCLIKeysNarrowed, tenantID, derr)
		}
		return "", "", errCLIKeysNarrowed
	}
	if err != nil {
		return "", "", fmt.Errorf("issue api key: %w", err)
	}
	return tenantID, key, nil
}

// listTenantIDs returns every tenant, for commands that are given an identifier
// scoped to a tenant they were not told.
//
// tenants carries no row-level policy, so this one read needs no scoping — and
// every read it enables afterwards still does.
func (a *app) listTenantIDs(ctx context.Context) ([]uuid.UUID, error) {
	rows, err := a.pools.API.Query(ctx, `SELECT id FROM tenants WHERE status = 'active'`)
	if err != nil {
		return nil, fmt.Errorf("list tenants: %w", err)
	}
	defer rows.Close()
	var out []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// storageBootError turns a failure to reach object storage into something an
// operator can act on without reading the code.
//
// The distinction it draws is the one that was missing: "connection refused"
// and "access denied" both used to surface as `check bucket`, and the first is
// what happens every time Docker has not come up with the machine. It is not a
// configuration error, and telling somebody to check their credentials for it
// wastes their morning. When the endpoint is local the message names the
// command that starts the store, because that is the case where the command
// is known; anywhere else it says what is down and leaves the how to whoever
// runs it.
func storageBootError(err error, cfg config.Storage) error {
	switch {
	case errors.Is(err, blob.ErrUnreachable):
		where := cfg.Endpoint
		if where == "" {
			where = "s3." + cfg.Region + ".amazonaws.com"
		}
		hint := "start it, or leave WS_S3_ENDPOINT unset to boot without attachments " +
			"(they queue in the database until storage appears)"
		if u, perr := url.Parse(cfg.Endpoint); perr == nil && isLocalHost(u.Hostname()) {
			hint = "start it — for the dev compose file that is\n" +
				"  docker compose -f docker-compose.dev.yml up -d minio minio-init\n" +
				"or leave WS_S3_ENDPOINT unset to boot without attachments " +
				"(they queue in the database until storage appears)"
		}
		return fmt.Errorf("object storage at %s is not reachable: %w\n%s", where, err, hint)
	case errors.Is(err, blob.ErrRefused):
		return fmt.Errorf("object storage refused the credentials in WS_S3_ACCESS_KEY / "+
			"WS_S3_SECRET_KEY for bucket %q: %w", cfg.Bucket, err)
	}
	return err
}

// isLocalHost says whether a host name is this machine.
func isLocalHost(host string) bool {
	switch host {
	case "localhost", "127.0.0.1", "::1", "[::1]":
		return true
	}
	return false
}
