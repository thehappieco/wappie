package wsapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/access"
	"whatserver2/internal/blob"
	"whatserver2/internal/browserorigin"
	"whatserver2/internal/bus"
	"whatserver2/internal/calling"
	"whatserver2/internal/ingest"
	"whatserver2/internal/media"
	"whatserver2/internal/membership"
	"whatserver2/internal/obs"
	"whatserver2/internal/ratelimit"
	"whatserver2/internal/relink"
	"whatserver2/internal/stepup"
	"whatserver2/internal/store"
	"whatserver2/internal/wa"
)

// Config wires the websocket handler to the rest of the server.
type Config struct {
	BrowserOrigins browserorigin.Policy
	Keys           *store.APIKeys
	// Sessions resolves a browser sign-in. Without it only API keys are
	// accepted, which is a headless deployment rather than a broken one.
	Storage  *store.Storage
	Sessions *store.Users
	Devices  *store.Devices
	Messages *store.Messages
	// Receipts archives and serves acknowledgements. Without it the message
	// history still assembles, minus the readers.
	Receipts *store.Receipts
	// Unread is the badge, cleared when this client reports having read
	// something. Separate from the receipt policy on purpose: whether a read
	// receipt leaves for WhatsApp is a question about the other side, and
	// whether the badge clears is a question about this reader. Conflating
	// them is why a discreet device — the default — could never clear a badge
	// at all: nothing went out, so nothing came back to clear it.
	Unread *store.Unread
	// Retrier asks senders to re-upload attachments whose URLs expired, and
	// Media is where the list of those lives.
	Retrier  *media.Retrier
	Media    *store.Media
	Contacts *store.Contacts
	// Groups is who is in a group and what has happened to it.
	Groups *store.Groups
	// Avatars is the profile-picture worker, reached only to ask it to look at
	// a contact ahead of its ordinary sweep. Optional: without it a face still
	// arrives, just on the sweep's own schedule.
	Avatars *media.AvatarWorker
	// Keys2 serves sealed content keys, archive keys and grants. Named apart
	// from Keys, which is the API-key store; the two are unrelated despite the
	// word.
	Keys2 *store.Keys
	// Accounts is the same store as Sessions, reached for a different reason:
	// listing the public keys a device key can be granted to.
	Accounts *store.Users
	// Router archives outbound messages through the same pipeline inbound
	// uses, so a message we sent is stored exactly like one we received.
	Router   *ingest.Router
	Registry *wa.Registry
	// Unlinker logs a deleted number out of WhatsApp. Nil is Registry; a
	// test passes a fake.
	Unlinker Unlinker
	// Calls bridges individual WhatsApp calls to the authenticated browser.
	// Nil disables calling while keeping the rest of the protocol available.
	Calls   *calling.Service
	Bus     *bus.Bus
	Metrics *obs.Metrics
	// Blob is object storage, reached only to remove what a deleted device
	// held. Optional: without it the bytes stay, inert, as they always did.
	Blob *blob.Store
	// Pool is the API pool, for the object-key queries a delete needs.
	Pool *pgxpool.Pool
	// Limits bounds hello attempts per address and per credential. An API
	// key is verified with Argon2id, so an unlimited hello is both a guessing
	// surface and a way to make this process spend memory on demand.
	Limits *ratelimit.Auth
	Log    *slog.Logger
	// MCP is the ledger of assistant connections: a key a connection holds
	// may never send or manage over this socket, and a person confirms an
	// assistant's draft through it. Nil refuses every draft and leaves keys
	// to their scope.
	MCP *store.MCPConnections
	// MCPSendAllowed reports whether a workspace's connections may send
	// right now, the switches of docs/mcp-enclave.md §17.3; asked on every
	// draft confirmation. Nil allows none.
	MCPSendAllowed func(tenant uuid.UUID) bool
	// StepUp is what every grant asks of the person's session
	// (internal/stepup); nil is Sessions' own record.
	StepUp stepup.Checker
	// ExportLedger appends the workspace's new deletion, recovery and move
	// events to the deletion ledger, best effort: a failure is the
	// exporter's to report, and the janitor exports again within the hour.
	// Called after each such commit, before its reply. Nil exports nothing.
	ExportLedger func(ctx context.Context, tenant uuid.UUID)
	// Links is the contract's link hooks (internal/membership; E0 slice
	// 19): a new pairing's item.linked, placed_at and link check, and a
	// move's check before its transaction. Nil records and checks nothing.
	Links LinkHooks
	// Membership is the contract's freshness hook (internal/membership;
	// README 7.1, the plan's 4.12): every act it gates asks it before the
	// act's store transaction, and a person's sends and group
	// administration ask it in the background (freshness.go). Nil gates
	// nothing; at observe it only logs (the plan's DB4).
	Membership membership.Freshness
	// Relink links a logged-out number again (the pair frame's relink
	// branch, relink.go). Nil answers that branch internal.
	Relink *relink.Service
	// Access authorizes every act on a number, and authenticates platform
	// tokens; its Keys and Users are this config's own (Keys, and Sessions
	// or Accounts by who is asking). Nil refuses every platform token.
	Access *access.Checker
	// TokenRecords fetches a platform token's record by a signed GET and
	// applies it, for the grant page (token_grant.go): the contract's
	// Members in a serving process. Nil asks nothing, so a grant then needs
	// a GET made in the last minute.
	TokenRecords TokenRecords
	// Relinks are the process's console relinks (item.relink): a
	// deletion and a transfer of the number cancel its relink too, which
	// then ends state_changed. Nil cancels none.
	Relinks *relink.Running
	// Maintenance is a maintenance start's socket: people only, its reads
	// and the declared change's writes (maintenance.go). Nil is a normal
	// start.
	Maintenance *Maintenance
	// MCPReaders tells a connection's reader it ended: a grant.revoke
	// that took a person's Read tells the readers of their own
	// connections it ended (DS48). Nil tells none here; the readers'
	// 30-second re-tell is the backstop.
	MCPReaders MCPReaders

	// subscribeHook, for tests, runs at the subscribe's seams: "granted"
	// once access is known and before the bus registers the subscription,
	// "page" after each replay page is read and before it is sent.
	subscribeHook func(stage string)
	// transferHook, for tests, stands in for Devices.TransferPersonal: a
	// move that fails, or one that commits and loses its answer.
	transferHook func(ctx context.Context, source, actor, device, target uuid.UUID) (store.PersonalTransferPreview, error)
	// tokenHook, for tests, runs in a token session: once a check of its
	// sets has its number, before its query ("asked"), between its query
	// and its store ("queried"), after the check ("checked"), before and
	// after a reply read under its numbers is queued ("reply", "queued"),
	// and after each frame is written ("wrote").
	tokenHook func(stage string)
}

// LinkHooks are the contract's hooks on a link and a move
// (*membership.Members). Neither ever refuses, delays past its budget or
// undoes the act.
type LinkHooks interface {
	// Linked is told of a new pairing's link, by actor (nil for a key's),
	// and returns at once.
	Linked(ctx context.Context, tenant, device uuid.UUID, actor *uuid.UUID, linked wa.Identity)
	// BeforeMove checks a move into target before its transaction opens,
	// in a few seconds at most; moved is the preview's bytes.
	BeforeMove(ctx context.Context, source, target, device uuid.UUID, moved int64)
}

// MCPReaders tells a connection's reader it ended (*mcpauth.Handler's
// TellRevoked), best effort, as the console's revoke does. Not Readers,
// the access control list a grant's reply carries.
type MCPReaders interface {
	TellRevoked(ctx context.Context, reader, id string)
}

// MCPReaders is who grant.revoke tells (Config.MCPReaders): what serve
// wired, for its tests.
func (s *Server) MCPReaders() MCPReaders { return s.cfg.MCPReaders }

// Server serves the websocket endpoint.
type Server struct {
	cfg Config
	log *slog.Logger
	// device is the running device with an id, the registry's in service.
	device func(id string) (*wa.Device, bool)

	mu       sync.RWMutex
	sessions map[*session]struct{}

	// atActs bounds the background freshness checks of sends in flight.
	atActs chan struct{}
}

// exportLedger runs the configured export, if any.
func (s *Server) exportLedger(ctx context.Context, tenant uuid.UUID) {
	if s.cfg.ExportLedger != nil {
		s.cfg.ExportLedger(ctx, tenant)
	}
}

// NewServer builds the handler.
func NewServer(cfg Config) *Server {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Server{cfg: cfg, log: cfg.Log, device: cfg.Registry.Get, sessions: map[*session]struct{}{},
		atActs: make(chan struct{}, atActsInFlight)}
}

const (
	// helloTimeout bounds how long an unauthenticated connection may sit idle.
	// Without it an attacker can hold sockets open for free.
	helloTimeout = 10 * time.Second

	// pingInterval keeps intermediaries from dropping an idle connection.
	pingInterval = 30 * time.Second

	// readLimit caps a single frame. Commands are small; anything larger is a
	// mistake or an attack.
	readLimit = 1 << 20 // 1 MiB

	// outboundBuffer is how many frames may queue for a slow reader before the
	// server stops waiting for it.
	outboundBuffer = 256

	// streamBuffer is how many subscription frames may wait for the writer.
	// The subscription waits for room instead of overflowing it (see push), so
	// this sizes a hand-off, not a tolerance: a replay of any length goes out
	// at the pace the client reads it.
	streamBuffer = 64

	// writeBatch is the most frames one access check lets out. The check
	// starts after every frame of the batch was queued, so a frame queued
	// after access ends is never written; what it trades is up to this many
	// frames queued before that, against a database round trip per frame,
	// which is what used to fill the queue during a replay and close a
	// healthy client as a slow consumer.
	writeBatch = 64
)

// features is what this build answers, announced in the welcome frame.
//
// It had drifted: eight implemented frames were missing from it, including
// every one phases 4 to 6 added. A client that branched on this list would
// have concluded that attachments, contacts and disappearing timers were not
// available on a server that has served all three for months. The list is here,
// as one value, so the next addition has somewhere obvious to go.
//
// It drifted again anyway — message.poll.vote and device.stop were dispatched
// and unannounced — which is why the list is no longer maintained by hand.
// TestEveryDispatchedFrameIsAnnounced walks the dispatch switch and fails on
// anything missing, because a comment asking people to remember has now been
// tried twice and lost twice.
//
// Three entries name no frame at all. "pair.qr" and "pair.code" are the two
// values of PairRequest.Method, and a client genuinely has to know which this
// build supports — code pairing is much better over a terminal, and asking for
// it on a server that only does QR fails after a round trip. They are
// capabilities, which is what this list is for; the frame is "pair".
// "device.transfer.access" is decision 0040's rule for device.transfer: a
// number moves only while nobody else has access to it. An older build moves
// it anyway and drops everyone else's access, so a console must not tell an
// owner that nobody else has access unless this build says it checked.
// "pair.relink" is the pair frame's relink branch (relink.go): an older
// build reads relink as a new number's pairing, so a client offers "Link
// again" only when this build lists it.
var features = []string{
	"pair", "pair.cancel", "pair.qr", "pair.code", "pair.relink",
	"devices.list", "users.list",
	"subscribe", "chats.list", "chat.page", "keys.get",
	"contacts.list", "contacts.resolve", "contacts.avatar",
	"message.get", "message.history",
	"message.send", "message.send.media", "message.send.location", "message.edit", "message.revoke",
	"message.react", "message.read", "message.poll.vote", "message.poll.create", "message.event.create",
	"chat.start", "group.create", "group.participants.update", "group.leave",
	"chat.timer", "chat.presence", "presence.subscribe", "device.mode", "reader.mode", "device.stop", "device.start", "device.rename",
	"group.join", "group.info", "reproject.list", "reproject.apply", "media.retry", "media.expired", "history.backfill",
	"devices.stats", "device.info", "device.delete", "device.transfer.preview", "device.transfer", "device.transfer.access",
	"device.delete.check", "devices.deleted", "device.recover.check", "device.recover", "device.notice.seen",
	"apikeys.list", "apikeys.create", "apikeys.revoke",
	"grant.add", "grant.revoke", "grants.list",
	"token.grant_context", "token.waiting", "token.grant",
	"calls.list", "call.start", "call.answer", "call.reject", "call.hangup", "call.media", "call.invite",
}

// ServeHTTP upgrades and runs one session.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.BrowserOrigins.Allows(r) {
		http.Error(w, "browser origin is not allowed", http.StatusForbidden)
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		// Exact origin validation above also checks scheme and port.
		InsecureSkipVerify: true,
	})
	if err != nil {
		s.log.Debug("websocket upgrade failed", "error", err)
		return
	}
	conn.SetReadLimit(readLimit)

	var proxies []netip.Prefix
	if s.cfg.Limits != nil {
		proxies = s.cfg.Limits.Proxies
	}
	sess := &session{
		srv:        s,
		conn:       conn,
		out:        make(chan Frame, outboundBuffer),
		stream:     make(chan Frame, streamBuffer),
		log:        s.log,
		peer:       ratelimit.ClientIP(r, proxies),
		accessWake: make(chan struct{}, 1),
		readsBack:  make(chan struct{}, 1),
	}
	sess.run(r.Context())
}

func (s *Server) register(sess *session) {
	s.mu.Lock()
	s.sessions[sess] = struct{}{}
	s.mu.Unlock()
	if s.cfg.Metrics != nil {
		s.cfg.Metrics.WSConnections.Inc()
	}
}

func (s *Server) unregister(sess *session) {
	s.mu.Lock()
	delete(s.sessions, sess)
	s.mu.Unlock()
	if s.cfg.Metrics != nil {
		s.cfg.Metrics.WSConnections.Dec()
	}
}

// disconnectKey hangs up every connection authenticated with one API key.
//
// Called on revocation. The alternative — letting existing sockets run until
// they happen to drop — makes "revoked" mean "revoked for anyone who reconnects
// later", which is not what the word promises in a UI.
//
// Only this process. Another instance holding a socket on the same key keeps it
// until that instance notices, which is a real limit and not one this can fix
// from here.
func (s *Server) disconnectKey(prefix string) {
	if prefix == "" {
		return
	}
	s.mu.RLock()
	var doomed []*session
	for sess := range s.sessions {
		if sess.actor().keyPrefix == prefix {
			doomed = append(doomed, sess)
		}
	}
	s.mu.RUnlock()
	for _, sess := range doomed {
		sess.log.Info("closing a connection whose key was revoked", "prefix", prefix)
		sess.closeWith(websocket.StatusPolicyViolation, "api key revoked")
	}
}

// BroadcastDeviceStatus pushes a status change to every session of that tenant.
func (s *Server) BroadcastDeviceStatus(tenantID, deviceID, status, reason string) {
	f, err := encode(TypeDeviceStatus, "", DeviceStatus{
		DeviceID: deviceID, Status: status, Reason: reason,
	})
	if err != nil {
		return
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for sess := range s.sessions {
		if sess.tenantID() == tenantID {
			sess.send(f)
		}
	}
}

// actor is who is on the other end of a connection.
//
// Two kinds, and the difference is not cosmetic. An API key belongs to a
// program: it lives until revoked, it is copied into config files, and it is
// the credential most likely to leak. A session belongs to a person who typed a
// password minutes ago and can be revoked by signing out.
//
// So the destructive and self-referential operations — minting a key, revoking
// one, deleting a device and everything it archived — are refused to API keys
// outright. A leaked key that could mint its own successors would survive the
// revocation of the key that leaked, which makes revocation a formality.
type actor struct {
	keyVersion    int64
	sessionID     uuid.UUID
	keyID         uuid.UUID
	accessVersion int64
	tenant        string
	// person is false for an API key. userID, email and role are zero then.
	person bool
	userID uuid.UUID
	email  string
	role   string
	// keyPrefix identifies which API key authenticated a machine, so revoking
	// it can hang up the connections already using it. Without this, revocation
	// would only refuse the next connection — and a consumer that never
	// reconnects would keep receiving traffic indefinitely after being cut off,
	// which is not what anybody means by revoked.
	keyPrefix string
	// scope is the ceiling on what an API key may do. Zero for a person: a
	// person's ceiling is their role.
	scope store.KeyScope
	// service is true for an API key acting as a service account. userID and
	// email are that account's then, and the key reaches only the devices
	// the account holds a grant for — exactly like a member.
	service bool
	// assistant is true for a key an assistant connection holds, whatever
	// its scope says: such a session sends and manages nothing
	// (docs/mcp-enclave.md §17.3). The only way a connection sends is the
	// send route, behind its own checks.
	assistant bool
	// token is a platform token's, the zero value for anyone else. person,
	// keyID, scope, service and assistant stay zero for a token, so every
	// path that asks for one of them refuses it; tokenRules and its sets
	// decide the rest (token.go).
	token store.TokenAuth
}

// admin reports whether this actor may change the tenant's configuration.
func (a actor) admin() bool {
	return a.person && (a.role == "owner" || a.role == "admin")
}

// may reports whether this actor reaches an operation of the given scope.
//
// A person may do anything a key may; what a person may not do is decided by
// role, in requireAdmin. The two questions are kept apart because they have
// different answers: "use an account" and "ask for a wider key".
func (a actor) may(need store.KeyScope) bool {
	// A token's scope is per number: tokenRules and its sets decide.
	if a.person || a.isToken() {
		return true
	}
	return a.scope.Covers(need)
}

// session is one connection.
type session struct {
	accessWake chan struct{}
	srv        *Server
	conn       *websocket.Conn
	out        chan Frame
	// stream carries the subscription's frames, replay and live, in order.
	// Kept apart from out so a long replay waiting on it cannot fill the
	// queue a command's reply needs.
	stream chan Frame
	log    *slog.Logger

	// peer is the address the connection came from, for the hello limit.
	peer string

	mu       sync.Mutex
	tenant   string
	who      actor
	clientID string
	closed   bool
	// tokenLive is what a token session's token reaches, as the newest
	// check kept it (refreshToken); tokenWake is its NOTIFY. tokenAsked
	// numbers each check as it starts, and tokenStored is the number of the
	// one tokenLive holds: three loops check, and a check never replaces
	// one that started after it.
	tokenLive               store.TokenLive
	tokenWake               <-chan struct{}
	tokenAsked, tokenStored uint64
	// gaps is what the writer withheld of each number a token's
	// subscription carries but the token cannot read now, and readsBack
	// wakes the writer when one of them is readable again (token_gap.go).
	gaps      map[uuid.UUID]gap
	readsBack chan struct{}

	callMu        sync.Mutex
	callOwner     string
	callsReleased bool

	pairMu sync.Mutex
	// pairings is this session's pairings, a new number's or a relink's,
	// by device: a pause, a deletion or a move cancels them.
	pairings map[string]interface{ Cancel() }

	subMu sync.Mutex
	sub   *bus.Subscription

	// atActMu guards atActSeen: when each act's background freshness
	// check last ran, by act and number (freshness.go).
	atActMu   sync.Mutex
	atActSeen map[string]time.Time
}

func (s *session) tenantID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tenant
}

func (s *session) actor() actor {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.who
}

// requireAdmin refuses the caller unless a person with admin rights is asking,
// replying with the reason. The error says which of the two conditions failed,
// because "use an account instead of an API key" and "ask an owner" are
// different problems with different fixes.
func (s *session) requireAdmin(reqID string) (actor, bool) {
	who := s.actor()
	switch {
	case !who.person:
		s.replyError(reqID, ErrCodeNotAuthorized,
			"this needs a signed-in account; an API key cannot manage the tenant")
		return actor{}, false
	case !who.admin():
		s.replyError(reqID, ErrCodeNotAuthorized,
			"this needs the owner or an admin; "+who.email+" is a member")
		return actor{}, false
	}
	return who, true
}

// requireScope refuses an API key that was not issued for this. A person
// always passes; their limits are their role's.
func (s *session) requireScope(reqID string, need store.KeyScope) bool {
	who := s.actor()
	if who.may(need) {
		return true
	}
	s.replyError(reqID, ErrCodeNotAuthorized, fmt.Sprintf(
		"this api key has scope %q and this needs %q; issue a key with the wider scope",
		who.scope, need))
	return false
}

// requireOperator is requireAdmin, or an API key with full scope.
//
// For the operations the command line legitimately performs — pairing, stopping
// a device — where "sign in with an account" is not an answer a shell script can
// act on, but a read-only key should still be refused.
func (s *session) requireOperator(reqID string) (actor, bool) {
	who := s.actor()
	if who.isToken() {
		s.replyError(reqID, ErrCodeNotAuthorized, tokenFrameRefused)
		return actor{}, false
	}
	if !who.person {
		if who.scope.Covers(store.ScopeFull) {
			return who, true
		}
		s.replyError(reqID, ErrCodeNotAuthorized,
			"this needs an api key with full scope, or a signed-in owner or admin")
		return actor{}, false
	}
	return s.requireAdmin(reqID)
}

func (s *session) run(ctx context.Context) {
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	s.pairings = map[string]interface{ Cancel() }{}

	defer func() {
		// Revoke media tickets and stop calls before any potentially slow
		// pairing, subscription, or websocket cleanup.
		cancel()
		s.releaseCallOwner()
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()

		s.pairMu.Lock()
		for _, p := range s.pairings {
			p.Cancel()
		}
		s.pairMu.Unlock()

		s.subMu.Lock()
		if s.sub != nil {
			s.sub.Close()
			s.sub = nil
		}
		s.subMu.Unlock()

		s.srv.unregister(s)
		s.closeQuietly()
	}()

	if code, err := s.handshake(ctx); err != nil {
		s.fail(ctx, code, err)
		return
	}
	s.initCallOwner()
	if who := s.actor(); who.isToken() {
		wake, cancel := s.srv.checker().Watch.Register(who.token.ID)
		defer cancel()
		s.mu.Lock()
		s.tokenWake = wake
		s.mu.Unlock()
	}
	s.srv.register(s)

	go s.writeLoop(ctx)
	go s.pingLoop(ctx)
	go s.accessLoop(ctx)
	s.readLoop(ctx)
}

// clientRE is a client id that a program chose as its name, and not a sentence
// or an address.
var clientRE = regexp.MustCompile(`^[a-z0-9._-]{1,40}$`)

// loggedClient reports whether the log may name a client id. One with ten
// digits may be a phone number, however it is written, and the log's own mask
// only knows one written together.
func loggedClient(id string) bool {
	digits := 0
	for _, r := range id {
		if '0' <= r && r <= '9' {
			digits++
		}
	}
	return clientRE.MatchString(id) && digits < 10
}

// handshake reads and validates the hello frame. It returns the error code to
// report alongside the error, so the client can tell a version mismatch from
// bad credentials without parsing prose.
func (s *session) handshake(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, helloTimeout)
	defer cancel()

	var f Frame
	if err := s.read(ctx, &f); err != nil {
		return ErrCodeUnauthorized, fmt.Errorf("no hello frame: %w", err)
	}
	if f.Type != TypeHello {
		return ErrCodeUnauthorized, fmt.Errorf("first frame must be %q, got %q", TypeHello, f.Type)
	}
	var hello Hello
	if err := json.Unmarshal(f.Payload, &hello); err != nil {
		return ErrCodeBadRequest, fmt.Errorf("malformed hello: %w", err)
	}
	if hello.Version != Version {
		return ErrCodeVersion, fmt.Errorf("client speaks version %d, server speaks %d",
			hello.Version, Version)
	}
	// A maintenance start serves people only: a key, or a platform token in
	// either field, is refused before it is looked at, as an assistant's or
	// a service's would otherwise read.
	if s.srv.cfg.Maintenance != nil && (hello.Session == "" || access.TokenText(hello.Session)) {
		return ErrCodeMaintenance, errors.New("this server is in maintenance: API keys and tokens are off; sign in as a person")
	}

	// Before the credentials are looked at, so a refused attempt costs this
	// process nothing. The subject is the key's prefix — which is a selector,
	// not a secret — so guesses against one key are bounded on their own.
	// A platform token's hello spends the address alone: its selector's
	// budget is the token failures' (access.TokenLimits), which never
	// refuses a matching secret, and its text never becomes a bucket's key.
	tokenHello := access.TokenText(hello.APIKey) || access.TokenText(hello.Session)
	subject := ""
	if hello.APIKey != "" && !tokenHello {
		subject, _, _ = strings.Cut(hello.APIKey, ".")
	}
	if ok, wait := s.srv.cfg.Limits.Allow(&http.Request{RemoteAddr: s.peer}, subject); !ok {
		return ErrCodeRateLimited, fmt.Errorf("too many attempts from this address; try again in %s", wait)
	}

	var who actor
	var err error
	if tokenHello {
		who, err = s.tokenCredentials(ctx, hello)
	} else {
		who, err = s.credentials(ctx, hello)
	}
	if err == nil && who.isToken() {
		if _, live := s.refreshToken(ctx, who); !live {
			err = errTokenHello
		}
	}
	if err != nil {
		// A fixed delay on failure. Without it, response time distinguishes a
		// malformed key from a well-formed but wrong one.
		select {
		case <-time.After(250 * time.Millisecond):
		case <-ctx.Done():
		}
		return ErrCodeUnauthorized, err
	}

	tenant := who.tenant
	s.mu.Lock()
	s.tenant, s.who, s.clientID = tenant, who, hello.ClientID
	s.mu.Unlock()
	feats := features
	if who.isToken() {
		feats = tokenFeatures()
		s.log = s.log.With("token", who.token.Selector)
	}
	s.log = s.log.With("tenant", tenant)
	if loggedClient(hello.ClientID) {
		s.log = s.log.With("client", hello.ClientID)
	}
	if who.person {
		s.log = s.log.With("account", who.email)
	}

	welcome, err := encode(TypeWelcome, f.ReqID, Welcome{
		Version:  Version,
		TenantID: tenant,
		Features: feats,
		Account:  who.email,
		Role:     who.role,
		Scope:    string(who.scope),
		ServerTS: time.Now().UnixMilli(),
	})
	if err != nil {
		return ErrCodeInternal, err
	}
	return "", s.write(ctx, welcome)
}

// credentials resolves whichever of the two the caller presented.
//
// A session is tried first: a browser that has signed in should not fall back
// to an API key it happens to also hold, because the session is the one that
// can be revoked and expires.
func (s *session) credentials(ctx context.Context, hello Hello) (actor, error) {
	if hello.Session != "" {
		if s.srv.cfg.Sessions == nil {
			return actor{}, errors.New("this server does not accept sessions")
		}
		// The role is read now rather than trusted from the token: a session
		// issued to an owner who has since been demoted should carry the rights
		// they have, not the ones they had — and a disabled account's token
		// opens nothing, however long it has left.
		sess, user, err := s.srv.cfg.Sessions.ActiveSession(ctx, hello.Session)
		if err != nil {
			return actor{}, errors.New("that session has expired")
		}
		role, version, err := s.srv.cfg.Sessions.ConnectionAccess(ctx, sess.TenantID, user.ID, sess.ID)
		if err != nil {
			return actor{}, errors.New("that session has expired")
		}
		return actor{
			sessionID: sess.ID, accessVersion: version,
			tenant: sess.TenantID.String(),
			person: true,
			userID: user.ID,
			email:  user.Email,
			role:   role,
		}, nil
	}
	if hello.APIKey == "" {
		return actor{}, errors.New("no api key and no session")
	}
	key, err := s.srv.cfg.Keys.VerifyClient(ctx, hello.APIKey)
	if err != nil {
		return actor{}, errors.New("invalid api key")
	}
	who := actor{tenant: key.TenantID, keyPrefix: key.Prefix, scope: key.Scope, keyID: key.ID, keyVersion: key.AccessVersion}
	if s.srv.cfg.MCP != nil {
		// Once, here: a key never stops being a connection's.
		held, err := s.srv.cfg.MCP.HoldsAPIKey(ctx, key.ID)
		if err != nil {
			return actor{}, errors.New("could not check the api key")
		}
		who.assistant = held
	}
	if key.ActsAs != nil {
		if s.srv.cfg.Accounts == nil {
			return actor{}, errors.New("service accounts are not configured")
		}
		tenant, err := uuid.Parse(key.TenantID)
		if err != nil {
			return actor{}, errors.New("invalid api key")
		}
		// Read now, like a person's role: a service account that was
		// disabled takes its keys with it.
		user, err := s.srv.cfg.Accounts.Get(ctx, tenant, *key.ActsAs)
		if err != nil || user.Status != "active" || user.Role != store.RoleService {
			return actor{}, errors.New("this key acts as an account that no longer exists")
		}
		who.service, who.userID, who.email = true, user.ID, store.ServiceName(user)
		role, version, err := s.srv.cfg.Accounts.ConnectionAccess(ctx, tenant, user.ID, uuid.Nil)
		if err != nil || role != store.RoleService {
			return actor{}, errors.New("service access expired")
		}
		who.role, who.accessVersion = role, version
	}
	return who, nil
}

func (s *session) readLoop(ctx context.Context) {
	for {
		var f Frame
		if err := s.read(ctx, &f); err != nil {
			if !errors.Is(err, context.Canceled) {
				s.log.Debug("session closed", "error", err)
			}
			return
		}
		if !s.validAccess(ctx) {
			return
		}

		s.dispatch(ctx, f)
	}
}

func (s *session) dispatch(ctx context.Context, f Frame) {
	if s.actor().isToken() {
		// Before anything else, a token's frame meets its rule: refused
		// outright, or an action its sets and the per-number check decide.
		if ruleOf(f.Type).refused {
			s.replyError(f.ReqID, ErrCodeNotAuthorized, tokenFrameRefused)
			return
		}
		if s.refusePaused(ctx, f) {
			return
		}
		ctx = withTokenReq(ctx)
	}
	if s.initCallOwner() == "" {
		return
	}
	// Before anything else is asked: a maintenance start answers its reads
	// and the declared change's writes, and nothing else reaches a handler.
	if !s.srv.cfg.Maintenance.Permits(f.Type) {
		s.replyError(f.ReqID, ErrCodeMaintenance, "this server is in maintenance: it answers reads only")
		return
	}
	if !s.allowStorageOperation(ctx, f) {
		return
	}
	if action := frameAction(f.Type); s.actor().assistant && (action == store.ActionSend || action == store.ActionManage || action == store.ActionPause) {
		// Before any lookup: an assistant's key is read-only by scope as
		// well, and this makes the send route the only way it sends. It
		// never pauses or resumes a number either.
		s.replyError(f.ReqID, ErrCodeNotAuthorized, "an assistant connection's key cannot send or manage over this socket")
		return
	}
	switch f.Type {
	case TypePing:
		s.reply(TypePong, f.ReqID, nil)
	case TypePair:
		go s.handlePair(ctx, f)
	case TypePairCancel:
		s.handlePairCancel(f)
	case TypeDevicesList:
		go s.handleDevicesList(ctx, f)
	case TypeUsersList:
		go s.handleUsersList(ctx, f)
	case TypeSubscribe:
		go s.handleSubscribe(ctx, f)
	case TypeContacts:
		go s.handleContactsList(ctx, f)
	case TypeResolve:
		go s.handleContactsResolve(ctx, f)
	case TypeAvatar:
		go s.handleAvatar(ctx, f)
	case TypeChatsList:
		go s.handleChatsList(ctx, f)
	case TypeChatPage:
		go s.handleChatPage(ctx, f)
	case TypeHistory:
		go s.handleHistory(ctx, f)
	case TypeMessageGet:
		go s.handleMessageGet(ctx, f)
	case TypeKeysGet:
		go s.handleKeysGet(ctx, f)
	case TypeSendMedia:
		go s.handleSendMedia(ctx, f)
	case TypeSend:
		go s.handleSend(ctx, f)
	case TypeEdit:
		go s.handleEdit(ctx, f)
	case TypeRevoke:
		go s.handleRevoke(ctx, f)
	case TypeReact:
		go s.handleReact(ctx, f)
	case TypePollVote:
		go s.handlePollVote(ctx, f)
	case TypeMediaRetry:
		go s.handleMediaRetry(ctx, f)
	case TypeBackfill:
		go s.handleBackfill(ctx, f)
	case TypeMediaExpired:
		go s.handleExpiredMedia(ctx, f)
	case TypeChatTimer:
		go s.handleChatTimer(ctx, f)
	case TypeGroupJoin:
		go s.handleGroupJoin(ctx, f)
	case TypeChatStart:
		go s.handleChatStart(ctx, f)
	case TypeGroupCreate:
		go s.handleGroupCreate(ctx, f)
	case TypeGroupParticipants:
		go s.handleGroupParticipants(ctx, f)
	case TypeGroupLeave:
		go s.handleGroupLeave(ctx, f)
	case TypePollCreate:
		go s.handlePollCreate(ctx, f)
	case TypeLocationSend:
		go s.handleLocationSend(ctx, f)
	case TypeEventCreate:
		go s.handleEventCreate(ctx, f)
	case TypeGroupGet:
		go s.handleGroupInfo(ctx, f)
	case TypeChatTyping:
		go s.handleChatPresence(ctx, f)
	case TypePresenceWatch:
		go s.handlePresenceSubscribe(ctx, f)
	case TypeCallsList:
		go s.handleCallsList(ctx, f)
	case TypeCallStart:
		go s.handleCallStart(ctx, f)
	case TypeCallInvite:
		go s.handleCallInvite(ctx, f)
	case TypeCallAnswer, TypeCallReject, TypeCallHangup, TypeCallMedia:
		go s.handleCallAction(ctx, f)
	case TypeDeviceMode:
		go s.handleDeviceMode(ctx, f)
	case TypeReaderMode:
		go s.handleReaderMode(ctx, f)
	case TypeReprojectGet:
		go s.handleReprojectList(ctx, f)
	case TypeReprojectPut:
		go s.handleReprojectApply(ctx, f)
	case TypeMarkRead:
		go s.handleMarkRead(ctx, f)
	case TypeDeviceStart:
		go s.handleDeviceStart(ctx, f)
	case TypeDeviceTransferPreview:
		go s.handleDeviceTransferPreview(ctx, f)
	case TypeDeviceTransfer:
		go s.handleDeviceTransfer(ctx, f)
	case TypeDeviceRename:
		go s.handleDeviceRename(ctx, f)
	case TypeDeviceStop:
		go s.handleDeviceStop(ctx, f)
	case TypeDevicesStats:
		go s.handleDevicesStats(ctx, f)
	case TypeDeviceInfo:
		go s.handleDeviceInfo(ctx, f)
	case TypeDeviceDelete:
		go s.handleDeviceDelete(ctx, f)
	case TypeDeviceDeleteCheck:
		go s.handleDeviceDeleteCheck(ctx, f)
	case TypeDevicesDeleted:
		go s.handleDevicesDeleted(ctx, f)
	case TypeDeviceRecoverCheck:
		go s.handleDeviceRecoverCheck(ctx, f)
	case TypeDeviceRecover:
		go s.handleDeviceRecover(ctx, f)
	case TypeDeviceNoticeSeen:
		go s.handleDeviceNoticeSeen(ctx, f)
	case TypeKeysList:
		go s.handleAPIKeysList(ctx, f)
	case TypeKeyCreate:
		go s.handleAPIKeyCreate(ctx, f)
	case TypeKeyRevoke:
		go s.handleAPIKeyRevoke(ctx, f)
	case TypeGrantAdd:
		go s.handleGrantAdd(ctx, f)
	case TypeGrantRevoke:
		go s.handleGrantRevoke(ctx, f)
	case TypeGrantsList:
		go s.handleGrantsList(ctx, f)
	case TypeTokenGrantContext:
		go s.handleTokenGrantContext(ctx, f)
	case TypeTokenWaiting:
		go s.handleTokenWaiting(ctx, f)
	case TypeTokenGrant:
		go s.handleTokenGrant(ctx, f)
	default:
		s.replyError(f.ReqID, ErrCodeBadRequest, fmt.Sprintf("unknown frame type %q", f.Type))
	}
}

// writeLoop writes queued frames, checking access once per batch.
//
// It checked once per frame, and the check is a database round trip or two.
// A replay queues a page of frames at memory speed, so the queue filled
// behind the checks and a healthy client was closed as a slow consumer after
// about 256 frames. One check now covers the frames already waiting when the
// batch is taken, at most writeBatch of them. It still starts after each of
// them was queued, which keeps what "checked before writing queued frames"
// protects (docs/workspaces.md): a frame queued after access ends is never
// written. A connection that is still writing then closes at its next batch;
// accessLoop closes an idle one.
func (s *session) writeLoop(ctx context.Context) {
	batch := make([]Frame, 0, writeBatch)
	var replay gap
	for {
		batch = batch[:0]
		select {
		case <-ctx.Done():
			return
		case <-s.readsBack:
		case f := <-s.out:
			batch = append(batch, f)
		case f := <-s.stream:
			batch = append(batch, f)
		}
		batch = s.gather(batch)
		own, ok := s.checkAccess(ctx)
		if !ok {
			return
		}
		who := s.actor()
		// Woken for a number a token reads again, with nothing queued: its
		// client learns of the gap now, not at the next message.
		if len(batch) == 0 && !s.tellGap(ctx, narrower(own, s.tokenSets())) {
			s.closeQuietly()
			return
		}
		// Read once per batch too, and only when a status frame needs it.
		var viewable map[uuid.UUID]struct{}
		for _, f := range batch {
			var live store.TokenLive
			if who.isToken() {
				// Per frame, under the narrower of the writer's own check
				// and the newest one kept: accessLoop renews that every
				// second, and at once on the token's NOTIFY, while a slow
				// client stretches the batch. A narrowing that bumps no
				// version stops the frames still in it.
				live = narrower(own, s.tokenSets())
				// Before the first frame that passes again.
				if !s.tellGap(ctx, live) {
					s.closeQuietly()
					return
				}
			}
			// Checked per frame, as it is written, not per batch: a number
			// the bus dropped after its frames were queued, or taken into
			// this batch, stops here, so nothing of it is written once its
			// deletion has committed (bus.DropDevice runs right after).
			if f.device != uuid.Nil {
				if !s.carries(f.device) {
					continue
				}
				if _, reads := live.Reads[f.device]; who.isToken() && !reads {
					s.withhold(f, &replay)
					continue
				}
			}
			if who.isToken() {
				if f, ok = s.gapFrame(f, &replay); !ok {
					continue
				}
				if f, ok = s.tokenWritable(f, live); !ok {
					continue
				}
			}
			// A token's own act is answered under device.status too: its
			// reply is checked as any of its replies is (tokenWritable),
			// and only the pushes meet the filter below.
			if f.Type == TypeDeviceStatus && (!who.isToken() || f.ReqID == "") {
				var status DeviceStatus
				if err := json.Unmarshal(f.Payload, &status); err != nil {
					continue
				}
				if who.isToken() {
					viewable = live.Reads
				}
				if viewable == nil {
					allowed, err := s.actionDevices(ctx, store.ActionView)
					if err != nil {
						s.closeWith(websocket.StatusPolicyViolation, "could not verify device access")
						return
					}
					viewable = allowed
				}
				id, err := uuid.Parse(status.DeviceID)
				if err != nil {
					continue
				}
				if _, ok := viewable[id]; !ok {
					continue
				}
			}
			if err := s.write(ctx, f); err != nil {
				s.closeQuietly()
				return
			}
			if who.isToken() {
				s.tokenHook("wrote")
			}
			if s.srv.cfg.Metrics != nil {
				s.srv.cfg.Metrics.WSFramesSent.WithLabelValues(f.Type).Inc()
			}
		}
	}
}

// carries reports whether the connection's subscription delivers a device
// now, as the bus's filter has it (bus.Subscription.Allows): no database
// read, so it costs a frame two uncontended locks. No subscription, as
// after one ended, carries nothing. Whether a token still reads the number
// is the writer's next question.
func (s *session) carries(device uuid.UUID) bool {
	s.subMu.Lock()
	sub := s.sub
	s.subMu.Unlock()
	return sub != nil && sub.Allows(device)
}

// gather fills a batch with frames already queued, without waiting.
//
// Replies first: the subscription refills its queue as fast as it drains, and
// taking from it first would hold a command's answer behind a whole replay.
func (s *session) gather(batch []Frame) []Frame {
	for len(batch) < cap(batch) {
		select {
		case f := <-s.out:
			batch = append(batch, f)
			continue
		default:
		}
		select {
		case f := <-s.stream:
			batch = append(batch, f)
		default:
			return batch
		}
	}
	return batch
}

func (s *session) pingLoop(ctx context.Context) {
	t := time.NewTicker(pingInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := s.conn.Ping(pingCtx)
			cancel()
			if err != nil {
				s.closeQuietly()
				return
			}
		}
	}
}

func (s *session) read(ctx context.Context, f *Frame) error {
	_, data, err := s.conn.Read(ctx)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, f)
}

func (s *session) write(ctx context.Context, f Frame) error {
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	writeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return s.conn.Write(writeCtx, websocket.MessageText, data)
}

// send queues a frame. A full queue means the client is not reading; the
// connection is closed rather than letting the buffer grow without bound.
func (s *session) send(f Frame) {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return
	}
	select {
	case s.out <- f:
	default:
		if s.srv.cfg.Metrics != nil {
			s.srv.cfg.Metrics.WSDisconnects.WithLabelValues("slow_consumer").Inc()
		}
		s.log.Warn("client is not draining its queue; closing")
		s.closeWith(websocket.StatusPolicyViolation, "slow consumer")
	}
}

// push queues a frame of the subscription, waiting for room rather than
// closing the connection the way send does.
//
// The subscription is the one sender that can outrun any client: a replay
// reads five hundred rows per query, and a live burst lands as fast as ingest
// stores it. Waiting here paces both by the client. A client that stops
// reading is still bounded: the writer's 15-second write deadline closes it,
// the bus marks a live stream lagged once its own queue fills, and the replay
// holds back at most a queue of live events (bus.queueDepth).
//
// It reports false once the connection is going away, and the caller stops.
func (s *session) push(ctx context.Context, frameType, reqID string, payload any) bool {
	return s.pushOf(ctx, uuid.Nil, 0, frameType, reqID, payload)
}

// pushOf is push for a frame that carries one number's traffic: a message,
// a receipt, a presence or a change to a chat, replayed or live. seq is its
// place in the archive, zero for what has none. The writer drops it if the
// subscription has stopped carrying that number by the time it goes out.
func (s *session) pushOf(ctx context.Context, device uuid.UUID, seq int64, frameType, reqID string, payload any) bool {
	f, err := encode(frameType, reqID, payload)
	if err != nil {
		s.log.Error("encoding a frame failed", "type", frameType, "error", err)
		return true
	}
	f.device, f.seq = device, seq
	if ctx.Err() != nil {
		return false
	}
	select {
	case s.stream <- f:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *session) reply(frameType, reqID string, payload any) {
	f, err := encode(frameType, reqID, payload)
	if err != nil {
		s.log.Error("encoding a frame failed", "type", frameType, "error", err)
		// The client waits for this request's answer, and would for ever.
		if frameType != TypeError {
			s.replyError(reqID, ErrCodeInternal, "the server could not write its answer")
		}
		return
	}
	s.send(f)
}

func (s *session) replyError(reqID, code, msg string) {
	s.reply(TypeError, reqID, Error{Code: code, Message: msg})
}

// fail reports a handshake failure and closes.
func (s *session) fail(ctx context.Context, code string, err error) {
	f, encErr := encode(TypeError, "", Error{Code: code, Message: err.Error()})
	if encErr == nil {
		writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		// Best effort: the peer may already be gone, which is exactly the
		// case this branch exists to handle.
		if writeErr := s.write(writeCtx, f); writeErr != nil {
			s.log.Debug("could not report the handshake failure", "error", writeErr)
		}
		cancel()
	}
	s.closeWith(websocket.StatusPolicyViolation, "handshake failed")
}

// closeQuietly and closeWith centralise websocket teardown.
//
// A close that fails almost always means the peer already went away, which is
// not a problem worth surfacing; the alternative is the same nolint comment
// repeated at every call site.
func (s *session) closeQuietly() {
	s.releaseCallOwner()
	if err := s.conn.CloseNow(); err != nil {
		s.log.Debug("closing the connection failed", "error", err)
	}
}

func (s *session) closeWith(status websocket.StatusCode, reason string) {
	s.releaseCallOwner()
	if err := s.conn.Close(status, reason); err != nil {
		s.log.Debug("closing the connection failed", "reason", reason, "error", err)
	}
}
