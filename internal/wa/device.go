package wa

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/appstate"
	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"

	"whatserver2/internal/wa/normalize"
)

// Status is a device's lifecycle state. It mirrors the CHECK constraint on
// devices.status in migration 0001.
type Status string

const (
	StatusNew       Status = "new"        // created, never paired
	StatusPairing   Status = "pairing"    // a pairing attempt is in flight
	StatusOnline    Status = "online"     // connected and authenticated
	StatusOffline   Status = "offline"    // paired, currently disconnected
	StatusLoggedOut Status = "logged_out" // unlinked from the phone; needs re-pairing
	StatusBanned    Status = "banned"     // temporarily banned by WhatsApp
)

// Terminal reports whether a status needs human intervention. whatsmeow will
// not reconnect out of these on its own, and neither should the supervisor:
// retrying a logged-out or banned device just burns connection attempts against
// a server that has already said no.
func (s Status) Terminal() bool {
	return s == StatusLoggedOut || s == StatusBanned
}

// Store persists device state.
//
// An interface rather than a concrete Postgres type so the supervisor can be
// tested against the fake client with no database at all. Every method takes
// the tenant explicitly, because the implementation scopes its transaction with
// it and row-level security refuses the write otherwise.
type Store interface {
	SetStatus(ctx context.Context, tenantID, deviceID string, status Status, reason string) error
	SetIdentity(ctx context.Context, tenantID, deviceID string, id Identity) error
}

// Sink receives whatsmeow events that the supervisor does not consume itself.
// In phase 2 this becomes the ingest pipeline; until then it is whatever the
// caller supplies, and nil means discard.
type Sink interface {
	Handle(ctx context.Context, deviceID string, evt any)
}

// SinkFunc adapts a function to Sink.
type SinkFunc func(ctx context.Context, deviceID string, evt any)

func (f SinkFunc) Handle(ctx context.Context, deviceID string, evt any) { f(ctx, deviceID, evt) }

// DeviceConfig configures a supervised device.
type DeviceConfig struct {
	// CheckStart is evaluated immediately before every cold-connect attempt.
	CheckStart func(context.Context, string) error
	ID         string // our uuid, stable across re-pairings
	TenantID   string
	Client     Client
	Store      Store
	// Contacts is whatsmeow's own cached contact list for this device.
	//
	// A narrow seam rather than exposing the whole session store. It exists
	// because a history sync fills that cache with thousands of push names in
	// one payload, and an archive that only listened for the events would wait
	// for each of those people to send something before learning who they are.
	Contacts ContactSource
	Sink     Sink
	Policy   ReceiptPolicy
	Log      *slog.Logger

	// OnStatus is called after every status change, for the websocket layer to
	// push to subscribers. The tenant is included because the layer above fans
	// out per tenant and cannot recover it from the device id alone. Optional.
	OnStatus func(tenantID, deviceID string, status Status, reason string)

	// Gated holds a relink's pairing device apart until OpenGate: its
	// events change the identity in memory only, and write no status, no
	// identity and nothing to the sink. The number's row stays as it was
	// until the attach writes the new link into it.
	Gated bool

	// Pairing says the client has no session yet: a pairing's device,
	// until PairSuccess.
	Pairing bool
	// Versions, when set, answers a 405 ("client outdated"): it looks for a
	// newer WhatsApp Web version and, once the advertised one moved on,
	// connects a paired device again. A pairing's refusal only refreshes
	// the version, for the next attempt. Nil leaves a refused device
	// offline, as before.
	Versions *Versions
}

// ContactSource is whatsmeow's cached contact list.
//
// Both shapes are here because the archive needs both. The bulk import at boot
// wants everything at once; answering "who is this chat I have never seen
// before" wants exactly one row, and asking for five thousand to find it would
// be absurd.
type ContactSource interface {
	GetAllContacts(ctx context.Context) (map[types.JID]types.ContactInfo, error)
	GetContact(ctx context.Context, user types.JID) (types.ContactInfo, error)
}

// Contacts returns what whatsmeow has cached about this device's contacts.
func (d *Device) Contacts(ctx context.Context) (map[types.JID]types.ContactInfo, error) {
	if d.cfg.Contacts == nil {
		return nil, nil
	}
	return d.cfg.Contacts.GetAllContacts(ctx)
}

// Contact returns what whatsmeow has cached about one contact.
//
// The zero value and a nil error mean "nothing known", which is an ordinary
// answer rather than a failure: a LID that has only ever appeared as a chat key
// may genuinely have no name attached to it yet.
func (d *Device) Contact(ctx context.Context, jid types.JID) (types.ContactInfo, error) {
	if d.cfg.Contacts == nil {
		return types.ContactInfo{}, nil
	}
	return d.cfg.Contacts.GetContact(ctx, jid.ToNonAD())
}

// Device supervises one WhatsApp connection.
type Device struct {
	cfg      DeviceConfig
	log      *slog.Logger
	identity identityHolder

	mu       sync.Mutex
	status   Status
	handleID uint32
	running  bool
	stop     context.CancelFunc
	done     chan struct{}
	gated    bool

	// loginRestart is closed at the first ManualLoginReconnect: a relink's
	// client waits there for the pairing's 515 instead of reconnecting.
	loginRestart chan struct{}
	loginOnce    sync.Once

	// Presence requests and readiness retries are serialized independently of
	// state reads, so a slow socket cannot block Policy, Identity or Status.
	presenceMu     sync.Mutex
	offlinePending bool
	offlineRetried offlineReadiness

	// paired is false while the client has no session (DeviceConfig.Pairing).
	// Under mu, like the recovery's state: recovering says a recovery runs,
	// outdatedSeq counts 405s, and outdatedAt is the version the last one
	// refused. connectedAt is the version advertised when this device last
	// called Connect, which is what a later 405 refused (see clientOutdated).
	// recoveryWG lets Stop wait for a recovery before it disconnects, so no
	// recovery connects a stopped client.
	paired      bool
	recovering  bool
	outdatedSeq uint64
	outdatedAt  store.WAVersionContainer
	connectedAt store.WAVersionContainer
	recoveryWG  sync.WaitGroup

	// refused is WhatsApp's last refusal since this device was last online,
	// under mu: set at a 405 or a stream replaced, cleared at Connected.
	// The status cannot say it: a 405 on whatsmeow's own reconnect after a
	// Disconnected finds the status offline already, and setStatus writes
	// nothing when the status is unchanged, so the row keeps the
	// Disconnected's empty reason.
	refused refusal
}

// refusal is why WhatsApp last refused a device's connection.
type refusal int

const (
	refusedNone refusal = iota
	refusedOutdated
	refusedReplaced
)

// NewDevice builds a supervisor. It does not connect; call Start.
func NewDevice(cfg DeviceConfig) (*Device, error) {
	if cfg.ID == "" || cfg.TenantID == "" {
		return nil, errors.New("wa: device needs both an id and a tenant")
	}
	if cfg.Client == nil {
		return nil, errors.New("wa: device needs a client")
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Device{
		cfg:          cfg,
		log:          cfg.Log.With("device", cfg.ID, "tenant", cfg.TenantID),
		status:       StatusNew,
		gated:        cfg.Gated,
		paired:       !cfg.Pairing,
		loginRestart: make(chan struct{}),
	}, nil
}

// OpenGate ends a relink's gate (DeviceConfig.Gated), once the attach
// committed: from then on events reach the store, the sink and OnStatus.
func (d *Device) OpenGate() {
	d.mu.Lock()
	d.gated = false
	d.mu.Unlock()
}

// LoginRestarted is closed once WhatsApp asked the client to log in again
// (the pairing's 515), which a relink's client does not do by itself.
func (d *Device) LoginRestarted() <-chan struct{} { return d.loginRestart }

// reconnectAfterPair connects a relink's client again after the attach, as
// the first connect does.
func (d *Device) reconnectAfterPair(ctx context.Context) error {
	return d.connectWithBackoff(ctx)
}

// Identity returns the current identity. Safe from any goroutine.
func (d *Device) Identity() Identity { return d.identity.get() }

// Status returns the current status.
func (d *Device) Status() Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.status
}

// Outdated reports that WhatsApp's last refusal of this device since it
// was last online was its client version (405).
func (d *Device) Outdated() bool { return d.refusal() == refusedOutdated }

// Replaced reports that WhatsApp's last refusal of this device since it was
// last online was another session with the same credentials replacing it.
func (d *Device) Replaced() bool { return d.refusal() == refusedReplaced }

func (d *Device) refusal() refusal {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.refused
}

func (d *Device) setRefused(r refusal) {
	d.mu.Lock()
	d.refused = r
	d.mu.Unlock()
}

// IsConnected reports an authenticated, live transport. A stopped device can
// remain reserved in the registry, so registry membership alone is not enough
// to enable sending or describe a number as connected.
func (d *Device) IsConnected() bool {
	d.mu.Lock()
	active := d.running && d.status == StatusOnline
	d.mu.Unlock()
	return active && d.cfg.Client.IsConnected()
}

// ID returns the device's stable identifier.
func (d *Device) ID() string { return d.cfg.ID }

// TenantID returns the tenant this device belongs to.
func (d *Device) TenantID() string { return d.cfg.TenantID }

// Client exposes the underlying whatsmeow client for the send path.
//
// Returned as the narrow interface rather than *whatsmeow.Client, so callers
// stay testable against the fake and cannot reach past the surface this design
// actually depends on.
func (d *Device) Client() Client { return d.cfg.Client }

// Policy returns the device's receipt policy.
func (d *Device) Policy() ReceiptPolicy {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cfg.Policy
}

// SetReceiptMode changes the legacy device reading policy. Neither direction
// announces public online presence; personal reading policies remain separate.
func (d *Device) SetReceiptMode(ctx context.Context, mode ReceiptMode) error {
	d.mu.Lock()
	if d.cfg.Policy.Mode == mode {
		d.mu.Unlock()
		return nil
	}
	d.cfg.Policy.Mode = mode
	d.mu.Unlock()

	return d.announceOffline(ctx, 0)
}

type offlineReadiness uint8

const (
	offlinePushName offlineReadiness = 1 << iota
	offlineAppState
	offlinePresenceTimeout = 3 * time.Second
)

// announceOffline keeps the transport connected but publicly unavailable. On
// initial pairing the upstream push name may not exist yet: full sync can omit
// PushNameSetting, so critical_block completion is also a readiness signal.
// Retry each of those signals at most once per connection, only after failure.
// There is no periodic presence traffic or forced reconnect.
func (d *Device) announceOffline(ctx context.Context, ready offlineReadiness) error {
	d.presenceMu.Lock()
	defer d.presenceMu.Unlock()

	d.mu.Lock()
	running := d.running
	policy := d.cfg.Policy
	d.mu.Unlock()
	if !running || !d.cfg.Client.IsConnected() {
		return nil
	}
	if ready != 0 {
		if !d.offlinePending || d.offlineRetried&ready != 0 {
			return nil
		}
		d.offlineRetried |= ready
	} else {
		d.offlineRetried = 0
	}

	requestCtx, cancel := context.WithTimeout(ctx, offlinePresenceTimeout)
	defer cancel()
	err := policy.OnConnect(requestCtx, d.cfg.Client)
	d.offlinePending = err != nil
	if err == nil {
		d.log.Info("public presence set to unavailable", "deferred_retry", ready != 0)
	}
	return err
}

// Start registers the event handler and connects, retrying transient failures
// with a jittered backoff. It returns once a connection is established;
// supervision then continues in the background until Stop.
//
// Two contexts are in play and the distinction matters. The caller's ctx bounds
// the initial connect, so a caller with a deadline gets an answer within it.
// Supervision runs on a context derived with WithoutCancel, because it has to
// outlive the Start call — otherwise returning from Start would immediately
// tear down the handler it just installed.
func (d *Device) Start(ctx context.Context) error {
	d.mu.Lock()
	if d.running {
		d.mu.Unlock()
		return errors.New("wa: device is already running")
	}
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	d.stop, d.running, d.done = cancel, true, make(chan struct{})
	d.handleID = d.cfg.Client.AddEventHandler(func(evt any) {
		d.handleEvent(runCtx, evt)
	})
	d.mu.Unlock()

	if err := d.connectWithBackoff(ctx); err != nil {
		d.Stop(ctx)
		return err
	}
	return nil
}

// Stop disconnects and unregisters. It is safe to call more than once.
//
// The context bounds teardown only. It is stripped of cancellation first,
// because Stop is usually reached *because* a context was cancelled, and a
// dead context would make the final presence update a no-op.
func (d *Device) Stop(ctx context.Context) {
	d.mu.Lock()
	if !d.running {
		d.mu.Unlock()
		return
	}
	d.running = false
	stop, handle, done := d.stop, d.handleID, d.done
	d.mu.Unlock()

	stop()
	// No recovery starts once running is false; one under way ends with
	// the context, and must not connect the client after the Disconnect
	// below.
	d.recoveryWG.Wait()
	d.cfg.Client.RemoveEventHandler(handle)

	teardown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	d.presenceMu.Lock()
	d.offlinePending = false
	if err := d.Policy().OnDisconnect(teardown, d.cfg.Client); err != nil {
		d.log.Debug("withdrawing presence on shutdown failed", "error", err)
	}
	d.presenceMu.Unlock()
	cancel()

	d.cfg.Client.Disconnect()
	close(done)
}

// Done is closed once Stop has completed.
func (d *Device) Done() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.done
}

// backoff schedule for the initial connect. whatsmeow handles reconnection
// once a session is established; this covers the cold start, where the network
// or the server may simply not be there yet.
const (
	backoffBase = 500 * time.Millisecond
	backoffMax  = 30 * time.Second
	maxAttempts = 8
)

func (d *Device) connectWithBackoff(ctx context.Context) error {
	var lastErr error
	for attempt := range maxAttempts {
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.cfg.CheckStart != nil {
			if err := d.cfg.CheckStart(ctx, d.cfg.TenantID); err != nil {
				return err
			}
		}
		d.noteConnectVersion()
		if err := d.cfg.Client.Connect(); err == nil {
			return nil
		} else if errors.Is(err, whatsmeow.ErrAlreadyConnected) {
			return nil
		} else {
			lastErr = err
		}

		delay := jitteredBackoff(attempt)
		d.log.Warn("connect failed, retrying",
			"attempt", attempt+1, "of", maxAttempts, "in", delay, "error", lastErr)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
	return fmt.Errorf("wa: connect failed after %d attempts: %w", maxAttempts, lastErr)
}

// jitteredBackoff returns an exponential delay with full jitter.
//
// Full jitter rather than a fixed schedule because every device in the fleet
// reconnects at once after a network partition heals. Without jitter they would
// retry in lockstep and hammer the server in synchronised waves.
//
//nolint:gosec // G404: scheduling jitter, not a security decision
func jitteredBackoff(attempt int) time.Duration {
	d := backoffBase << attempt
	if d > backoffMax || d <= 0 {
		d = backoffMax
	}
	return time.Duration(rand.Int64N(int64(d)) + int64(backoffBase))
}

// handleEvent maps upstream events onto device state, then forwards everything
// to the sink.
//
// The supervisor consumes only the events that describe the connection itself.
// Message traffic is not interpreted here; that belongs to the ingest pipeline,
// and keeping the split clean is what stops this file growing into the v1
// server's handler, where connection handling, message dispatch, media
// downloads and event publishing all shared one function.
func (d *Device) handleEvent(ctx context.Context, evt any) {
	if _, ok := evt.(*events.ManualLoginReconnect); ok {
		// Only a relink's client asks for this (DisableLoginAutoReconnect).
		// The first is the pairing's 515, which finishRelink answers after
		// the attach. A later 515 is followed by the server closing the
		// socket, which whatsmeow's own reconnect answers, since no
		// disconnect is expected then.
		d.loginOnce.Do(func() { close(d.loginRestart) })
		return
	}
	d.mu.Lock()
	gated := d.gated
	d.mu.Unlock()
	if gated {
		switch v := evt.(type) {
		case *events.PairSuccess:
			d.identity.merge(Identity{LID: v.LID, PN: v.ID, BusinessName: v.BusinessName})
			// A relink's link stays this Device's once the gate opens.
			d.mu.Lock()
			d.paired = true
			d.mu.Unlock()
		case *events.ClientOutdated:
			d.clientOutdated(ctx)
		}
		return
	}
	switch v := evt.(type) {
	case *events.PairSuccess:
		// BusinessName is the verified business name, not a push name. Our own
		// push name arrives later, via events.PushNameSetting.
		d.identity.merge(Identity{LID: v.LID, PN: v.ID, BusinessName: v.BusinessName})
		d.mu.Lock()
		d.paired = true
		d.mu.Unlock()
		d.persistIdentity(ctx)
		d.setStatus(ctx, StatusPairing, "paired, connecting")

	case *events.Connected:
		// Identity is only fully known after the post-pairing reconnect.
		d.persistIdentity(ctx)
		d.setRefused(refusedNone)
		d.setStatus(ctx, StatusOnline, "")
		if err := d.announceOffline(ctx, 0); err != nil {
			d.log.Warn("could not set public presence to unavailable", "error", err)
		}

	case *events.Disconnected:
		// Transient. whatsmeow reconnects on its own; recording offline keeps
		// the UI honest in the meantime.
		d.setStatus(ctx, StatusOffline, "")

	case *events.LoggedOut:
		d.setStatus(ctx, StatusLoggedOut, fmt.Sprintf("unlinked (%s)", v.Reason))

	case *events.TemporaryBan:
		// Expire is a duration from now, not an instant.
		d.setStatus(ctx, StatusBanned, fmt.Sprintf("%s, lifts in %s", v.Code, v.Expire))

	case *events.StreamReplaced:
		// Another client connected with the same credentials. Reconnecting
		// would start a fight neither side wins.
		d.setRefused(refusedReplaced)
		d.setStatus(ctx, StatusOffline, "replaced by another session")

	case *events.ClientOutdated:
		d.setRefused(refusedOutdated)
		d.setStatus(ctx, StatusOffline, "client version rejected by the server")
		d.clientOutdated(ctx)

	case *events.PushNameSetting:
		// Our own display name. Note this is PushNameSetting, not PushName:
		// the latter fires when a *contact* changes their name and would
		// otherwise overwrite this device's identity with a stranger's.
		if name := v.Action.GetName(); name != "" {
			d.identity.merge(Identity{PushName: name})
			d.persistIdentity(ctx)
			if err := d.announceOffline(ctx, offlinePushName); err != nil {
				d.log.Warn("could not withdraw presence after push name sync", "error", err)
			}
		}

	case *events.AppStateSyncComplete:
		if v.Name == appstate.WAPatchCriticalBlock {
			if err := d.announceOffline(ctx, offlineAppState); err != nil {
				d.log.Warn("could not withdraw presence after settings sync", "error", err)
			}
		}
	}

	if msg, ok := evt.(*events.Message); ok {
		evt = d.openSecrets(ctx, msg)
	}

	if d.cfg.Sink != nil {
		d.cfg.Sink.Handle(ctx, d.cfg.ID, evt)
	}
}

// clientOutdated answers a 405 (DeviceConfig.Versions). whatsmeow does not
// reconnect after one. A paired device gets a recovery, one at a time,
// which reconnects once a newer version is advertised; a pairing only
// refreshes the version, since its attempt is over and the next one builds
// a new client.
func (d *Device) clientOutdated(ctx context.Context) {
	versions := d.cfg.Versions
	if versions == nil {
		return
	}
	d.mu.Lock()
	if !d.running {
		d.mu.Unlock()
		return
	}
	// The refused version is the one this connection's handshake sent, not
	// the one advertised now: whatsmeow dispatches the event on its own
	// goroutine, and another number's recovery may have moved the version on
	// in between. Taking today's would make Refresh see nothing newer, and
	// this number would wait for the web client's next release. The version
	// only rises, so the one read before this device's last Connect is at
	// most what any later handshake of its sent; at worst that costs one
	// reconnect that is refused again, now at the version in effect, which
	// then waits like any other.
	rejected := d.connectedAt
	if rejected == (store.WAVersionContainer{}) {
		rejected = versions.Advertised()
	}
	d.outdatedSeq++
	d.outdatedAt = rejected
	paired, start := d.paired, !d.recovering
	if paired && start {
		d.recovering = true
		d.recoveryWG.Add(1)
	}
	d.mu.Unlock()
	if !paired {
		// The pairing stops right after its 405, which must not cancel
		// the fetch for the next attempt; Refresh bounds it, and it
		// connects nothing, so Stop need not wait for it.
		go versions.Refresh(context.WithoutCancel(ctx), rejected)
		return
	}
	if !start {
		return
	}
	d.log.Warn("WhatsApp refused the client version; looking for a newer one", "version", rejected.String())
	go func() {
		defer d.recoveryWG.Done()
		d.recoverOutdated(ctx)
	}()
}

// noteConnectVersion records the version advertised as this device
// connects (connectedAt), for a 405 that follows, and logs it at INFO on
// every connectWithBackoff attempt (the start and a 405 recovery): the
// device id and the version, nothing else. whatsmeow's own auto-reconnects
// don't come through here and log no version.
func (d *Device) noteConnectVersion() {
	if d.cfg.Versions == nil {
		d.logConnectVersion(store.GetWAVersion())
		return
	}
	v := d.cfg.Versions.Advertised()
	d.logConnectVersion(v)
	d.mu.Lock()
	d.connectedAt = v
	d.mu.Unlock()
}

// logConnectVersion logs on cfg.Log, not d.log, which carries the tenant too.
func (d *Device) logConnectVersion(v store.WAVersionContainer) {
	d.cfg.Log.Info("connecting with WhatsApp Web version", "device", d.cfg.ID, "version", v.String())
}

// recoverOutdated waits, with backoff, until the advertised version is newer
// than the one WhatsApp refused, then connects again. It ends when the
// device stops, or after a reconnect with no 405 since this recovery last
// looked; a 405 that lands after it ended starts another.
func (d *Device) recoverOutdated(ctx context.Context) {
	versions := d.cfg.Versions
	defer func() {
		d.mu.Lock()
		d.recovering = false
		d.mu.Unlock()
	}()
	for attempt := 0; ; attempt++ {
		d.mu.Lock()
		seq, rejected := d.outdatedSeq, d.outdatedAt
		d.mu.Unlock()
		if versions.Refresh(ctx, rejected) && ctx.Err() == nil {
			d.log.Info("connecting again with a newer WhatsApp Web version",
				"refused", rejected.String(), "version", versions.Advertised().String())
			d.cfg.Client.Disconnect()
			err := d.connectWithBackoff(ctx)
			if err == nil {
				d.mu.Lock()
				again := d.outdatedSeq != seq
				d.mu.Unlock()
				if !again {
					return
				}
			} else if ctx.Err() == nil {
				d.log.Warn("connecting again after a client version refusal failed", "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(versions.backoff(attempt)):
		}
	}
}

// openSecrets decrypts the payloads WhatsApp encrypts a second time.
//
// Some content travels under a key derived from the message it refers to, so
// that only somebody who received the original can read it: an edit sent by a
// current client, and a reaction in an announcement group. whatsmeow decrypts
// the outer Signal layer and stops there — opening these needs the message
// secret it stored when the original arrived, and it leaves that call to the
// application.
//
// Nothing called it, so an edit reached the archive as a blob of a type nobody
// recognised. It looked exactly like a WhatsApp feature this build did not
// support, and it was a correction to a message sitting two lines above it.
//
// Done here rather than in the ingest pipeline because it needs the client, and
// this package is the only one that has one. It is decryption, not
// interpretation: the same job UnwrapRaw does one layer out.
// Returns what should be published: the same event, with its secret payload
// opened in place, except for a poll vote — whose plaintext has nowhere to live
// in the protobuf and so comes back paired with it.
func (d *Device) openSecrets(ctx context.Context, evt *events.Message) any {
	if evt.Message == nil {
		return evt
	}

	if enc := evt.Message.GetSecretEncryptedMessage(); enc != nil {
		inner, err := d.cfg.Client.DecryptSecretEncryptedMessage(ctx, evt)
		if err != nil {
			// Reported and left alone. The row still stores, still names the
			// field it could not open, and the raw protobuf is kept — so a
			// later build with the secret can still make sense of it.
			d.log.Warn("could not open a secret-encrypted message",
				"message", evt.Info.ID, "kind", enc.GetSecretEncType().String(), "error", err)
			return evt
		}
		evt.Message = asEdit(inner, enc)
		return evt
	}

	if evt.Message.GetPollUpdateMessage().GetVote() != nil {
		vote, err := d.cfg.Client.DecryptPollVote(ctx, evt)
		if err != nil {
			// Left alone on purpose. The row still stores and still names the
			// poll it answers; it simply does not say what was chosen, which
			// is the truth about a vote nobody here could open.
			d.log.Warn("could not open a poll vote",
				"message", evt.Info.ID, "error", err)
			return evt
		}
		return &normalize.OpenedPollVote{Message: evt, Selected: vote.GetSelectedOptions()}
	}

	if evt.Message.GetEncReactionMessage() != nil {
		reaction, err := d.cfg.Client.DecryptReaction(ctx, evt)
		if err != nil {
			d.log.Warn("could not open an encrypted reaction",
				"message", evt.Info.ID, "error", err)
			return evt
		}
		evt.Message = &waE2E.Message{
			ReactionMessage:    reaction,
			MessageContextInfo: evt.Message.GetMessageContextInfo(),
		}
	}
	return evt
}

// asEdit makes sure a decrypted correction still looks like one.
//
// The wrapper says what it is and which message it corrects, and the payload
// inside may or may not repeat that: some clients put a protocol message in
// there, others just the new content. Taking the answer from the wrapper when
// the payload does not carry one means the classifier sees an edit either way,
// rather than a stray line of text that happens to repeat something.
func asEdit(inner *waE2E.Message, enc *waE2E.SecretEncryptedMessage) *waE2E.Message {
	if inner == nil {
		return inner
	}
	if inner.GetProtocolMessage() != nil {
		return inner
	}
	if enc.GetSecretEncType() != waE2E.SecretEncryptedMessage_MESSAGE_EDIT {
		return inner
	}
	target := enc.GetTargetMessageKey()
	if target.GetID() == "" {
		return inner
	}
	return &waE2E.Message{
		ProtocolMessage: &waE2E.ProtocolMessage{
			Type:          waE2E.ProtocolMessage_MESSAGE_EDIT.Enum(),
			Key:           target,
			EditedMessage: inner,
		},
		MessageContextInfo: inner.GetMessageContextInfo(),
	}
}

func (d *Device) setStatus(ctx context.Context, s Status, reason string) {
	d.mu.Lock()
	if d.status == s {
		d.mu.Unlock()
		return
	}
	prev := d.status
	d.status = s
	d.mu.Unlock()

	d.log.Info("device status", "from", prev, "to", s, "reason", reason)
	if d.cfg.Store != nil {
		if err := d.cfg.Store.SetStatus(ctx, d.cfg.TenantID, d.cfg.ID, s, reason); err != nil {
			// Logged rather than dropped: the v1 server discarded persistence
			// errors with `_ = ...` and a failed write became a silent success.
			d.log.Error("persisting device status failed", "status", s, "error", err)
		}
	}
	if d.cfg.OnStatus != nil {
		d.cfg.OnStatus(d.cfg.TenantID, d.cfg.ID, s, reason)
	}
	if s.Terminal() {
		d.log.Warn("device reached a terminal state; supervision stops", "status", s, "reason", reason)
		// In its own goroutine because this runs inside the event handler, and
		// Stop unregisters that very handler.
		go d.Stop(context.WithoutCancel(ctx))
	}
}

func (d *Device) persistIdentity(ctx context.Context) {
	id := d.identity.get()
	if !id.Known() || d.cfg.Store == nil {
		return
	}
	if err := d.cfg.Store.SetIdentity(ctx, d.cfg.TenantID, d.cfg.ID, id); err != nil {
		d.log.Error("persisting device identity failed", "identity", id.String(), "error", err)
	}
}

// LearnIdentity records a LID/phone-number pairing observed at runtime, both
// locally and in whatsmeow's own mapping store.
func (d *Device) LearnIdentity(ctx context.Context, lid, pn types.JID) {
	if lid.IsEmpty() || pn.IsEmpty() {
		return
	}
	d.cfg.Client.StoreLIDPNMapping(ctx, lid, pn)
}
