# Distribution and deployment

## Public server

Go 1.26.12 and PostgreSQL 18 build and run the server, API administration and Go
CLIs. go.mod's `go 1.26.7` is only the oldest toolchain that compiles them;
build with 1.26.12 or a later patched release: 1.26.7 has net/http advisories
that 1.26.9 fixes, 1.26.9 has crypto/x509's GO-2026-6809 (a denylist of
distrusted intermediate certificates), which 1.26.10 fixes, 1.26.10 has
net/http's GO-2026-6859 (an HTTP/1 server crash from a MaxBytesReader header
race), which 1.26.11 fixes, and 1.26.11 has net/http's GO-2026-7037,
GO-2026-7049, GO-2026-7051 and GO-2026-7052 and mime/multipart's
GO-2026-7039, which 1.26.12 fixes. Node is required only for the optional public TypeScript SDK/account CLI.
The public repository contains no app, console or billing sources. Standalone
installations require no Wappie subscription. `WS_WEB_DIR` defaults to empty.

Follow the README for database bootstrap, an owner invitation and optional S3
storage. Create the human account with the public CLI before pairing. Keep the
application database role non-superuser and without BYPASSRLS.

`WS_ENV=prod` requires verified TLS for PostgreSQL and HTTPS for configured object
storage, and `WS_LOGIN_DECOY_KEY_HEX`: 32 random bytes in hex
(`openssl rand -hex 32`), kept in the secret store and unchanged across
restarts. It keys the sign-in challenge answered for an address with no
account, so nobody can compute that answer and compare. Put the API behind an HTTPS proxy that preserves Host and WebSocket
upgrades. Keep metrics on a private listener with `WS_METRICS_ADDR`.
`deploy/compose.yaml` builds the public-only image and uses your external
PostgreSQL/S3 settings from `.env`; `docker-compose.dev.yml` provides local test
services. These two configurations are independent.

### Remote MCP connector

The optional [remote MCP connector](mcp.md) is a second process, the Node 22
reader in `packages/mcp-http`. It is the OAuth 2.1 resource and authorization
server for `/mcp`; the Go server only keeps the connection registry and relays
opaque blobs to it. The reader holds no archive private key and cannot open
sealed content, so a compromise of that process exposes metadata, API keys of
consented connections and OAuth tokens, not message text. Leave it off unless
you want claude.ai or ChatGPT connectors; without `WS_MCP_ENABLED=true` the
`/v1/mcp/*` routes are not mounted and discovery is unchanged.

Both processes bind loopback only and are published by the same HTTPS proxy.
Set `WS_MCP_ENABLED`, `WS_MCP_READER_URL` (an `http://127.0.0.1` URL),
`WS_MCP_RELAY_SECRET` (at least 32 bytes, shared with the reader through a
0600 file owned by the reader's service user, `wappie-mcp`, and named by
`WAPPIE_MCP_RELAY_SECRET_FILE`; the reader refuses a file owned by anyone else),
`WS_MCP_PUBLIC_ORIGIN` (the HTTPS origin whose `/mcp` path is the OAuth
resource) and `WS_MCP_REDIRECT_HOSTS` on the server; give the reader the same
public origin, the console URL used for consent and the archive server's
loopback address. The redirect-host list must be identical on both sides. The
internal relay routes accept only loopback peers carrying the relay secret and
refuse any request with `X-Forwarded-For`; the proxy must still return 404 for
`/v1/mcp/internal` so they are never reachable by name. Fetching client
metadata documents (CIMD) goes through the Go relay, because the reader is
denied outbound network access and the relay applies the redirect-host
allowlist, an 8 KiB cap and a 5 s timeout.

nginx locations, ahead of the catch-all `location /` of the API host:

```
location ^~ /v1/mcp/internal { return 404; }
location ^~ /mcp {
    proxy_pass http://127.0.0.1:18093;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto https;
    proxy_buffering off;
    proxy_read_timeout 120s;
    client_max_body_size 1m;
}
location ^~ /.well-known/oauth-protected-resource { proxy_pass http://127.0.0.1:18093; proxy_set_header Host $host; }
location ^~ /.well-known/oauth-authorization-server { proxy_pass http://127.0.0.1:18093; proxy_set_header Host $host; }
```

`/mcp/register` and `/mcp/token` take the same proxy settings with a 16k body
cap and tighter request limits. Run rate limits in dry-run mode first: assistant
providers reach the endpoint from shared egress addresses, and a per-address
limit sized for browsers will throttle every user of the provider at once.

Run the reader as its own system user under a hardened unit: `User=wappie-mcp`,
`StateDirectory=wappie-mcp` (the reader refuses a state directory or key file
that is not 0700/0600), `EnvironmentFile` root-owned 0600, `NoNewPrivileges`,
`ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`,
`RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`,
`SystemCallFilter=@system-service`, `IPAddressDeny=any` with
`IPAddressAllow=localhost`, and a memory cap such as `MemoryMax=512M`. The
state directory holds the reader's X25519 recipient key, the key that encrypts
its state file and the state itself (consented connections with their API
keys, registered OAuth clients, pending requests and token hashes). Back it up
with the database; a restore cannot resurrect a revoked connection, because the
reader re-checks every connection against the Go registry at startup and drops
whatever is not `active`.

Self-hosters can run the reader as a container instead: `deploy/compose.yaml`
carries it as an optional service (`--profile mcp-http`) built from
`deploy/Dockerfile.mcp-http`, with a persistent volume for the state directory
and the same environment as the unit. The service joins the API container's
network namespace (`network_mode: service:api`) rather than the compose
bridge, because both relay guards accept only a loopback peer and Go accepts
only a loopback `WS_MCP_READER_URL`: the reader reaches the API at
`http://127.0.0.1:8090`, the API reaches the reader at
`WS_MCP_READER_URL=http://127.0.0.1:18093` (set in `.env`), and the `api`
service publishes `127.0.0.1:18093` on the host for the reverse proxy (the
reader listens on `0.0.0.0:18093` inside that namespace, because a published
port is delivered to the container's bridge address, not to its loopback).
One difference from the unit: host connections arrive through Docker's port
proxy, so the reader sees the bridge gateway as its peer, not loopback, and
therefore ignores `X-Forwarded-For`. Its per-address limits then count the
whole installation as one address (`/mcp/authorize` twenty a minute and ten
pending, `/mcp/authorize/complete` ten a minute); the limits keyed on
connection, client and token family are unaffected.

Rollback is not a symlink swap for this release. Migrations 0039 and 0040 add
`api_keys.expires_at` and the `mcp_connections` table, and the previous
executable refuses to start against a schema it does not know. To go back:
stop the reader, stop the API, run the down-step in one transaction
(`DROP TABLE mcp_connections; DROP INDEX api_keys_expiring; ALTER TABLE
api_keys DROP COLUMN expires_at; DELETE FROM schema_migrations WHERE version IN
(39, 40);`), then restore the previous executable and start it. Every consented
connection is lost; users approve again after a later roll-forward. Rehearse
the down-step against a copy before relying on it.

### Attested reader (Nitro Enclave)

The hosted connector at `https://mcp.wappie.thehappie.co/mcp` runs the same
reader inside an AWS Nitro Enclave: TLS ends inside it, its OAuth state and
relay secret open only inside it (KMS keys whose policy admits only released
images), and a browser checks which code it talks to before sealing anything
to it. A `metadata` connection there reads what the loopback reader above
reads. A `content` connection can also open message text, names and filenames
of its numbers, with a key that exists only in the enclave's memory; the
archive server enables it only with `WS_MCP_CONTENT_ENABLED=true`, and then
only in the workspaces whose owner turned text on, starting from
`WS_MCP_WORKSPACE_DEFAULT` (all in [MCP setup](mcp.md)). The
loopback reader above never accepts a content bundle. The contract (topology,
HMAC relay, endpoints, attestation, sealed state, log schema, content) is
[mcp-enclave.md](mcp-enclave.md). Self-hosted installations do not need it;
the loopback reader above keeps working unchanged.

What is public, so anyone can check a running reader:

- `deploy/enclave/Dockerfile`: the enclave image. Base images are pinned by
  digest, npm and cargo dependencies by lockfile, and every file time is
  clamped to `SOURCE_DATE_EPOCH` in a single-layer image, so two builds of one
  commit give the same filesystem, which is what PCR0 measures. The Alpine
  packages still come from the branch's current index, which is why each
  release also publishes the exact image by digest.
- `deploy/enclave/entrypoint.sh`: brings loopback up, bridges vsock to
  loopback with `socat`, and restarts Node in a loop with its output on
  `/dev/null` (the only output channel is a schema-checked log line over vsock).
- `deploy/enclave/nsm-attest/`: the Rust helper that asks the Nitro Secure
  Module for attestation documents.
- `deploy/enclave/build.sh` (on an arm64 host with Docker and `nitro-cli`):
  builds the image with the KMS key ARNs written into `constants.mjs`, the EIF,
  the key policies rendered from `deploy/enclave/kms/` and their hashes, and
  `measurements.json` (PCR0-2, EIF and image digests, `nitro-cli` version and
  blob hashes). Each release is published as `reader-v<version>` with those
  files.
- `tools/reader-verify/`: sends a fresh nonce to the reader's public
  `/attestation`, verifies the document against a release's
  `measurements.json`, and checks that the TLS connection ended inside that
  enclave. `tools/ct-watch/` watches Certificate Transparency for certificates
  the enclave did not attest.

```
make enclave-check      # the enclave package's tests
make enclave-image      # build and check the image on arm64 (no EIF; it refuses to boot without key ARNs)
make reader-verify      # the verifier CLI's and the CT monitor's tests
```

The parent host runs only byte pipes: haproxy in TCP mode (TLS ends in the
enclave; ALPN `acme-tls/1` goes to the enclave's certificate challenge
listener, everything else arrives with a PROXY v2 header), `vsock-proxy` with
an allowlist for KMS, the archive API and Let's Encrypt, and a log receiver
that drops any line outside the schema. Its units and runbook are part of the
private hosted product.

### Name in WhatsApp's Linked devices

New links are registered as `wappie`, with WhatsApp's desktop platform type.
The phone shows a companion of unknown type as "Other device" and drops its
name; the desktop type makes it show the name alone, without a browser label.
Only the name and the platform type differ from whatsmeow's defaults: the
history-sync request (`RequireFullSync=false` and the upstream history-sync
settings) and the QR code's client suffix are the same as before, so a new link
should receive the same recent history. Check this on the first test pairing.

Leave `WS_WA_DEVICE_NAME` unset. The retired values `whappie` and `whappie
cloud` (the managed runtime environment still sets the latter) keep loading:
the server uses `wappie` and logs one warning in its journal right after the
`starting` line, saying the setting is obsolete and can be removed. To act on
it, delete the line; do not change it to `wappie`. Releases before this one
accept only `whappie` or `whappie cloud` and would not start on a rollback,
while an unset value loads in every release. `wappie` itself is accepted, and
any other value is a configuration error.

The name is sent during registration, for both QR and code pairing. The optional
CLI `-display-name` / API `display_name` is a separate browser descriptor for code
pairing and keeps its required `Browser (OS)` format, such as `Chrome (Linux)`.

Existing links retain their registered name and type, still shown as "Other
device" or the old name: WhatsApp's reconnect payload does not resend these
device properties, and a restart or upgrade does not rename them. Only a new
pairing (unlink, then link the number again) shows `wappie`. This update does
not unlink or re-pair any number. Verify the new name on the phone after a new
pairing, on Android and on iOS, for QR and for code pairing; do not remove a
working link solely to apply a cosmetic change. Protocol details are covered by
the [pinned upstream registration and login payloads](https://github.com/tulir/whatsmeow/blob/f9f3b1a41006/store/clientpayload.go).

```
make build
make client-install client-check
make public-source
```

The source exporter uses explicit public roots, excludes private checkouts,
dependencies, generated assets and Git history, and refuses UI components or
secret configuration files. CI extracts that archive and builds it independently.
The public container copies only server/CLI binaries. Publish the SDK with its
own package metadata; inspect `npm pack --dry-run` before publishing.

### WhatsApp client version (405)

whatsmeow advertises the WhatsApp Web version compiled into it. When WhatsApp
stops accepting that version, every number goes offline with the status
reason "client version rejected by the server" and the log line
`Client outdated (405) connect failure`, and whatsmeow does not reconnect.
The fix is a build with a current whatsmeow.

Until that build is deployed, the server bridges the gap itself: after a 405
it fetches the web client's current version from web.whatsapp.com (at most
once every 10 minutes for the whole process, 20-second timeout), advertises
it if it is newer, and connects the refused numbers again, with a backoff of
one minute up to half an hour. It logs both versions. A start never fetches;
it always advertises the compiled-in version. If the web version is no newer,
the numbers stay offline and the log says that a whatsmeow upgrade is needed.

whatsmeow upgrades its own `whatsmeow_*` tables when the server starts. Check
the release notes for the store version before a rollback: a store upgraded
by a newer whatsmeow is still opened by an older one only while the
`compat` column of `whatsmeow_version` is no higher than the older build's
latest version. Store v16 (whatsmeow `f9f3b1a41006`) adds
`whatsmeow_chat_settings.wasa_root_secret_id` with compat 8, so the previous
build (store v15) opens it and ignores the column.

Migration 0061 (the platform's tokens) is applied with `wappie-api` and
`wappie-billing` both stopped, as 0057 was: it alters `users` and `devices`,
and a request of the billing service that holds one while it asks for the
other would deadlock with it, which fails the server's start or the request.
Start the billing service again once the new server is up.

### Number offline alerts

On 2026-12-07 at 23:23Z the owner's number went offline (WhatsApp answered
"Client outdated (405)") and nobody noticed for about 20 hours. Since then
the server mails the operator when a number it is supposed to keep connected
has not been online for 30 minutes (`internal/numalert`).

**On or off.** They are on when `WS_SECURITY_ALERT_EMAIL`, a mail server
(`WS_SMTP_ADDR`, `WS_MAIL_FROM`) and a state directory (the deletion
ledger's, `WS_DELETION_LEDGER`) are set, as the reader clock alerts
(`docs/mcp-enclave.md` §5.1), whether or not the assistant connector is on.
`WS_SECURITY_ALERT_EMAIL` needs `WS_PLATFORM_ISSUER` (`docs/platform-sign-in.md`),
so turning platform sign-in off also turns these alerts off.
Each serving start logs `number offline alerts on` (with the threshold and
the directory) or `number offline alerts off` with the reason, once. A
maintenance start runs no supervisor and logs neither.
`WS_NUMBER_OFFLINE_ALERT_AFTER` sets the threshold: whole minutes from `5m`
to `24h`, `30m` by default; anything else refuses the start.

**Which numbers.** The supervisor's pass, every 30 seconds, looks at every
live number: one in an active workspace whose capture is not stopped, not
deleted, not paused (by a person, a key, a move or a deletion), and paired
at least once. A number that was never linked, one mid-way through its first
pairing, a paused or deleted one and every number of a workspace that is not
active or whose storage stopped capture are not watched: they are stopped on
purpose. A logged-out or banned number is watched: it is not syncing, and it
needs somebody, so it is mailed like any other. A number is online while
this process holds it with an authenticated, connected client, or while
another process holds its device lock (its last claim said so) and its row
says online.

**Episodes.** The first pass that sees a live number not online opens its
episode; the first that sees it online closes it. An episode still open at
the threshold is mailed once, and its close is mailed once more ("back
online"). An episode that closes before the threshold mails nothing. A
number that stops being live (paused, deleted, its workspace stopped) ends
its episode with no mail. A pass that cannot read a workspace's numbers (its
device list or its capture check failed, other than a storage stop) leaves
their episodes as they are. The count starts when this server first saw the
number not online: a number that does not connect after a restart counts
from the first pass after the start, about 30 seconds in, and an episode
open before a restart keeps its start, so the downtime counts.

**The mail.** To `WS_SECURITY_ALERT_EMAIL` alone. The subject is `Wappie: a
number has been offline for 30 minutes` (or `Wappie: N numbers have been
offline for 30 minutes`), and `Wappie: a number is back online` (or `N
numbers are back online`). Each number is named by its `device` id and its
`workspace` id, with its `state` (the device status: `offline`,
`logged_out`, `banned`, `pairing`, ...; never `online`, since a row a stop
left saying online is named `offline`), a `reason` word and `offline since`
(UTC); the back-online mail has `online again` and `minutes offline`
instead. Each reason named is followed by what it means and what to do. The
mail ends with `server:` (`WS_APP_URL`) and the time. It never carries a
phone number, a JID, a push name, a label or a message: the mailer refuses
any id that is not a UUID and any state or reason that is not one of its
fixed words. The reasons:

| Reason | When |
|---|---|
| `client_outdated` | WhatsApp refused the client version (405), at a start or on a reconnect of a running number; the server looks for a newer one ("WhatsApp client version (405)" above) |
| `logged_out` | unlinked from the phone; link it again from the console |
| `session_missing` | the session is gone from the store; link it again |
| `banned` | temporarily banned by WhatsApp; Wappie stops supervising it and does not reconnect it when the ban lifts, and there is no console resume or relink for a banned number today |
| `replaced` | another session with the same credentials replaced this one |
| `disconnected` | held here, the connection dropped and has not come back |
| `not_connected` | this server holds no connection for it: its start failed or keeps failing, or another process holds its lock (`supervise: could not start device` or `device status` lines) |
| `connecting` | paired, and connecting since without coming online |
| `unknown` | none of the above |

**Limits and state.** All the numbers due on one pass go in one mail, and
each kind (offline, back online) goes at most once every 5 minutes: numbers
that fall due meanwhile wait for the next. Per number that is at most one
offline and one back-online mail per episode, and an episode lasts at least
the threshold before its first mail. The state is `number-alerts.json` in
the ledger's directory (`/var/lib/wappie` by default), mode 0600, written
atomically under a `flock` on `number-alerts.lock` beside it, and only when
a pass changes something. Each mail is claimed in it **before** it is sent,
so a restart never mails an episode twice and never loses one; a crash
between the claim and the send loses that mail rather than sending it
twice, and a shutdown does not cut a claimed send short. A send that fails
gives its claim back and is tried again at most every 10 minutes. A file that is not this state stops the mail, with a
WARN at most every 10 minutes, and is never overwritten; move it aside to
start over. The mail is sent from the supervisor's goroutine, so a slow
mail server delays that pass by up to 20 seconds (the offline and the
back-online mail of one pass share that budget).

**Logs.** `event=number_alert` lines with the device and workspace ids, the
state, the reason and the since-time: `number not online; its offline
episode opened`, `number back online before its alert`, `number back online
after its alert`, `number no longer live; its offline episode ended with no
mail`, and per mailed number `number alert` with `kind=offline|online` and
`outcome=sent|failed`.

Known gaps: nothing is mailed while wappie-api itself or the mail server is
down, as for the reader clock alerts; and the 30-second pass does not see a
number that drops and comes back between two passes, which is not an outage
worth a mail.

### Contract hold alerts

A removal the platform's document asks for, or that an operator makes by
hand, is **held** when deleting the person's keys could not be undone
([what enforce adds](contract.md#what-enforce-adds)). The person is out, and
only an operator ends the hold, so the server mails the operator about it
(`internal/holdalert`).

**On or off.** As the [number offline alerts](#number-offline-alerts): on
when `WS_SECURITY_ALERT_EMAIL`, a mail server and `WS_DELETION_LEDGER` are
set. Each serving start logs `contract hold alerts on` (with the directory)
or `contract hold alerts off` with the reason, once; a maintenance start
logs neither and mails nothing. They look at the holds every minute **in
every mode** of the contract, so a hold still alerts after the way back to
`observe`. With no hold there is no mail.

**When.**

| Mail | When |
|---|---|
| a removal is held | once the hold is open for 5 minutes |
| a removal is still held | every 24 hours while it is open |
| a held removal ended | once, for a hold whose first mail went |

A hold that ends before its first mail mails nothing, and nor does one whose
workspace is deleted. All the holds due at once go in one mail, and each of
the three kinds goes at most once every 5 minutes.

**The mail.** To `WS_SECURITY_ALERT_EMAIL` alone. Each hold is named by its
`hold` id, its `workspace` id and the person's `sub`, with why it is held
(`strands`, `last_owner`, `unsettled`), when it opened, how many numbers and
keys it keeps, whether another person has every key by the rows, and whether
the platform was told. It says what `contract holds release` and `contract
holds lift` each do, and how to record that the platform was told
([by hand](contract.md#by-hand)). It never carries a name, an address, a
phone number or a device: the mailer refuses any id that is not a UUID and
any reason that is not one of those words.

**State.** `hold-alerts.json` in the ledger's directory, mode 0600, under a
`flock` on `hold-alerts.lock` beside it, holds only when each hold was
mailed. As with the number offline alerts, a mail is claimed there **before**
it is sent, so a crash between the two loses that mail rather than sending
it twice; a send that fails gives its claim back and is tried again after 10
minutes; and a file that is not this state stops the mail, with a WARN at
most every 10 minutes, and is never overwritten.

**Logs.** `event=hold_alert` lines: per hold mailed `hold alert`, with
`kind=open|reminder|closed` and `outcome=sent|failed`; WARN `contract hold
alerts: could not read the holds`, once for a run of them. The mail is not
the only way to hear: `contract status --check`, which the daily job runs,
finds an open hold, and one the platform was not told of, with the mail off
too.

### Contract closing alerts

A person who closes their account at the platform has it deleted here within
30 days, and only after an operator approved it
([closing an account](contract.md#closing-an-account)). So the server mails
the operator about each closing until it is over (`internal/closingalert`).

**On or off.** As the [contract hold alerts](#contract-hold-alerts), and in
the same directory. Each serving start logs `contract closing alerts on`
(with the directory) or `contract closing alerts off` with the reason, once; a
maintenance start logs neither and mails nothing. They look at the closings
every minute **in every mode** of the contract. While a closing is open and
they are off, `contract status --check` says so.

**When.** Every subject begins with `Wappie closing: `, and each mail is about
one closing.

| Kind | Subject | When |
|---|---|---|
| `waits` | waits for approval, N days left | 5 minutes after it was confirmed, then every 24 hours |
| `late` | LATE, N days left; past them, LATE, the 30 days are over | every 24 hours from day 21, while it is not approved |
| `unfinished` | approved and not finished | every 24 hours from 2 hours past its date |
| `unconfirmed` | not confirmed | every 24 hours once first seen 24 hours ago |
| `stopped` | stopped, the mode is observe (or off) | every 24 hours below `enforce`, also for a closed document with no closing recorded |
| `cancelled` | cancelled, and the platform still says closed | every 24 hours from 24 hours after the cancel |
| `forgotten` | forgotten and not unsubscribed | every 24 hours from 24 hours after the account was deleted here |
| `ended` | ended | once: deleted here, cancelled, or the platform answered something else |

A closing that ended before these alerts first saw it mails no end.

**The mail.** To `WS_SECURITY_ALERT_EMAIL` alone. It names the `sub`, the
workspace's id, where the closing stands, its times, the days left, how many
numbers are purged and how many are deleted and not purged yet, and from the
first mail what already stops it
and does not go away by itself: live billing, an open hold, files no row
names. A closing past its date names every
[blocker](contract.md#closing-an-account), or says that none is seen from here
and the server's log has why. It names each number the person had deleted that
goes before the closing's date, and when. One whose document no longer says
closed says that in place of the days left, and one of which only the account
is left says so. With an open hold it says what
becomes of the history that hold keeps. An end names each number left half
purged, and each still deleted and held back, as after a rollback to a release
that knows no closing, with the command that gives them back. It gives the commands that show the closing and cancel it, and never
one that approves. It carries no name, address, phone number or label: the
mailer refuses any id that is not a UUID and any word that is not one of its
own.

**State.** `closing-alerts.json` in the ledger's directory, mode 0600, under a
`flock` on `closing-alerts.lock` beside it, holds each closing by its `sub`,
with its workspace's id until the account is deleted, and when each kind was
mailed, until the closing is over. It is claimed, given back and never
overwritten as the hold alerts' is.

**Logs.** `event=closing_alert` lines: per mail `closing alert`, with its
`kind` and `outcome=sent|failed`; WARN `contract closing alerts: could not
read the closings`, once for a run of them, and `contract closing alerts:
could not read a closing's blockers`, whose mail goes and says so.

### Backup-age alert

`whatserverd backup-alert` mails the operator when the newest backup off the
host is too old, or when none is known (`internal/backupalert`). The server
does not run it: the host's daily prune does, on each run, since only root
can read the uploader's records there. It opens no database.

```
whatserverd backup-alert -newest 20261227T052000Z
whatserverd backup-alert -none
whatserverd backup-alert -newest 20261230T010000Z -missed 20261227T052000Z -low
```

`-newest` is the stamp of the newest snapshot known to be whole off the host,
and `-none` says that none is. A copy is late once it is over 8 days old: the
week between two, and a day for the push and the prune.

`-missed` is the stamp of a copy on the host, whole or cut, that did not go off
it and will not any more, or `none`; `-low` says that the disk has no room for
two more weekly copies. Either is mailed though the newest copy is young: a
release's copy that went hides a weekly one that did not, and what stays fills
the disk. The prune gives `-missed` for a copy of the last 8 days.

| Exit | It prints | What happened |
|---|---|---|
| `0` | `backup-alert: the newest off-host copy is 6 days old` | it is not late |
| `0` | `backup-alert: sent, the newest is 9 days old`, or `backup-alert: sent, no off-host copy is known` | the mail went |
| `0` | `backup-alert: sent, a copy did not go off the host`, or `backup-alert: sent, the disk has little room for copies`, or both | it is not late, and the mail went for that |
| `0` | `backup-alert: late, already mailed in the last 23 hours` | it is late, and no second mail went; the others say the same of theirs |
| `1` | why, on stderr | the mail is off, its state cannot be read or written, the mail did not go, or the stamp is over an hour in the future, which is never read as a fresh copy |
| `2` | why, on stderr | bad arguments; a release without this command also ends in `2`, but says `unknown command "backup-alert` |

**On or off.** As the [number offline alerts](#number-offline-alerts): on when
`WS_SECURITY_ALERT_EMAIL`, a mail server and `WS_DELETION_LEDGER` are set. With
them off, or with a state it cannot read, it ends in `1` even while nothing is
late, so the prune says so before a mail is needed.

**The mail.** To `WS_SECURITY_ALERT_EMAIL` alone, at most once per 23 hours.
The subject is `Wappie backup: the off-host copy is N days old` or `Wappie
backup: no off-host copy is known`; when that is well, `Wappie backup: a copy
did not go off the host` or `Wappie backup: the disk has little room for
copies`. It says when that copy was taken, its age,
the server's address and where to look (`journalctl --namespace=+wappie -u wappie-backup -u
wappie-backup-push`), and never a bucket or a path on the host.

**State.** `backup-alert.json` in the ledger's directory, mode 0600, under a
`flock` on `backup-alert.lock` beside it, holds only when the last mail went.
The mail is claimed there **before** it is sent, so a crash between the two
loses that day's mail rather than sending it twice; a send that fails gives
the claim back, and the next run tries again. A file that is not this state
stops the mail and is never overwritten.

By hand, run it as the service user with the service's environment, or the
files it makes are root's and the prune's own run cannot use them:

```sh
sudo systemd-run --wait --pipe --collect -p User=wappie \
  -p EnvironmentFile=/opt/wappie/runtime.env -p WorkingDirectory=/opt/wappie/release \
  /opt/wappie/release/bin/whatserverd backup-alert -newest STAMP -missed none
```

**What it does not see.** A Sunday copy that fails is mailed on Tuesday: the
one before it is 8 days old only during Monday, after that day's prune. If the
host or the prune's timer is down, nobody mails.

## Private hosted product

The private `wappie-cloud` checkout owns `web/`, UI tests, billing, deployment
files and the hosted build pipeline. It is developed at `commercial/` inside a
compatible core checkout; this directory is ignored by public Git. Its own
Makefile and CI install dependencies, verify Go/UI tests and build the hosted
app. CI's `WAPPIE_CORE_REF` must identify the matching public core revision.

The private release script accepts only built assets and explicit binaries,
refuses source maps, and requires a new destination so the previous artifact
remains available. Existing URLs and archive formats remain unchanged. The
hosted operations guide is in the private repository's `docs/deployment.md`;
its remote MCP runbook (reader key rotation, backup and restore, the schema
down-step and lifting the proxy's rate-limit dry run) is private as well, while
the [connector layout above](#remote-mcp-connector) is the same for both. The
attested reader's parent-host units and runbook are private too; its image,
build and verifier are the public ones described above.

## Enabling external clients

Configure each remote installation with the exact allowed app origins:

```
WS_BROWSER_ORIGINS=https://app.wappie.thehappie.co
```

HTTP, WebSocket, media and calling use the same policy. Non-browser clients still
use ordinary credentials. Discovery is public, but archive endpoints are not.
See [external clients](external-clients.md).

## Storage rollout

Migration 0034 introduces versioned persistent accounting with unlimited policy
by default. Apply and measure existing workspaces before setting a limit. Use
`whatserverd storage -tenant UUID -reconcile` for a measured baseline. Configure
hosted packages in the private catalog; an external installation sets its own
policy and is not charged Wappie storage. See [storage](storage.md).

Retain a matching previous private artifact and database/object backups before
rollout. Database migrations are forward-only, except for the documented
down-steps, such as the [remote MCP one](#remote-mcp-connector),
[0050's](#rolling-back-below-0050), [0051's](#rolling-back-below-0051), [0052's](#rolling-back-below-0052), [0053's](#rolling-back-below-0053), [0054's](#rolling-back-below-0054), [0055's](#rolling-back-below-0055), [0056's](#rolling-back-below-0056), [0057's](#rolling-back-below-0057), [0058's](#rolling-back-below-0058), [0059's](#rolling-back-below-0059), [0060's](#rolling-back-below-0060) and [0061's](#rolling-back-below-0061); verify old binary compatibility
before reverting an executable. Do not restore an older archive over newer
messages. Restore backups into separate storage when testing rollback. Never
run two runtimes against the same WhatsApp session. No archive migration or
re-pairing is necessary for frontend extraction.

## Former members' addresses

The hourly janitor of every server process deletes the email address a
workspace keeps of a person who left it, 13 months after they last left
([a former member's address](accounts-workspaces.md#a-former-members-address)).
There is nothing to configure. A pass that deletes any logs INFO "former
members' addresses deleted" with the workspace and how many, never whose.

## Ended API keys

The hourly pass of every server process deletes an API key 13 months after
its end: its revocation or its expiry, whichever came first. It does so on
every installation, whatever the token mode, once Wappie's clock and the
database's both say the 13 months have passed. The key's MCP connection goes
with it, with the connection's chats, send ledger, usage counts and notices.
An AI integration's results stay, and no longer name it. A key whose
connection has not ended (its status live and its expiry ahead) is kept,
and the pass logs the WARN "ended api keys kept: their connection has not
ended" with a count; a key and its connection end together, so look into
it. A connection past its expiry has ended, whatever its status says: where
MCP is off, no pass marks it expired. The INFO line "api keys deleted"
gives counts by origin, never a prefix.

A key also stays while Wappie needs it to find a service account that waits to
be removed: an old local MCP token's standing account, until a person holds
the key of its numbers, or an account that is no member any more and still
holds a number's key that no person has. Such a key serves nothing and is in
no count. Give a person the number's key: the next pass removes the account
(or its key of the number), and then the ended key.

A restore of the database brings back the keys deleted since its snapshot,
and the next pass deletes them again. Rolling back below 0061 leaves them
deleted.

## Deleted numbers and the deletion ledger

Migration 0050 keeps a deleted number 30 days, recoverable by an owner, and
then purges it ([device lifecycle](devices.md#deletion-and-recovery)). The
hourly janitor of every server process does the purge, in every workspace
whatever its status. An owner may bring the date to now from the console
(`POST /v1/devices/{id}/purge`, [purging at once](devices.md#purging-at-once)):
nothing is deleted in the request, and the janitor's next pass purges the
number as any due one, so it ends within about an hour, and not while
`WS_DELETED_NUMBER_PURGE=hold`. The ledger has no line for the new date: a
restore replayed before the purge ended, whether or not its snapshot has
that request, brings the number back with its deletion's own 30-day date, or
7 days from the replay if that is later, and the owner purges it again. Every
deletion, recovery, purge and move to Personal is also appended to the
**deletion ledger**, a file outside the database that a restore
replays over an older snapshot, so that no number deleted, purged or moved
since the snapshot comes back as it was. The events behind
it are described in [item events](item-events.md).

**The file.** `WS_DELETION_LEDGER`, by default
`/var/lib/wappie/deletion-ledger.jsonl`. Put it on a persistent path that is
in the host's backups and off-host copies, writable by the server's user
alone, and delete its copies before they are 90 days old, as the backups'.
In `deploy/compose.yaml` it is the named volume `deletion-ledger`, mounted
on `/var/lib/wappie`, which `deploy/Dockerfile` creates 0700 for uid 10001:
back that volume up with the database. One JSON line per event:
`{v, event_id, type, workspace_id, device_id, deleted_at, purge_after,
deleted_by, to_workspace_id, occurred_at}`, every key present and null when
it does not apply, times in UTC. It holds no label, no phone number and no
content; `deleted_by` is the local id of the owner who deleted. The server
creates it with mode 0600 and appends with `O_APPEND`, syncing the file (and
its directory when it creates it) before it marks the events exported, so
the export is at least once: a line may appear twice, never zero times.
Export and compaction hold an exclusive lock on `<ledger>.lock` beside it.

- **When it is written.** After each delete, recovery and move, before the
  reply; after each purge; at every hourly pass; and by
  `whatserverd deletions export-ledger`. A failed write logs ERROR
  "deletion ledger export failed" and leaves the events for the next export.
- **At start.** In prod, serve checks the file right after its setup and
  before its "starting" line. It logs INFO "deletion ledger writable" with
  the path, creating the file when it is missing, or ERROR "deletion ledger
  not writable" with the path and the error, and starts anyway: nothing is
  lost while the file cannot be written, and only a restore reads it.
- **Compaction.** Once a day each process drops the lines of every number
  whose newest line is older than 93 days: backups are deleted before they
  are 90 days old (decision 0027), and three days of slack cover a host or
  an off-host copy whose expiry ran late. It writes the kept lines beside
  the ledger, syncs them and renames them over it.
- **The hosted unit** gets its directory from systemd: `StateDirectory=wappie`
  and `StateDirectoryMode=0700` in `wappie-api.service` (or the pilot's
  drop-in), which keeps `/var/lib/wappie` writable under
  `ProtectSystem=strict`.

**The purge**, at each hourly pass, within a 15-minute budget of its own:
at most 5 numbers per workspace, starting each pass one workspace further
on, in short transactions of at most 2000 rows per table. A number a client
or a logout still holds waits for the next pass. Rows, keys, grants and any
WhatsApp session left by an unconfirmed logout (removed by its fingerprint,
never logged out) go on schedule; an attachment object whose delete fails
stays in storage, still charged, for the orphan pass. Each object delete is
bounded at 10 seconds, and after 3 failures in a row the rest of the pass
leaves them to the orphan pass (WARN "object deletes keep failing"). A
finished purge logs INFO "number purged" with its counts. The janitor warns
of a number more than 2 hours past its date ("a deleted number is overdue
for its purge") and of a pass that ran out of its budget.

**The valve.** `WS_DELETED_NUMBER_PURGE=hold` (default `on`) stops every
purge for an incident, and each pass logs WARN "deleted-number purges are
held" with the number due. It is never a way to keep a number past its 30
days: a suspended or closed workspace's numbers are purged on their date
too. It also stops the last step of a [closing](contract.md#closing-an-account):
nobody is taken out of another workspace or forgotten while it is set.

### Operator commands

```
whatserverd devices list-deleted [-tenant ID]
whatserverd devices purge-deleted [-tenant ID] [-device ID [-now]]
whatserverd deletions export-ledger
whatserverd deletions replay -ledger FILE -snapshot-time STAMP [-dry-run] [-ledger-adds-nothing] [-leave-excluded ID]...
```

None of the four migrates. Each refuses a database whose schema is not
exactly this binary's, so a dry run over a restored snapshot changes
nothing and the export can run before a down-step. Run them as the server's
user, with its configuration, so they can write the ledger, and from the
server's own working directory (the cloud's unit has
`WorkingDirectory=/opt/wappie/release`). Every `whatserverd` command reads a
`.env` from its working directory: a missing one is ignored, but one the
user cannot read stops the command before it does anything, with
`config: open .env: permission denied`. A deployment that keeps a
root-only `.env` beside its releases, as the cloud's compose file does in
`/opt/wappie`, must therefore never run a command from there, for example:

```
sudo systemd-run --uid=wappie --gid=wappie --pipe --wait \
  -p EnvironmentFile=/opt/wappie/runtime.env -p WorkingDirectory=/opt/wappie/release \
  /opt/wappie/release/bin/whatserverd devices list-deleted
```

`whatserverd`
serves only with no arguments or with `serve` and the flags it knows
(`-maintenance`, `-allow`; see "Maintenance start" below): any other
command, a flag of `serve` it does not know, or a `devices` or `deletions`
subcommand that it does not know prints the command list and exits 2, so a
mistyped command never starts a server whose first janitor pass would purge.

- `devices list-deleted` lists each deleted number of every workspace (or
  one) by id: when it was deleted, when it is purged, its state
  (`recoverable`, `due`, `overdue by …`, `purging`), its status, and whether
  a WhatsApp session is left. Never a name or a phone number. It ends with
  whether this user can write the ledger. A number of a closing account
  `waits for the closing's approval`, and its date reads `held` when the
  closing deleted it; one whose purge had begun when its closing ended is
  `half purged`, and stays so until a `purge-deleted -device ID -now` or its
  owner's purge at once.
- `devices purge-deleted` purges the due numbers of every workspace (or
  one), as the janitor does. With `-device` it purges that number if it is
  due; `-now` purges it before its date, only with its owner's agreement.
  Its record then says it was purged early. A number of a closing account is
  not purged before an operator approved the closing, not even with `-now`,
  nor while its WhatsApp logout has attempts left. One that a restore left
  held back in a team, or anywhere with no closing, has had no logout tried:
  while its WhatsApp session is there, `-now` makes it due, says so and exits
  non-zero, and the running server logs it out, once an hour and 3 times at
  most, and then purges it; with `WS_DELETED_NUMBER_PURGE=hold`, the same
  command said again after the logout does. A purge that removes a session no
  logout was confirmed for says that the phone may still list Wappie under
  Linked devices, where only its person can remove it.
- `deletions export-ledger` appends every workspace's unexported events.
- `deletions replay` is the restore's step below.

### Rehearsing a purge

Nothing advances a deleted number's date, so a rehearsal or a deploy's
smoke test makes its own test number due and runs the due path, exactly as
the janitor runs it. Only on a test number, with its owner's agreement: the
number is purged at once. As the server's database role, in one
transaction, with the two settings the store's own scope sets (a role that
bypasses row-level security does not need them):

```sh
psql "$WS_POSTGRES_DSN" -v ON_ERROR_STOP=1 -v tenant=WORKSPACE_ID -v device=NUMBER_ID <<'SQL'
BEGIN;
SELECT set_config('app.tenant_id', :'tenant', true), set_config('app.device_quarantine', 'on', true);
UPDATE devices SET purge_after = clock_timestamp() - interval '1 minute'
 WHERE id = :'device' AND deleted_at IS NOT NULL AND purge_started_at IS NULL;
COMMIT;
SQL
whatserverd devices purge-deleted -tenant WORKSPACE_ID
```

The update says `UPDATE 1`; `UPDATE 0` is a number that is not deleted, not
in that workspace, or already being purged. The command prints
`purged NUMBER_ID in WORKSPACE_ID: …` and logs INFO "number purged"; the
workspace's `item_events` gain a `purged` row and the ledger a `purged`
line, whose `purge_after` is the backdated one (a replay accepts that). If
the running server's hourly pass purged the number first, its "number
purged" line is in that server's log instead.

### Maintenance start

```
whatserverd serve -maintenance [-allow NAME]...
```

A start for the window of a data change (the owner's-data procedure's
step 8, after the snapshot and before the second one), when something
must be served while nothing is captured: a person signs in, reads the
numbers, the chats and the messages, and runs the key page's checks,
which open the keys and grants they hold in their own browser. It replaces
the interim of pausing every number. Next to a normal start it:

- **migrates nothing.** Like the commands above, it refuses a database
  whose schema is not exactly this binary's; a change that migrates
  migrates first, with `whatserverd tenants`. whatsmeow's session store is
  opened without upgrading its tables.
- **captures nothing.** No number is resumed and no supervisor runs, so no
  WhatsApp session is claimed and no device row changes; no call service.
- **starts no worker.** No attachment, picture or history worker, no
  deletion or archive-key listener, no janitor (so nothing is purged,
  whatever `WS_DELETED_NUMBER_PURGE` says), no contact, group or LID
  backfill, no start's read check, and no contract leader (no feed, round
  or sweep; sign-in still asks the contract through its transport). With the
  contract at `enforce` no document is applied either: a sign-in stores the
  person's, and is refused (`503 memberships_unconfirmed`) when applying it
  would change anything; everyone else signs in. The start says at WARN how
  many documents wait, and the next normal start applies them. Open no window
  while some do.
- **writes no object.** The object store is opened read-only: the bucket
  is checked, never created, and every put or delete is refused in the
  process.
- **turns MCP and API keys off.** The connector and the AI routes are not
  mounted whatever `WS_MCP_ENABLED` says, and discovery advertises none of
  them; the socket refuses a hello with an API key (`maintenance`), and
  over HTTP a request whose bearer is an API key is answered `503`
  `{"code":"maintenance",…}` before any handler, a read included: never
  the `401` of a revoked key, so a client keeps its key for after the
  window. The REST and attachment routes take a person's session only.
- **refuses writes.** Over HTTP, a GET, HEAD or OPTIONS goes through, and
  of the other methods only the sign-in routes: `/v1/auth/challenge`,
  `login`, `logout`, `passkeys/login/options` and `/finish`,
  `platform/session`, `workspaces/session`, and the step-ups
  (`step-up/passkey/options`, `step-up/passkey`, `step-up/password`,
  `platform/step-up/start` and `/finish`). They write the person's session
  and, through the platform, the account's pinned key and e-mail (and, with
  the contract on, its last error class); nothing of a number. Every other
  write (sign-up, invitations, workspaces, settings, permissions, storage
  actions, uploads) answers `503` `{"code":"maintenance",…}` before any
  handler runs. On the socket only
  the reads answer (`ping`, `devices.list`, `users.list`, `subscribe`,
  `contacts.list`, `chats.list`, `chat.page`, `message.history`,
  `message.get`, `keys.get`, `devices.stats`, `device.info`,
  `apikeys.list`, `grants.list`); every other frame, `contacts.resolve`
  and `contacts.avatar` included (both write contact rows), is answered
  error `maintenance`.

**The declared change.** `-allow NAME` lets one declared write through, for
a person's session only, by its name in the binary's own list
(`maintenanceWrites` in `cmd/whatserverd/maintenance.go`), which names the
frames and routes it needs. The list is empty: a slice whose change needs
a person to write in the window adds its write there, under the name its
kit's manifest declares, with a test that it is refused without `-allow`.
`-allow` without `-maintenance`, or a name the list does not have, stops
the start with exit status 2, as a mistyped flag does.

**How it shows.** The log says at the start, at WARN, `MAINTENANCE START:
…` with `maintenance=true` and `allowed=[…]`. Every HTTP answer, `/healthz`,
`/readyz` and `/metrics` included (on their own listener too), carries the
header `Wappie-Maintenance: on`, and `/v1/discovery` and `/.well-known/wappie`
carry `"maintenance": true` (absent on a normal start). `/readyz` answers
`200` as usual, so a kit that waits for it waits the same way.

Run it with the server's configuration, as the server's user, with
`wappie-api` stopped: never beside a normal start, though it claims no
session. It runs the contract's client and holds its secret, so it takes
what `wappie-api` has from its unit and its drop-ins: the
`platform-contract` group (the socket is `root:platform-contract` 0660;
without it every contract call fails and sign-in falls back to what it
holds), no core dump, the ledger's directory and the same protections. On
the cloud host, for example:

```
sudo systemctl stop wappie-api
sudo systemd-run --unit=wappie-maintenance --collect --uid=wappie --gid=wappie \
  -p SupplementaryGroups=platform-contract -p LimitCORE=0 \
  -p StateDirectory=wappie -p StateDirectoryMode=0700 \
  -p NoNewPrivileges=true -p PrivateTmp=true -p ProtectSystem=strict \
  -p ProtectHome=true -p ProtectKernelTunables=true -p ProtectKernelModules=true \
  -p ProtectControlGroups=true -p RestrictSUIDSGID=true -p UMask=0077 \
  -p EnvironmentFile=/opt/wappie/runtime.env -p WorkingDirectory=/opt/wappie/release \
  /opt/wappie/release/bin/whatserverd serve -maintenance
# ... the check; then
sudo systemctl stop wappie-maintenance
```

Compare the properties with `systemctl cat wappie-api` first: the unit
file is the reference, and a host whose unit has no `platform-contract`
drop-in (no such group yet) leaves out `SupplementaryGroups`, which would
fail the start (216/GROUP). `--collect` lets a failed run go, so the name
can be used again without `systemctl reset-failed`. A transient unit ends
with the window: nothing in `runtime.env` or the unit file changes, so the
next `systemctl start wappie-api` is a normal start. Start it normally only at the procedure's step 12, after the second
snapshot.

### Restoring a backup

A snapshot is older than the ledger. Restore it like this, with the server
stopped:

1. **The database and the objects**, as usual.
2. **The ledger.** Never overwrite a ledger that survived on the host: use
   it. Otherwise use the newest off-host copy. Use the copy inside the
   snapshot being restored only when nothing newer exists: it is as old as
   the database and adds nothing. Put it back owned by the server's user,
   mode 0600.
3. **Migrations.** If the snapshot's schema is older than the binary's,
   migrate first, on its own: any command other than the four above and
   `serve -maintenance` migrates as it starts, and `whatserverd tenants`
   changes nothing else.
   The replay never migrates.
4. **The replay**, before the server starts, as the server's user:
   `whatserverd deletions replay -ledger FILE -snapshot-time STAMP`, where
   `STAMP` is the snapshot's own time (`YYYYMMDDTHHMMSSZ`, a backup
   directory's name, or RFC 3339). Run it with `-dry-run` first: that runs
   every step in its real transaction and rolls it back, so it reports the
   same changes and refusals and changes nothing (sequences may advance).
   - It prints the time of the ledger's newest line beside the later of the
     snapshot's time and the restored database's newest ledgered event, and
     refuses a ledger that adds nothing (most likely the snapshot's own
     copy) unless `-ledger-adds-nothing` says that is the one to use.
   - It folds each number's lines by cause, never by time: a deletion,
     and its purge, is undone exactly when a `recovered` line names its
     `deleted_at`; a `purged` line not undone so is final. Only the end of a
     closing over a restored copy lets a number the ledger says was purged
     come back. A torn last line (a crash) is skipped and reported; a
     damaged line before valid ones, a `deleted` line whose `purge_after` is
     not its `deleted_at` plus 30 days, or two deletions left unreversed
     stop it before anything changes.
   - It looks for each number in every workspace. A number found in another
     workspace than its ledger says (a snapshot from before a move to
     Personal) makes it refuse; `-leave-excluded ID` excludes that number
     where it is instead (with the ledger's dates, or now and 30 days on for
     a number the ledger has as live). The refusal says which of the three the
     ledger has it as: `LIVE`, `deleted` or `purged`. A live one is deleted
     by the flag, and is purged unless step 6 is done. A copy that has such a
     live number deleted, by a deletion the ledger says was recovered or on a date less than 7 days away, gives it the
     new dates too: the old ones would soon purge it. One that an
     account's closing deleted is held back there, with no
     date: it is in a team, where no closing and no approval reaches it. An
     owner of the team recovers it, or `whatserverd devices purge-deleted
     -device ID -now` purges it, once it is logged out of WhatsApp; until then
     `contract closings` lists it and `contract status --check` counts it.
   - A number whose purge had started in the snapshot, under a deletion that is
     not the ledger's (it was recovered since), makes it refuse too, whether the
     ledger has the number as live or as deleted again: part of its archive
     is gone from this copy, so it is not recovered, and no other number is
     replayed meanwhile. That comes of a copy taken after an earlier restore.
     The way out is a snapshot from before that purge, the only place that has
     the number whole, or, for this copy, `-leave-excluded ID`, and everything
     else is replayed. One deleted again is excluded by that deletion, purged on
     its date, and nobody can recover it. For one the ledger has as live, what is
     left is held back under a new deletion, and after the replay
     `whatserverd devices purge-deleted -device ID -now` purges it.
     Never run that before the replay: the ledger would have the purge as
     undone, and the next restore would bring the number back. With a closing of
     its account open in the copy, the purge waits for its approval.
   - A number in no workspace is reported as `missing`, with what the ledger
     has it as, and skipped: `purged`, or linked after the snapshot. But one
     that the ledger has as `LIVE` or `deleted` after a purge that was undone
     makes it refuse: the snapshot is from between that purge and the restore
     that brought the number back, and has nothing of it. Restore a snapshot
     from before that purge, or pass `-leave-excluded ID` to go on without the
     number: its history is lost once no such snapshot is left.
   - Then, per workspace in one transaction, every exclusion and purge
     before any recovery. A number the ledger says is deleted is excluded
     again with the ledger's dates, off every restricted key, its assistant
     connections ended. Its date is never earlier than its own 30 days, also
     when the copy has one that is, from an approval or a purge at once. It has
     at least 7 days from the replay to be recovered too, in a team or in
     Personal: the ledger may be an off-host copy that lacks its recovery, and
     has no line of the days that the end of a closing gives. The report says
     `7 days from this replay` for one whose 30 days end sooner, and a replay run again counts them again. One an
     account's [closing](contract.md#closing-an-account) deleted is held back
     instead, whatever its date, also one that the copy has on a date from an
     approval or a purge at once: the copy may know nothing of the closing,
     and it is purged only once the closing is recorded and approved again.
     Every open closing in the copy loses its confirmation and its approval,
     which the report counts: it may have been cancelled since. One it says
     was purged is excluded and left due, by whoever had deleted it, so the
     first janitor pass purges it. One it says was recovered is recovered with
     no window or capacity check, and a workspace left over its plan is
     reported. A recovery that cannot apply (the phone is linked again as
     another number) refuses, and that workspace's transaction rolls back.
   - Its report names every number left deleted: the ones it changed, then
     `stays_excluded`, as the copy already had it, and `kept`, by a deletion the
     ledger does not have, each with the date of its purge, and `due` for one
     that the first pass purges: one the ledger says was purged, or one whose
     date is over. It says `its purge had started` of every one
     that nobody can recover for that. And it says `the ledger has it LIVE` of
     every one that is deleted here alone, by this replay or by an earlier one:
     its history is purged on that date unless somebody acts (step 6). Read that
     list before the server starts, and keep it: an owner recovers a number only
     before its date.
   - It sends no notice. Each change writes its event row with the ledger
     line's own `event_id`, marked ledgered and replayed, so it can run
     again.
   - Whatever stops it (a refusal, a missing or damaged ledger, one that
     adds nothing, a flag it cannot read), its error ends with `do not start
     wappie-api`, and it exits non-zero.
5. **Start the server**, with `WS_DELETED_NUMBER_PURGE=hold` when an account
   was ever closed at the platform or the copy's contract is on:
   [Restoring with the contract](#restoring-with-the-contract) says when to take
   it off.
6. **Recover each number the report has as `LIVE`**, before the date on its
   line. Only the report says so: no notice is sent. An owner of the workspace the
   line names recovers it in the console. If the line says to move it again,
   the person it belongs to then [moves it to
   Personal](device-personal-transfer.md): until then whoever could read it in
   the snapshot can again, and the next replay refuses it if it stays. One whose `purge had
   started` cannot be recovered: only the earlier snapshot has it.

A snapshot taken while a number was deleted keeps its `purge_after`, or gets
the later one above from the replay, and the janitor purges it then. If the
host is lost, what was done after the last off-host copy of the ledger is lost
with everything else made after it. A deletion: its owner has to delete again.
A token stop or lift made after the newest off-host copy of the stop record:
it has to be made again ([Restoring with the contract](#restoring-with-the-contract)).
A recovery: the number is deleted again, and purged on its date, 7 days
from the replay at the earliest. So tell every owner to look through their
deleted numbers within those 7 days, and to recover each one they want: neither
the report nor anything else can say which had been recovered. One recovered
after its purge, as only the end of a closing over a restored copy lets happen,
is `due`, and nobody can recover it here: only the snapshot has it.

### Rolling back below 0050

A binary older than 0050 refuses a database at version 50, so its
down-step comes first. No number may be left deleted through it: an older
binary would show and sync it as live. And an older binary lets
administrators delete a number at once, with no recovery. On a database at
version 51 or later (the [contract's](#the-contract)), run `whatserverd
contract mode off` before step 2 (it turns the settings and token parts off
with it), and the down-steps of 0061 to 0051, those applied, the newest
first ([Rolling back below 0061](#rolling-back-below-0061), its step 3, and
so on down to [0051's](#rolling-back-below-0051)) between steps 3 and 4:
0050's guard refuses while 51 is applied, and this release's commands
refuse a database at any other version than theirs, so the ledger's export
comes first. In this order:

1. `whatserverd devices list-deleted`. An owner recovers each deleted
   number in the console, or, with the owner's agreement,
   `whatserverd devices purge-deleted -device ID -now` purges it. The purge
   does not wait for object storage; objects it could not delete stay for a
   later orphan pass, and each purge prints how many `failed` and how many
   it `left for the orphan pass`. If either is not zero, let an hourly pass
   of this release run with object storage healthy, so its orphan pass
   deletes them, and record the counts and the `storage_objects` keys that
   no `media` row names (read as the tables' owner) that are still there.
   The down-step drops the indexes that let the orphan pass finish on a
   large workspace, so under the older binary such objects can stay in the
   bucket, still charged, until a release with 0050 runs again or someone
   deletes them by hand.
2. Stop the server, and every other process that runs this release's store
   code against the database (the hosted billing service is one), unless it
   already runs the release being restored.
3. `whatserverd deletions export-ledger`, as the server's user, so no event
   row is dropped before the ledger has it.
4. The down-step in the header of `0050_device_deletion.sql`, after checking
   the file's sha256 against the release's (`migration50_sha256` in a hosted
   `RELEASE.json`), as the owner of the tables, in its one transaction. Its
   guards run first: it refuses while a number is deleted, while an event
   row is not in the ledger, or while a migration after 0050 is applied, and
   a refusal changes nothing. If it refuses, start the server on this
   release again and stop the rollback: never leave it stopped on schema 50.
   It comes before 0049's down-step, which has no such guard.
5. Switch back to the older binary and start it.
6. Take a fresh backup. A snapshot older than a purge made under 0050
   still holds that number, so restoring it needs this release's binary,
   and its own way back down, in this order:
   1. migrate the restored database to 50 and run the replay, dry run
      first, as [Restoring a backup](#restoring-a-backup) says. The replay
      leaves each number the ledger says was purged excluded and due, and
      each deletion no recovery reversed excluded: the down-step would
      refuse;
   2. `whatserverd devices purge-deleted`, without `-now`: it purges the due
      numbers, which are the ones already purged before;
   3. `whatserverd devices list-deleted`, then step 1 above for each number
      still deleted: an owner recovers it, with the server running on this
      release, or, with the owner's agreement, `devices purge-deleted
      -device ID -now` purges it;
   4. steps 2 to 5 above: stop the server and the billing service, export
      the ledger, run the down-step, and switch back.

The down-step drops the notices and the event rows; the ledger file stays
as the record. The API keys 0050 revoked (those whose creator was disabled
or had left) stay revoked.

## The data check

Every change to the owner's data takes a backup first and a check
afterwards that the data is still there (platform decision 0066; the plan
for 0063 to 0066, section 2). The check is a manifest taken before and
after, compared field by field:

```
whatserverd datacheck [-workspace ID] [-out FILE] [-objects [-sums FILE] [-sizes FILE] [-strict]] [-ledger FILE] [-token-stops FILE] [-require-files]
whatserverd datacheck compare [-expect equal|migration|seq-offset|key-change|lid-backfill] [-offset N] [-device ID]... [-allow PATTERN]... [-workspace-map OLD=NEW]... BEFORE AFTER
```

`datacheck` only reads. It opens one connection whose transactions are
read-only by default (`default_transaction_read_only`), reads everything in
one `READ ONLY REPEATABLE READ` transaction, so every count and digest is of
one snapshot, and rolls it back. It never migrates: it records the schema
it finds. With `-objects` it lists the bucket and reads every object back
through the S3 API; it never writes to the bucket and never creates it. Run
it with the server's configuration (`WS_POSTGRES_DSN`, `WS_S3_*`,
`WS_DELETION_LEDGER`), as in "Operator commands" above, either as the
server's database role or as one that bypasses row-level security (the
backup identity): every query names its workspace, and the `devices` rows
are read with the deleted numbers awaiting their purge made visible
(`store.ReadExcludedTx`, which only a `READ ONLY` transaction may use), so
both read the same rows, deleted numbers included.

Stop `wappie-api` and `wappie-billing` before the run and keep them
stopped until it ends: the counts are exact only then, and the check's one
transaction holds a share lock on every table it read until it ends (with
`-objects`, for the whole bucket read: hours at the pilot's size). A start
that migrates waits behind that lock, every query on the table queues
behind the waiting migration, and autovacuum cleans nothing up meanwhile.
Let the run finish (or stop it with Ctrl-C, which rolls the transaction
back) before anything starts.

The manifest is JSON, sorted, with ids, enums, counts, times, byte totals
and SHA-256 digests only: never a label, a phone number, a LID, an e-mail
address, a workspace name or any content. A WhatsApp identifier or a sealed
value enters it only inside a digest over a table's rows or as one sealed
value's hash. `-out` writes it to a new file (it refuses one that exists)
and the summary to stdout; without `-out` the JSON goes to stdout and the
summary to stderr. Per workspace and per number (`devices.id`) it holds:

- messages by kind and by the epoch of the content key each names
  (`by_epoch`, adding up to the same total: `"none"` for a message that
  names no content key, `"missing"` for one whose key is not there), the
  first and last `ts`, the count with no `ts`;
- per table (messages, chats, contacts, group members, receipts, group
  changes, events, media, `ai_derived`, `device_permissions`,
  `reader_preferences`): the row count; a row digest over the row key and
  every clear column; a digest of its own (`columns`) over the row key and
  each split column: `messages.sender_pn`, `chats.chat_pn`, `chats.uid`
  and `contacts.contact_lid`, which the start's backfills fill,
  `media.content_key` (0050), and every column a later migration adds; a ciphertext digest over the row key and
  the SHA-256 of each sealed column; a seq digest over the row key and each
  seq column less the number's lowest seq (a 0, "none yet", as itself, as
  a move keeps it), so a renumbering by one offset leaves it equal;
  `max_seq` as stored; and the NULL counts of the backfilled columns. The
  manifest's `digests` section lists each digest's columns, those it leaves
  out (the database's bookkeeping times and the download worker's retry
  state) and the split columns this schema lacks (`absent`);
- a per-chat order digest (the message uids in `seq` order), keyed by the
  uid of the chat's first message. Never by `store.ChatUID`: that is
  derived from the number's id and the chat key, and would give a direct
  chat's phone number away to anyone who enumerates numbers;
- media count and `sum(file_length)` by `download_status`;
- content keys per epoch; every archive key (epoch, suite, fingerprint,
  `retired_at`); every grant of every epoch, retired keys and deleted
  numbers included, as the hash of its sealed key and the fingerprint of the
  archive key at its (number, epoch); and, the same way under `held`, every
  grant an open hold keeps (0057), left out where there is none;
- the device fields the database re-derives (`updated_at`, the pause and
  logout causes and times, `current_epoch`, the deletion dates). A field
  the schema lacks is left out of every number's `fields` (never shown as
  `null`, which is a value) and listed in `absent_fields.devices`
  (`absent_fields.tenants` likewise for the workspace fields; both always
  present, `[]` when none is absent);
- per workspace: `last_seq` and the storage totals, `storage_inventory` per
  source, `storage_objects`, each account's public key hash, platform
  wrap hashes, and the hashes of the other wraps of its key, always
  present: `wrapped_usk_sha256` (under the password) and
  `recovery_wrap_sha256` (under the recovery code), `null` when there is
  none, and `passkey_wraps`, the hash of each live passkey's wrap keyed by
  the hash of its credential id, `{}` when there is none (a revoked passkey
  is left out; an account linked to the platform has none of the three
  after 0049); never the wraps themselves. And the read check's keyless and orphan numbers by id (over
  every live number, not only those a connection holds; one whose key an
  open hold keeps is no orphan).

Besides: `schema_migrations`; `mcp_reader_state` (generation and blob
hash); the deletion ledger and the token stop record (default
`/var/lib/wappie/token-stops.jsonl`) by line count and SHA-256, or
`present: false`, which the summary flags as a warning (an empty ledger
path is an error, not an absent file; `-require-files` makes an absent one
fail the run, exit 3, with no output kept, as a kit should when the files
were to be copied); and the tables left out on purpose (`mcp_outbound`,
`device_notices`, `mcp_send_chats`, `ai_usage_daily`, and
`contract_held_permissions` where it has rows), with the reason.

**Which binary.** Take both manifests of a change with the same binary.
The manifest's `format` is `wappie-datacheck/2`; `compare` still reads a
`/1` manifest, and reports the two formats as one unexpected difference
on `format`, with everything `/2` added (`by_epoch`, the wrap hashes,
`absent_fields`, `media.content_key`'s own digest and the media row digest
without it) differing besides. A binary newer than the schema still runs:
a split column it knows that the schema lacks is listed as `absent` and
covered by no digest, and a device or workspace field it lacks is listed
in `absent_fields` (any other column the schema lacks stops the check).
So a restored copy at schema 49, 50 or 51, before the devices fields of
0050 to 0052 and `media.content_key`, is read by the current binary. A binary older than the schema
does not cover the columns it does not know. So for an additive migration
take the manifest before it and the one after it with the new binary:
`compare -expect migration` then requires every row digest equal and
declares only the new versions and the new columns' own digests.

**Objects.** `-objects` lists every object under the scope's prefix (the
whole bucket, or `WORKSPACE_ID/` with `-workspace`), reads each one and
hashes its bytes, in bounded memory: the listing streams a page at a time,
each object streams through the hash, and the database's keys stream
through a cursor in the same snapshot, merged in key order. A
content-addressed key (`WORKSPACE/ab/abcd…`) must hash to its own name;
`unhashed/` keys are counted as unchecked. The listing is cross-checked both
ways with `storage_objects` and `media.object_key`: objects no row names,
keys a row names that the bucket lacks, sizes that differ, media keys with
no storage row. The manifest gets per-workspace counts, bytes, those
findings and a listing digest; `-sums FILE` gets `<sha256>  <key>` lines,
the format of `backup.sh`'s `SHA256SUMS`, and `-sizes FILE` `<size>  <key>`
lines, both in key order. `-strict` exits 3 when the object check finds a
problem. The objects are read one at a time: at the pilot's last size
(about 33 GB) expect the run to take as long as reading that much from
MinIO. A listing or a read that fails is tried again after 1 s, 5 s, 30 s
and 2 min (the listing resumes after the last key it gave, a read starts
the object over), so a transient error or a MinIO restart does not end
the run; a missing object is not retried.

**Comparing.** `datacheck compare BEFORE AFTER` prints every field that
differs, `unexpected` or `declared`, and exits 3 if any is unexpected
(`taken_at` is not compared). `-expect` names what the change declares
(section 2.5 of the plan):

- `equal` (the default): everything equal. A restore drill, a class a kit.
- `migration`: new schema versions, and new columns (a shorter `absent`
  list, the column's own digest and NULL count appearing; a shorter
  `absent_fields` list, the fields it listed appearing); every row digest
  and everything else equal unless allowed.
- `seq-offset`: an export round trip, a move or an import. Each renumbered
  number's `max_seq` (messages, receipts, events) is exactly `-offset`
  higher, each workspace's `last_seq` at least its numbers' highest, and
  everything else equal: the seq and per-chat order digests do not depend
  on the offset. The renumbered numbers are those named with `-device`
  (every number when none is), so a move into a workspace that has
  numbers of its own names the moved ones; the others' `max_seq` must stay
  equal. A named number is compared under its id in whichever workspace
  AFTER holds it, so a move between workspaces compares the number with
  itself; what the move changes around it (the workspaces' storage
  totals, the permissions and grants it rewrites) is declared with
  `-allow`.
- `key-change`: new archive keys and grants, `retired_at` set on old keys,
  `current_epoch` raised and `updated_at`; every holder of a number's old
  epoch holds the new one at the new key's fingerprint; nothing removed.
- `lid-backfill`: the first boot's LID and chat uid backfills. Only the
  NULL counts of `messages.sender_pn`, `chats.chat_pn`, `chats.uid` and
  `contacts.contact_lid` fall; each of those columns' own digest may change
  only where its NULL count fell; the accounted storage of the three tables
  changes. Their row digests, which cover every other column, must stay
  equal.

`-allow PATTERN` declares anything else by path (`*` is one segment, `**`
any number), for example `-allow 'workspaces/*/devices/*/fields/updated_at'`,
including a rule an expectation checks (a `max_seq` off by other than the
offset, a holder without a grant at the new epoch). Trims and merges have
no expectation of their own: declare what they change with `-allow`.
`-workspace-map OLD=NEW` compares a workspace of BEFORE with another id in
AFTER; the object listing digest names keys, which carry the workspace id,
so a remapped object check must be allowed too.

## The contract

The hosted cloud follows The Happie Co's platform through the product
contract's membership part ([the contract](contract.md)). A self-hosted
installation sets none of its settings, and nothing calls the platform.
Migration 0051 adds its state; it changes nothing until an operator turns
the contract to observe.

**The settings** (`.env.example` lists them; [the contract](contract.md#settings)
says each one's rules):

- `WS_CONTRACT_SOCKET`: the platform's socket, `/run/platform/contract.sock`;
- `WS_CONTRACT_SECRET_FILE` and `WS_CONTRACT_SECRET_OTHER_FILE`: the two
  envelopes, both required in prod;
- `WS_CONTRACT_KMS_KEY_ARN` and `WS_CONTRACT_KMS_REGION`: Wappie's own KMS
  key, a full key ARN, never an alias;
- `WS_CONTRACT_LOADED_FILE`: where the server publishes what it loaded, by
  default `/var/lib/wappie/contract-secrets.loaded`, in the unit's state
  directory;
- `WS_CONTRACT_ADDR`, development only; `WS_CONTRACT_SECRET` is refused
  everywhere;
- `WS_CONTRACT_EXPECTED_MODE`: the mode the installation was last left at
  (`off`, `observe`, `enforce`; empty checks nothing). Write it after each
  switch, the way back included: a start at a lower mode logs an ERROR, and
  `contract status --check` finds it for as long as it lasts, so a
  database restored from before a switch does not go unnoticed. It never sets
  the mode;
- `WS_TRIAL_KEY_RETIRED`: the sha256 of every `K_app` envelope recorded as
  exposed, empty until one is ([contract](contract.md), "Replacing an
  exposed key"). It lives in the runtime configuration on purpose: a
  rebuild of the host's configuration must keep it, or a restore could
  bring an exposed key back.

With `WS_CONTRACT_SOCKET` or `WS_CONTRACT_ADDR` set, platform tokens can
reach the server, and each reads its workspace's switches. So the server
then checks `WS_MCP_WORKSPACE_DEFAULT` and `WS_MCP_DENY_TENANTS`
([MCP setup](mcp.md)) at start with MCP off too, and a value that does not
parse stops it. An older binary skipped both with MCP off: check them
before upgrading a server with the contract configured.

The secret's value is never in `runtime.env`, a backup or an argument: it
reaches the host only through a pipe from the platform's `platform-cli
export-contract-secret wappie` into `whatserverd contract-secret seal`, at
the owner's prompt on the host, which seals it at once
([the secret](contract.md#the-secret)).

**The unit** needs (in the cloud, from a systemd drop-in outside the
release, which a rollback of the release keeps):

- `SupplementaryGroups=platform-contract`, to reach the socket. A missing
  group fails the unit, so it is set only where the group exists;
- `LimitCORE=0`: the secret is in the process's memory;
- no `ExecReload`: a SIGHUP reloads the secret, and an older binary exits on
  one, so only the installer signals the server, by its pid, after `whatserverd
  contract-secret capabilities` on the running binary prints `sighup` and
  the process has published its first load;
- `/var/lib/wappie` writable (`StateDirectory=wappie`, as for the deletion
  ledger), for the published load;
- no `Requires=` or `Wants=` on the platform's units: without the platform
  Wappie is fail-static.

Each start logs, after the deletion ledger's and the stop record's lines
and before "starting", the contract's line, which a deploy checks:
`contract: mode=off transport=none secret=missing` (the mode, `socket`,
`tcp` or `none`, and `loaded`, `pending` or `missing`).

**The stop record.** `WS_TOKEN_STOP_RECORD`, by default
`/var/lib/wappie/token-stops.jsonl`, beside the deletion ledger: the
operator's token stops and lifts (`tokens suspend` and `tokens lift`,
below), outside the database, which `tokens suspend -replay` applies again
after a restore of Wappie's database. Unset or empty, as for the ledger,
is the default; a value of spaces alone (quoted, in an env file) means
none. Put it on a persistent path that is in the host's backups and
off-host copies, with the database's. A backup must copy it by its name,
as it copies the deletion ledger. It goes off host with every off-host
copy of the database, and at least daily, as the ledger does. Keep it
writable by the server's user alone, and delete its copies before they
are 90 days old, as the backups'. In `deploy/compose.yaml` it is on the
`deletion-ledger` volume, with the ledger. Change or blank
`WS_TOKEN_STOP_RECORD` and nothing trims the old file any more: move it
to the new path with the servers stopped, before the change; otherwise
trim it by hand (drop each line whose `at` is over 365 days old) or
delete it once no restore will replay it. One JSON line per stop or lift:
`{selector, at, lift}`, `lift` present only when true, `at` in UTC to the
microsecond, the stop's `stopped_at` or its `lifted_at` in the database.
A line holds only the selector, the time and whether it is a lift: never
the note, the account that ran the command, a token or anything else, nor
Wappie's own `apply_failed` stops, which stay in the database. A stop's
times only go forward. A stop or a lift timed at or before the stop's last
change (two commands at once, or a clock stepped back) is made a
microsecond after that change. One timed at or before the mark of what retention let go is
made just after the mark ([what Wappie keeps of a
token](contract.md#the-token-feed)). Its line carries the time it was
made, so a replay brings the stops back as they stood. A command takes
the file's lock before its database write and holds it to its line, so
two at once write their lines in the order of their changes.
The file is created with mode 0600 and replaced whole at each write: a
temporary file beside it, with its mode and owner, synced and renamed
over it, the directory synced, under an exclusive lock of the file, so a
command and the server at once lose no line.

- **When it is written.** By `tokens suspend` and `tokens lift`, once the
  stop or the lift is in the database: the configured file is the only
  one they write. A command waits 5 seconds at most for the file's lock,
  then makes the stop in the database all the same and says the record
  lacks it, as below. A lift of a stop lifted already changes nothing and
  writes nothing ("the operator's stop was lifted already; nothing changed
  or recorded"): its line would carry that lift's time, and go sooner than
  365 days after it was written. Record a lift whose write failed with
  `tokens suspend` and then `tokens lift` of the selector, two new lines;
  without them a restore brings the stop back, the safe side. A lift with
  no operator's stop to lift writes nothing. With `WS_TOKEN_STOP_RECORD`
  blank the command still makes the stop and says "no stop record
  (WS_TOKEN_STOP_RECORD is empty), so a restore of Wappie's database would
  lose it"; one that cannot write the file says the stop is in the
  database but not in the record, and exits with status 1. A lift that
  cannot write it says "the lift is in the database but not in the
  record", names the `tokens suspend` and `tokens lift` that record it,
  and exits with status 1. One whose write failed after it replaced the
  file (at the sync of its directory) says "the stop is recorded in" or
  "the lift is recorded in" the file, "but a crash of the host could lose
  its line", names the same commands, and exits with status 1. Record a
  stop the file lacks by running `tokens suspend` again with the same
  `-note` (and one it may lose, the same way), as the message says: a re-stop
  replaces the note, and its line carries the re-stop's time, which the
  database then holds. Only two things hold the file's lock:
  another `tokens suspend` or `tokens lift`, from before its database
  write to its line (that write may wait on the database behind a
  server's hourly retention), and a server's hourly trim, for
  milliseconds. `-replay`, the start's check and a backup's copy take
  none.
- **When it is trimmed.** A line goes 365 days after its time, which is
  when it was written, whatever became of its stop, in the hourly pass
  (after its retention) and at each write. Decision 0056 sets this, and
  requires it never to be less than the reach of the backups Wappie may
  restore (the pilot's snapshots: 90 days). The pass logs INFO "token
  stop record trimmed" with how many lines, never which. A trim that
  fails logs ERROR "token stop record trim failed" with the path and the
  error, and changes nothing; the next pass trims again. A trim never
  creates the file.
- **A line that is no stop's record** (a hand edit, a damaged disk, a
  torn last line), blank or not, goes with the nearest stop's line before
  it, at that line's 365 days. Lines are only added at the end, so it
  goes at most 365 days after it was written. One with no stop's line
  before it goes at the next trim. The trim's INFO counts those it
  dropped (`unreadable`). Until then it is kept as it is, and every pass
  logs ERROR "token stop record has unreadable lines" with the path and
  how many, never what they say: `tokens suspend -replay` refuses a
  record that holds one, so mend or remove it before a restore needs the
  file. Such a line may have been a stop's line before it was damaged,
  and once it goes a restore would lose that stop. A pass that drops one
  logs WARN "token stop record dropped unreadable lines" with the path
  and how many, never what they said; a `tokens suspend` or `tokens lift`
  whose write dropped one says "dropped N unreadable lines; run tokens
  list and suspend again any open stop they may have recorded". Then run
  `tokens list`, and for each open operator's stop run `tokens suspend`
  again with the same `-note`: its new line carries the re-stop's time.
- **At start.** In prod, serve checks the file right after the deletion
  ledger: it logs INFO "token stop record writable" with the path,
  creating the file when it is missing (and a temporary file beside it,
  which it removes, as every write needs), or ERROR "token stop record not
  writable" with the path and the error (`WS_TOKEN_STOP_RECORD is empty`
  when it is), and starts anyway: a stop is made in the database whether
  or not its line can be written, and only a restore reads the file.
- **The hosted unit** and the commands write it as the same user: the
  commands run as `wappie` with `runtime.env` (below), and
  `/var/lib/wappie` is the unit's `StateDirectory`, writable under
  `ProtectSystem=strict`.

### Contract commands

```
whatserverd contract check [--other|--only-current|--only-other]
whatserverd contract status [--check]
whatserverd contract diff [--tenant T]
whatserverd contract mode off|observe
whatserverd contract mode enforce -digest HEX -by NAME
whatserverd contract settings off|read [--platform-told]
whatserverd contract settings status [--check]
whatserverd contract tokens on|off|status
whatserverd tokens suspend [-note N] SELECTOR|TOKEN|-
whatserverd tokens suspend -replay F
whatserverd tokens lift SELECTOR|TOKEN|-
whatserverd tokens list
whatserverd tokens retire-keys -dry-run|-apply -confirm N
whatserverd contract apply -dry-run [-sub S]
whatserverd contract ask [-wait 2m]
whatserverd contract holds [-all] [-sub S]
whatserverd contract closings [-all] [-check-rollback]
whatserverd contract closings show S
whatserverd contract snapshot WORKSPACE
```

Run them as the server's user, with the socket's group and its
configuration, and from the server's own working directory, as the
deletion commands above: `status`, `diff`, `mode`, `settings` and `tokens`
read the `.env` of their working directory (a root-only one stops them before they do
anything) and the database, which they never migrate, refusing a schema
that is not exactly this binary's. `check` reads neither a `.env` nor the
database, only its environment and the secret's files. For example:

```
sudo systemd-run --uid=wappie --gid=wappie --pipe --wait --collect \
  -p SupplementaryGroups=platform-contract -p LimitCORE=0 \
  -p EnvironmentFile=/opt/wappie/runtime.env -p WorkingDirectory=/opt/wappie/release \
  /opt/wappie/release/bin/whatserverd contract status --check
```

- `contract check` sends one signed feed request and exits `0` on a signed
  answer (`signed answer: generation …`), `3` when the platform refuses the
  secret, `4` on an answer signed with the secret it excludes, `5` with no
  answer, `1` otherwise ([checking the secret](contract.md#checking-the-secret-contract-check)).
- `contract status` prints the mode, the server's loaded secrets beside the
  files', the feed, the round, every platform workspace's snapshot and
  events, what enforce applied and what waits, the holds, and the pending
  person invitations; `--check` prints one
  `finding:` line each and exits 1 when there is any, for a daily job that
  adds them to its warnings ([contract status](contract.md#contract-status)).
- `contract diff` lists what observe found different, by ids.
- `contract mode observe` turns the contract on, and refuses (exit 3,
  "contract mode observe: not ready: …", nothing changed) until the
  running server has a transport and a loaded secret; `contract mode off`
  stops it at once, and the settings mode and the token mode with it
  ([the mode](contract.md#the-mode)).
- `contract mode enforce` makes the documents binding, by the digest of the
  dry run that was read, and `contract mode observe` is its way back, which
  needs only the database ([below](#turning-enforce-on-and-the-way-back)).
- `contract settings read` makes the leader send the numbers sections and
  follow the command feed, answering every command `kind_not_accepted`;
  `off` stops both. Each needs the contract on (exit `3`), and the first
  read, and `off` once the feed was read, need `--platform-told` (exit `4`,
  nothing changed): from its first read the platform watches the command
  feed and alerts after 10 minutes without one. `contract settings status`
  prints the mode, the feed, the ledger and each section; its `--check`
  findings are `contract status --check`'s too
  ([the settings mode](contract.md#the-settings-mode)).
- `contract tokens on` turns the contract's token part on, and refuses
  (exit 3, "contract tokens on: not ready: …", nothing changed) until the
  contract is on, the running server has a transport and a loaded secret,
  and the platform's token feed answers with the stored generation;
  `contract tokens off` refuses every token at once
  ([the token feed](contract.md#the-token-feed)). After a retirement of
  Wappie's keys, it leaves programs with no credential: the retired keys
  stay revoked, and keys stay narrowed while the retirement's row exists
  ([retiring Wappie's keys](#retiring-wappies-keys)).
- `tokens suspend` stops a token here by its selector, with the platform
  down too, until `tokens lift`; each appends to the stop record (above),
  so `tokens suspend -replay /var/lib/wappie/token-stops.jsonl`, before
  the server starts, brings back the stops made since the snapshot after
  a restore of Wappie's database ([what Wappie keeps of a
  token](contract.md#the-token-feed)). It leaves the lines the restored
  database holds already, and those of stops retention let go before the
  snapshot. `-note` is kept in Wappie's database only.
- `tokens retire-keys` revokes Wappie's own general keys once tokens are
  on ([retiring Wappie's keys](#retiring-wappies-keys)).
- `contract apply -dry-run` prints what enforce would do to every person
  and workspace, and writes nothing ([the dry run](contract.md#the-dry-run-contract-apply));
  `contract ask` has the running server ask the platform about everyone
  again ([the ask](contract.md#asking-the-platform-again-contract-ask)).
- `contract holds`, `member`, `account`, `team` and `services` are what an
  operator does by hand; those that write take `-by NAME` and work with the
  server stopped, but for `holds release` ([by hand](contract.md#by-hand)).
- `contract closings` lists the closed accounts that Wappie still holds
  something of, and `closings approve`, which alone lets their numbers, their
  personal workspace and the account be deleted, `cancel` and `restart` are an
  operator's too; `contract snapshot` has the server send one workspace's
  access snapshot at once ([closing an account](contract.md#closing-an-account)).

`whatserverd contract-secret seal|promote|unpromote|drop|reset|capabilities`
is root's, at the owner's prompt only, and reads no `.env` and no database
([the root commands](contract.md#the-root-commands)).

### Turning it on

After the platform has mapped Wappie (its `PLATFORM_CONTRACT_APPS` lists
`wappie:wappie` among the other apps; the value is the whole list, so it is
the platform's to set) and says its secret exists, and after the owner has created Wappie's KMS
key and its policies:

1. Add the settings to `runtime.env`, after `whatserverd contract-secret
   seal --check-kms --env-file <the staged runtime.env>` prints `kms: ok`,
   and restart the server: its line says `transport=socket secret=missing`.
2. The owner installs the secret at the host's prompt; `contract check`
   prints `signed answer: generation …`, and `contract status` shows the
   server's fingerprints equal to the files'.
3. `contract status` lists each team's pending person invitations: those of
   a team a document names stop being redeemable.
4. `whatserverd contract mode observe`. Within minutes `contract status`
   shows the round done, the workspaces named, their snapshots accepted and
   `published_through` fresh, and `contract status --check` finds nothing.

Undo: `whatserverd contract mode off`, and tell the platform, which may
unmap Wappie. The subscriptions stay on the platform (Wappie never
unsubscribes a person it holds), so the platform still counts Wappie as an
app that follows accounts: with the feed no longer read and no snapshot
sent, its `contract_feed_silent` alert fires after 10 minutes and
`contract_snapshots_stale` after 90, and from then the console shows the
protection of the people in those snapshots as unknown: removing one of
them from a platform team needs an owner's override, after a recent
sign-in (the spec's 10). Keep the settings and the sealed secret after the
first observe: at `off` a new account still takes the platform's personal
workspace, and without a transport or a secret every sign-up is refused
`503 platform_unavailable`. Only 0051's down-step
([Rolling back below 0051](#rolling-back-below-0051)) brings back personal
workspaces of Wappie's choosing. Removing the settings is safe only while
the contract was never observed (`events_from` unset).

### Turning enforce on, and the way back

The switch lets the documents remove people, end their sessions and keys and
suspend teams, within seconds. Take a snapshot first, and compare with the
platform before each switch, the first or a later one. As
[the contract commands](#contract-commands) run:

1. `whatserverd contract status --check` finds nothing, and mail is
   configured: a removal that is held alerts by mail.
2. `whatserverd contract ask`, until it exits `0`.
3. `whatserverd contract apply -dry-run`. Read every line. The hosted
   installation switches only at `0 actions, 0 held, 0 findings`: whatever
   else is there is put right first, here or at the platform, and the dry run
   read again. The command does not ask for that.
4. `whatserverd contract mode enforce -digest HEX -by NAME`, with that dry
   run's digest. Exit `3` changed nothing, and says why
   ([the reasons](contract.md#the-switch-to-enforce-and-the-way-back)).
5. Wait for `whatserverd contract status` to print `applies pending: 0`, then
   set `WS_CONTRACT_EXPECTED_MODE=enforce` in `runtime.env`. The server reads
   it at its next start; no restart is needed for it.
6. `whatserverd contract status --check` finds nothing.

**The way back:** `whatserverd contract mode observe`, with the release's own
binary and `runtime.env` and before any binary changes, since an older one
refuses the schema. It works with the server stopped, and with no socket, no
secret and no platform. `busy; run it again` changed nothing: run it until it
is done. Then set `WS_CONTRACT_EXPECTED_MODE=observe`, or the
next start and `--check` report it, and tell the platform, which stops
invitations and names each removal: make each here with `whatserverd contract
member remove`. What enforce did stays: `whatserverd contract holds` lists
the held removals, and `holds lift`, `account lift` and `team lift` undo what
was wrong ([by hand](contract.md#by-hand)).

### Retiring Wappie's keys

Once tokens are on, the platform's tokens replace Wappie's own general
keys. `whatserverd tokens retire-keys` revokes those keys and removes the
standing service accounts they acted as
([Wappie's own keys under tokens](contract.md#wappies-own-keys-under-tokens)).
It is an operator's command, never a migration, since a self-hosted
installation runs the same migrations. It refuses unless the contract is
on and tokens are on, and writes nothing then.

1. **A fresh backup**, which holds the stop record. There is no other way
   back: the keys stay revoked through every down-step. A restore of an
   older snapshot brings the keys back live, so run the retirement again
   then ([restoring with the contract](#restoring-with-the-contract),
   step 7).
2. **The programs that use the keys.** Each one has a platform token, with
   its grants sealed on the grant page, or the owner accepts that it
   stops working. After the apply, `contract tokens off` leaves programs
   with no credential at all: the retired keys stay revoked, and
   `whatserverd key` and `bootstrap` keep refusing while the retirement's
   row exists. Only `contract tokens on` again, or 0061's down-step, gives
   them one back.
3. **The dry run.** `whatserverd tokens retire-keys -dry-run`, as the
   server's user, in the `systemd-run` form above. It writes nothing. It
   prints every live key by its name, with its numbers, who made it and its
   last use, and every standing service account. Each row that stays out
   says why ([what stays out](contract.md#wappies-own-keys-under-tokens)).
   - The output goes to the owner only, through the platform in chat
     (the platform's W46, Q4). Never write it to a file, a log or a
     ticket, on either side. Do not redirect it or pipe it through
     `tee`. `systemd-run --pipe` hands it to the terminal, not the
     journal. Do not keep it after the apply.
   - The command itself writes no file, and logs nothing in the dry run.
4. **The owner's yes**, to the per-key list and the services to remove.
5. **The apply**, while the contract's feeds are quiet:
   `whatserverd tokens retire-keys -apply -confirm N`, with `N` the dry
   run's count of keys to revoke. A different count refuses, and nothing
   is written. Then the list has changed: run the dry run again, and get
   the owner's yes to the new list, through the platform, before the
   next apply.
   - It is one transaction (the platform's W46, Q3). It holds the
     contract's and the token mode's rows, and every workspace's row,
     until it commits. While it runs, nothing of the contract commits:
     no token page, so no revocation, narrowing or stop from the platform
     applies, and no account feed page, so no disable, recovery or belt
     change applies either. `contract mode` and `contract tokens` wait
     for it, and a capture waits too. On the pilot it takes under a
     second. `contract status` shows each feed's last page: run the apply
     when they are caught up.
   - It prints the same per-key list as the dry run, with `revoked` and
     `kept`. Treat it as the dry run's: to the terminal only.
   - Its INFO line "api keys retired" holds counts, key prefixes and
     service names only, never a key's name or creator. A command writes
     its log to its standard output, so under `systemd-run --pipe` the
     line is printed with the apply's list, and is not kept either. Check
     the run by `key_retirements`' counts (`revoked`, `services_removed`,
     `services_kept`) or the printed summary, never by the journal.
6. **The checks.** Revoked keys get 401, and their sockets close within a
   second. MCP keys and old local MCP tokens still work.
7. **The rows that stayed out.** A key kept as `last_reader` waits for a
   person to have its number's key, and a read key in use for its program to
   move to a platform token and 30 days without a use. Run the whole step
   again then, from the dry run. One that is no assistant's can be revoked
   by hand before (`apikeys.revoke`), by the owner's word.

**Run it again after M2L.** 12b's M2L revokes old local MCP tokens and
may keep a token's service account while a number has no other human
holder. A later run removes that account once one exists, and so does the
hourly pass; the revoked token stays as long as its account does (ended API
keys, above). Run `retire-keys` again after M2L ships all the same (the
platform's W46, Q5).
A run that revokes nothing writes its row all the same.

**What it keeps** (`key_retirements`, one row per apply): when it ran,
the process's OS user (`wappie` in the `systemd-run` form above, never
the person), its counts, and a report. The report names each
key it revoked by workspace, prefix, name, class, its creator's
platform sub or email address, and the service it acted as. Those
entries go 13 months after the run, with the ended keys themselves. The
counts, the OS user, and each service account it kept (by user id, so a
later run finds it) stay. A person whose closed account is forgotten goes
from the entries at once: the keys they made name no creator, and the rows of
their personal workspace go. A restore brings the entries back until the
next hourly pass. 0061's down-step drops the table. The site's privacy
text must list this beside the ended keys before the first apply.

**`-self-hosted`** on `whatserverd key` and `bootstrap` asserts that the
installation is off the platform: the contract off, tokens off, and no
retirement. It refuses otherwise, and never lets a key through that the
narrowing refuses (the platform's W46, Q2). A self-hosted installation
never turns tokens on, so its keys are never narrowed.

### Restoring with the contract

A restore of Wappie's database brings back the contract's state as it was
in the snapshot, and the token stops as they stood then. Restore the stop
record as the ledger is restored (step 2 of [Restoring a
backup](#restoring-a-backup)): never overwrite a record that survived on the host; use it, else the
newest off-host copy, put back in `/var/lib/wappie` owned by the server's
user, mode 0600 (a record root owns fails every later write, the hourly
trims too). The commands below refuse a schema that is not exactly this
binary's, so they come after step 3's migration. As the server's user, in
this order:

1. the ledger's replay (step 4);
2. `whatserverd contract tokens off`, so no token is accepted before the
   stops stand again;
3. `whatserverd tokens suspend -replay /var/lib/wappie/token-stops.jsonl`.
   It says how many stops and lifts it applied, and how many lines it
   left: those no later than what the database holds or with nothing to
   lift, those no later than the last stop retention let go (the database
   holds them already, or retention let their stops go before the
   snapshot), and those over 365 days old;
4. start the server (step 5);
5. `whatserverd contract status --check`:
   - `contract never observed but a secret is installed`: the snapshot is
     from before the first observe, so the mode is `off` with homes of
     Wappie's choosing. Run `whatserverd contract mode observe` again if
     the contract was observing.
   - Otherwise the mode is the snapshot's. The follower reads the feed
     again from the snapshot's cursor and keeps only newer documents;
     events the snapshot had not delivered yet are sent again, and the
     platform answers `duplicate` for those it holds (within its 30 days).
6. `whatserverd contract tokens on`, last, if tokens were on before the
   restore. It refuses (exit 3, "contract tokens on: not ready: the
   contract is off: turn it to observe first") while the contract is off,
   and (exit 3, "… Wappie holds no generation of the platform's yet: wait
   for the feed's first page") until the feed's first page is stored after
   an observe; run it again then.
7. If the snapshot is older than a retirement of Wappie's keys, run the
   retirement again ([retiring Wappie's keys](#retiring-wappies-keys)),
   once step 6 has turned tokens on. The snapshot holds the retired `rest`
   and `cli` keys live, and the service accounts the apply removed, and
   it has no `key_retirements` row. Those keys work again until then,
   tokens on or not, and nobody is told. Run `tokens retire-keys
   -dry-run`, get the owner's yes to the list through the platform, then
   `-apply -confirm N`.

A stop the replay brings back holds only its line: the selector and its
times, with no note, as made by `wappie`, whoever ran the replay. Of a
selector Wappie does not hold, it goes 365 days after its time, or earlier
at its token's `created_at` plus 365 days once Wappie learns that date
from a record of its selector (the token feed, while tokens are on) or
from the leader's lookup by selector (while the contract is on) ([the
token feed](contract.md#the-token-feed)).

If the host is lost, a stop or lift made after the newest off-host copy of
the record is lost with everything else made after it, and has to be made
again, as a deletion made after the ledger's newest off-host copy is. A
stop here is a stopgap: once the platform answers, have the token revoked
in the console. A platform revocation comes back through the feed after
any restore of Wappie's database; a stop comes back only through the
record.

**The recovery notice's switch comes back as it was too** ([the
switch](contract.md#the-recovery-notices-switch)), and the record of whose
document the platform holds with the notice. So whatever the mode, before the
server starts:

1. `whatserverd contract recovery-notice off -all`. Nothing sends the notice
   then, and `done` in `recovery-notice status` can be trusted again.
2. Once the server runs and `whatserverd contract ask` exits `0`, run it once
   more, for whoever Wappie follows since the snapshot.
3. Turn it on again only if it was on before the restore and the platform's
   release still reads the notice. When in doubt it stays off.

**When the contract was at `enforce`**, the restored copy brings back people
removed since, with their sessions, API keys and assistants, and one from
before the switch comes back at `observe`, where nothing is applied. A start
says so with an ERROR when `WS_CONTRACT_EXPECTED_MODE` is set. In this order,
between the replay and the first request:

1. nginx stays closed, and `WS_DELETED_NUMBER_PURGE=hold` is set before the
   start, whatever the mode: the copy may hold a closing that was cancelled
   since, or an approval that was. No number is purged and nobody is forgotten
   while it is set.
2. Start `whatserverd` normally, never `-maintenance`: only the leader asks
   and applies.
3. `whatserverd contract ask`, until it exits `0`.
4. At `enforce`, wait until `whatserverd contract status` prints `applies
   pending: 0`, or as many as its `parts held`, and `whatserverd contract
   apply -dry-run` then says `0 actions`: what a held part still delays is an
   action there. At `observe`, read that dry run and switch to `enforce`
   again by its digest (`whatserverd contract mode enforce`), under the same
   gate as the first time. If the gate
   refuses, remove by hand each person of a `member_lost` line (`whatserverd
   contract member remove`), and keep nginx closed while an
   `account_suspended`, `sessions_ended` or `credentials_stopped` line
   remains.
5. `whatserverd contract status --check`, then open nginx.
6. Before the purges are on again, compare `whatserverd contract closings` and
   `whatserverd devices list-deleted` with what was so before the restore. An
   approval in the copy may have been cancelled since: the replay takes back
   those of every open closing, and with no replay `whatserverd contract closings
   restart S -by NAME` does it for one.
   [Cancel](contract.md#closing-an-account) each closing that had been
   cancelled, and approve again only what the owner says yes to again. The
   copy may also have as `cancelled` a closing that had begun again since:
   `closings` then lists its numbers as held with no closing, and `whatserverd
   contract closings restart S -by NAME` takes it up again, or `cancel` gives
   them back. Only
   then take `WS_DELETED_NUMBER_PURGE=hold` off, and restart.

A restore of the platform's database is the platform's: Wappie sees its new
generation, or `gone`, and subscribes everyone again by itself. If a
rotation happened after the platform's backup, Wappie holds a secret the
platform no longer has: `contract check` exits `3`, and the owner
reinstalls it (`contract-secret reset`, then the install).

### Rolling back with a closing open

A binary from before `whatserverd contract closings` may run on the same
schema, but its janitor knows no approval: it purges a number on its date, at
`observe` too. So before going back, with the binary that is live:

1. `whatserverd contract closings -check-rollback` must exit `0`. When it
   exits `3`, finish or [cancel](contract.md#closing-an-account) each closing
   it names. A cancelled one is only warned about: the older binary disables
   the account again with its next document, and deletes nothing. It also exits
   `0` with a line for each open closing with numbers the person had deleted
   before: this release holds them back, and the older one purges them on their
   own dates, at once if past, with no approval. To keep them set
   `WS_DELETED_NUMBER_PURGE=hold` for the older release too. And with a line
   for each open closing with numbers not logged out of WhatsApp yet: the older
   release logs them out in its first hourly pass, with no approval, and
   `WS_DELETED_NUMBER_PURGE=hold` does not stop that. No message is lost, but a
   later cancel gives those numbers back to be linked again. If the closing may
   still be undone, cancel it before going back.
2. In an emergency set `WS_DELETED_NUMBER_PURGE=hold` first, which stops the
   older janitor, and not its `devices purge-deleted`.

### Rolling back below 0061

A binary older than 0061 (the contract's token part) refuses a database at
version 61, so its down-step comes first, before 0060's. The `contract`
commands refuse a database that is not at their binary's version, so after
0061's down-step none of them runs. So to go below 58 too, first clear, with
0061 still applied, everything 0058's and 0057's down-steps refuse for
([Rolling back below 0058](#rolling-back-below-0058)), and for a release
older still, run now step 1 of each rollback below, down to its version. In
this order:

1. `whatserverd contract tokens off`, as the server's user from its
   working directory (`contract mode off` turns tokens off too, and is not
   the way back at `enforce`: a rollback to 0060 leaves the contract's mode
   as it is).
2. Stop `wappie-billing`, then the server, and every other process that runs
   this release's store code against the database.
3. The down-step in the header of `0061_contract_tokens.sql`, after
   checking the file's sha256 against the release's (`migration61_sha256`
   in a hosted `RELEASE.json`), as the owner of the tables, in its one
   transaction. Its guards run first, and a refusal changes nothing: `a
   migration after 0061 is applied; run its down-step first`, and `tokens are
   on: run whatserverd contract tokens off first`. It says what it drops
   (`dropping N tokens, N token identities with N grants, N local stops
   (re-apply them after a re-upgrade), N retirement rows; N keys revoked by
   the retirement stay revoked`). Those keys lose the reason of their
   revocation, and the ended keys the hourly pass deleted stay deleted. It
   comes before 0060's down-step, whose guard refuses while 61 is applied.
   Between step 1 and this step, after a retirement, programs have no
   credential: no token is accepted, the retired keys stay revoked, and
   `whatserverd key` and `bootstrap` refuse while the retirement's row
   exists. Once this step has dropped the row, they issue keys again.
4. 0060's down-step, if the release being restored is older than 0060
   ([Rolling back below 0060](#rolling-back-below-0060), from its step 2),
   and so on down.
5. Switch back to the older binaries and start them.

An older binary knows nothing of the stop record (`WS_TOKEN_STOP_RECORD`),
so nothing trims it any more. Trim it by hand, dropping each line whose
`at` is over 365 days old, or delete it, and its copies, once no
re-upgrade will replay it. A re-upgrade re-applies the local stops from it
(`tokens suspend -replay`); with no mark of what retention let go, a line
of a stop retention let go before the down-step comes back too, as the
stop of a selector Wappie does not hold.

### Rolling back below 0060

A binary older than 0060 (the pause of a recovered number that [waits for a
place](devices.md#a-number-that-waits-for-a-place)) refuses a database at
version 60, so its down-step comes first, after 0061's ([Rolling back below
0061](#rolling-back-below-0061)) where 61 is applied. The `contract` commands
refuse a schema at 59, and this release's one at 60. So to go below 58 too,
first clear, with the newest migration still applied, everything 0058's and
0057's down-steps refuse for ([Rolling back below
0058](#rolling-back-below-0058)). In this order:

1. Stop `wappie-billing`, then the server.
2. The down-step in the header of `0060_no_place.sql`, after checking the
   file's sha256 against the release's (`migration60_sha256` in a hosted
   `RELEASE.json`), as the owner of the tables, in its one transaction. It
   refuses, and a refusal changes nothing, with `a migration after 0060 is
   applied; run its down-step first`. It says how many numbers it changed (`N
   numbers waiting for a place become a person's pause`). It comes before
   0059's down-step, whose guard refuses while 60 is applied.
3. Switch back to the older binaries and start them.

It loses no number, no row and no data. A waiting number stays paused, now as
a person's pause with no actor: nothing connects by itself, and its people may
resume it or link it again over the plan. The older server refuses a recovery
with the plan full, as before. 0060 applied again marks none of those numbers.

### Rolling back below 0059

A binary older than 0059 (the end of the platform's pins and of the security
events, 13 months on: [the tables](platform-sign-in.md#the-tables-migration-0048))
refuses a database at version 59, so its down-step comes first. The
`contract` commands refuse a schema below their own release's. So to go below
58 too, first clear, before any down-step (with the newest migration still
applied), everything 0058's and 0057's down-steps refuse for ([Rolling back below
0058](#rolling-back-below-0058)). Where 60 is applied its down-step comes
before this one ([Rolling back below 0060](#rolling-back-below-0060)). In this
order:

1. Stop `wappie-billing`, then the server.
2. The down-step in the header of `0059_identity_trims.sql`, after checking
   the file's sha256 against the release's (`migration59_sha256` in a hosted
   `RELEASE.json`), as the owner of the tables, in its one transaction. It
   refuses, and a refusal changes nothing, with `a migration after 0059 is
   applied; run its down-step first`. It comes before 0058's down-step, whose
   guard refuses while 59 is applied.
3. Switch back to the older binaries and start them.

It loses no row. A pin or an event already deleted does not come back, and the
older server deletes none of the rest, whatever its age. 0059 applied again
goes on where it was, with the first hourly pass.

### Rolling back below 0058

A binary older than 0058 (the switch of the recovery's notice, and when a
session's sign-in was verified) refuses a database at version 58, so its
down-step comes first. The `contract` commands refuse a schema below their
own release's, the ones that clear what stops this down-step and 0057's
included. So do step 1 before any down-step, 0061's, 0060's and 0059's included. To go
below 57 too, first clear then, with the newest migration still applied,
everything [0057's down-step refuses for](#rolling-back-below-0057): the
contract at `observe`, no open hold (`whatserverd contract holds`), and no
account or team suspended by a document. If a down-step refuses all the same,
run `whatserverd tenants` of this release, which applies again every migration
taken down and changes nothing else, clear the cause, and begin again here.
Start no server for it. A number that waited for a place does not wait again
after it. Where 59 is applied its down-step comes between steps 2 and 3
([Rolling back below 0059](#rolling-back-below-0059), after
[0060's](#rolling-back-below-0060)). In this order:

1. `whatserverd contract recovery-notice off`, and wait until `whatserverd
   contract recovery-notice status` says that the platform holds no document
   with the notice.
2. Stop `wappie-billing`, then the server.
3. The down-step in the header of `0058_recovery_notice.sql`, after checking
   the file's sha256 against the release's (`migration58_sha256` in a hosted
   `RELEASE.json`), as the owner of the tables, in its one transaction. It
   refuses, and a refusal changes nothing, with:
   - `a migration after 0058 is applied; run its down-step first`;
   - `the recovery notice is on: run whatserverd contract recovery-notice
     off first`.

   It says what it drops (`dropping the mark of N documents not yet sent
   again without the recovery notice`). It comes before 0057's down-step,
   whose guard refuses while 58 is applied.
4. Switch back to the older binaries and start them.

What it loses: when the switch was last turned, those marks, and when each
session's sign-in was verified (`sessions.verified_at`): a "sign out
everywhere" then ends those sessions by when they began alone. An older
server never sends the notice, and sends every document again as it starts.
The notices stay stored, and 0058 applied again starts off, with no mark: run
`whatserverd contract recovery-notice off -all` then, before `done` is told to
the platform.

### Rolling back below 0057

A binary older than 0057 (what `enforce` needs of the schema: the holds, who
suspended an account, the services kept for their keys) refuses a database
at version 57, so its down-step comes first, after 0058's ([Rolling back
below 0058](#rolling-back-below-0058)) where 58 is applied. 0057 changes nothing by itself:
the mode stays what it was. In this order:

1. Before the first down-step (0061's, 0060's, 0059's or 0058's, the newest applied),
   since no `contract` command works after it: take a snapshot, which is what
   keeps the records the down-step loses. If the contract is at `enforce`,
   tell the platform, then `whatserverd contract mode observe`. Clear what
   step 3 refuses for.
2. Stop `wappie-billing`, then the server.
3. The down-step in the header of `0057_contract_enforce.sql`, after
   checking the file's sha256 against the release's (`migration57_sha256`
   in a hosted `RELEASE.json`), as the owner of the tables, in its one
   transaction. It refuses, and a refusal changes nothing (but the schema is
   then at 57: [the way out](#rolling-back-below-0058) is `whatserverd
   tenants` of this release), with:
   - `a migration after 0057 is applied; run its down-step first`;
   - `the contract is at enforce: run whatserverd contract mode observe
     first`;
   - `a removal is held: release or lift every hold first (whatserverd
     contract holds)`: what a hold keeps may be a number's only key;
   - `an account is suspended by a document: lift it or mark it as the
     operator's first`, and `a team is suspended by a document: lift it or
     mark it as the operator's first`: an older binary cannot lift either
     (`whatserverd contract account lift|adopt`, `team lift|adopt`);
   - `a confirmed closing is under way: finish or cancel it first`: an
     older binary would purge its numbers with no approval;
   - `a command is between its judgement and its finish: let the leader
     answer it first`.

   It says what it drops (`dropping N closed holds, N closing records, N
   kept services, N service inviters, N operator acts, N person notices, N
   app notices, N transfer records with no actor; N numbers paused for no
   reader become a person's pause`). It comes before 0056's down-step, whose
   guard refuses while 57 is applied.
4. Switch back to the older binaries and start them.

What it loses: the records it counts, how far each document was applied, the
last answer for each account, the dry run an operator read, why each API key
was revoked, and that a recovery ended an assistant (`credentials_revoked`);
the key and the assistant stay revoked. A service kept for its keys stays,
its API keys revoked, and a number paused because nobody could read it stays
paused, since the same time.
0057 applied again marks every suspended account as the operator's, and
knows who invited a service only while its invitation is kept (30 days).

### Rolling back below 0056

A binary older than 0056 (the assistants' share of the settings part,
R4/R5: the `integrations` and `mcp` sections and their `ai.*` and `mcp.*`
kinds) refuses a database at version 56, so its down-step comes first,
after 0057's ([Rolling back below 0057](#rolling-back-below-0057)) where 57
is applied.
After a kit's step 12 it is never run on live data alone: it is a class b
window of its own. In this order:

1. Tell the platform. Then `whatserverd contract assistants off
   --platform-told`, as the server's user from its working directory:
   both sections go with `accepts: []` at once. Wait until both are
   accepted so, and until no `ai.*` or `mcp.*` row delivered again is
   open (`whatserverd contract assistants status`: open `0`): the switch
   never holds such a row back, so the leader runs it within its idle.
2. Stop `wappie-billing`, then the server.
3. The down-step in the header of `0056_contract_assistants.sql`, after
   checking the file's sha256 against the release's (`migration56_sha256`
   in a hosted `RELEASE.json`), as the owner of the tables, in its one
   transaction. Its guards run first: it refuses while a migration after
   0056 is applied (`a migration after 0056 is applied; run its down-step
   first`), while the switch is not off (`the assistants switch is on:
   run whatserverd contract assistants off first`) and while an `ai.*` or
   `mcp.*` row delivered again is still open (`an ai.* or mcp.* command
   delivered again is still open: let the leader answer it first`: an
   older leader would answer it with a retry, and the tightening would be
   lost; start the server again and go back to step 1's wait), and a
   refusal changes nothing. It says what it drops (`dropping N
   integrations sections, N mcp sections`). It comes before 0055's
   down-step, whose guard refuses while 56 is applied.
4. Switch back to the older binaries and start them. Once the older
   release is live with no integrations or mcp sender, have the platform
   forget both sections, one by one, never the whole app's settings.

What it loses: every integrations and mcp section's row, the triggers that
make them due, and the switch. An older leader sends neither section and
answers their kinds as a binary that does not run them. A release with
0056 deployed again starts with the switch `off`.

### Rolling back below 0055

A binary older than 0055 (Wappie Cloud's share of the settings part, R7:
the `installations` section and Cloud's three kinds) refuses a database at
version 55, so its down-step comes first, after 0056's
([Rolling back below 0056](#rolling-back-below-0056)) where 56 is
applied. After a kit's step 12 it is
never run on live data alone: it is a class b window of its own. In this
order:

1. Tell the platform. Then `whatserverd contract cloud off
   --platform-told`, as the server's user from its working directory: the
   leader answers Wappie Cloud's kinds `kind_not_accepted` and sends each
   installations section's stand-in with `accepts: []` at once. Let Wappie
   Cloud answer any row delivered again (`whatserverd contract cloud
   status`: none waiting).
2. Stop `wappie-billing`, then the server.
3. The down-step in the header of `0055_contract_cloud.sql`, after checking
   the file's sha256 against the release's (`migration55_sha256` in a
   hosted `RELEASE.json`), as the owner of the tables, in its one
   transaction. Its guards run first: it refuses while a migration after
   0055 is applied (`a migration after 0055 is applied; run its down-step
   first`), while Cloud is not off (`Wappie Cloud is on: run whatserverd
   contract cloud off first`), while Cloud beat within the last 120
   seconds on the database's clock (`Wappie Cloud beat within the last 120
   seconds: stop wappie-billing first`) and while a `wappie-cloud` row
   delivered again is still open (`a wappie-cloud command delivered again
   is still open: let Wappie Cloud answer it first`: an older leader would
   answer it with a retry, and the tightening would be lost), and a
   refusal changes nothing. It says what it drops (`dropping N
   installations sections, N Wappie Cloud documents, N claims`). It comes
   before 0054's down-step, whose guard refuses while 55 is applied.
4. Switch back to the older binaries (the server, and Wappie Cloud's) and
   start them.

What it loses: every installations section's row, Cloud's documents, its
heartbeat and switch, and which side answered each `wappie-cloud` row
(the results stay in the ledger). An older leader answers every
`wappie-cloud` row `kind_not_accepted` and sends no installations section.
A release with 0055 deployed again starts with Cloud `off`, and Cloud
measures every workspace again once it is turned on (it measures nothing
while off).

### Rolling back below 0054

A binary older than 0054 (trial codes, the events `item.linked` and
`item.identity_updated`, `placed_at` and the link check, E0 slice 19)
refuses a database at version 54, so its down-step comes first, after
0055's ([Rolling back below 0055](#rolling-back-below-0055)) where 55 is
applied. After a
kit's step 12 it is never run on live data alone: it is a class b window of
its own. In this order:

1. Tell the platform. Then `whatserverd contract entitlements off
   --platform-told` and, once a trial key exists, `whatserverd contract
   trial-key suspend --platform-told`, as the server's user from its working
   directory. Let the leader send the events still owed (`contract status`:
   `events pending`).
2. Stop the server.
3. The down-step in the header of `0054_trial_codes.sql`, after checking
   the file's sha256 against the release's (`migration54_sha256` in a
   hosted `RELEASE.json`), as the owner of the tables, in its one
   transaction. Its guards run first: it refuses while a migration after
   0054 is applied (`a migration after 0054 is applied; run its down-step
   first`), while entitlements are not off (`entitlements are on: run
   whatserverd contract entitlements off first`), while codes are on and a
   key exists (`trial codes are on: run whatserverd contract trial-key
   suspend first`) and while an event of the two types is still owed in a
   named workspace (`item.linked or item.identity_updated events are still
   owed: let the leader send them first`), and a refusal changes nothing.
   It says what it drops (`dropping N linked and identity_updated rows, N
   placed numbers, N link checks; the trial key is kept`). It comes before
   0053's down-step, whose guard refuses while 54 is applied.
4. Switch back to the older binary and start it.

What it loses: every `placed_at`, the rows of the two events, the codes
switch and what `wappie-api` recorded of its key, and the link checks of
the last 24 hours. It keeps `contract_trial_key`, the sealed `K_app`: a
release with 0054 deployed again reuses the same key, so trials do not
restart (spec 15.10). That release starts with codes suspended, the switch
the down-step required, so a key suspended for an exposure never comes
back into use by itself: once any exposure is handled, `whatserverd
contract trial-key resume`, and the catch-up sends each number's
`item.identity_updated`. Going below 0054 for good, the
table owner drops `contract_trial_key` and its two functions
(`contract_trial_key_never_rotated`, `contract_trial_key_mark`) after the
down-step.

### Rolling back below 0053

A binary older than 0053 (the contract's entitlements and usage part, E0)
refuses a database at version 53, so its down-step comes first, after
0054's ([Rolling back below 0054](#rolling-back-below-0054)) where 54 is
applied. In this order:

1. Tell the platform: from the first acknowledgement its doctor alerts on
   documents left unacknowledged. Then `whatserverd contract entitlements
   usage off` and `whatserverd contract entitlements off --platform-told`,
   as the server's user from its working directory.
2. Stop the server.
3. The down-step in the header of `0053_contract_entitlements.sql`, after
   checking the file's sha256 against the release's (`migration53_sha256`
   in a hosted `RELEASE.json`), as the owner of the tables, in its one
   transaction. Its guards run first: it refuses while a migration after
   0053 is applied (`a migration after 0053 is applied; run its down-step
   first`), while entitlements are not off (`entitlements are on: run
   whatserverd contract entitlements off first`) and while usage is not off
   (`usage is on: run whatserverd contract entitlements usage off first`),
   and a refusal changes nothing. It says what it drops (`dropping N
   documents (N applied), N refusals owed, N brakes, N usage seqs, N usage
   reports`). It comes before 0052's down-step, whose guard refuses while
   53 is applied.
4. Switch back to the older binary and start it.

What it loses: the entitlements feed's cursor, each workspace's last
document, the refusals owed, the local brakes (an enforce document's hold
among them: report it to the platform's chat first), the usage sequence and
the reports kept. A release with 0053 deployed again reads the feed from 0,
and its `usage_seq` starts again from the clock in milliseconds, which still
rises if the clock moved forward.

### Rolling back below 0052

A binary older than 0052 (the contract's settings part) refuses a database
at version 52, so its down-step comes first, after 0053's
([Rolling back below 0053](#rolling-back-below-0053)) where 53 is applied.
Step 1 then runs before the first down-step, the newest migration's, while
this release's binary still matches the database: after it, `contract
settings` refuses. In this order:

1. Tell the platform: from the first read of the command feed it watches
   Wappie's feed for good, and alerts once it goes silent. Then
   `whatserverd contract settings off --platform-told`, as the server's
   user from its working directory.
2. Stop the server.
3. The down-step in the header of `0052_contract_settings.sql`, after
   checking the file's sha256 against the release's (`migration52_sha256`
   in a hosted `RELEASE.json`), as the owner of the tables, in its one
   transaction. Its guards run first: it refuses while settings are not off
   (`settings are on: run whatserverd contract settings off first`) and
   while a migration after 0052 is applied (`a migration after 0052 is
   applied; run its down-step first`), and a refusal changes nothing. It
   says what it drops (`dropping N ledger rows (N without a result, N
   results not delivered), N sections, N persons (N signed out everywhere),
   N invalid-command security events`). It comes before 0051's down-step,
   whose guard refuses while 52 is applied.
4. Switch back to the older binary and start it.

What it loses: the command ledger (its results not delivered are not
sent; the platform's console shows the section's last state with its
age), the sections' and persons' send state, the times people signed out
everywhere through the console, and the invalid-command security events.
What it keeps: the item events' labels 0052 cleared stay cleared (51 needs
none), and the contract's membership state. A release with 0052 deployed
again reads the command feed from 0, as after a restore of its own (the
platform delivers its tightening commands again), and sends every section
anew.

### Rolling back below 0051

A binary older than 0051 refuses a database at version 51, so its
down-step comes first, after 0053's and 0052's
([Rolling back below 0053](#rolling-back-below-0053),
[Rolling back below 0052](#rolling-back-below-0052)) where they are
applied. Step 1 then runs before the first of those down-steps, while
this release's binary still matches the database: after it, `contract
mode` refuses. In this order:

1. `whatserverd contract mode off`, as the server's user from its working
   directory. Tell the platform, which may unmap Wappie.
2. Stop the server, and every other process that runs this release's store
   code against the database (the hosted billing service is one), unless it
   already runs the release being restored.
3. The down-step in the header of `0051_contract_membership.sql`, after
   checking the file's sha256 against the release's (`migration51_sha256`
   in a hosted `RELEASE.json`), as the owner of the tables, in its one
   transaction. Its guards run first: it refuses while the contract is on
   (`the contract is on: run whatserverd contract mode off first`) and while
   a migration after 0051 is applied (`a migration after 0051 is applied;
   run its down-step first`), and a refusal changes nothing. It says what
   it drops (`dropping N stranded rows, N owners' notices, N unsent events,
   N home-taken security events`). If it refuses, start the server on this
   release again. It comes before 0050's down-step, whose guard refuses
   while 51 is applied ([Rolling back below 0050](#rolling-back-below-0050)).
4. Switch back to the older binary and start it, and the billing service on
   its release.

What it loses: the stored documents, the cursor, the record of platform
workspaces (the platform keeps its own; person invitations into those teams
open again, the only way they do), the events not sent yet (their rows stay,
as the older release's, and are never sent), the strandings' rows, the
owners' `number_stranded` and `number_moved_out` notices, and the
`platform_home_taken` security events. What it keeps: the personal
workspaces created with the platform's ids (an id is all they took from
it), the sealed files and the `WS_CONTRACT_*` settings (an older binary
ignores both), and the unit's group. A release with 0051 deployed again
starts afresh: it sends only what is written after its own first switch to
observe, and subscribes everyone again.
