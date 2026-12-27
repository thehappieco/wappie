# Sign-in through an identity provider

An installation can let people sign in with an account at an external
identity provider instead of a Wappie password. The hosted cloud
(`app.wappie.thehappie.co`) uses The Happie Co's id. (`id.thehappie.co`). A
self-hosted installation leaves it off, and nothing about its accounts
changes.

The Go side lives in the public core and does nothing until
`WS_PLATFORM_ISSUER` is set. The page side (the `/auth/callback` page, account
setup and the link ceremony) is in the private console only.

This document covers steps 1, 2, 4 and 6 of the plan: the Go routes (shipped
dark), the console in development, the step-up of an account that signs in
through id. (step 4, owner decision D3), and the end of the rollback window
(step 6: migration 0049 and `WS_LOCAL_LOGIN=off`, [below](#the-rollback-window)).
The cutover (step 5) is configuration only: `WS_LOCAL_LOGIN=link_only`.

**Not in the pilot before step 4 is deployed.** The owner decided on
2026-10-05 that the platform sign-in is not switched on in the pilot
(`WS_PLATFORM_ISSUER`) before step 4 exists, and on 2026-10-06 (Decision 8
of step 4) that it is switched on, both doors open (`WS_LOCAL_LOGIN=on`),
only once step 4 is deployed with the switch off and an end-to-end test
against the production id. passes on the owner's account in Chromium,
Firefox and Safari, and the platform's session has been told (platform
decision 0030).

## What the provider gives and what Wappie keeps

When a sign-in asks for it (`account_key` scope, key delivery), id. gives the
page `sk_p`, an X25519 key derived from the account's root for the product
`wappie` and an epoch: `product_key_id` is `wappie:<epoch>`. The page gets
`sk_p` sealed to itself alone. The server only ever sees `pk_p`, through
userinfo.

Wappie keeps its own account key: the random X25519 key every grant, the AI
keychain and the personal contacts are sealed to, and `users.public_key`. It
does not replace that key with `sk_p` (owner decision D2). Instead it stores
the account key once more, wrapped under a key derived from `sk_p`:

```
K_pw = HKDF-SHA256(IKM = sk_p, salt = UTF-8("wappie/platform-wrap/v1"),
                   info = JCS(["wappie/platform-wrap", 1, user_id, sub, product_key_id]), L = 32)
aad  = JCS(["wappie/platform-wrap", 1, user_id, sub, product_key_id, base64url(users.public_key)])
wrap = 0x03 || nonce (12) || AES-256-GCM(K_pw, nonce, account key (32), aad)       61 bytes
```

- The wrap is symmetric on purpose. Anyone holding `pk_p`, the server
  included, could make an HPKE seal to it and so plant an account key of their
  choosing. Only a holder of `sk_p` can make this wrap.
- The page self-tests every wrap it makes: it opens the wrap again and
  compares. On every open it also checks that the key's public half is
  `users.public_key`.
- The header is `0x03` (kit SPEC section 6.8). Wappie's other 61-byte
  envelopes of the account key start with `0x01` (the passkey envelope) and
  `0x02` (the password and recovery wraps), so a blob in the wrong column
  fails at its header. The header is in neither the HKDF input nor the AAD.
- The server checks only the length and the header byte
  (`internal/store` calls the kit's `wappie.CheckPlatformWrapShape`;
  0048's CHECK on `platform_wraps.wrap` is the same rule).
- The implementation is the kit's Wappie profile since v0.5.0
  (`github.com/thehappieco/kit/profiles/wappie` in Go,
  `@thehappieco/kit/profiles/wappie` in TypeScript), taken from the private
  console's, as platform decision 0023 records, with its vectors under the
  kit's `vectors/wappie/`. The console seals and opens through it.
- This layer is deliberately not in `packages/client`, whose bytes are part
  of the attested reader's image.

Below the wrap, the hierarchy is the one a password account has: grants, the
vault (`wappie-browser-session`), sealed archives. The account key reaches
the browser vault as it does after a password sign-in, through
`finishSession`.

## Identities

| | `users.id` | Credentials in Wappie |
|---|---|---|
| A new account created through id. | `sub` (id.'s UUIDv7) | None: no password, no recovery code, no Wappie passkeys |
| A linked legacy account | Unchanged: grants, foreign keys and AADs bind it | The legacy password and recovery wraps stayed until the end of the rollback window (step 6, migration 0049); none since |

- Everything is keyed by `sub`. An e-mail address never links, creates or
  merges anything.
- userinfo's address is the provider's current verified one at that sign-in.
  An account created through id. follows it (`users.email`). A linked legacy
  account keeps its `users.email`, because its legacy password wrap was bound
  to it (after 0049 too); the link row records id.'s address, and an
  invitation addressed to that address is accepted too.
- id. alone owns a platform account's display name (`users.name`; DS52 in
  [decisions](decisions.md)). userinfo's `name` (the page asks for the
  `profile` scope) is copied at each `/platform/session` sign-in, before the
  session is issued, so its `user.name` carries it. A session the page
  restores from its vault does not pass there, so it shows the name it had
  until the next sign-in at id. An empty name, or one
  Wappie would not accept (a control character, over 80 runes), keeps the
  stored one; a failure to record it is a warning, never a refused
  sign-in. A new account takes id.'s name (the page's `display_name` is
  only a fallback), and a linked legacy account adopts it at the link
  (keeping its own when id. gave none). `PUT /v1/auth/profile` ignores the
  name of such an account and saves its photo only
  ([accounts](accounts-workspaces.md)). A local or self-hosted account keeps
  its own name and edits it as before.
- So Wappie counts an account's address as verified when it is the link
  row's (`platform_identities.email`), beside a completed sign-up
  verification: always for an account created through id., and for a
  linked account whose own address is id.'s. That is the precondition of an
  untested assistant's or a token's message text and of the new-assistant
  and renewal e-mails (`docs/mcp-enclave.md` §19.21); without it an account
  created through id. could never give a token text.

## The tables (migration 0048)

| Table | What it holds |
|---|---|
| `platform_key_pins` | The first `product_key` seen for each `(sub, product_key_id)`. Insert only: a row trigger refuses every update and delete, and a statement trigger refuses `TRUNCATE`, but for the delete of a pin [past its 13 months](#how-long-they-stay). No foreign key, so the pin outlives the account. |
| `platform_identities` | The link `sub` ↔ `users.id`, one each way, with `linked_from` (`new` or `legacy`) and id.'s address. Only the address and when it changed may be updated; `TRUNCATE` is refused. |
| `platform_wraps` | The 61-byte wrap per account and epoch. Insert only, `TRUNCATE` included. |
| `platform_login_tickets` | What a sign-in with no session may do next. Stored as SHA-256, single use, five minutes, bound to the sub and the pinned key, at most five failed link attempts. |
| `security_events` | `platform_account_key_changed` and `platform_linked`. Never a token, a key or an address. Insert only, `TRUNCATE` included, but for the delete of one [past its 13 months](#how-long-they-stay). |

Other changes:

- `users.auth_source` is `local` or `platform`.
- `users_credentials_by_source` replaces 0020's `users_service_has_no_password`.
  It allows: a service with no password; a local person with all of the
  password columns; a platform person with either all of them (linked, in the
  window) or none (created through id., or linked before 0049).
- `sessions.step_up_not_before` is when the session last started a step-up
  at id. (see "Step-ups"). The proof itself is 0047's
  `sessions.authenticated_at`, so 0048 adds no second record of it.
- `sessions.via_provider` marks a session started through id.
  (`/platform/session`, `/platform/account`, `/platform/link`) or switched
  from one. Such a session is never handed the legacy password wrap (see
  "The rollback window"), and the down-step signs it out. A step-up
  overwrites `authenticated_at`, so `-infinity` could not serve as that
  mark.
- `platform_login_tickets.auth_time` is id.'s `auth_time` in the userinfo
  the ticket was issued on, so a new account's first session starts with
  the same proof as any sign-in through id.
- 0048 was amended in place for step 4 (Decision 9) before it was deployed
  anywhere: `via_provider`, the ticket's `auth_time` and the down-step's
  sign-out changed the file, and so `migration48_sha256`. A development
  database that applied the earlier text stops at boot with a checksum
  mismatch; recreate it.
- None of the new tables carries row-level security. Each is read before a
  workspace is known, as `sessions` and `user_logins` are, and none holds a
  secret.
- "Insert only" holds against the application's own statements, not against
  SQL run as the owner. The API's role runs the migrations and so owns these
  tables; a session with its credentials can still
  `ALTER TABLE … DISABLE TRIGGER` and then delete a pin, and the next sign-in
  would then pin whatever key id. presents. Moving the pins to a role that
  does not own them, and so cannot disable their triggers, needs a second
  database role in the deployment and is not done yet. `SELECT` and `INSERT`,
  as kit `oidcrp` describes, are not enough since 0059: the server also needs
  `DELETE`, for the [trim](#how-long-they-stay), and `UPDATE` on one column,
  without which PostgreSQL refuses the row locks of the trim and of a sign-in
  that spends its ticket. The triggers still refuse every update, and every
  delete before its time.

The migration header holds the down-step, checksum-gated against
`migration48_sha256` in the release's `RELEASE.json`.

- It refuses while any account created through the provider exists, because
  such an account has no password to fall back to. Delete those accounts
  explicitly first. Since 0049 every account linked before it has no password
  either, so the refusal covers those too (its message names only the
  accounts created through the provider), and 0049's down-step comes first
  ([below](#the-end-of-the-window-migration-0049)).
- A linked account that still has its old password (one linked since 0049
  last ran) becomes local again, with it.
- Every session started through the provider (`via_provider`) is signed
  out, even one a step-up at id. has since given a proof: it came through a
  provider the older binary does not know, and one with no proof holds
  `authenticated_at = -infinity`, which the older binary cannot read (any
  such session goes too). The person signs in again with the old password.
- It runs after 0049's and before the down-steps of 0047 (the fewer steps)
  and earlier. 0047's refuses while version 48 is still in the ledger.

### How long they stay

Migration 0059. The hourly housekeeping deletes, up to a thousand rows in a
statement and for up to a minute in each table, what the database's own
triggers let go, whatever asks for it:

- a **pin** of a `sub` with no account here, over 13 months after it was
  recorded. A sign-in left half way therefore keeps its pin 13 months from
  the first time, and coming back meanwhile does not begin them again;
- the pin of a [closed account](contract.md#closing-an-account) only over 13
  months after the closing was seen (`contract_closings.seen_at`), and never
  before the account is gone: a closing under way or cancelled keeps it, and so
  does an open [hold](contract.md#held-removals), which keeps the account;
- a **security event**, over 13 months after it was recorded.

The pin of an account that exists never goes, whatever its age, nor does that
of a sign-in under way or over for less than an hour. Whoever comes back after
their pin went is pinned again, with the key id. presents then: the pin says
nothing any more of the key they had. A sign-up that meets the delete itself is
refused as one with a spent ticket, and signing in again works.

`platform_identities` and `platform_wraps` go with their account, and with
nothing else.

The way back is 0059's down-step
([Rolling back below 0059](deployment.md#rolling-back-below-0059)). A restored
backup brings back what was deleted since, and the next hourly pass deletes it
again.

## Configuration

| Variable | Meaning | Default |
|---|---|---|
| `WS_PLATFORM_ISSUER` | The provider's origin, exactly as its ID tokens name it: `https://id.thehappie.co`, or `http://id.thehappie.localhost:8290` in development | empty: off |
| `WS_PLATFORM_CLIENT_ID` | This installation's client at the provider (`wappie-app`) | required with the issuer |
| `WS_PLATFORM_APP_ORIGIN` | The one page origin allowed to post a sign-in | the origin of `WS_APP_URL` |
| `WS_PLATFORM_ID_ADDR` | Development only: the `host:port` the userinfo request dials, because Go does not resolve `*.localhost`. The request's Host still names the issuer. | empty |
| `WS_PLATFORM_CONSOLE_ORIGIN` | The Happie Co's console (`https://console.thehappie.co`, or `http://console.thehappie.localhost:8290` in development), whose shared shell the settings screens draw ([below](#the-shared-shell)) | empty: the screens draw their own menu only |
| `WS_LOCAL_LOGIN` | `on`, `link_only` or `off` | `on` |
| `WS_SECURITY_ALERT_EMAIL` | The operator's address for the account-key alert, the reader clock alerts (`docs/mcp-enclave.md` §5.1) and the number offline alerts (`docs/deployment.md`) (needs mail) | empty |

Validation:

- In prod, the issuer, the page origin and the console origin must be https,
  and `WS_PLATFORM_ID_ADDR` is refused.
- The console origin needs the issuer, is an exact origin, and is neither
  the issuer nor the page origin.
- `link_only` and `off` are refused without an issuer. `off` needs no
  migration: it closes the password routes whatever the database holds.
- The startup line says `platform_login=on|off` and `local_login=…`, then
  `platform_console=…` only when the console origin is set.

What `WS_LOCAL_LOGIN` leaves open:

| Route | `on` | `link_only` | `off` |
|---|---|---|---|
| `/challenge` | yes | yes (the link needs a salt) | `local_login_disabled` |
| `/login`, `/signup` (a person), `/signup/verification`, `/recover/open`, `/recover/finish`, `/password`, `/recovery`, `/rewrap`, every `/passkeys` route | yes | `local_login_disabled` | `local_login_disabled` |
| `/signup` for a service (an invitation and a name) | yes | yes | yes: content consents register their service this way |
| `/platform/link/prepare`, `/platform/link` | yes | yes | `local_login_disabled` |
| `/step-up/passkey/options`, `/step-up/passkey`, `/step-up/password` | yes | `local_login_disabled` | `local_login_disabled` |
| `/platform/step-up/start`, `/platform/step-up/finish` | yes | yes | yes |

A platform account gets `409 step_up_at_provider` from the three `/step-up`
routes instead, in every mode, while the provider is configured (which
`link_only` and `off` require). The two passkey ones answer `404
passkeys_disabled` first once `WS_PASSKEY_*` is unset. `GET /step-up` stays
open: the console reads from it what to ask for.

`/passkeys/config` and `/signup/config` answer "disabled" unless local login
is `on`. The link ceremony proves a recovery code at `/platform/link/prepare`,
behind its ticket, so `link_only` does not keep `/recover/open`.

Step 6 is both `WS_LOCAL_LOGIN=off` and migration 0049
([below](#the-end-of-the-window-migration-0049)), and neither needs the other:
`off` refuses every password route above, and 0049 removes what they would
check, the legacy credentials of the linked accounts, so that a linked
account's old password, recovery code and passkeys open nothing even with
the provider unset or local login back `on`.

With `off`, the verified owner of an unlinked password account's address has
no step left: the link routes are closed, and a new account cannot take an
address another account holds. `/platform/session` answers
`403 legacy_account_unlinked`, with no ticket, and the console explains it.
The operator's procedure: set `WS_LOCAL_LOGIN=link_only` while the person
links ("I already have a Wappie account" on the sign-in screen), then back to
`off`.

## Routes

Every `/v1/auth/platform/*` route answers `403 platform_login_disabled` while
the issuer is unset. Before the body is read, each route applies kit
`oidcrp`'s session-handler rules:

- `POST` only;
- exactly one `Origin`, equal to `WS_PLATFORM_APP_ORIGIN`;
- exactly `Sec-Fetch-Site: same-origin`;
- `Content-Type: application/json`.

Without these rules, another site could post an access token of its own
account from the person's browser (a no-cors `text/plain` POST needs no
preflight) and sign that browser into its account. Bodies are at most 4 KiB,
with no unknown member. Answers are `Cache-Control: no-store`.

### `POST /v1/auth/platform/session {access_token}`

1. kit `oidcrp.Client.Login`:
   - the strict token shape;
   - one `GET {issuer}/oauth2/userinfo`, with no proxy, no redirect and no
     cookie;
   - `client_id` must be `wappie-app`;
   - `product_key_id` must be `wappie:<epoch>` with a valid key;
   - the insert-only pin (`store.PlatformPins`).
2. For a linked sub, while the contract is on, the contract's `PUT`
   ([below](#the-contract-at-sign-in)), before Wappie's own refusals.
3. Then, by what Wappie knows of the sub:

| Answer | When |
|---|---|
| `200 {kind:"session", token, expires_at, user, pin, platform_wrap}` | A linked, active account with a wrap for this epoch |
| `200 {kind:"rewrap_required", ticket, pin, user_id, public_key}` | Linked, but no wrap for this epoch (a future key reset at id.) |
| `200 {kind:"link_required", ticket, pin, email}` | Not linked, and an unlinked active password account has id.'s address. This is a hint shown only to the verified owner of that address, never a link. |
| `200 {kind:"new", ticket, pin, email, name}` | Otherwise |

`pin` is the kit's `{sub, product_key_id, product_key}` (base64url). The page
keeps `sk_p` only once that triple names it (`keepProductKey`). Other binary
fields are standard base64, as in every auth reply. `user.wrapped_usk` is
always empty in a platform answer (see "The rollback window").

The session is `via_provider`, and its step-up proof is userinfo's
`auth_time` (owner Decision 2 of step 4), never later than now on the
database's clock and never the session's creation: the console asks id.
for `prompt=login` (its "Criar conta" for `prompt=create` with `max_age=0`,
which id. holds to the same freshness), so a fresh sign-in asks nothing more
for ten minutes, while one id. answered from an old session of its own
proves only what its `auth_time` says. The server never sees `max_age`: an
`auth_time` of the moment, as `max_age=0` gives, is a proof like any other. A userinfo with no `auth_time` gives no proof
(`-infinity`).

Refusals:

- `401 token_refused`: userinfo answered 401. The token works once and is
  never retried.
- `403 wrong_client`.
- `502 userinfo`: any other userinfo failure, or no verified address.
- `400 bad_request`: not an access token. Nothing is sent to id.
- `403 account_disabled`, with no session.
- `403 legacy_account_unlinked`: with local login `off`, an unlinked password
  account has id.'s address (see Configuration).
- `409 account_key_changed {product_key_id}`: the key differs from the pin.
  No session is started and the pin is kept. The alert (O1) is:
  - a `security_events` row;
  - an Error log line with `event=platform_account_key_changed` and the
    product key id only;
  - a mail to `WS_SECURITY_ALERT_EMAIL`, in English, and to the account's
    address, in the account's language (`users.locale`: en, pt, es, fr or
    de; English when it never said one). Its advice is the callback page's,
    word for word: change the The Happie Co password now and contact Wappie
    support before signing in again.

### `POST /v1/auth/platform/account {ticket, public_key, platform_wrap, display_name?}`

For a `new` ticket. The account's name is id.'s, from the ticket;
`display_name` is used only when id. gave none (DS52). Once the contract has been observed, the ticket is
read (not spent) and the sub subscribed first, for its home
([below](#the-contract-at-sign-in)). Then one transaction:

- spends the ticket;
- inserts the account (`users.id = sub`, `auth_source = 'platform'`, no
  password columns). The insertion trigger creates its personal workspace,
  as it does for every person: with the id of the platform's personal
  workspace once the contract has been observed, else a new one (D6);
- inserts the link and the wrap;
- with the platform's home, stores its document and records the workspaces
  it names;
- records `platform_linked {from: "new"}`.

It then answers `kind: "session"`, whose proof is the ticket's `auth_time`,
as at `/platform/session`. Possible refusals: `401 ticket_invalid`,
`409 email_taken`, `409 already_linked`, `400 bad_request`, and the
contract's: `503 platform_unavailable`, `409 workspace_conflict`,
`403 account_disabled`.

### `POST /v1/auth/platform/link/prepare {ticket, email, auth_key | recovery_proof}`

For a `new` or `link_required` ticket. It checks the legacy proof exactly as a
password sign-in does. It then hands back what the browser opens the account
key with: `{user_id, public_key, wrapped_usk}` for the password, or
`{user_id, public_key, recovery_wrap}` for the recovery code.

Nothing is spent. A wrong proof costs one of the ticket's five attempts, on
top of the address and account rate limits.

The wrap is handed back only against the proof, never to a ticket alone, so
an id. account cannot fetch somebody's legacy wrap to attack offline.

### `POST /v1/auth/platform/link {ticket, email, auth_key | recovery_proof, platform_wrap}`

One transaction, under the account's lock. It:

1. spends the ticket;
2. checks again that the account is active, a person, local and unlinked, and
   that the hash the proof was checked against is unchanged;
3. inserts the link and the wrap and sets `auth_source = 'platform'`; the
   account adopts id.'s name from the ticket, or keeps its own when id.
   gave none (DS52);
4. revokes every session and every Wappie passkey of the account;
5. records `platform_linked {from: "legacy" | "legacy_recovery"}`.

It then answers `kind: "session"`, whose proof is now: the link proved the
old password (or the recovery code) in the same request, as a password
sign-in does. Two id. accounts racing for one Wappie account: one links and
the other gets `409 already_linked`. After the link, while the contract is
on, the person is subscribed as at a sign-in.

### `POST /v1/auth/platform/rewrap {ticket, platform_wrap}` (with a bearer session)

Stores a linked account's wrap for a new epoch. It needs the `rewrap_required`
ticket and the session of the same account, because only a browser that
still holds the account key can make the wrap.

The console does not offer this step yet. A `rewrap_required` sign-in shows
an error and keeps nothing.

### `POST /v1/auth/platform/step-up/start {}` (with a bearer session)

Starts a step-up at id. for the session (see "Step-ups"):

- the account must sign in through id. (`auth_source` `platform`):
  otherwise `409 step_up_here`, since a local account steps up here, with a
  passkey or the password;
- it sets `sessions.step_up_not_before` to now, on the database's clock,
  and clears it on every other session of the family (the browser sign-in
  and what it derived, below): a newer start replaces every older one, of
  this session or another tab's, which then proves nothing. The starts and
  finishes of one family take a lock and run one after the other, so two
  tabs that start at once leave one start;
- it answers `200 {login_hint, window_seconds}`: id.'s address in the
  account's link (for a linked account it may differ from the Wappie
  address), which the console passes to `begin` as `loginHint` and names in
  C-STEP-22, and `600`, how long the start waits for its finish.

An account starts at most five in ten minutes, across its sessions, beside
the address limit: `429 rate_limited` with `Retry-After`. Also `401
unauthorized` and `500 internal`.

### `POST /v1/auth/platform/step-up/finish {access_token}` (with a bearer session)

Before anything leaves this server:

- `409 step_up_here` for a local account;
- `400 bad_request` for a string that is not an access token;
- `409 step_up_not_started` when no live session of the session's family
  has a start younger than ten minutes: never started, already used,
  replaced, or too old. The family is the browser sign-in the session was
  derived from and every session derived from it (`sessions.family_id`, the
  set a sign-out ends): the console's window holds only the sign-in's token,
  while the page that started works in a session a workspace switch made
  from it. A session of another sign-in, even of the same account, finds no
  start, and nothing is sent to id.

Then one `GET {issuer}/oauth2/userinfo` (kit `oidcrp.FetchUserinfo`), never
repeated, and in this order:

| Refusal | When |
|---|---|
| `401 token_refused` | userinfo answered 401 |
| `403 wrong_client` | the token is another client's |
| `502 userinfo` | any other userinfo failure, or no product key |
| `403 step_up_other_account` | the `sub` is not the one linked to the account: the person confirmed with another id. account |
| `403 account_disabled` | the account was disabled meanwhile |
| `409 account_key_changed {product_key_id}` | the product key differs from the pin of its epoch, or no sign-in here pinned that epoch (Decision 4). The pin is read, never made or replaced. The alert is the sign-in's (a `security_events` row with `step: "step_up"`, and `pin: "missing"` for an unpinned epoch; the Error line `event=platform_account_key_changed`; mail to `WS_SECURITY_ALERT_EMAIL` and to the account in its language, with the words E-ALERT-10 to 14). No proof is recorded and the session stays. |
| `403 step_up_stale` | userinfo's `auth_time` is more than a minute before the start, or absent: id. did not ask for the password or a passkey again (Decision 3) |
| `409 step_up_not_started` | the start was used or replaced meanwhile |

Otherwise one statement records the proof, `authenticated_at = now()` on the
database's clock, on the session that started and on the one that finished,
and clears the start, against the value read before the call: the start is
still that one, the family's newest, younger than ten minutes, and the
`auth_time` is not more than a minute before it. Under the family's lock, as
the starts, so a start made meanwhile from another tab voids the one read and
this finish records nothing; any older start of the family is cleared with
it (a start leaves none). Every session the sign-in
derives later copies the proof, as a workspace switch does. So one start
makes one proof: a second finish from any session of the family, two
windows racing, or the finish of a replaced start records nothing. The log says `step-up confirmed method=provider`, and
the answer is `GET /v1/auth/step-up`'s: `200 {fresh, remaining_seconds,
window_seconds, passkey: false, provider: true}`. No refusal clears the
start; a new start replaces it.

The `auth_time` is id.'s clock, the proof always this database's. The minute
allows for the two clocks behind the start and nothing ahead of it: a proof
is never dated later than now.

### The contract at sign-in

The product contract ([the contract](contract.md)) subscribes the people
Wappie holds and takes a new account's home from the platform. Each call is
bounded to 5 seconds and runs outside every transaction, after a committed
intent row ([the round and the sweep](contract.md#sign-in-the-round-and-the-sweep)).

- **A returning sign-in** (`/platform/session`, and after `/platform/link`)
  of a linked sub sends `PUT /contract/v1/accounts/{sub}` while the contract
  is on (not `off`): after the provider's sign-in and the pin, before
  Wappie's own refusals, so a rewrapping or a locally disabled sign-in
  subscribes too. A changed account key never does, and neither does an
  unlinked sign-in, which only gets a ticket (an abandoned ticket would
  leave a subscription). At `observe` it never refuses (fail-static, the
  spec's 7.2): a document that is not `active`, or no document while the last
  trusted `published_through` is over an hour old, logs WARN "contract:
  sign-in would refuse" and the sign-in goes on. At `enforce` the document is
  applied first, and the sign-in may get no session:
  - `403 account_disabled`: the document is not `active`;
  - `503 memberships_unconfirmed`, `Retry-After: 60` ("could not confirm your
    memberships with The Happie Co; try again in a minute"): no document and
    nothing vouches for the last one, a document not applied yet, or a "sign
    out everywhere" since this sign-in began.
  After a link that is refused so, the link stands and the next sign-in works
  ([who applies, and when](contract.md#who-applies-and-when)). In any mode, a
  workspace lost between its choice and the session is chosen again, once;
  lost twice, the answer is the same `503`.
- **A new account** (`/platform/account`), once the contract has been
  observed, in every mode since (`off` included): its sub is subscribed
  before the account is made, and its personal workspace takes the id of
  the document's first workspace, which must be the personal one. Before
  the first observe nothing is sent and Wappie chooses the id, as before
  the contract. The refusals, each leaving the ticket valid unless said:
  - `503 platform_unavailable` ("could not set up your workspace with The
    Happie Co; try again in a minute"): no signed document (no transport or
    no secret, no answer, an unverified one, a signed refusal of any code),
    or a document that cannot be stored or names no personal workspace.
    Never a home of Wappie's choosing;
  - `403 account_disabled`: the document is not `active`; the sub is
    unsubscribed;
  - `409 workspace_conflict` ("this account's workspace conflicts with one
    here; contact support"): a workspace with that id exists here already,
    or a workspace the document names is of another kind here. ERROR
    "refused a new account: its personal workspace's id is a workspace here
    already", a `platform_home_taken` security event (the sub only), and
    the sub unsubscribed.

  At `enforce` the teams its document lists are applied before its first
  session.
- **Unsubscribing** a refused sign-up: `email_taken`, `workspace_conflict`
  and a document not `active` send `DELETE /contract/v1/accounts/{sub}` once
  a fresh read finds the sub still not linked; `already_linked` and
  `ticket_invalid` never do (a second tab or a double submit may hold the
  sub). Every other refusal's subscription, and every failed DELETE, is the
  sweep's, 15 minutes after its last PUT. A person Wappie holds is never
  unsubscribed.
- **The step-up's GET.** After `/platform/step-up/finish`, while the
  contract is on, a stale person's document is asked for, so the act the
  step-up opens (a deletion, a recovery) finds them fresh; at `enforce` it is
  applied too. Its failure
  changes nothing.

### Discovery and headers

When the provider is configured:

- `/.well-known/wappie` and `/v1/discovery` advertise
  `platform_login: {issuer, client_id, product, local_login}`, with
  `console_origin` when it is set, and the capabilities `auth.platform.v1` and `auth.platform.stepup.v1` (the two
  step-up routes). `auth.password` is dropped only when local login is
  `off`.
- The console document gets the issuer in `connect-src`, and the console
  origin after it when that is set. `frame-ancestors` stays `'none'`.
- `GET /v1/auth/me` names `user.platform_sub`, the account's subject at
  id., once the account is linked (or was created there). For an account
  created through id. it equals `user.id`; a linked account keeps its own
  id. It is display only ([below](#the-shared-shell)).
- Every document gets `Referrer-Policy: strict-origin` (O2), so the callback's
  `?code` never rides in a `Referer`, not even to this origin's own assets.
  This still sends the `Origin` that the MCP consent post needs, unlike
  `no-referrer`. The cloud build's `index.html` carries the same policy in its
  meta tag.

In development, `browserorigin` treats `*.localhost` names (RFC 6761) as
loopback. This lets `http://app.wappie.thehappie.localhost:5173` reach the
API through the Vite proxy. Production never allows cleartext.

Go logs no request URL. In the cloud, nginx's `location = /auth/callback` has
`access_log off` (`commercial/deploy/nginx-https.conf`).

### The shared shell

Platform decision 0033 and its shell contract v1
(`docs/design/2026-10-07/shell-contract.md` in `thehappieco/platform`): The
Happie Co's console and every app draw the same side menu and header. The
private console draws it around Wappie's settings screens, at
`/console/{screen}?workspace={uuid}[&return={console path}]`
(`commercial/docs/platform-shell.md`). The server's part is small:

- `WS_PLATFORM_CONSOLE_ORIGIN` puts the console's origin in the console
  document's `connect-src`. The page reads `GET {console}/v1/shell` there,
  once per document, credentialed and with no header of its own. It answers
  this origin with CORS only, and only with the person's console session.
- Discovery names that origin (`platform_login.console_origin`), so the page
  never builds it from anything else.
- `/v1/auth/me` names `platform_sub`. The shell compares it with the
  console's person, and shows Wappie's own menu with a notice when they
  differ.
- `/boot.js` and `/boot.css`, the console's first-frame files (no hash in
  their names): the cloud document names each with `?v=`, the first 16 hex
  digits of the file's SHA-256, and the file asked for by the version of its
  bytes is cached for a year (`immutable`), so a page load's first paint
  waits on no request for them. Without a version, or with another
  release's, they are served `no-cache` like the document, so a release is
  never drawn with an old copy. Other root files keep an hour and `/assets/`
  a year (`internal/webui`).
- Prerendering between the console and the shell's screens (platform
  decision 0047, shell 1.4.0, contract 2.4; `internal/webui/speculation.go`).
  Only while the issuer and a console origin other than the issuer's are
  both set, as for `connect-src`:
  - every `/console/*` document (a 200 `text/html` answer) names
    `Speculation-Rules: "/speculation-rules.json"`. That file is served as
    `application/speculationrules+json` (the one type Chromium takes header
    rules in), `no-store`. It prerenders, at moderate eagerness, the
    console's `/workspaces`, `/workspaces/*`, `/account`,
    `/account/purchases` (Minhas compras, since shell 1.6.0), `/contacts`
    and `/ai`; never `/auth`, `/signout`, `/v1` or an invitation, nor
    Segurança, id.'s account page on id.'s origin. With the shell off it is
    a 404, and a file of that name in the client's directory is never
    served;
  - a `/console/*` document says `Supports-Loading-Mode:
    credentialed-prerender` only when the request's one `Referer` has the
    console's exact origin (scheme and host, byte for byte; a path or query
    after it is fine). A neighbour on the same site, another port or scheme,
    user info, two Referers or none get no opt-in, so nobody else can
    prerender a screen with this page's session. `Sec-Fetch-Site` is never
    read: a prerender sends `none`. It also needs a client whose
    `index.html` carries `<meta name="wappie-prerender"
    content="when-activated">` (the cloud build writes it: its boot waits
    for the person), read once as the server starts: a core paired with a
    client built before that never lets the console run that client's boot
    on hover (a session minted, storage written). The rules and `no-store`
    do not depend on it;
  - every `/console/*` document is `Cache-Control: no-store`, whatever its
    status and whether the shell is on, and is answered whole: its
    conditional and range headers are dropped, so it is never a 304 or a
    206. A stored copy revalidated with a 304 would carry one request's
    opt-in to another's. `/` and `/console` keep `no-cache`;
  - nothing else changes. The CSP is byte for byte the other documents'
    (the rules are same-origin, under `'self'`, and a navigation has no
    directive), `frame-ancestors` stays `'none'`, and the Referrer-Policy
    stays `strict-origin`: cross-origin it sends the console this origin,
    which the console's own opt-in reads, and it is never `no-referrer`,
    whose `Origin: null` broke the MCP consent on 2026-09-22.

  The page keeps every side effect of its boot until the person arrives on
  a prerendered screen (`commercial/docs/platform-shell.md`).

The shell's data is display only. The workspace in the address is
authorized against this server's own session (`POST
/v1/auth/workspaces/session`), as every workspace is.

## The page (private console)

All of it is behind the cloud build's aliases: `@signin` and `@platform`, in
`commercial/web/vite.config.ts`. A console built without `WAPPIE_CLOUD_BUILD=1`
contains no OpenID Connect code and none of its texts.

It uses the kit v0.5.0's `@thehappieco/kit/oidc-rp` (`begin`, `finishSignIn`,
`keepProductKey`, `logoutURL`) and `@thehappieco/kit/profiles/wappie`
(`sealPlatformWrap`, `openPlatformWrap`), in `commercial/web/platform/`:

1. **Sign-in screen.** "Sign in with The Happie Co", and "I already have a
   Wappie account" unless local login is `off`. Sign-up, recovery and Wappie
   passkeys are hidden while the switch is on. The password form stays only
   while local login is `on`, with a banner asking to link. The return path
   (path and query, so pending assistant and message links survive) rides in
   the flow. A workspace invitation never does: it waits in `sessionStorage`
   and is accepted after the sign-in.
2. **`/auth/callback`** (`App.vue`'s restore is skipped):
   - the page drops the query from the address bar as it loads, before
     discovery or anything else can wait or fail, and the kit completes the
     flow from the address it took;
   - the access token goes to `/platform/session`;
   - `sk_p` is kept only after the server's pin names it;
   - then: `session` opens the wrap and signs in; `new` offers account setup
     (the account key is generated in the browser, wrapped, self-tested, and
     only the wrap and the public key are uploaded); `link_required` (or the
     person's choice) offers the link ceremony;
   - finally the return path goes back in the address bar before the console
     starts.
3. **The link ceremony.** The person types the old e-mail and password, or the
   recovery code:
   - the browser derives the keys as a password sign-in does;
   - the server checks the auth key or proof and hands back the legacy wrap;
   - the browser opens the account key, checks it against the account's
     public key, wraps it under `sk_p` and sends the link;
   - Go never sees a plaintext key or the password.
4. **Zeroing.** `sk_p` is held for at most the ticket's five minutes and
   zeroed when it is used, on expiry and on every refusal. The account key is
   zeroed once the session has imported it.
5. **Account screen.** While the switch is on, it shows "Manage your The Happie
   Co account" and "Sign out of The Happie Co too" in place of the password,
   recovery and passkey sections, plus "Link to The Happie Co" for an account
   that still signs in with a password. An explicit sign-out also deletes the
   kit's `thehappie-rp` flow store.

## Development

1. The platform's development stack serves id. at
   `http://id.thehappie.localhost:8290`. Its development registry has
   `wappie-app` at `http://app.wappie.thehappie.localhost:5173`, with
   redirect `/auth/callback`, post-logout `/`, product `wappie`, key delivery,
   and scopes `openid email profile account_key`. id. sign-in is
   password-only for now.
2. Run whatserverd with:

   ```dotenv
   WS_HTTP_ADDR=:8090
   WS_BROWSER_ORIGINS=http://app.wappie.thehappie.localhost:5173
   WS_PLATFORM_ISSUER=http://id.thehappie.localhost:8290
   WS_PLATFORM_CLIENT_ID=wappie-app
   WS_PLATFORM_APP_ORIGIN=http://app.wappie.thehappie.localhost:5173
   WS_PLATFORM_ID_ADDR=127.0.0.1:8290
   WS_LOCAL_LOGIN=on
   ```

3. Run the console with the cloud aliases:
   `WAPPIE_CLOUD_BUILD=1 npm --prefix commercial/web run dev`, then open
   `http://app.wappie.thehappie.localhost:5173`.
   - The dev server adds the issuer to the meta policy's `connect-src`. Set
     `WAPPIE_DEV_PLATFORM_ISSUER` for another one.
   - The Vite proxy keeps `Host`, which is why `*.localhost` is a development
     loopback origin.

## Step-ups

One step-up serves every account: the fewer steps' `internal/stepup`
(`docs/mcp-enclave.md` §19.35). A content consent, its renewal, an AI
integration and its renewal, the provisional service invitation they write
and every grant of a number's key need a proof of the person within the last
ten minutes, recorded in `sessions.authenticated_at` on the database's clock
and checked by the server. What differs by account is how its session earns
that proof, never what a guarded write asks.

| Account | Its proof |
|---|---|
| `auth_source` `local` | The sign-in that started the session's family, then a Wappie passkey (WebAuthn, user verification) or the password, checked by this server. |
| `auth_source` `platform`, provider configured | The sign-in through id., from its userinfo's `auth_time`; then a re-authentication at id. with `prompt=login` (owner decision D3, step 4). Wappie runs no WebAuthn for these accounts (platform decision 0008) and takes no password from them. A link proves the old password, so its session's proof is now. |
| `auth_source` `platform`, provider unset (a rollback) | As a local account: a linked account still in its window signs in and steps up with its legacy password, and may add a Wappie passkey. An account created through id., or linked before 0049, has no password and cannot sign in. |

**The step-up at id. (step 4).** Nothing that asks for a proof changes;
only how a platform session earns one (the routes are under "Routes"):

1. The console's step-up field, in `provider` mode, says that the account
   confirms at The Happie Co, in a new window, and that the password goes
   only on id.'s host (C-STEP-14 and 15). On submit it opens the window
   before any `await` (a later `window.open` is blocked).
2. `POST /v1/auth/platform/step-up/start` sets `sessions.step_up_not_before`
   to now and answers the `login_hint`.
3. The window goes to id. with `prompt=login`, `login_hint` and no key
   delivery (kit `begin` with `wantKey: false`); id. asks for the password
   or a passkey there and comes back to `/auth/callback` in the window.
4. The callback, in its step-up branch, completes the flow with the kit's
   `callback` (refusing and zeroing a product key if one came) and posts the
   access token to `POST /v1/auth/platform/step-up/finish` with the bearer
   token of the browser's sign-in, the only one the window can read (from
   the browser's vault, without opening the account key). The page that
   started works in a session a workspace switch derived from that sign-in:
   the two are one family (`sessions.family_id`), and the finish answers the
   family's newest start. The server takes the access token to id.'s
   userinfo, never the ID token, and records the proof (`authenticated_at =
   now()`) against that start, on both sessions. The window tells the page through a `BroadcastChannel`, since the
   two documents' `Cross-Origin-Opener-Policy: same-origin` cuts the
   opener link, and closes.
5. The page re-reads `GET /v1/auth/step-up` and goes on as after a passkey.
   With the window blocked, the same steps run in the tab itself (Decision
   1).

The rules (owner Decisions 2 to 4 of step 4, approved 2026-10-06):

- **A sign-in through id. is a proof** from its userinfo's `auth_time`,
  never from the session's creation, and never later than now; the console's
  sign-in asks for `prompt=login` ("Criar conta" for `prompt=create` and
  `max_age=0`). A new account's first session takes the
  `auth_time` its ticket was issued on.
- **The clocks.** An `auth_time` up to a minute before the start counts;
  nothing ahead of the start is needed or credited, since the proof is
  recorded at now on this database's clock. The finish must come within ten
  minutes of the start.
- **One start, one proof.** The finish records the proof and clears the
  start in one statement, against the value it read before calling id.; a
  newer start voids an older one, and two windows or tabs make one proof.
  The start and the finish may be different sessions of one family (one
  browser sign-in and what it derived), never of two: a confirmation made
  in another browser, or after another sign-in, proves nothing here. Two
  tabs of the family that start one after the other leave the newer start
  only, whichever window finishes it: the proof goes to the newer tab's
  session, and the older tab is told to try again (C-STEP-23).
- **The account key.** The finish compares userinfo's product key with the
  pin of its epoch and never pins one: another key, or an epoch no sign-in
  pinned, is `account_key_changed`, with the alert, and no proof.

Also, for such an account:

- `GET /v1/auth/step-up` answers `provider: true` (and `passkey: false`);
- `POST /v1/auth/step-up/passkey/options`, `/step-up/passkey` and
  `/step-up/password` answer `409 step_up_at_provider`, whose message names
  the start route;
- `POST /v1/auth/passkeys/register/options` answers `409
  passkeys_at_provider`, so no Wappie passkey replaces the ones the link
  revoked;
- a workspace switch copies the session's proof and `via_provider`, never a
  pending start (a finish from either session answers the family's newest
  start, above).

A linked account that signs in with its legacy password while
`WS_LOCAL_LOGIN=on` (both doors, in its window) has that sign-in as its
proof for ten minutes, as any password sign-in does; its step-ups after that
are id.'s, from that session too. Once `WS_LOCAL_LOGIN` narrows the password routes,
the passkey and password step-ups close with them: `403
local_login_disabled` for a local account, while a platform account still
gets `409 step_up_at_provider` first (the route table under
"Configuration"). The step-up at id. stays open in every mode.

## The rollback window

A linked account kept what it signed in with before the link, its legacy
credentials, so that with the provider switched off it could sign in with
its old password again: the password columns (`auth_hash`, `kdf_salt`,
`kdf_params`, `wrapped_usk`), the recovery pair (`recovery_wrap`,
`recovery_hash`) and its Wappie passkeys, which the link revoked. Migration
0049 ended the window (step 6, [below](#the-end-of-the-window-migration-0049)).
While it was open:

- Steps 1 to 3 accepted one consequence of that, which step 4 closes:
  `/v1/auth/me` handed a linked account's `wrapped_usk`, its key under the
  old password, to any session of the account, including one started at
  `/platform/session`. Anybody who could obtain an id. access token for the
  sub, without `sk_p`, could fetch that wrap and attack the old password
  offline: a compromised id., the case the pin is there for, or someone who
  intercepted a token before the page used it.
- Since step 4, `/v1/auth/me` answers `wrapped_usk` empty to a session that
  came through the provider (`via_provider`: `/platform/session`,
  `/platform/account`, `/platform/link`, and every workspace switch made
  from one), before and after a step-up, and so does the workspace switch's
  own answer. The platform answers themselves (`session`, `account`,
  `link`) never carried it, and an account created through id. has no such
  wrap.
- A session of the same linked account that signed in with the old password
  (both doors) still gets it, since it proved the password: the paths that
  still open the account key with the password (`withDeviceKeys` for a
  session without an account key of its own, and the password, recovery
  and passkey changes) read it from `/v1/auth/me`, and they live in
  `packages/client`, part of the attested reader's image, which step 4 does
  not change. Consents, renewals, AI integrations and, in the console,
  Members' grants seal with the session's account key after a step-up.
- Until 0049, link an account only once its old password is a strong one:
  change a weak one before linking. That still holds for an account linked
  after 0049 (see "Not yet").

### The end of the window (migration 0049)

D4 put it 14 days after the cutover (step 5, `WS_LOCAL_LOGIN=link_only`); the
owner brought it forward on 2026-10-12, with no real customers and no old
password worth keeping. Step 6 is two things, each of which works without
the other:

- **`WS_LOCAL_LOGIN=off`** closes every password route (the table under
  "Configuration") and drops `auth.password` from discovery.
- **Migration 0049** (`0049_platform_window_end.sql`), for every account with
  a `platform_identities` row, linked or created through id.:
  - nulls `users.auth_hash`, `kdf_salt`, `kdf_params`, `wrapped_usk`,
    `recovery_wrap` and `recovery_hash`;
  - deletes its `user_passkeys` (each with an envelope of the account key)
    and its `passkey_challenges`;
  - ends every live session that did not come through the provider (one a
    password, a recovery code or a passkey started, and the workspace
    switches made from one), and clears `sessions.passkey_id` on all of its
    sessions, since a session may not name a deleted passkey.

  `users.public_key`, `auth_source`, the link and the platform wraps are
  untouched: the account goes on signing in through id. with the same
  account key, and steps up there. An account created through id. has none
  of the above, so no row of it changes; a service account and an unlinked
  password account have no link and are not touched. Run again, it changes
  nothing for an account it already covered (but see below for one linked
  since). Every session through the provider stays, and `/v1/auth/me` has
  no legacy wrap left to withhold.

**What it costs: the account key hangs on id. alone.** Before 0049 a linked
account's key was held three ways: the platform wrap under `sk_p`, the
password wrap and the recovery wrap. After it, `platform_wraps` is the only
one, and the console cannot rewrap a new epoch yet ("Not yet"). If id. moves
the account's product key to a new epoch (`/platform/session` answers
`rewrap_required`, which the console shows as an error and keeps nothing) or
presents another key for the pinned epoch (`account_key_changed`), no wrap is
left that opens the account key, and with it go every device grant, the AI
keychain and the personal contacts: the account can no longer open its
archives or approve a consent, a renewal or an AI integration. Before 0049,
the switch under "Rollback" (provider unset, local login `on`) let a linked
account sign in with its old password and recover the key; after 0049 the
switch signs it in no way at all. So, until the console's rewrap ships, the
operator who runs 0049 keeps a database backup from before it, and the
account's owner keeps the old password: putting the six columns back from
that backup, with the switch, lets the account sign in with the old password
again. The private repository's `docs/production.md` records which backup
that is on the pilot.

0049 is data only: no table, column, constraint, index, policy or trigger
changes (it lifts the row-level security of `users` and `user_passkeys` for
its statements and puts it back in the same transaction). Its down-step is
the ledger row, `DELETE FROM schema_migrations WHERE version = 49`, after
which a release that knows 48 starts again. What it nulled and deleted does
not come back: no down-step restores a password, a recovery code, a passkey
or an ended session.

0049 covers every account linked when it runs. An account linked after it,
which needs local login `on` or `link_only` for the link (the operator's
procedure under "Configuration"), keeps its legacy credentials as 0048 left
them until 0049 runs again: after its down-step, when a release that carries
it comes back, 0049 is applied anew and nulls and deletes the same things for
every account linked by then, the ones linked since its first run included.
Only an account it already covered is left unchanged by that second run.

## Rollback

| Level | What | Effect |
|---|---|---|
| Switch | Unset `WS_PLATFORM_ISSUER`, set `WS_LOCAL_LOGIN=on`, restart | Password sign-in is back for unlinked accounts and for those linked since 0049 last ran. Accounts created through id., and those 0049 covered, cannot sign in until the switch returns ("What it costs", above). |
| Release | A release that knows version 48 but not 49 | 0049's down-step first: the ledger row only (the migration's header), after checking the file against `migration49_sha256` in the release's `RELEASE.json`. The linked accounts stay without their legacy credentials. Then as in `deployment.md` |
| Schema | 0048's down-step, after 0049's and before 0047's and every older one | Refused while any account signs in through id. with no password: created there, or one 0049 covered. Signs out every session started through the provider (`via_provider`), confirmed at id. or not |

## The texts (approved 2026-10-05)

The owner approved every text of this branch and of the fewer steps that the
list of 2026-10-05 collected (codes C- for the console, E- for the Go server),
with thirteen recommendations; `docs/mcp-enclave.md` §19.35 lists all of
them. Those that change this branch's texts:

- **"a Wappie" and "o Wappie" (3).** Portuguese writes "a Wappie" where
  Wappie checks or receives (C-AUTH-12, C-AUTH-19, C-SIGNIN-03, C-AUTHERR-06)
  and keeps "o Wappie" for the app and the connector ("pelo Wappie",
  "desbloqueia o Wappie", "conta Wappie"). The alert e-mail keeps its
  approved words, "Uma entrada na Wappie" and the button "Abrir a Wappie"
  (E-ALERT-01, 02, 05 and 06), which the recommendation does not name.
- **"entrar" and "entrada" (4).** Portuguese says "entrada" for a sign-in
  ("Entrada recusada", "Voltar para a entrada", "Este link de entrada já foi
  usado ou expirou", and every other refusal of the callback page); "acesso"
  stays for access to numbers, so the sign-in screen says "Outras formas de
  entrar" and Minha conta "suas formas de entrar". Spanish ("inicio de
  sesión") and German ("Anmeldung") had no such ambiguity. French has it:
  "connexion" is above all an assistant's connection in the console. It
  keeps "connexion" for a sign-in on the callback page, which shows nothing
  else, and uses the verb where an assistant's connection is near: "Impossible
  de vous connecter avec The Happie Co. Vérifiez votre accès à Internet et
  réessayez." (C-SIGNIN-06), and the step-up field's C-STEP-02 and C-STEP-07
  (the fewer steps).
- **One security alert (8).** The callback page and the e-mail give the same
  advice: "If you did not reset your The Happie Co account, change its
  password now and contact Wappie support before signing in again."
  (C-AUTHERR-04, E-ALERT-07). The e-mail goes in the account's language (see
  "Routes").
- **No server English on the screen (9).** The callback page says "Too many
  attempts. Try again in a few minutes." for `rate_limited`, in the
  console's five languages, instead of the server's message, and shows it
  even when the refusal comes before any form.
- **The Happie Co by name (10).** C-STEP-13 says "Your account signs in
  through The Happie Co, and confirming it is you there is not available
  yet." Members and permissions refuses a grant to such an account up front
  with it, before its dialog asks for a Wappie password the account does not
  have. The platform sign-in waits for step 4 in the pilot (above).
- **The link ceremony (11).** "Its other sessions end and its Wappie passkeys
  stop working." (C-AUTH-19), since the link revokes the passkeys.
- **Wappie support (12).** The callback page, which only the cloud build
  has, sends a password account that cannot be linked to Wappie support
  (C-AUTHERR-10), and every text a person reads uses the typographic
  apostrophe. The API's own messages (E-SIGNIN), which programs read, keep
  ASCII and the operator.

## The texts of step 4 (approved 2026-10-06)

The owner approved step 4's texts and plan on 2026-10-06 with every
recommendation (Decisions 1 to 12). In this repository:

- **E-STEP-01** (`step_up_required`, every guarded write) now names the
  identity provider: "confirm it is you first: with your passkey or your
  password, or at the identity provider your account signs in with, or sign
  in again; ...".
- **E-STEP-15** (`step_up_at_provider`) names the start route instead of
  saying the step is not offered yet.
- **E-STEP-16 to 24** are the two routes' messages (`step_up_here`, the
  start's `internal`, `token_refused`, `wrong_client`, `userinfo`,
  `step_up_not_started`, `step_up_other_account`, `step_up_stale`,
  `account_key_changed`). Like E-SIGNIN they say "identity provider", since
  the core is public and the provider configurable, and keep ASCII
  (Decision 11). The console never shows them: it shows its own words by
  code.
- **E-ALERT-10 to 14** are the step-up's alert e-mail in the five languages
  (`internal/mailer`): a confirmation, not a sign-in, was refused; its advice
  is the console's C-STEP-25, without "before signing in again".

The console's texts (C-STEP-14 to 25, C-AUTH-27 to 32, C-AUTH-19 changed)
are in the cloud build only; C-STEP-13 stays, unchanged, in the open build
(Decision 6), which has no OpenID Connect code and so no step-up at id.

## Not yet

- **Step 6 in the pilot.** 0049 runs when the release that carries it is
  deployed, and `WS_LOCAL_LOGIN=off` is the operator's switch (the private
  repository's `docs/production.md` records both).
- **Accounts linked after 0049** keep their legacy credentials until 0049
  runs again ("The end of the window").
- **A linked account's address.** It keeps its own `users.email` after 0049,
  although no wrap is bound to it any more; following id.'s, as an account
  created there does, would be a change of its own.
- **The rewrap of a new epoch in the console.** Since 0049 a linked
  account's key hangs on id. alone ("What it costs", under "The end of the
  window").
- **Wappie's export.** It will carry the platform wrap (decision 0015, 0023).
