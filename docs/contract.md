# The product contract's membership part

The hosted cloud follows The Happie Co's platform for who belongs to which
workspace (platform decisions 0040, 0041, 0043 and 0044; the normative spec
is the platform's `docs/contract/v1/README.md`, "the spec" below, cited by
section). Wappie is one of the platform's apps: it subscribes the people it
holds, follows the platform's feed of their account documents, sends an
access snapshot of every platform workspace, and sends the platform the
item events its owners and readers are mailed from. A self-hosted
installation has none of this: with no `WS_CONTRACT_*` setting nothing calls
the platform, and the mode stays `off`.

At `observe` it receives and sends, and enforces nothing (platform decision
0005, "observe mode (receives and sends, does not enforce)"): it compares
the documents with Wappie's own members and logs the differences, and
changes nobody's membership, role, status, session or key because of one.
At `enforce` it applies them ([what enforce adds](#what-enforce-adds)). An
operator chooses which ([the mode](#the-mode)).

Everything below lives in `internal/membership` (the calls, the leader, the
senders, freshness), `internal/store/contract*.go` (the state, under the
same rules as the rest of the store) and `cmd/whatserverd/contract*.go` (the
wiring and the commands). Migration 0051 holds the state; its header
describes every table and column.

## What observe does, and its three exceptions

At observe Wappie stores the last document of each sub (newer versions
only), records every workspace a document names, and compares; nothing in
`users`, `workspace_memberships`, `sessions`, `api_keys`, grants or
`tenants` changes because of a document. Three things do change, and are
the only ones:

1. **A new account's home.** Once the contract has been observed, a new
   account's personal workspace is created with the id of the platform's
   personal workspace in its document, in every mode since, `off`
   included. An account the platform does not answer for is refused,
   retryably, and never given an id of Wappie's choosing
   ([sign-in](platform-sign-in.md#the-contract-at-sign-in)).
2. **The record of platform workspaces.** Every workspace a document names
   is recorded for good in `contract_workspaces`, with its kind (`personal`
   or `team`), which never changes. A document whose workspace kind
   differs from the record or from Wappie's own workspace of that id is not
   stored (ERROR "contract: workspace kind changed"). Neither is one of an
   active or disabled account that does not have its one personal workspace
   first (spec 6.2; ERROR "contract: a document cannot be stored", `reason`
   `personal_missing`): the last good one stays. A
   `personal_missing` is the platform's fault: tell it at once, with the
   line's `sub` and `version`.
3. **Person invitations into a recorded team are paused**
   ([below](#person-invitations-into-platform-teams)).

The checks enforce will make binding run now **in shadow**: they reach
their verdict, log "would refuse", and let the act go on
([freshness](#freshness)).

## Transport

- **The socket.** `WS_CONTRACT_SOCKET`, `/run/platform/contract.sock` in
  production (spec 2): HTTP/1.1 without TLS, owned by root and the group
  `platform-contract`, mode 0660, made by systemd. The server's unit joins
  that group (`SupplementaryGroups=platform-contract`); the platform reads
  the peer's uid and maps it to the app `wappie`. Every request's URL is
  `http://contract/...`; the host is never dialled.
- **The peer's own checks**, before each connection (spec 2): the socket's
  directory is a real directory (not a symbolic link) owned by uid 0 that
  neither its group nor others may write, and the socket is a socket owned
  by uid 0. A socket that fails them gets no request, and none for a minute
  after (ERROR "contract: the socket failed its peer checks; no request goes
  to it for a minute"). The signed answers are the real proof (spec 5).
- **No answer.** A missing socket, a refused connection or a permission
  denied (the socket goes whenever the platform's socket unit restarts) is
  no answer: retried with backoff, never alarmed on the first.
- **Development.** `WS_CONTRACT_ADDR` dials the platform's loopback TCP
  transport (`127.0.0.1:8291`): refused in prod, beside the socket, and for
  any address that is not a loopback IP.
- **Every call** goes through the kit's contract client
  (`github.com/thehappieco/kit/contract`), which signs the request
  (`thehappie-platform-hmac/v1`), checks the answer's signature against the
  nonce sent, validates the wire and bounds the call (15 s; a long-poll its
  wait plus 15 s). No proxy, no redirect. Wappie sorts each outcome as
  **answered** (a signed, valid answer), **refused** (a signed refusal, acted
  on by its code), **unverified** (an answer whose signature does not hold,
  ignored whatever its status) or **unavailable**. A signed `replay` or
  `unavailable` is tried once more, signed afresh. Only an answer confirms a
  membership.

## Settings

| Setting | Meaning |
|---|---|
| `WS_CONTRACT_SOCKET` | The platform's socket, an absolute path. Set means the transport is configured. |
| `WS_CONTRACT_ADDR` | Development only: the platform's loopback `host:port`. |
| `WS_CONTRACT_SECRET_FILE` | The secret Wappie signs with: a THCSEAL envelope under Wappie's KMS key; in development without a key, the 43 characters in plain text. Required with the transport. |
| `WS_CONTRACT_SECRET_OTHER_FILE` | During a rotation, the other secret, also accepted on answers. May be absent on disk: no rotation is under way. Required in prod, and never the same file. |
| `WS_CONTRACT_KMS_KEY_ARN`, `WS_CONTRACT_KMS_REGION` | Wappie's own key, a full key ARN (never an alias), and its region. Required in prod with the transport. |
| `WS_CONTRACT_LOADED_FILE` | Where the server publishes what it loaded, by default `/var/lib/wappie/contract-secrets.loaded`. |
| `WS_TRIAL_KEY_RETIRED` | The sha256 (64 hexadecimal characters) of every `K_app` envelope recorded as exposed, separated by commas or spaces: never opened, and `contract trial-key resume` refused while the installed one is listed ([trial codes](#trial-codes-itemlinked-itemidentity_updated-and-the-link-check)). Kept outside the database. |
| `WS_CONTRACT_EXPECTED_MODE` | The mode the installation was last left at: `off`, `observe` or `enforce`; empty checks nothing. It never sets the mode: a start whose database is at a lower one logs an ERROR and goes on, and [`contract status --check`](#contract-status) finds it ([Restoring with the contract](deployment.md#restoring-with-the-contract)). |

All or nothing, as object storage is: a file or a key without a transport
is refused, and so are relative paths in prod. **The secret is never a
setting**: `WS_CONTRACT_SECRET` is refused in every environment, whatever
its value. **The mode is not a setting either**: it lives in the database
([the mode](#the-mode)), so a container or a restored `runtime.env` without
these settings never reopens what the contract closed. An older binary
ignores every `WS_CONTRACT_*` variable.

## The secret

The secret is 43 base64url characters, keyed as written, and kept tier 2
(spec 4, 7.3; platform decision 0003): an envelope under Wappie's KMS key,
never plain text in `runtime.env`, a backup or a log.

**The files**, beside each other in one directory (`/opt/wappie/sealed` in
the cloud, root:wappie 0750, outside every release, so a rollback of the
release link keeps them):

- `contract-secret.thcseal`: the secret Wappie signs with (the current one);
- `contract-secret.other.thcseal`: during a rotation, the other one, also
  accepted on answers (the next one before the promote, the old one after
  it);
- `contract-secret.state`: one word, where the two stand: `steady` (the
  current file only), `next` (current is the old secret, other the next:
  the spec's 7.3 step 2 done), `promoted` (current is the next secret, other
  the old: step 3 done). No state file and no envelope is "none". While
  `promote` or `unpromote` runs it holds the swap's intent instead
  (below), which every other command reads as a disagreement.

Each is written through a temporary file in the same directory, synced,
renamed and the directory synced, 0640 in the directory's group. Both
envelopes are sealed under the same encryption context, `service=wappie`,
`env=prod`, `purpose=contract-secret`, `ref=platform`: the ref is the
secret's source, so a promote is a rename, never a reseal. A file's
**fingerprint** is the first 12 hex digits of its sha256: it names an
envelope and says nothing of the secret.

**Loading, in the server.** `serve` loads the secret lazily, in the
background: it opens Wappie's key (the kit's `awskms`, whose first call is
`DescribeKey` on the pinned ARN), opens both envelopes and checks the pair
(43 characters each, the two different). It tries at once, then every
30 seconds for ten minutes, then every five minutes. Until a load
succeeds, the contract is unavailable and fail-static (spec 7.2): nothing
is called, a returning sign-in goes on, and only a new account is refused.
A load never stops the process.

- **SIGHUP** loads both files again and swaps the client whole; calls in
  flight finish on the secrets they began with. A reload that fails keeps
  what was loaded before (ERROR "contract: secrets reload failed; the
  secrets loaded before stay in use"). `serve` takes SIGHUP as its first
  act, in every configuration, because Go's default for it is to exit,
  which systemd counts as clean and would not restart; without a
  transport it logs "SIGHUP: nothing to reload, the contract has no
  transport configured". The unit needs no `ExecReload`: the installer
  signals the main process itself, by its pid, and only after
  `whatserverd contract-secret capabilities` on the running binary prints
  `sighup` (an older binary answers any unknown command with exit 2, and
  dies on a SIGHUP) and that process has published a load of its own:
  before its first, it may still be starting, where a SIGHUP ends it too.
- **What it published.** After every load and reload, successful or not,
  the server writes `WS_CONTRACT_LOADED_FILE`, one `key=value` a line:
  `pid`, `loaded_at`, `reloads` (the SIGHUPs since it started), `current`
  and `other` (the fingerprints in use, `none`, or `plaintext` for a
  development file; a failed reload keeps the ones before it) and `error`
  (the step that failed, or `none`). The installer waits for it, with its
  own pid and fingerprints, before it calls a step done. It logs INFO
  "contract: secrets loaded" with the same fingerprints and count. A file
  it cannot write logs ERROR "contract: could not publish the loaded
  secrets; the installer will not see this load": the installer's wait then
  times out, and `--check` finds the published fingerprints unequal to the
  files' (or no load published).
- **A failure** is logged by its step (`kms`, `open`, `check`) and a closed
  class (`malformed`, `decrypt`, `provider_mismatch`, `too_large`, `unwrap`,
  `context`, `secret_shape`, `not_found`, `permission`, `timeout`, KMS's
  error code such as `AccessDeniedException`, `key_arn`, `key_refused`,
  `unexpected_response`, `unreachable`, `other`), never the error's text,
  which names the role's ARN, the account and the key. No current file is
  the step `missing`: logged once at INFO ("contract: no secret is
  installed yet; the contract stays unavailable until one is"), and no
  failure.
- **Development.** Without `WS_CONTRACT_KMS_KEY_ARN` (refused in prod) the
  files hold the secret in plain text, one line, as the platform's
  `bin/platformd export-contract-secret wappie` prints it.
- The unit dumps no core (`LimitCORE=0`): the secret is in the process's
  memory.

### The root commands

`whatserverd contract-secret` is the secret's root half. The hosted cloud
runs the subcommands that take or move the secret (`seal --slot`,
`promote`, `unpromote`, `drop`, `reset`) only through its installer
(wappie-cloud's `contract-secret.sh`), at the owner's prompt on the host,
never from a kit or an agent's session (the platform's answer of
2026-10-14). `seal --check-kms` and `capabilities` carry no secret and
write nothing: a deploy kit runs them as root, `--check-kms` as the
transport release's KMS gate. It opens no database and reads no
`.env`; of the env file it takes `WS_CONTRACT_KMS_KEY_ARN` and
`WS_CONTRACT_KMS_REGION` alone, and refuses a file that assigns either
twice. Every subcommand but `capabilities` turns core dumps off first.

```
whatserverd contract-secret seal --slot current|other --dir D --env-file F
whatserverd contract-secret seal --check-kms --env-file F
whatserverd contract-secret promote --dir D
whatserverd contract-secret unpromote --dir D
whatserverd contract-secret drop --dir D
whatserverd contract-secret reset --dir D
whatserverd contract-secret capabilities
```

- `seal` takes the secret only on stdin, from the platform's
  `platform-cli export-contract-secret wappie` in a pipe: it refuses a
  terminal, reads at most 64 bytes, trims one newline, checks the shape
  before KMS is asked anything (and, for `other`, that it differs from the
  current one, which it opens), seals, opens the envelope again to compare,
  writes the file and the state (`--slot current`: none to `steady`;
  `--slot other`: `steady` to `next`), and prints `sealed <slot>
  <fingerprint>`. An empty stdin exits `4` (`contract-secret seal: no
  input`), apart from every other failure (1), so the installer tells
  "platform-cli gave nothing" from a secret it refused. Out of turn is
  refused before stdin is read.
- `seal --check-kms` is the key end to end, in memory, nothing written: it
  opens the key, seals and opens 32 random bytes under the real context,
  and prints `kms: ok`, or names the step that failed (`kms: describe`,
  `kms: generate`, `kms: decrypt`).
- `promote` (`next` to `promoted`) and `unpromote` (`promoted` to `next`)
  first write their intent in the state file (`promoting` or
  `unpromoting`, and the fingerprint of the file the swap makes current),
  then swap the two files in one step, `renameat2(RENAME_EXCHANGE)`, so a
  crash leaves both whole, then write the state: Linux only (elsewhere they
  refuse, and the state is as before). `drop` removes the other file and
  writes `steady`, from `next` or `promoted`. `reset` removes everything
  from any state, a reinstall's first half (after a platform restore, when
  Wappie holds a secret the platform no longer has). Each prints the files'
  fingerprints as the server publishes them.
- Each refuses out of turn, and when the files and the state disagree, but
  for the one disagreement a crash inside a step leaves: `seal --slot
  other`, `promote`, `unpromote` and `drop` finish what an earlier run of
  themselves left half done, and say so on stderr (a swap's intent tells
  from the files' fingerprints whether they were exchanged already, so a
  second run never swaps them back). A current file with no state (an
  install a crash stopped) goes by `reset`.
- `capabilities` prints `sighup`: the installer's probe of the running
  binary before it signals it.

### Checking the secret: contract check

```
whatserverd contract check [--other|--only-current|--only-other]
```

One signed `GET /contract/v1/feed?after=0&wait=0` (the platform's "Checking
it"), as the service user with the socket's group, from the files the
server reads. It reads no `.env` and no database, and publishes nothing.

| Flag | Signs with | Accepts | Proves |
|---|---|---|---|
| none | current | either | the install, and after every step |
| `--other` | other | either | the platform accepts the next secret (before Wappie's promote) |
| `--only-current` | current | current | before a drop: the platform signs with the secret Wappie signs with (its step 4); before a cancel from `next`: it still signs with the old one |
| `--only-other` | other | other | before a cancel from `promoted`: the platform still signs with the old secret, which Wappie keeps as the other |

| Exit | It prints | Meaning |
|---|---|---|
| `0` | `signed answer: generation <id> confirmed <bool> head <n>`, or `signed refusal: <code>` | a signed answer this check accepts (a signed refusal proves the secret as well) |
| `3` | `unsigned 401: not the platform's secret` | the platform refuses the request's secret |
| `4` | `signed answer, but signed with the other secret, which this check does not accept` (or `current`) | signed with the secret this check excludes |
| `5` | `no answer from the platform`, with its cause (a permission denied on the socket, no socket at the path, a refused connection, a timeout), or `unsigned 429: the platform is busy` / `unsigned 503: the platform is busy` | no answer: try again, never proceed |
| `1` | anything else: `unsigned 404: the platform does not serve this caller: wappie is not mapped (PLATFORM_CONTRACT_APPS), or this process is not the wappie user`, `unsigned 401 stale_timestamp: this host's clock and the platform's differ by over a minute`, a peer that failed its checks, no such secret | a fault no retry fixes |

### Rotation

The spec's 7.3 has six steps; Wappie's are 2, 3 and 5, and the cancel.
Every step is on its own, ends with the signal and the wait for the
server's published fingerprints, and goes on only on a verified probe: a
probe that **fails** proves nothing (the socket also vanishes at the
platform's own restart after its promote), so a step never reads a failure
as "not promoted".

| Step | Files | Wappie's commands, in order |
|---|---|---|
| install | none to `steady` | `seal --slot current`, signal, wait, `contract check` |
| 2, the next secret | `steady` to `next` | `seal --slot other` (from `export-contract-secret wappie --next`), signal, wait, `contract check --other` |
| 3, the promote | `next` to `promoted` | `contract check --other`, `promote`, signal, wait, `contract check` |
| 5, the drop | `promoted` to `steady` | `contract check --only-current` must exit `0` (on `4` the platform has not promoted: finish its step 4 first, or cancel), then `drop`, signal, wait |
| cancel from `next` | `next` to `steady` | `contract check --only-current` must exit `0` (on `4` the platform promoted early: finish the rotation instead), then `drop`, signal, wait, `contract check --only-current` |
| cancel from `promoted` | `promoted` to `next` to `steady` | `contract check --only-other` must exit `0` (on `4` the platform promoted: finish the rotation), then `unpromote`, signal, wait, `contract check --only-current`, `drop`, signal, wait, `contract check --only-current`; only then may the platform run `secret-cancel` |
| reinstall | any to `steady` | `reset`, then the install |
| install, run again | `steady`, unchanged | signal, wait, `contract check` |
| 2, run again | `next`, unchanged | signal, wait, `contract check --other` |
| 3, run again | `promoted`, unchanged | signal, wait, `contract check` |
| 5, run again | `steady`, unchanged | signal, wait |
| cancel from `steady` | `steady`, unchanged | signal, wait, `contract check --only-current`; only then may the platform run `secret-cancel` |

A step that changed the files and then stopped (its signal, its wait or its
last probe failed: the server not running, a reload that failed, a wait that
ran out, no answer) has not told the platform to go on, and is run again as
it is: at the state it leaves, it changes nothing, signals and waits, and
runs its last probe (the rows "run again"). The signal and the wait are left
out when the server already published, under the pid running and with no
error, that it holds the files on disk. A cancel from `steady` is a cancel
that dropped the next secret and stopped, or one of a rotation Wappie never
took; a cancel from `promoted` that stopped after its unpromote is at
`next`, and goes on as a cancel from `next`. The installer runs one step at
a time.

`TestRotationNeverFails` plays these rules between the kit's fake platform
and Wappie's commands, with a feed call after each step: none fails. Each
step it plays runs the commands of its row above, in that order (a step a
probe refuses, up to that probe), and each flag of `contract check` signs
and accepts as the table before says.

## The mode

`contract_state.mode` is `off`, `observe` or `enforce`. The switches are one
step each: `off` and `observe` either way, `observe` to `enforce` by the
digest of a dry run, and `enforce` back to `observe`. An older binary does
not know `enforce`, so 0057's down-step refuses there
([Rolling back below 0057](deployment.md#rolling-back-below-0057)).
It is the database's, so every process reads the same one; each trusts
what it read for at most 5 seconds. When the next read fails (WARN
"contract: could not read the contract's state"), the last mode the process
read counts, however old; a process that never read one treats the contract
as on.

```
whatserverd contract mode off|observe
whatserverd contract mode enforce -digest HEX -by NAME
```

A database write only, as the service user from the server's working
directory ([contract commands](deployment.md#contract-commands)).

- **Only a server that can take part.** From `off`, `contract mode
  observe` first reads what the server published of its secrets
  (`WS_CONTRACT_LOADED_FILE`) and refuses, exit `3` with "contract mode
  observe: not ready: …" and nothing changed, unless a transport is
  configured and that file names a current secret, with error `none`,
  under a process that still runs. Once observed, a new account is refused
  `503 platform_unavailable` whenever there is no transport or no secret,
  in every mode, until 0051's down-step: a switch before the settings and
  the install would refuse every sign-up for good.
- **`off` to `observe`**, in one transaction: the mode, `events_from` set
  once (the first switch: no item event written before it is ever sent),
  the off period that ends added to `events_off`, and the round asked again.
  It then notifies every process. It prints how many events it will now
  send (undelivered from before the pause, and deletions, recoveries and
  purges written while off) and how many it holds back for good (pauses,
  strandings and moves written while off).
- **`observe` to `off`**: the leader stops at its next step, returning
  sign-ins stop subscribing within 5 seconds, and the freshness shadow
  stops. Item events written while off wait: deletions, recoveries and
  purges are sent after the return to observe; pauses, strandings and moves
  never ([events](contract-events.md#which-rows-are-sent)). The
  subscriptions stay (a held sub is never unsubscribed), so tell the
  platform, which may unmap Wappie: for the off period its two alerts fire
  (the feed silent after 10 minutes, the snapshots stale after 90), and
  after 90 minutes the console shows the protection of the people in the
  stale snapshots as unknown, and removing one of them from a platform team
  needs an owner's override (the spec's 10).
- **`off` before the first observe** (`events_from` unset) is release A:
  no call, a home of Wappie's choosing, nothing sent. **`off` after an
  observe** keeps the home rule: a new account still subscribes for the
  platform's home, and is refused `platform_unavailable` without a signed
  document. Wappie never goes back to homes of its own once it has passed
  the platform's.
- Person invitations into recorded teams stay paused at `off`.

Every process logs one line at start, after the deletion ledger's check:
`contract: mode=off transport=none secret=missing`, with the mode the
database holds (`unknown` when it cannot be read within seconds), the
transport (`socket`, `tcp` or `none`) and the secret (`loaded`, `pending`:
a file not loaded yet, or `missing`). With `WS_CONTRACT_EXPECTED_MODE` set
to a higher mode than that, one ERROR follows: "contract: the mode is lower
than WS_CONTRACT_EXPECTED_MODE".

### The switch to enforce, and the way back

`contract mode enforce` takes the digest that
[the dry run](#the-dry-run-contract-apply) ends with, and the operator's
name (without either, or with one that is not a digest, exit `2`). In one
transaction, which holds off every document while it runs, it asks what is
below, takes the dry run again, and switches only when the digest is the
same. It applies nothing: the server's next pass does, within seconds, so
whoever runs it has read what will happen. It prints `contract mode: observe
-> enforce` and the digest; at `enforce` already, `contract mode: already
enforce; nothing changed`. Both exit `0`.

A refusal exits `3` with nothing changed. `contract mode: not ready: …` names
every reason at once:

| Reason | Refused while |
|---|---|
| `mode` | the contract is not at `observe` |
| `generation_unconfirmed` | there is no generation, or the platform's operator has not confirmed it |
| `round_not_done` | the round has not asked about everyone in this generation |
| `feed_stale` | the last feed page, or `published_through`, is over 10 minutes old |
| `feed_error` | the feed is failing |
| `round_error` | the round's PUTs are failing |
| `person_missing` | a person has no document of this generation that can be applied |
| `person_stale` | a person's last signed answer is over 1 hour old, or there is none: run `contract ask` |
| `person_behind` | a person's last answer is not the stored document: the platform may have been restored |
| `error_since_ask` | a contract ERROR was recorded after somebody's last answer: look at it, then `contract ask` |

With another digest it prints the dry run as it is now and says that it is
no longer the one read. `busy; try again in a minute` is a lock that did not
come within 10 seconds. A dry run with findings, or with actions, does not
stop the switch: whoever read it decides.

**The way back** is `contract mode observe`. From `enforce` it asks for no
transport, no secret and no running server, only the database and a
configuration that parses. It waits for the applies in flight (10 seconds at
most), and for an `apply -read` or a `mode enforce` that is still going over
everyone (5 minutes at most). When the wait passes the database's statement
timeout (`WS_PG_STATEMENT_TIMEOUT`, 30 seconds) it exits `1` with `contract
mode: busy; run it again; nothing changed`: run it until it is done. Only the
mode moves: the events, the settings, the assistants and the round go on. It
prints:

```
contract mode: enforce -> observe
refusals lift within 5 seconds; nothing more is applied
what enforce already did stays: N accounts disabled, N workspaces suspended, N removals held (whatserverd contract holds)
tell the platform: it stops invitations and names each removal, made here by command
```

The third line is left out when its counts cannot be read. Nothing is
undone by it: whom enforce removed stays out, and [by hand](#by-hand) lifts
a hold or a suspension. `contract mode off` at `enforce` is refused (exit
`1`, "contract mode: at enforce, go back to observe first: whatserverd
contract mode observe; nothing changed").

A second switch starts the same way, with a dry run of its own. Its first
pass goes over everyone again, so what somebody changed here by hand at
`observe` follows the documents again. A "sign out everywhere", a recovery,
or a disable that was applied and has since ended at the platform, ends
nothing a second time. But a disable, a removal or a closing lifted here
while the platform's document still asks for it is done again, and ends what
was made since: the dry run lists it, and it is put right at the platform
before the switch.

## Sign-in, the round and the sweep

- **The PUT at sign-in** (spec 6.1): every sign-in through id. of a person
  Wappie holds sends `PUT /contract/v1/accounts/{sub}`, while the contract is
  on, at `/v1/auth/platform/session` and after a link; a new account's at
  `/v1/auth/platform/account`, once the contract has been observed. Never
  for an unlinked sign-in that only gets a ticket. Each is bounded to
  5 seconds. Its document is stored and makes the sub fresh. Every such
  answer, a GET's too, is also compared with the stored document, and the
  row keeps when it came, its version and whether it agrees
  (`contract_accounts.answer_*`): one of the same version with another
  status or other workspaces is an ERROR ("contract: an answer differs from
  the stored document of its version"), and one of a lower version a WARN
  ("contract: an answer is older than the stored document"). At observe a
  returning sign-in never waits on the platform: a document that is not
  `active`, or no document while the last trusted `published_through` is
  over an hour old, is logged WARN "contract: sign-in would refuse" (`reason`
  `account_disabled`, `account_closed` or `stale`), and the sign-in goes on.
  At `enforce` it may be refused
  ([who applies, and when](#who-applies-and-when)).
  The routes, the home and the refusals are in
  [sign-in](platform-sign-in.md#the-contract-at-sign-in).
- **Intent rows.** Every PUT is preceded by its own committed statement
  that writes the sub's row in `contract_accounts` with `subscribed_at`
  now, so every subscription Wappie makes has a row the sweep can see.
- **The round** (spec 6.1, "once for every person the app holds when it
  connects"; 7.4): the leader PUTs every sub Wappie holds
  (`platform_identities`) whose row has no version of the stored
  generation, each after its intent row, at the leader's one pace: 10
  calls a second for all of the leader's calls together, the round's, the
  sweep's and both senders', which take their turns from it, so the
  leader never makes more than that whatever runs at once. Once none is
  left it records `round_generation`. It runs at the leader's start, after
  a new generation, at the switch to observe, within a minute of a GET's
  `not_found` for a held sub, and every minute once done; a pass that left
  subs is tried again after a backoff of 2 seconds doubled up to a minute.
  PUTs that keep failing for 15 minutes log one ERROR ("contract: held subs
  still have no document of this generation; their PUTs fail") and a
  `--check` finding. A `not_found` on a PUT is a platform fault, retried,
  never "closed".
- **The sweep** is the backstop: it unsubscribes every sub Wappie does not
  hold that no DELETE at sign-up removed (a refused sign-up whose DELETE
  failed or was never sent, an `already_linked` or `ticket_invalid`
  refusal's subscription, an abandoned sign-up). A sign-up refused
  `email_taken` or `workspace_conflict`, or whose document is not active, is
  DELETEd inline, once a fresh read finds the sub still not linked
  ([sign-in](platform-sign-in.md#the-contract-at-sign-in)). A row whose sub
  has no `platform_identities` row and whose last intent is over 15 minutes
  old gets `DELETE /contract/v1/accounts/{sub}`.
  On the platform's signed `{"subscribed": false}` the row is removed by
  compare-and-set on the intent it read; when that removes nothing (a
  sign-in's PUT or a link came in between), the sub is PUT again at once.
  It runs at the leader's start and every 5 minutes, at the leader's pace.
  A sub Wappie holds is never unsubscribed.

## The leader and the follower

**One leader.** Of every process on one database, only the one that holds
the advisory lock `contract` runs the background work: the follower, the
round and the sweep, the snapshot sender, the event sender, at `enforce`
the pass that applies the documents, and, while the token mode is on, the
token feed's four loops ([the token feed](#the-token-feed)). A process
tries the lock while the contract is on and its secret is loaded, every
5 seconds (one `pg_try_advisory_lock` each, so a leader's death delays the
token feed's revocations by no more) and at once on a mode notice. The
lock is held on a connection
of its own, which is checked every 10 seconds: a lost connection ends the
leader at once, a lock that went quietly within 10 seconds, a link that
went silent within 20. A leader that lost its lock waits 10 seconds before
it tries again, so a process that was waiting takes over first. Every
write the leader makes to the shared state is compare-and-set on what it
read, so a late commit of a stale leader changes nothing. It logs INFO
"contract: leading" when it starts; a leader that loses its lock logs WARN
"contract: the leader's lock is lost; stopping", and one that stops for the
mode or at shutdown INFO "contract: no longer leading". Sign-in PUTs and the
freshness GETs run in whichever process serves the request.

**The follower** (spec 6.3, 7.4) long-polls `GET /contract/v1/feed` with a
wait of 25 seconds, from the stored cursor.

- Only a signed page moves the cursor, and only a page that moves as the
  spec says (its `next_after` never behind the cursor; with `more`, its
  last item's seq, past it). Anything else is no page.
- A page's documents are stored when they are of the stored generation and
  newer than the row's (the revocation times always at the highest seen),
  each workspace they name recorded. They never make a sub fresh: a page
  vouches through `published_through`, which is stored only from a page with
  `more: false`, and never one past the database's clock by more than
  5 minutes (ERROR "contract: published_through ahead of the clock; the last
  trusted one is kept"). A document of a sub Wappie does not hold is stored
  but names no platform workspace. A document Wappie cannot hold (ERROR
  "contract: a document cannot be stored", or a kind that changed) is
  skipped, its sub's version forgotten so the round asks again, and the page
  commits.
- **The first page** (the first observe, or after `gone`) adopts its
  generation; so does the first answer of a sign-in or the round, whichever
  comes first.
- **A new generation or a signed `gone`** (spec 7.4) restarts the stored
  state: the generation (unset after `gone`), the cursor 0,
  `published_through` and the round unset, every sub's version, freshness
  and last answer forgotten (its document and highest revocation times kept),
  every workspace's `wversion` 0, its snapshot and queue due now with no
  accepted snapshot, every park released. Then the round PUTs every sub
  again while the feed is read from 0, side by side (WARN "contract: the
  platform's generation changed: every sub is subscribed again and the feed
  read from 0").
- **No page** (no answer, unverified, a signed refusal) moves nothing:
  backoff from 2 seconds doubled to a minute, a WARN at most once a minute,
  and after 15 minutes without a page one ERROR ("contract: no feed page for
  a long time"). The first page after a run of failures makes every
  backed-off snapshot and queue due at once, so they come back with the
  platform.
- **An early empty page** (no items, `more: false`, back in under half
  the wait it asked for: the platform shutting down, or a faulty answer)
  is a page and commits, and the next call waits the backoff's first 2
  seconds, so an answer that comes at once never makes a loop of calls.
- An answer at sign-in of another generation than the stored one is not
  stored; it wakes the leader, whose next call finds it.

## The token feed

The contract's token part (migration 0061; the design's 3): the
platform's `thc_` tokens, whose records Wappie follows apart from the
account documents, under the same generation. It ships off on every
installation, and a self-hosted one never turns it on.

```
whatserverd contract tokens on|off|status
```

As the service user from the server's working directory, like `contract
mode`: `off` and `status` only touch the database, and `on` also loads the
secret's files and makes one signed call to the platform.

- **`on`** refuses, exit `3` with "contract tokens on: not ready: …" and
  nothing changed, unless the contract is on (observe), Wappie holds the
  platform's generation, the server has a transport and a loaded secret
  (as `contract mode observe` asks), and one signed `GET
  /contract/v1/tokens?after=0&wait=0`, sent with the secret's files as
  `contract check` sends its request, answers with the stored generation:
  the proof that the platform's token routes are live. It clears
  `caught_up_at`, so no token is accepted until the leader commits a token
  page with `more: false`.
- **`off`** refuses every token at once in every process, since token auth
  reads the mode in its own query, and the leader stops the token feed's
  loops within 5 seconds.
- **`contract mode off`** turns the token mode off in its own transaction,
  and says so on its second line, `tokens mode: off (with the contract)`,
  so the way back never refuses. Turning the contract on again leaves
  tokens off: `contract tokens on` again.
- `status` prints the `tokens` lines of [contract status](#contract-status).

**The token follower** long-polls `GET /contract/v1/tokens` with a wait of
25 seconds from its own cursor (`contract_token_state`), and commits each
signed page as it moves (its `next_after` never behind the cursor; with
`more`, its last item's seq, past it), in one transaction per page, record
by record judged in Go first, so a bad record never stalls the revocations
behind it.

- **A record that the platform cannot publish** (the contract's 13) never
  arrives: the platform keeps the token's last record, goes on with the
  other tokens', and holds `published_through` at the change that waits.
  So Wappie goes on with the token as it stood, and an hour later the feed
  counts as stale: every token's send and manage are refused as
  `stale_feed`, and reads go on. The signed `GET` of that token answers
  `unavailable`, which Wappie takes as no answer: a grant to it, which
  needs a fresh record, is refused as `token_unconfirmed`, and a lookup is
  asked again. It is never a `not_found`, and never a bad record.
- **No page** (no answer, unverified, a refusal) moves nothing: backoff
  from 1 second doubled to 5 seconds, never the account feed's minute, a
  WARN at most once a minute, and after 15 minutes without a page one
  ERROR ("contract: no token feed page for a long time", class
  `token_feed_silent`). An early empty page is followed by a pause of the
  backoff's first second.
- **A bad record** applies only for what it narrows (a revocation, an
  earlier `expires_at`, an item or permission it no longer lists), its
  grants refused with `invalid_record`, or `reading_key_changed` for a
  fingerprint that is not its key's; the cursor moves on. One that names
  another generation than its page's is a bad record too, never a reset
  (kit v0.11.0, SPEC 11.18): only the page's own generation resets.
- **A reset**: a signed `gone`, a page of another generation, or a feed
  rewound (its `head` or `next_after` behind the cursor in the
  same generation) restarts every feed, the account, token, command
  and entitlements feeds, in one transaction, which never widens what Wappie held, and the
  round subscribes every sub again (WARN "contract: the token feed says the
  platform's generation changed: every sub is subscribed again and every
  feed read from 0"). A reset that follows another with no token page
  committed between waits the backoff first, so a platform that keeps
  sending pages of another generation never restarts the contract in a
  loop. And since each also resets the command state (every section and
  person document due again, the results not delivered dropped), it keeps
  the command feed's floor: one within a minute of the last reset either
  feed started waits the minute out, logged at ERROR ("contract: a second
  reset from the token feed within a minute waits") and recorded
  `token_reset_loop` for `--check`. While Wappie holds no generation
  (after a `gone`) the token follower asks nothing, until the account
  feed's first answer adopts one.
- **A stale start**: a leader whose first token page follows a stored read
  over an hour old holds token auth until a page with `more: false`
  commits (WARN "contract: the token feed was last read over an hour before
  this leader; token auth holds until it has caught up"): after a restore
  of Wappie's database, the revocations since the backup apply first.
- A page whose commit took over a second from its receipt logs WARN
  "contract: a token page took over a second to commit" and is kept for
  `--check`.
- The leader logs INFO "contract: following the token feed" when its token
  loops start and "contract: no longer following the token feed" when they
  stop.

**The judge** decides each grant a record brought once, apart from the
page's commit, at once after a page that brought grants, after each
account document stored (any process's), and every minute.

**The acknowledgement** (`POST /contract/v1/tokens/applied`) says how far
Wappie applied the feed, with the grants it refused, the sets of those it
holds back and the tokens it stops itself, and after a reset what it holds
narrower than the platform. It goes at once after a page that narrowed
something and after a reset's pass, otherwise at most once a second and at
least once a minute, each on a turn of the leader's pace; what does not fit
one body (1000 entries across its four lists) follows at once, at the same
`through`. One not accepted backs off from 1 second doubled to 30 seconds.
A signed `gone` resets every feed, as the token feed's own reset does.

**The usage report** (`POST /contract/v1/tokens/usage`) goes at most once
a minute, with each token's days of use and its refusals' absolute counts;
what does not fit one body follows at once.

**The lookups** date what Wappie keeps of a token it does not hold, so it
keeps it no longer than the token's `created_at` plus 365 days (decision
0056; [what Wappie keeps of a token](#the-token-feed), below). They are
the leader's signed GETs of one token:

- **by id** (`GET /contract/v1/tokens/{id}`), for a revocation a bad
  record brought of a token Wappie holds no selector of, which Wappie's
  clock dates;
- **by selector** (`GET /contract/v1/token-selectors/{selector}`), for a
  stop of a selector Wappie does not hold that no valid record dates.
  Each is an operator's stop, never a client's token, and is asked once.

They run in the leader while the contract is on, whatever the token mode:
they only date what Wappie keeps, and a revocation a bad record left while
tokens were on waits on them after tokens are off. The leader looks for
those due every minute, each GET on a turn of its pace, and writes each
answer in a transaction of its own, never during the call. Nothing of an
answer is applied to a token: no row, perm, pin or identity is made from
it.

- **A good record** (valid, Wappie's, the token or selector asked for, its
  reading key's fingerprint its own) dates the token's revocation, its
  selector's stops and its selector (below) to its `created_at` plus 365
  days.
- **A signed `not_found`** never clears a revocation (the design's 3.4,
  and the kit's SPEC 11.18). By id, the platform answers it for a token
  past its `created_at` plus 365 days, but also, after a restore of its
  database, for a token it never named to Wappie, which it may name later
  unrevoked. So the revocation keeps its date, 365 days after it came,
  and is not asked again. A later valid record of the token still lowers
  it, as a good answer would, whether or not it revokes the token. One
  that does not revoke it never makes a live token. By selector, the
  platform knows no token of that selector for Wappie: the stop is the
  operator's own record, kept 365 days after it was made, and is not
  asked again.
- **An answer whose record Wappie cannot use**, which the kit refuses for
  anything but its signature (a record that is not valid, another app's
  or another token's, a body that does not decode, or one too large to
  check) or whose fingerprint is not its key's, is asked again 15 minutes
  later, doubled each time to 24 hours, since the platform answers with
  the record it stores until that changes. The first logs ERROR
  "contract: the platform answered a token lookup with a record Wappie
  cannot use; it is asked again later" (class `token_lookup_invalid`).
- **No answer** (none, one whose signature fails, any other refusal):
  asked again 15 minutes later, for as long as the row lasts, with a WARN
  "contract: a token lookup got no answer" at most once a minute, and
  INFO "contract: the token lookups answer again" when they do. A
  platform that never answers leaves each row to its outer bound: a
  revocation 365 days after it came, a stop 365 days after it was made.

**The operator's own stop.**

```
whatserverd tokens suspend [-note N] SELECTOR|TOKEN|-
whatserverd tokens suspend -replay F
whatserverd tokens lift SELECTOR|TOKEN|-
whatserverd tokens list
```

A database write, so it works with the platform down: it stops a token
by its selector (or the whole token, `-` reading it from stdin, of which
only the selector is kept), even one Wappie holds no record of yet, at
once in every process. Neither the feed nor a reset lifts it; it is
reported to the platform as `suspended {operator}`. Then it appends the
stop or the lift to **the stop record**, a file outside the database
(`WS_TOKEN_STOP_RECORD`, by default `/var/lib/wappie/token-stops.jsonl`),
the only file the commands write. The command takes the record's lock
before the database write and holds it to the append, so two commands at
once write their lines in the order of their changes in the database. It
waits 5 seconds at most for that lock: past them it still makes the stop
in the database, and says the record lacks it (below). `-replay` applies
the file's lines again, in order, after a restore of Wappie's database
(below). A lift of a stop lifted already changes nothing and appends
nothing ("the operator's stop was lifted already; nothing changed or
recorded"): its line would carry that lift's time, so it would go sooner
than 365 days after it was written (below). A lift whose append failed is
recorded by a `suspend` and a `lift` of the selector, which append two
new lines; without them a restore brings the stop back, the safe side. A
lift with no operator's stop to lift appends nothing either, since no
lift happened. With no record configured
(`WS_TOKEN_STOP_RECORD` of spaces alone; unset or empty is the default)
the stop is made all the same, and the command says a restore would lose
it. Nothing it prints says whether Wappie holds a token of that selector.

A stop the record lacks (the lock not taken, the file not written) is
recorded by running `tokens suspend` again with the same `-note`: a
re-stop replaces the note, and its line carries the re-stop's time, which
the database then holds. The lock's holders are another `tokens suspend`
or `tokens lift`, from before its database write to its line (that write
may wait on the database behind a server's hourly retention), and a
server's hourly trim, for milliseconds.

A stop here is a stopgap. Once the platform answers, have the token
revoked in the console: a platform revocation comes back through the feed
after any restore of Wappie's database, and a stop comes back only through
the stop record.

A line of the record holds only the selector, the time, which is the
stop's `stopped_at` or its `lifted_at` to the microsecond, and whether it
is a lift: never the note (`-note`, kept in Wappie's database only), the
account that ran the command, the token, or Wappie's own `apply_failed`
stops. A stop's times only go forward: a stop or a lift timed at or
before the stop's last change (two commands at once, or a clock stepped
back) is made a microsecond after that change, and its line carries that
time. So no two changes of one stop share a time, and a replay brings the
stops back as they stood. Nor is a stop or a lift made at or before the
mark of what retention let go (below): one timed before it is made just
after it. Each append replaces the file whole (a temporary file beside
it, its mode and owner kept, renamed over it, under a lock of the file,
so two at once lose no line), keeping the lines in their order and a line
that is no stop's record as it is; a temporary copy that a rewrite killed
before its rename left goes with the next.

A line goes 365 days after its time, which is when it was written,
whatever became of its stop: each append drops those lines, and so does
the hourly maintenance pass, after its retention (below). Decision 0056
sets this, and requires it never to be less than the reach of the backups
Wappie may restore (the pilot's snapshots are kept 90 days), so a restore
of any of them finds every line written since. The trim never creates the
file, and a trim that fails is done again by the next pass. A line that
is no stop's record (a hand edit, a damaged disk, a torn last line),
blank or not, serves no restore: `-replay` refuses the whole file while it
holds one. It goes with the nearest stop's line before it, at that line's
365 days. Lines are only added at the end, so that line's time is no later
than this one's writing, and it goes at most 365 days after it was
written, as decision 0056 says. One with no stop's line before it goes at
the next trim. Until it goes, every pass logs an ERROR that counts it
([the stop record](deployment.md#the-contract)), so that it is mended
before a restore needs the file.

A line 365 days old goes even while its stop stands. Only the stop of a
selector Wappie holds outlives 365 days, to that selector's date, its
token's `created_at` plus 365 days, which its expiry never passes: a stop
made once its token existed goes by then too. One made before the token's
`created_at` stands to that date with no line, which loses nothing a
restore needs: every snapshot one can take is under 90 days old (decision
0027), so it holds the stop as it stood over 275 days after it was made,
and whatever changed since has a younger line.

`-replay`, run before the server starts ([restoring with the
contract](deployment.md#restoring-with-the-contract)), leaves three kinds
of line, and counts each:

- **A line at or before the mark of what retention let go** ("N lines
  left, no later than the last stop retention let go"). The mark is the
  latest time, a stop's or a lift's, of an operator's stop that retention
  deleted, kept in the database (`contract_token_stops_let_go`), and never
  past Wappie's clock: retention lets an operator's stop go only once its
  times are past. Retention moves it in the transaction that deletes the
  stops, and a stop or a lift is made after it, under its lock. So the
  restored database holds every such line's stop or lift already, or
  retention let that stop go before the snapshot, and a replay never
  brings it back.
- **A line 365 days old** ("N lines over 365 days old left, their stops
  let go").
- **A line no later than what the database holds of its selector's stop**
  ("N lines left, no later than what the database holds or with nothing
  to lift"): the same stop, which keeps its note and who made it, or a
  stop or a lift made since without the record, which is neither rewound
  nor lifted. A lift with no open stop made before it is left too.

Every other line applies, at its own time, with no note, as made by
`wappie`: the line keeps neither, and the account that runs the replay
made none of these stops. A stop made after the snapshot, of a token
Wappie first saw after it and whose `created_at` plus 365 days passed
before the restore, comes back as the stop of a selector Wappie does not
hold: kept to 365 days after it was made at most, as its line, or earlier
at its token's `created_at` plus 365 days when Wappie learns that date
from a record of its selector (the token feed, while tokens are on) or
from the lookup by selector (while the contract is on).

**What Wappie keeps of a token.** The hourly maintenance pass (the plan's
retention) deletes, on Wappie's clock (what goes at a token's `created_at`
plus 365 days, and the stops, never before the database's clock either):

- **The subs a token names** stay also when that person's account is closed
  and forgotten here, as decision 0056 allows: the giver of each grant in a
  team's token with its record, up to 30 days after the token's end, and
  its creator in its security record, up to its `created_at` plus 365 days.
- **A token's record**, 30 days after it ends (revoked, or expired by
  Wappie's clock): the record as received, its name, terms and perms, and
  the grant instances it keeps off (`contract_token_removed`, which keeps
  no giver). The 30 days count from the earlier of the revocation's and
  the expiry's own times, never later than Wappie's clock, so an end
  Wappie learns of late (a restore's re-read of the feed, a turn-on after
  a time off, an expiry shortened after the token ended) goes at the next
  pass. A token a reset's pass finds unlisted loses all of this at that
  pass: an unlisting carries no time, so a restore that runs the pass
  again would start its 30 days again. Its hidden identity (`users`,
  `user_logins`) goes at its end. With its record, at that pass and every
  pass after, sent or not, goes what the acknowledgement and the usage
  report hold of it: its refusals (item, perm and code), the items its
  held entries keep off (an entry that then says nothing goes; one still
  told revoked, expiring earlier or with a pinned key stays, as its
  security record), its usage refusals, on a number and as a token
  (presented revoked or expired, however often a program still tries it),
  and its days of use not yet reported.
- **Its security record**, used only to keep it refused, at its
  `created_at` plus 365 days, when it would have expired anyway and its
  records have left the platform's feed: its selector and hash, its pinned
  reading key, its revocation and end (`contract_token_sticky`), its
  creator, workspace, times and versions. Whatever of its record is still
  there goes then too, as for a 365-day token that just expired, and so
  does what the acknowledgement and the usage report still hold of it,
  sent or not.
- **A token Wappie never held** (a record of a workspace it does not hold,
  or a bad record of an unknown token): only a revocation is kept, until a
  valid record's `created_at` plus 365 days (a `created_at` ahead of the
  clock counts as now), and none once that has passed. A bad record's
  times are never taken: its revocation is kept 365 days from when it
  came only until Wappie learns the token's own date, from a valid record
  of it, revoked or not, or from the lookup by id (above). A platform
  that answers `not_found`, answers with a record Wappie cannot use, or
  never answers, leaves it at 365 days from when it came, unless such a
  valid record comes later: a `not_found` never clears a revocation.
  Its selector, when that valid record names one no token here holds, is
  kept with the record's `created_at` plus 365 days
  (`contract_token_dates`), to that date: it dates a stop of that
  selector (below). A refusal of a bad record's grants goes 30 days after
  the earlier of its queuing and the token's end, when Wappie keeps it,
  sent or not.
- **A workspace's row deleted:** its token rows go with it; their grant
  instances, hidden identities, their items' queue entries, their usage
  refusals and their days of use (as for a forgotten
  token's) at the next pass; their pins and selectors at their date.
- **Wappie's own stops** (the operator's and `apply_failed`): one of a
  selector Wappie holds goes with that selector, at its token's
  `created_at` plus 365 days, however old the stop; any other 365 days
  after it was made (a new `suspend` makes it again), or earlier at the
  earliest `created_at` plus 365 days of a valid record of its selector
  (never a bad record's): one that came before the stop (its selector's
  date, above), one that came since, or the platform's answer to the
  lookup by selector (above). A signed `not_found` leaves it to 365 days
  after it was made: the platform knows no token of that selector for
  Wappie, so it is the operator's own record, under Wappie's rule and not
  decision 0056's. An operator's stop whose stop or lift is
  timed ahead of the pass (a clock ahead when it was made) waits for its
  times to pass, so the mark (above) never passes Wappie's clock, and goes
  at the first pass after them. Past its date it keeps only what the stop
  record holds, its selector and times: its note goes, and `tokens list`
  shows it as made by `wappie`. The operator's lines in the stop record go
  365 days after their time, whatever became of the stop (above).
- **Usage rows**, once reported, at the start of the second UTC day after
  their day, so at most 2 days after they were reported. A refusal count,
  reported or not, at the start of the 30th UTC day after its day: the
  platform keeps an app's daily counts of refused uses 30 days from the
  day of use, so a later report would tell it nothing it keeps. A day of
  use not yet reported waits for the report, since the platform keeps
  each app's last day of use with its token: it goes with its token's
  record (above), or at its selector's date.
- **The acknowledgement's queues**, 30 days after they were sent; a held
  entry of a generation a reset left, at the reset; an unsent held entry
  of a token Wappie keeps nothing of, 30 days after it was queued; a
  forgotten token's, as its record (above).

## A token's requests

A platform token works on REST, media and the socket's hello, in place of
a key ([REST](rest-api.md#authentication-and-workspace-isolation)). MCP
and AI routes never take one.

**One verifier.** A REST or media request is a token's when one of its
`Authorization` values holds `thc_` in any case. The one exception is a
single value of the form `Bearer <text>` whose text is a well-formed
session or key: that request keeps the session's or the key's path. A
hello is a token's when its `api_key` or its `session` holds `thc_` and
is neither a well-formed session nor a well-formed key. A token sent
beside a session is refused. The token's text comes only from the kit's
reading of the header. It is never trimmed, and never tried as a session
or a key. At the request's start, every refusal, from the header's shape
to the token's state, is the same answer: REST's and media's 401, after a
fixed 250 ms wait, and the hello's one refusal. A REST answer checks the
token once more before it is written: a token no longer live then gets
401, and one whose version changed gets 403 `not_authorized` ("workspace
access changed; retry the request"), both with no wait.
Logs name the selector alone, never the token.

**A live token**, read in one statement on every request and never from a
cache:

- not revoked, expired or unlisted, here or in what Wappie keeps of it;
- the token mode on and caught up, and the contract not off, so `contract
  tokens off` and `contract mode off` refuse every token at once in every
  process;
- no stop of Wappie's own: an operator's; `apply_failed` (a record Wappie
  could not apply); `creator_disabled_here` (the creator's local account is
  disabled by the operator, or is still disabled while the stored document
  says active, an enable not applied yet); and, before enforce only,
  `local_rule` (the creator is not an active owner or admin of the
  workspace here; a personal workspace's person is its owner). At enforce
  the platform's documents say who is what, so a creator who is a local
  member, or who never opened Wappie, stops nothing. The last two lift when
  their rule does. The acknowledgement reports all four in `suspended`,
  `apply_failed` as `local_rule`, at enforce too;
- the belt: the creator's stored account document is active and still lists
  the workspace, and its `disabled_at` and `credentials_revoked_at` are not
  after the token's `created_at`, by the platform's times with no margin;
  and the creator is not a person whose closed account is forgotten here,
  whose document went with them. It holds at observe, and stops tokens
  only;
- the workspace active, or suspended only because the platform closed the
  team: its tokens still authenticate, and each act is refused as
  `workspace_closed`.

**What each act needs**, on a number of the token's workspace, not
deleted, named by its full id, while the stored workspace document does
not say closed (`workspace_closed`, at observe too):

| Act | Needs |
|---|---|
| read, and any view of a number | an applied Read, a grant to the token's identity at the number's current epoch, and the text switch on; the attachments switch too to fetch an attachment |
| send | an applied Send, and a token feed under an hour old |
| manage, pause and resume | an applied Manage, and a token feed under an hour old |

A refused act counts in the usage report with its code: `no_permission`,
`no_grant`, `switch_off`, `stale_feed`, `workspace_closed` or
`api_paused` ([the api switch](#the-api-switch)). It counts
only on a number of the token's workspace, so a made-up id adds nothing.

**The switches** are read per request from the workspace's own columns
(`tenants.mcp_text`, `tenants.mcp_media`), else `WS_MCP_WORKSPACE_DEFAULT`,
and never on for a workspace in `WS_MCP_DENY_TENANTS`. Tokens never use
MCP's own switches. A change applies to the next request, and to an open
socket within a second.

- Text off refuses every Read, metadata included.
- Attachments off refuses an attachment's fetch, `media.retry` and
  `media.expired`. Rows that carry an attachment still come, with
  `withheld: "attachments"` and no sealed body, payload, media key,
  thumbnail or file name. A media row's caption goes with it; a text
  row's link preview stays. An upload is a send, which the switch never
  refuses.

**Numbers.** A token never gets the prefix lookup. A number that does
not exist, another workspace's, and one it may not use get one answer,
with no id. Listings show only the numbers it reads, so a token with
only Send or Manage lists nothing and works by the number's id, which the
console shows. The reply to its act on a number it does not read carries
only `{device_id, ok}` and the field the act changed.

**Frames a token never sends**: pairing in every form, calls,
`users.list`, `reader.mode`, `reproject.list` and `reproject.apply`
(reprojection reseals a protobuf the caller supplies), moving, deleting
and recovering numbers, `device.notice.seen`, `apikeys.*`, `grant.*` and
the grant page's frames. Each answers `not_authorized`, and `welcome`'s
features leave them out.

**An open socket** checks its token every second and before each write.
A failed check or a changed version closes it, and queued frames are not
written. The belt, an expiry, a revocation and a stop fail the check. A
narrowing that leaves the version alone (a switch, a key rotation, the
workspace closed or its api off, or a stale feed for send and manage)
empties the token's sets, so the next frame for those numbers is refused.

**What a subscription missed.** Such a narrowing closes nothing, so the
subscription goes on, and the messages and receipts of the numbers the token
cannot read are not written. When a number is readable again (a new grant
after a rotation, the switch or the api on again), its frames flow again on
the same subscription, and first the client gets one `lag` frame: `{from_seq,
dropped}`, the first sequence it did not get and how many. It comes before the
first message of the number that passes, and within about a second when there
is no message. The client opens a new socket and subscribes with `since_seq`
one below `from_seq` (a second `subscribe` on the same socket is refused as
`conflict`); it gets some rows twice, and tells them by their `uid`. A
presence or a chat's change that was missed cannot be asked for again, and
gives no `lag`.

A replay that did not write some rows ends before them: `replay.end`'s
`last_seq` is one below the first of them, and `count` leaves them out.
Everything up to `last_seq` was sent, whatever came after it.

A hole in the sequences says nothing by itself, since a workspace's numbers
share them. And no `lag` comes on a socket that ended before the number was
back. So a client keeps the last sequence it got **of each number**, and when a
number comes back to its `devices.list`, or appears in it, asks for that
number from there (`subscribe` with `since_seq` and `devices`). A
subscription carries the numbers that were readable when it began; one given
later needs a new one.

### The api switch

The platform's entitlements document has a switch for the API
([entitlements](#entitlements-and-usage); its spec, 15.3 and 15.5). While
the last applied document of a token's workspace says **`enforce`** and its
`api` is off, every act of the token is refused as `api_paused`. While the
document says **`observe`**, nothing changes for a token, whatever its
switches say (DS68). It is the one member of a document that this release
enforces.

- **Off** is the document's own `switches.api`, or a step of its timeline
  that turns `api` off, once its time has come. A step fires only if the
  entitlements feed, or a GET, was under 24 hours old at the step's time
  (spec 15.6): an outage of the platform pauses nothing. After a reset, which
  forgets how fresh the document was, a step whose time has passed counts as
  fired, so that a reset never opens what was closed.
- **REST** answers `403 api_paused` on every route, the listings included.
  **Media** and **upload** answer 403 with a body that starts `api_paused`.
  An upload under way when the switch goes off gets no keys, and a
  download under way ends short within a second.
- **The socket** still takes the token's hello, and an open one stays open.
  Within a second no live frame is written, and every frame but `ping` is
  answered `api_paused`. It goes on by itself once the switch is on again,
  and a client that missed events is told from where to ask for them
  ([an open socket](#a-tokens-requests)).
- The answer is the same for a number or a message that does not exist. Only
  an act on a number of the workspace counts in the usage report, as
  `api_paused`; a listing counts nothing. A closed workspace answers
  `workspace_closed` first.
- It stops tokens only: a person's session, the grant page, a self-hosted
  API key and MCP go on.
- **The local brake does not lift it.** This release holds every workspace
  whose document says `enforce` at observe by itself (`enforce_in_e0`),
  because it enforces nothing else of it. If a wrong document pauses a
  workspace, tell the platform, which writes the next one. The operator's own
  way out is `contract entitlements off`, for every workspace at once: with
  the part off, no document is read.

## Wappie's own keys under tokens

While the token mode is on, or once `whatserverd tokens retire-keys
-apply` has run (a `key_retirements` row, which stays), Wappie issues no
general key. Discovery then lists `tokens.platform.v1`.

- `apikeys.create` issues only an MCP setup's key (read, chosen numbers,
  at most 30 minutes, named "MCP · …", acting as no account or as a fresh
  provisional one). Any other shape is refused `tokens_are_the_platforms`.
- `whatserverd key` and `bootstrap` refuse. Their `-self-hosted` flag only
  asserts that the installation is off the platform (the contract off,
  tokens off, no retirement), and refuses otherwise. It never lets a key
  through (the platform's answer W46, Q2).
- A standing service account's invitation is refused `409
  tokens_are_the_platforms`, issued or redeemed.
- A setup's key works on REST, media and the hello only once a connection
  names it. The one exception is a key acting as a fresh provisional
  account the same person invited, which no connection names yet: a
  content or AI renewal's new key, which the reader uses before the
  renewal is recorded. The owner accepted this exception on 2026-11-18
  ([decisions](decisions.md#platform-tokens-in-wappie-step-7)).

```
whatserverd tokens retire-keys -dry-run|-apply -confirm N
```

It refuses unless the contract is on and tokens are on. `-dry-run` prints a
list the owner can read, and writes nothing. Per workspace, by name, it has
every live key (its name and prefix, revoke or keep, what it may do and on
which numbers, the service it acts as, who made it, its last use, its class
and origin) and every standing service account (remove, or keep). A number is
named by its label, never by its phone number.

**What stays out**, each row with its reason in the list (the platform's rule
of 2026-12-30: any row that a live assistant or a live number could need). A
revoked key never comes back, and a kept one is revoked by hand
(`apikeys.revoke`), so a doubt keeps:

| Reason in the store | The key |
|---|---|
| `connection` | an assistant's connection names it |
| `setup` | it has the shape of an MCP setup's key, which ends by itself within 31 minutes |
| `local_assistant` | it has the shape of an old local MCP token, whatever issued it |
| `assistant_name` | its name starts "MCP · ", or it acts as an `mcp-…` account |
| `last_reader` | it acts as the only account that holds a number's key: no person does |
| `read_in_use` | a read key used in the last 30 days: a local MCP server runs on a read key of any name |

`-apply -confirm N` revokes every other live key. It removes each standing
service account a retired key acted as, where every number it holds a key of
keeps another holder who is human. Then it records the run. `N` must be the
dry run's count of keys to revoke, or nothing is written. Run again, it
revokes a key that has no reason to stay any more, and removes a service kept
before that now has a human holder. The apply
holds the modes and every workspace's row until it commits. The token
feed, the account feed, the settings feed, the `contract mode` and
`contract tokens` switches, and captures wait for it, so run it while the
contract's feeds are quiet ([the runbook](deployment.md#retiring-wappies-keys)).

## The grant page

An owner or admin gives a platform token the key of a number on Wappie's
own grant page. Three socket frames serve it. Each needs a person's
session with the owner or admin role, and a token's socket is refused
them.

- **`token.waiting {device_ids}`** lists, per number, the tokens that wait
  for its key: live, with a reading key Wappie pinned and never saw
  change, an applied Read there, and no grant at the number's current
  epoch. With no `device_ids` it lists every number of the workspace. A
  number with no archive key has nothing to seal, so no token waits
  there. The Numbers screen's "Tokens aguardando a chave" draws from it.

  The snapshot marks more tokens `waiting` than this lists. The snapshot
  follows the spec: `waiting` is an applied Read without a grant at the
  number's current epoch, whatever keeps the grant away. `token.waiting`
  lists only what a person can seal now. So the snapshot also marks
  `waiting` a token that `token.waiting` leaves out:
  - a token Wappie stops on its own (an operator's stop, `apply_failed`,
    `local_rule`, `creator_disabled_here`), or any token while the
    workspace is not active. It is not live, and `token.grant` refuses it
    `token_not_live`.
  - a token with no reading key yet, or whose record brought another
    reading key than the pin. There is no identity to seal for, or the
    pin no longer holds.
  - a token on a number with no archive key (after
    `reset-archive -keep-devices`, before `device-key`). There is nothing
    to seal.

  So the console may show a token as waiting that Wappie's Numbers screen
  does not list. The console shows what the token lacks. The Numbers
  screen shows what a person can seal here.
  `TestEveryWaitingTokenWaitsInTheSnapshot` holds the rule: every token
  `token.waiting` lists is `waiting: true` in the snapshot. A number not
  linked yet (a pending registration, with no `lid`, `pn` or past
  connection) is outside the rule. It is no item of the snapshot, so the
  platform never learns of it, but `token.waiting` would list a token
  that waits on it. The test pins this too.
- **`token.grant_context {token_id, device_ids}`** answers what the page
  draws: the token's name, its pinned `reading_key` and that key's
  `reading_key_fingerprint` (the kit's), its identity (the user the grant
  is sealed for), whether it is live, and per number its archive
  namespace, its current epoch, the `archive_key_fingerprint` of its
  archive key at that epoch, the token's Read (`applied`, `waiting`,
  `refused` or `none`) and whether it holds a grant there. A token with
  no reading key yet has no identity, and answers `not_found`, as an
  unknown token and another workspace's token do.
- **`token.grant {token_id, device_id, epoch, archive_key_fingerprint,
  sealed_dsk}`** writes the grant, after the person's step-up and their
  freshness (`RequireWidening`, as `grant.add`). It answers
  `device.readers`, with the token among `tokens`, never among the
  readers.

**A signed GET under a minute old.** A grant needs the token's record
fetched by a signed GET (`GET /contract/v1/tokens/{id}`) less than a
minute before Wappie writes the grant, on Wappie's clock at the write. So
the time the step-up and the freshness check take counts. A stamp more
than 5 s after Wappie's clock (a clock that stepped back) counts as
stale until the clock catches up, since a later GET never lowers it. The
GET takes its place in the freshness hook's budget, as a document's GET
does. It applies what the record narrows, and stamps the time it was
sent. A signed `not_found` stamps nothing, and the token is not asked
again for a minute.

- `token.grant_context` asks the platform first for a live token whose
  last GET is older. With no answer, it says `fresh: false`. The page may
  still send the grant.
- `token.grant` asks once when the write finds the record stale. The write
  checks that after the token is live and its reading key holds, so a
  refusal for those asks nothing. With no answer, the grant is refused
  `token_unconfirmed`.
- Neither asks for a token that is not live here. A token suspended here
  for a record Wappie could not apply (`apply_failed`) waits for the feed,
  which lifts it once a later version applies.

**The archive key's fingerprint** (DS49; `grant.add` makes the same
check). After
`reset-archive -keep-devices` and `device-key`, a number's new archive key
takes epoch 1 again. So a grant also names the archive key it was sealed
for, by its fingerprint: the lowercase hex of the SHA-256 of the key's 32
raw X25519 public bytes (`store.ArchiveKeyFingerprint`).

- The page MUST compute the fingerprint itself, from the public half of
  the private key it opened and seals. It compares that with the
  context's `archive_key_fingerprint`, seals nothing on a mismatch, and
  sends the one it computed. It never sends the context's value back as
  its own: the context names the number's key now, so an echo would let
  through a key the reset deleted, cached before it.
- The grant write compares the fingerprint with the stored key under the
  workspace's row, in its own transaction. A grant for another key, or
  for a number with no key, is refused `conflict` and writes nothing, as
  `grant.add` is under DS49. The reset deleted every grant, so the
  token reads nothing (`no_grant`) until someone seals the new key.

`token.grant` is also refused `not_found` (no such token in this
workspace, or a token with no reading key yet), `token_not_live`,
`reading_key_changed` (a record brought another reading key than the
pin), `token_no_read` (no applied Read on the number), `conflict`
(another epoch), `not_authorized` (the sealer does
not read the number now), `step_up_required`, and the freshness check's
`memberships_unconfirmed`. A number deleted or moved out of the
workspace answers `token_no_read`: the deletion and the move delete the
token's perms on it in the same write. `not_found` with "this number is
no longer in this workspace" is kept for a deleted number that still has
a token's applied Read, which only a row edited by hand leaves.

**With tokens off,** the three frames are still listed in `welcome`'s
features: they are this build's. `token.waiting` answers an empty list,
`token.grant_context` answers `live: false` and asks the platform
nothing, and `token.grant` is refused `token_not_live`. A page draws its
waiting tokens from `token.waiting`'s answer, not from the features.

**A token's own grants.** A token's `grants.list` and `GET /v1/grants`
answer its identity's grants at each number's current epoch, on the
numbers it reads now, with `user_id` its identity. Its client opens each
with `GrantRow(archive tenant, device, identity, epoch)`. A token with no
reading key yet has no identity, and holds none: `user_id` is empty. On
the socket each reply is tagged with its numbers, so one built just
before the token lost Read on one of them is refused in its place.

### The page's frames, field by field

Wappie Cloud's page is `/console/grant-token?workspace=&item=&token=` (the
platform's `grant-token` act; the platform adds `&return=`). It belongs to the
same release as tokens. The three frames below are exact
(`TestTheGrantPagesFramesAreAsDocumented`): a change to one is a change to the
page. Ids are full, lowercase UUIDs; at most 100 numbers go in one frame.

`token.grant_context`, then its reply `token.grant_context.result`:

```json
{"token_id": "…", "device_ids": ["…"]}
```

```json
{
  "token_id": "…",
  "name": "Nightly report",
  "reading_key": "…",
  "reading_key_fingerprint": "…",
  "identity_id": "…",
  "live": true,
  "key_changed": false,
  "fresh": true,
  "fetched_at": "2026-12-30T12:00:00Z",
  "numbers": [
    {
      "device_id": "…",
      "archive_tenant_id": "…",
      "epoch": 1,
      "archive_key_fingerprint": "…",
      "read": "applied",
      "granted": false
    }
  ]
}
```

- `reading_key` is 32 bytes in base64url with no padding; the grant is sealed
  to it and to no key from the URL. `reading_key_fingerprint` is the kit's.
  The page shows it to the person, who compares it with the one the platform's
  console shows.
- `key_changed` true: a record brought another key, and no grant is taken.
- `fetched_at` is absent before the first signed GET.
- A number that is not live in the workspace is left out of `numbers`.
  `archive_key_fingerprint` is absent for a number with no archive key. `read`
  is `applied`, `waiting`, `refused` or `none`: the state of the token's Read,
  where `waiting` is one Wappie has not applied, not one that waits for a key.
  The page offers a grant where `read` is `applied` and `granted` is false.

`token.grant`, then its reply `device.readers`:

```json
{
  "token_id": "…",
  "device_id": "…",
  "epoch": 1,
  "archive_key_fingerprint": "…",
  "sealed_dsk": "…"
}
```

```json
{
  "device_id": "…",
  "readers": [
    {"user_id": "…", "email": "…", "role": "owner", "epoch": 1, "granted_at": "2026-12-30T12:00:00Z", "granted_by": "…"}
  ],
  "tokens": [
    {"id": "…", "name": "Nightly report", "epoch": 1, "granted_at": "2026-12-30T12:00:00Z", "granted_by": "…"}
  ]
}
```

- `sealed_dsk` is the number's private archive key sealed as `grant.add` seals
  it for a person, with the token's `reading_key` as the public key and its
  `identity_id` as the user: the row is `GrantRow(archive_tenant_id,
  device_id, identity_id, epoch)`. In JSON it is standard base64 with padding.
- `archive_key_fingerprint` is the one the page computed (above, never the
  context's echoed).
- `granted_by` is absent when nobody is named.

`token.waiting` (its payload may be left out), then its reply
`token.waiting.list`:

```json
{"device_ids": ["…"]}
```

```json
{"tokens": [{"device_id": "…", "token_id": "…", "name": "Nightly report"}]}
```

The page, in order: sign in; the context for `item` and `token`; show the
name, the number and the reading key's fingerprint; open the number's private
key and compute its public half's fingerprint, and stop if it is not the
context's; ask for the step-up (a passkey or a sign-in in the last 10
minutes); seal; `token.grant`; go back to `return`. A `conflict` starts again
from the context.

## Observe's comparison

Each document newly stored (from the feed, the round, a sign-in or a GET)
is compared, read-only, with Wappie's own members (people only: not service
identities, not memberships with a deadline). One INFO line per document:
"contract observe: matches", or "contract observe: differences" with each
difference as a group `d1`, `d2`, … of ids, roles, statuses and counts.

| Kind | Meaning |
|---|---|
| `personal_mismatch` | the document's personal workspace is not the person's own personal workspace here (with how many numbers the local one has) |
| `local_only` | a linked person has a membership here in a platform workspace their document lacks |
| `no_sub` | a person in a platform workspace has no platform link |
| `platform_only` | the document names a workspace where the person has no membership here (`tenant_missing` when Wappie has no such workspace) |
| `role` | the roles differ |
| `account_status` | the document is `disabled` or `closed` and the person is active here, or the reverse |
| `membership_status` | the membership here is disabled while the document lists it |
| `team_closed` | the platform's team is closed and Wappie's is not |
| `name` | the platform's team has another name (never logged) |
| `sessions_would_end` | live sessions that began, or whose sign-in was verified, before the document's `sessions_revoked_at` |
| `credentials_would_stop` | what enforce ends at its `credentials_revoked_at`: API keys, connections, saved AI keys, pending invitations and standing service accounts made before it, or after it by a session that began, or whose sign-in was verified, before it |
| `unnamed_tenant` | (`contract diff` only) a team here that no document names |

```
whatserverd contract diff [--tenant T]
```

recomputes every difference from the stored documents and Wappie's tables,
one line each, by ids, roles and counts, then `N differences`; with
`--tenant`, only those that name that workspace. It is what enforce would
change.

## Freshness

A sub is **fresh** while the later of its last validated document (the
answer to a PUT or a GET, of the stored generation, whatever its version)
and the last trusted `published_through` is under an hour old, on the
database's clock (spec 7.1). `published_through` counts only for a sub the
platform follows in the stored generation. A signed refusal of any code
(`unavailable`, `rate_limited`, `replay`, `not_found`, `invalid_request`)
and an unverified answer confirm nothing. A GET's `not_found` for a held
sub forgets its version, and the round PUTs it again.

**The hooks.** Every act the spec's 7.1 gates asks before its store
transaction, never inside one (a GET never runs inside a write
transaction):

| Hook | Where it gates | What it asks |
|---|---|---|
| `RequireFresh` | an act on a team's number, in a recorded team | each party fresh, or a GET (`IfStale`, `Always`); `Stored` reads the stored freshness only, with no call |
| `RequireWidening` | an act that widens access, in every recorded workspace | in a team, as `RequireFresh`; in a personal workspace, the actor's own stored status only, with no call |
| `RequireBackups` | an act that narrows who holds a number's key, in a recorded team | the minute rule: a remaining key holder counts as a backup only on a document that is active, lists the team, and is fresh within a minute as stored or comes from a GET; holders left and none confirmed is a would-refuse (`no_confirmed_backup`) |
| `RequireMover` | a move out of a team | the mover's document from a fresh GET, listing them as the team's owner with an owner count of 1 (decision 0043) |

Each reads the mode once, first, so a switch never splits an act: at `off` it
checks nothing, and a mode this process never read counts as `enforce`.

| Act (its name in the logs) | Hook | Parties |
|---|---|---|
| `device.delete`, `device.recover`, `device.purge` | `RequireFresh` | the owner, `IfStale` (`device.purge` is an owner's purge at once, [devices](devices.md#purging-at-once)) |
| `device.stop` by a person | `RequireFresh` | the person, `IfStale` (an API key's stop is never gated) |
| `device.start` of a paused number by a person | `RequireFresh` | the person, `IfStale` (a sync now and an API key's resume are never gated); the number is read again after it |
| `pair` | `RequireFresh` | the person `IfStale`, each other account the pairing's grants give the key to `Always` (a key's pairing is never gated) |
| `device.transfer.preview` | `RequireFresh` | the mover, `Stored`; at `enforce`, `IfStale` |
| `device.transfer` | `RequireMover` | the mover, once the preview finds the move possible |
| a person's sends and group administration (every frame that needs Send but `calls.list`, and `group.create`, `group.participants.update`, `group.leave`, `group.join`) | `RequireFresh` | the person, `Stored`, in the background; at `enforce`, `IfStale` before the act, but `call.reject`, `call.hangup` and `call.media` are not gated and `chat.presence` stays `Stored` |
| `mcp.send` | `RequireFresh` | the consenting person, `Stored`, in the background; at `enforce`, `IfStale` before the ledger, a reference already recorded answering its record first |
| `grant.add` | `RequireWidening` | the actor `IfStale`, a person recipient `Always` |
| `token.grant` | `RequireWidening` | the actor, `IfStale` |
| `apikeys.create` | `RequireWidening` | the actor, `IfStale` |
| `permission.raise` | `RequireWidening` | the actor and the recipient, `IfStale`, when a flag goes from false to true |
| `service.invite`, `service.signup` | `RequireWidening` | the inviting person, `IfStale` |
| `mcp.connect`, `mcp.token`, `ai.connect` | `RequireWidening` | the person, `IfStale` |
| `mcp.renew` | `RequireWidening` | the person, `Always` |
| `grant.revoke`, `permission.withhold_read` | `RequireBackups` | the number's other key holders |
| the console's `item.sync_stop`, `item.sync_resume`, `item.relink` | `RequireFresh` | the actor, `IfStale` (the relink as the socket's relink asks `freshPairing`) |
| the console's `item.flags_raise` | `RequireWidening` | the actor and the target, `IfStale` (a target not active locally is `not_found` before it) |
| `mcp.send_resume`, the platform console's and Wappie's own | `RequireFresh` | the actor, `IfStale` (a pause is never gated) |
| `mcp.switch_on`, the platform console's, and Wappie's own change that turns a switch on | `RequireWidening` | the actor, `IfStale` (it widens what assistants read) |
| the console's `item.flags_drop` of read, `item.access_remove` | `RequireBackups` | the number's other key holders, when the target reads the number or holds its key |

- **Parties.** Only a member of the workspace who is a person counts: a
  service identity, a membership with a deadline or a connection's account
  is left out before any read or call. A party with no sub, a stale
  `Stored` party, a party whose GET got no document, and a document, stored
  or a GET's, that is not active or does not list the team make the verdict
  a refusal.
- **Calls.** An act's GETs run at once, at most 4 in flight, within one
  5-second bound, and each first takes a token from the process's budget
  (10 a second, bursts of 20) and its workspace's (5 a second, bursts of
  20): one that would not get them in time is `throttled`, with no call. A
  late answer is still stored. With the leader's 10 a second, that is 20
  calls a second, 40 in a second that starts with the budget full, under
  the platform's 50 for all of an app's calls, sign-ins and the feed
  included.
- **At enforce the acts of one stale person share their GET** (`IfStale`):
  those at once wait for the one in flight, so twenty sends cost one call;
  and after a GET that got no document they are refused for the same reason
  for 10 seconds, with no call. An `Always` party neither shares a GET nor
  skips one. A `throttled` GET is not remembered, nor one that ran out of
  time after it waited for its token, nor one whose document could not be
  applied.
- **At enforce a GET's document is applied before the verdict**, so what it
  takes away is gone when the act goes on. One that cannot be applied yet
  refuses (`not_applied`): a number is moving out of the team, say. The act
  then looks at its session again
  ([who applies, and when](#who-applies-and-when)).
- **The hot paths**, below enforce, never wait: a send's or a group act's
  check runs in the background on the stored freshness, at most once a
  minute per session, act and number (per connection and number for
  `mcp.send`). Two bounds, each per process, keep them few: at most 16 at
  once for the socket's sends and group acts, and 16 at once for `mcp.send`;
  the rest are skipped. They make no contract call. At enforce each waits
  for its verdict instead: a fresh person's costs no call.
- **The step-up's GET.** After a step-up at id., a stale person's document
  is asked for, so an act right after it finds them fresh, and at enforce
  applied; its failure changes nothing.
- **At observe nothing is refused** (the owner's decision, 2026-10-14): a
  verdict is logged WARN "freshness: would refuse" (act, workspace, user,
  sub, reason: `no_sub`, `account_disabled`, `account_closed`,
  `not_a_member`, `refused:<code>`, `unverified`, `unavailable`,
  `throttled`, `not_stored`, or `no_confirmed_backup` with each holder's), a
  `Stored` party's staleness INFO "freshness: stale at act", a mover's
  verdict WARN "transfer: would refuse" (`no_document`, `not_a_member`,
  `role_<role>`, `owners_<n>`), and the act goes on, a failure to read
  included.
- **At enforce a refusal** changes nothing and is answered
  `memberships_unconfirmed` (503 over HTTP, with `Retry-After: 60`; the
  socket's error code). A connection's signed send answers 409
  `memberships_unconfirmed`, which the reader reads as not sent: it has no
  ledger row and spends no limit. A mover the document lists as an admin or
  a member is answered `owner_only`, and one who is not the only owner
  `conflict`.
- The local sole-owner check of a move, and every other refusal of
  Wappie's own, decide as before ([moving a number](device-personal-transfer.md)).

## Access snapshots

For every recorded platform workspace, personal ones included, the leader
sends `PUT /contract/v1/workspaces/{id}/access` (spec 8), an absolute
snapshot of what Wappie's own tables say, measured in one REPEATABLE READ
transaction with the database's clock, which first takes its
`snapshot_seq` under the workspace's record and then reads, read-only
(DS3). A workspace Wappie has no
workspace for gets an empty one (`"items": []`): the console counts a
missing snapshot as unknown protection.

- **Items** are the workspace's numbers with a known identity or a past
  connection (a pending registration is none), deleted ones until their
  purge, by id, `kind: "number"`, with the contract's `label` and `hint`
  ([the label rule](contract-events.md#labels-and-hints)).
- **State and reason**, the first that holds: `deleted` (with `purge_at`,
  its `purge_after`); `sync_paused` with `needs_reauth` (logged out, until
  it is [linked again](devices.md#linking-a-number-again)),
  `error` (banned, or a workspace that is not active), `team_closed` in
  that `error`'s place for a team Wappie suspended because the platform
  closed it (`contract_workspaces.applied_status`), `no_reader` (Wappie's
  own pause of a number nobody can read, `devices.pause_cause`
  `no_reader`), `quota` (the
  workspace's storage refuses capture: its stop recorded, 105% of its limit,
  or its 72 hours of grace spent), `by_person` (a person's or a key's stop,
  or an owner's recovery, `devices.pause_cause` `person`; and, before `quota`,
  a recovered number that [waits for a place](#a-number-that-waits-for-a-place),
  `no_place`), or `error` for
  any other pause (Wappie's own, around a move); else `active`. A paused
  number is never `active`. A number nobody can read is `active` until
  Wappie pauses it, which only the release of a held removal does.
- **People**, by sub (a person with no platform link is never listed):
  everyone with a permission row or a key at an epoch not retired. `can` is
  their stored flags (`read`, `send`, `manage`); `reads` is Read, a key at
  the current epoch, an active membership with no deadline passed and an
  active account, whatever the workspace's status; `waiting` the same
  without the key yet; `holds_key` a key at any epoch not retired; and
  `enrolled` is always true (a person exists here only after the sign-in
  that pins their key).
- **`protected`** is Wappie's own rule, the one that refuses removing or
  disabling them: the subs whose key is the number's last recoverable one
  (the SQL function `sole_key_holders`, which the removal's refusal reads
  too). A suspended person, whose account is disabled while their
  membership stands, is protected as an active one is (Wappie's reply of
  2026-10-14; the platform's verdict ignores the account's status); only
  an active person counts as their backup. **`other_backups`** counts the
  holders without a sub the rule counts as a backup: standing service
  accounts and people never linked to the platform. A deleted number is
  reported as it was live until its purge, its readers, holders and
  `protected` included (platform decision 0044).
- **`ordinal` and `tokens`** go on every item only while the token mode
  is on (`whatserverd contract tokens on`), and never while it is off: the
  platform decodes strictly, and tokens on says its side takes them.
  `ordinal` is the number's place in its workspace (`devices.ordinal`,
  1 to 9999: the lowest free one at its creation, kept across a rename, a
  deletion and a recovery, freed by its purge; a moved-out number takes a
  free one in its new workspace; past 9999 none, and the member is left
  out). The console names an unlabelled number by it. `tokens` lists, in
  id order, the platform tokens with a permission Wappie applied on the
  number: `can` the applied ones (never a pending, waiting or refused
  one), `reads` an applied Read with a grant to the token's identity at
  the number's current epoch, `waiting` an applied Read without it
  (more than `token.waiting` lists: see "The grant page"). A
  token revoked (the belt included, as its usage counts it), expired at
  the measurement or unlisted by a reset's pass is left out; one Wappie
  stops on its own (an operator's stop, `apply_failed`, `local_rule`,
  `creator_disabled_here`) is listed, as the acknowledgement reports it
  suspended. The belt's stop writes no token row, so no trigger tells the
  sender: a creator who leaves the workspace changes its members, which
  makes the snapshot due at once, but a creator's disable or recovery
  shows when the platform's own revocation of the token arrives (it
  revokes such tokens itself, platform decision 0053), or at the next
  snapshot for any other reason, an hour at most. Token auth refuses the
  token at once either way. An item no token holds, and a deleted one,
  has `[]`. A token is never a person: never in `people`, `protected` or
  `other_backups`. About 105 bytes a token: 100 tokens on each of about
  97 numbers fill the 1 MiB.
- **Limits.** At most 1000 items, 5000 people on an item, 1000 tokens on
  an item and a 1 MiB body, and the kit's validation (labels and hints as
  the platform's strict intake checks them). A snapshot past them is not sent
  (ERROR "contract: a workspace's snapshot is not sent: Wappie would not
  send it"), recorded `local_invalid:<rule>`, and retried with the
  backoff. One past the 1 MiB or an item's 1000 tokens by its tokens alone
  goes without any item's `tokens` (the spec: absent, the app does not
  report tokens), its ordinals kept, with one ERROR a run per leader
  "contract: a workspace's snapshot goes without its tokens: with them it
  is over a limit" (`reason` `too_large` or `tokens`, never a value;
  recorded `snapshot_invalid`). The platform allows 100 live tokens a
  workspace and 1000 numbers a token, more than one snapshot carries, and
  the people, their protection and the numbers' states never wait for
  them. The tokens go again once they fit.
- **`snapshot_seq`** is the greater of the measurement's milliseconds and
  the last one numbered plus one (which may be one whose send failed), or
  the workspace's last section's plus one, stored before the send, so it
  rises across leaders. It is taken first in the snapshot's own measuring
  transaction, under the workspace's record, as a section's is (DS3): an
  act that holds the record (a rename, a stop, a resume) makes the
  snapshot wait and measure again, so a snapshot at or above an act's seq
  always shows it. A read that meets the record busy tries again after a
  short random pause, up to eight times, before it counts as a failure.

**When.** At the leader's start, every recorded workspace (and every park
released for one try); 2 seconds after the first of a run of changes the
snapshot shows (a number's state, label, identity or deletion, a
permission, a grant, a membership, a person's status, a new platform link,
the workspace's status or storage stop: 0051's triggers notify the leader
at each commit; with 0061, a number's ordinal, a token's perms and its
narrowings, but not the belt's stop, above); at once after a document that changes the workspace's
members or names it first, and, every workspace's, when the token mode
switches; 2 seconds after the earliest expiry of a token the last
accepted one lists, since an expiry writes nothing (set in the same write
as the outcome, so expiries under 2 seconds apart share one snapshot); and
55 minutes after the last accepted one, so a snapshot is never an hour
old. One sender, in the order they are due, at
the leader's pace.

**Outcomes.** `{"accepted": true}` resets its backoff. A signed `not_found`
is retried with the backoff for 24 hours, then the workspace's snapshots
are parked (ERROR "contract: a workspace's snapshot is parked") until a
document names it again, a restart or a leader's start. A signed
`invalid_request` parks it at once (a Wappie bug), until a restart or a
leader's start; but a refusal of a snapshot measured before a due time
set since (a document, a restart, a leader's start, a switch of the token
mode) parks nothing: the snapshot measured after it goes next, and parks
if it is refused too. So turning tokens off after the platform refused
the new members unparks every workspace for good. No answer, an unverified one or another refusal: 5 seconds
doubled with each failure, up to an hour. Each accepted snapshot logs, at
most hourly per workspace, INFO "contract: snapshot labels": how many of
its labels fall in each class (named, phone, placeholder, legacy id,
empty), never a label.

## Events

The leader sends the platform `POST /contract/v1/events` (spec 9), rendered
at send time from release A's `item_events` rows: one queue per platform
workspace, in `seq` order, delivered only on a signed `accepted` or
`duplicate`. The shapes, which rows are sent, the coalescing of pauses, the
outcomes, parks and the 29-day expiry are in [contract events](contract-events.md).

## Settings and commands

The platform's console draws Wappie's settings pages from documents Wappie
sends, and passes on the changes a person makes there as commands (the
spec's section 14; platform decision 0054; kit v0.11.0's `SettingsDoc`,
`Command`, `CommandFeed`, `CommandResults` and, for `item.relink`,
`PairingQR`). Step 12a ships it in two
releases. The first, **read**, sends every recorded platform workspace's
`numbers` section with `accepts: []`, so the console offers no button,
follows the command feed, keeps every command it takes in a ledger, and
answers each one `kind_not_accepted`. The second, **commands**, adds every
followed person's own document and, in the mode `on`, runs the `numbers`
kinds and the person's two ([the kinds](#the-kinds)).
The decisions are DS1 to DS17 in [decisions](decisions.md#the-contracts-settings-part-2026-11-08);
migration 0052 holds the schema of both releases. Step 12b adds the
console's three flags kinds with no migration (release R3, `flags-pilot`;
DS18 to DS25 and DS46 in [decisions](decisions.md#the-consoles-flags-kinds-2026-11-09)).
Kit v0.11.0 adds the console's relink, `item.relink`, its `can_relink` and
its pairing route, with no migration and no switch (DS54 to DS60 in
[decisions](decisions.md#the-consoles-relink-kit-v0110-2026-11-25)).

### The settings mode

`contract_settings_state.mode` is `off`, `read` or `on`, apart from the
contract's own mode (DS2):

```
whatserverd contract settings off|read|on [--platform-told]
whatserverd contract settings status [--check]
```

- `read` and `on` need the contract on (`contract settings: the contract is
  off; settings follow it`, exit `3`). `contract mode off` turns settings
  off in its own transaction, and says so (`settings: off with it`), and,
  once the feed was read, that the platform watches it (`… since …: tell
  it`); with settings off already it says neither, the platform being told
  when they went off.
- From the first read of the command feed the platform watches it for good
  and alerts after 10 minutes without one (`contract_commands_silent`). So
  the first switch that follows the feed, and `off` once it was read, need
  `--platform-told` (exit `4` without it, nothing changed; DS16). Tell the
  platform first.
- `read` lists no kind in any `accepts`, and answers every command
  `kind_not_accepted`; `on` lists the kinds this binary runs (`item.rename`,
  `item.sync_stop`, `item.sync_resume`, `item.sync_now`,
  `item.registration_delete`, `item.flags_raise`, `item.flags_drop`,
  `item.access_remove` and `item.relink` in `numbers`, nine kinds;
  `ai.provider_key_delete`, `ai.integration_narrow` and
  `ai.integration_revoke` in `integrations`, and `mcp.connection_revoke`,
  `mcp.connection_seen`, `mcp.send_pause`, `mcp.send_resume`,
  `mcp.switch_on`, `mcp.switch_off` and `mcp.legacy_token_revoke` in
  `mcp`, listed and run only while
  [the assistants switch](#the-assistants-switch) is on too;
  `person.notices_dismiss` and `person.sign_out_everywhere` in the
  person's document) and runs them. There is no switch per kind: a binary
  lists the kinds it runs from its start, so the platform is told before
  a release that adds kinds (DS46); the assistants switch holds the
  integrations and mcp sections' kinds as one group, never one kind
  alone. A switch makes every section and
  person document due at once, with the new `accepts`: in its own
  transaction, and again once the leader's watcher holds the new mode, so
  a document measured in between, and sent with the old `accepts`, goes
  again (INFO "contract: settings switched"). The way back from
  `on` is `read` (no button is left that Wappie refuses), before any older
  binary.
- The leader's watcher reads the mode at its start, every 5 seconds and at
  each mode notice, and starts or stops the settings part's four loops: the
  section sender, the command follower, the executor and the results
  poster (INFO "contract: settings started", "contract: settings
  stopped"). A mode this binary does not know reads as `read`.

### The numbers section

Each recorded platform workspace's `numbers` section
(`PUT /contract/v1/workspaces/{id}/settings/numbers`, the kit's
`NumbersSettings`), measured in its own transaction after it takes its
`state_seq` on the workspace's one clock, shared with the snapshot (DS3):

| Member | From |
|---|---|
| `state_seq`, `snapshot_seq` | `contract_workspaces.sections_seq` (the greatest of the clock in milliseconds and both columns plus one), and the last snapshot numbered; a workspace with no snapshot numbered yet sends no section |
| `truncated` | a list over its bound (`pending` over 50, `items` over 1000) goes empty with `truncated`, never cut |
| `accepts` | `[]` in `read`; in `on` the nine `numbers` kinds of [the kinds](#the-kinds) |
| `can_link` | the workspace active, below its capacity as `check_device_capacity` counts it (a deleted number takes no place), and not stopped by its storage |
| `places_free` | `null` until entitlements reach Wappie |
| `storage_paused` | the snapshot's quota verdict |
| `pending[]` | registrations with no identity, never connected, not deleted, newest first; `pairing` is the leader's registry's pairing, `can_retry` true when the registry neither pairs nor holds it and it has a key (DS8) |
| `items[].connection` | `pairing`, `online`, `offline`; `logged_out_phone` or `logged_out_deletion` by `devices.logout_cause` (DS6); `banned`; a deleted number `logged_out_deletion`, or `banned` |
| `items[].capture` | `paused` when the number is paused or deleted, else `on` |
| `items[].paused_by` | `{kind, sub, at}` from `devices.paused_at`, `paused_by_kind` and the sub of `paused_by_user`; `null` whenever the time or the actor is not known (DS7); `app` for a number that [waits for a place](#a-number-that-waits-for-a-place) |
| `items[].can_resume` | paused, not deleted, its identity known, not logged out or banned; paused for no reader, only once a person holds its key at its epoch; [waiting for a place](#a-number-that-waits-for-a-place), only once there is one for it |
| `items[].read_only` | logged out, banned or deleted, or no identity stored (it connected for a pairing that never linked, or, rarely, Wappie failed to save the identity of one that did: no session Wappie could start from what it stored, so its sync now is `not_linked`, and a pause of it could not be lifted from the console; DS12) |
| `items[].key_epoch` | the number's epoch, `null` for 0 |
| `items[].recovery_open` | deleted, its purge ahead and not started |
| `items[].can_relink` | always sent, `true` or `false`, never `null` (kit v0.11.0): the relink's own table (`relink.Judge`, the one `item.relink`'s check runs) over what the section read, with no side effect (DS55): live (a deleted number is `false`; one logged out by its deletion and recovered since may be `true`), not paired by the leader's process now and no move out of the workspace running (`false` while either runs: a retry on time, not a "cannot"; a move that has ended holds nothing, DS56), logged out, both halves of its identity (a missing half filled from whatsmeow's map of LIDs and phone numbers, as the check fills it), a person holding its key at its epoch, its account held by no other live number of the section that is not logged out or banned, and, for one that waits for a place, a place for it. A hold of the process reads as passing (the check would release a stale one; the section never does); `false` with no registry |
| `items[].move_out`, `items[].bytes` | `null` |

A row carries no label: a number's label lives in the access snapshot. The
rows are the snapshot's numbers (a known identity or a past connection),
deleted ones until their purge, joined to its items by id. The data is
encoded with no HTML escaping, and every document passes the kit's
`Validate` before it goes. A row the wire refuses is left out and the
section goes `truncated` (the spec's 14.2, "A row the wire refuses"), with
an ERROR once per run (`section_invalid`): no row of the database makes
one, only a bug of Wappie's. A section that still fails (with no row at
all, an item twice, or over the call's limit) is recorded
`local_invalid:<why>` and logged at ERROR once per run, never sent.

#### A number that waits for a place

An owner's recovery with the plan full brings the number back
[waiting](devices.md#a-number-that-waits-for-a-place). No member of the
section says so, and `places_free` stays `null`, so a reader tells it by
these, after leaving out the rows the snapshot calls `deleted`:

1. **Its session left** (WhatsApp did not confirm the logout): the snapshot's
   `sync_paused` `by_person` with the row's `can_resume` `false` and
   `read_only` `false`. This is certain: every other number the snapshot calls
   `by_person` and that is not `read_only` can be resumed.
2. **Logged out** (the usual one): the snapshot's `sync_paused`
   `needs_reauth`, `paused_by.kind` `app`, `can_resume` and `can_relink`
   `false`, with the section's `can_link` and `storage_paused` `false`. This is
   **not certain**. A logged-out number that Wappie paused for a move or for no
   reader gives the same when it cannot be linked again for another reason
   (nobody holds its key, half an identity, its account linked as another
   number, a pairing or a move that runs) in a full workspace. So does a
   waiting number that has a place by now and is held back by one of those.
   The reason itself is on Wappie's pages, from `device.info`'s
   [`relink`](devices.md#linking-a-number-again).

Once there is a place, `can_resume` (or `can_relink`) turns `true` within the
cadence below, and the snapshot stays as it was until a person resumes the
number or links it again. A workspace that is not active says `error` in
case 1's place. `TestWaitingNumberOnTheContract` holds both, over every pause cause,
status, identity and key held.

**Cadence** (the spec's 14.2; DS12): within 2 seconds of a change a
section shows (0052's triggers on its own channel, `wappie_contract_settings`,
and every payload of the snapshot's dirty channel, members included),
within 30 seconds of a connection that only flipped between online and
offline, at once after a reset, at the leader's start, when the pairing
look (every 10 seconds) finds a pending row's pairing changed, or a
pairing of a logged-out number started or ended (its `can_relink`), and 55
minutes after its last accepted one. A workspace recorded after the leader
started gets its row at once, and its first section within the pairing
look of its first snapshot. Outcomes are the snapshot's: `not_found` is
retried and parks after 24 hours, `invalid_request` parks, anything else
backs off from 5 seconds doubling to an hour; a park is released at the
leader's start. After an outage the sections come back with the platform,
as the snapshots do with the account feed: the command feed's first page
after a failure makes every section that backs off due now, its tries
forgotten (`contract: failing sections due again`). A section is sent for
every recorded workspace whose snapshot is numbered, a parked snapshot's
included: its own `not_found` run and park stand for it, and a snapshot
Wappie's check refused does not hold back a section the platform takes.
A binary sends only the sections it renders (`numbers`, since R7
`installations` of Wappie Cloud's documents, since R4 `integrations` and
since R5 `mcp`): a row of another section, which a later binary adds, is
never picked, so after a rollback the older binary never loops on it
(DS25).

### Wappie Cloud's installations section

R7 (migration 0055; the spec's 14.2 `installations` section and 14.7's
`installation.add`, `installation.rename` and `licence.release`). The
leader stays the only contract client: it takes every command into the
one ledger, posts every result and PUTs every section. Wappie Cloud
(`wappie-billing`, on the same database) runs its three kinds from that
ledger, measures the `installations` section into
`contract_cloud_sections`, and beats every 30 seconds in
`contract_cloud_state`. Cloud is **fresh** while its switch is `on` and its
heartbeat is under 120 seconds old, judged in SQL on the database's clock
only, never on a process's.

```
whatserverd contract cloud on|off --platform-told
whatserverd contract cloud status [--check]
```

- **The switch** is a row of the database that the leader and Cloud read
  at once; it starts `off`. Both ways need `--platform-told` (exit `4`
  without it, nothing changed): the platform reads the section's
  `accepts` as what Wappie runs. Either way makes every installations
  section with a Cloud document due now. Cloud measures and stores a
  document only while the switch is `on`: before it is first turned on
  no workspace has a document, so no installations section goes; after a
  switch `off` the last document stays, for the stand-in.
- **The shared ledger.** Every command of the section is taken into
  `contract_commands` with the producer `wappie-cloud`. Every answer to
  such a row, from either side, is written in one transaction that takes
  the workspace's record first, claims the row (`claimed_by`) by
  compare-and-set and finishes it: exactly one side answers each row, and
  no claim exists without its answer. The leader's executor takes such a
  row only while Cloud is stale or off, never one Cloud claimed and never
  one delivered `again`, which waits for Cloud (a retry would lose a
  tightening; like any open row it holds back the later rows of its
  workspace and producer), and answers it `kind_not_accepted` at the seq
  it was judged on, checked again under the record. While such a row
  waits on a fresh Cloud, the executor wakes when the heartbeat turns 120
  seconds old, and at once when the switch changes.
- **Cloud's results** are written at its act's seq, with the document
  rendered and stored in the act's transaction (a document at or above a
  result's seq shows it, DS3), and notify `r` on the settings channel: the
  results poster posts them at once. The act reads the switch again under
  a lock the switch waits for: off, a row is `kind_not_accepted` before
  anything runs, as the leader answers it, but one delivered `again`,
  which waits for Cloud whatever the switch. A document the act's render
  will not store (it fails the kit's check) drops Cloud's stored one, so
  no stand-in sends data that does not show the act: nothing goes until
  Cloud's next measurement.

| Cloud | The leader's `installations` PUT |
|---|---|
| never stored a document | nothing: counts nobody measured would be drawn as facts |
| fresh | Cloud's document as it is, at its seq; its `accepts` only in the mode `on` (`[]` in `read`) |
| fresh, its document below the section's seq (back after a stand-in) | nothing yet: Cloud is asked to measure again (`i:` and the workspace on the settings channel, which the sender ignores), and the section is looked at again after the Cloud wait |
| stale or `off` | a stand-in: Cloud's last data, `truncated` and `measured_at`, with `accepts: []`, at a seq the leader takes on the workspace's one clock, above Cloud's document; Cloud's next measurement takes a higher seq again and outranks it |

Each goes as the kit's `SettingsDoc` of producer `wappie-cloud` with
`snapshot_seq: null`, checked as the platform reads it: one that fails is
recorded `local_invalid:<why>`, never sent, with an ERROR once per run
(`section_invalid`). The sender looks at Cloud's freshness every 5
seconds (the Cloud look); when Cloud goes from fresh to stale it makes
every installations section with a document due at once (INFO
"contract: Wappie Cloud went stale; its installations sections go with
accepts []"), and when it is fresh again likewise (INFO "contract: Wappie
Cloud is fresh again; its installations sections are measured again"):
a section a stand-in took asks Cloud to measure, so Cloud's kinds come
back within seconds. Outcomes, backoff and parks are the numbers
section's.

`contract cloud status` prints the switch and since when, the
heartbeat's age and until when it is fresh, Cloud's version, how many
workspaces have a Cloud document, the rows delivered again that have
waited over 5 minutes, the rows a fresh Cloud has left unanswered over 5
minutes, and the installations sections parked. `--check`, and `contract
status --check`, find `Wappie Cloud is on but its heartbeat was last …
(look at wappie-billing)`, `N wappie-cloud commands delivered again have
waited over 5 minutes for Wappie Cloud: the leader never answers them`
and `N wappie-cloud commands have had no answer for over 5 minutes while
Wappie Cloud is fresh: its runner is not answering them, and the leader
leaves them to it (look at wappie-billing)`. Cloud's heartbeat also stops
while its runner has not read the ledger for a minute, so a runner that
cannot run turns Cloud stale and the leader answers its kinds. A parked installations section is the settings
part's finding, as any section's; one with no Cloud document is owed
nothing.

The way back: `whatserverd contract cloud off --platform-told`, which the
stand-in and the refusals follow at once, and below 0055 its down-step
([Rolling back below 0055](deployment.md#rolling-back-below-0055)).

### The assistants switch

R4/R5 (migration 0056; the spec's 14.2 `integrations` and `mcp` sections
and 14.7's `ai.*` and `mcp.*` kinds). Both sections are Wappie's own
producer's, sent by the leader as the numbers section is, and their
kinds are taken into the same ledger. Their switch is
`contract_settings_state.assistants`, which starts `off`:

```
whatserverd contract assistants on|off --platform-told
whatserverd contract assistants status [--check]
```

- **Off**, the integrations and mcp sections go with `accepts: []`
  whatever the settings mode, and the leader answers their kinds
  `kind_not_accepted`, but a row delivered `again`, which runs as the
  settings mode alone allows: such a row comes only after Wappie's own
  restore and is never issued again, so the switch never holds a
  restore's tightening back (and 0056's down-step can go on once it ran).
  **On**, the kinds this binary runs, while the settings mode is `on`.
- Both ways need `--platform-told` (`contract assistants: the platform
  reads the integrations and mcp sections' accepts as what Wappie runs`,
  exit `4` without it, nothing changed). Either way makes every
  integrations and mcp section due now, parks released for one try, in
  the switch's transaction, and wakes every process's contract loop
  (`assistants` on `wappie_contract_mode`; Wappie Cloud ignores it). The
  leader reads the switch at each mode check and at that notice, before
  the settings mode, and when it changed makes both sections due again
  (INFO "contract: assistants switched"): a send measured before it saw
  the switch may have gone with the old `accepts`.
- **What makes them due.** 0056's notify-only triggers tell the leader
  `ai:` and the workspace for a change the integrations section shows,
  `mcp:` for one the mcp section shows (a workspace's own switch changes
  both), and `ai+:` and `mcp+:` for their counters alone (charged tokens;
  notices, sends and drafts), which wait the connection debounce (30
  seconds) where the others wait the section debounce. A status check
  (`last_seen_at`, `last_used_at`, `reader_notified_at`,
  `access_version`) tells nothing. A number's change, a connection's
  flip and 0051's dirty notices make the numbers and installations
  sections due, never these two (neither shows a number, a permission or
  a membership); 0051's `all` makes every section due. A flags drop or
  access removal that ends connections makes both due in its act, beside
  the numbers section. A workspace recorded gets its integrations, mcp
  and numbers rows at once (`contract_sections_named`), and the leader's
  start gives every recorded workspace any it lacks.

`contract assistants status`, and `contract settings status` and
`contract status`, print the switch, each section's rows (accepted,
parked, `local_invalid`, and whether this binary sends it) and the
`ai.*` and `mcp.*` rows delivered again that are still open. `--check`,
and both other `--check`s, find `N ai.* and mcp.* commands delivered
again are open, the oldest taken over 5 minutes ago, at …: the leader
runs them whatever the assistants switch, and 0056's down-step refuses
while one is open`, and while settings are followed and the switch is
on, `workspace W's S section is not sent: Wappie would not send it (…);
a switch's result shows only once it is accepted`. A parked one is the
settings part's finding, as any section's. A section this binary does
not send is owed nothing.

The way back: `whatserverd contract assistants off --platform-told`, and
below 0056 its down-step
([Rolling back below 0056](deployment.md#rolling-back-below-0056)).

### The integrations section

R4 (the spec's 14.2 `integrations` section, the kit's
`IntegrationsSettings`; the plan's 3.1 and 3.3). Each recorded platform
workspace's AI area (`PUT /contract/v1/workspaces/{id}/settings/integrations`),
measured in its own transaction after it takes its `state_seq` on the
workspace's one clock, as the numbers section is (`Contract.IntegrationsOf`):
an act that holds the record makes the measure wait and run again at a
higher seq. The section carries every live key and every integration,
unfiltered; the platform narrows them to Wappie's own rule before a
person sees them (a key to its owner only, an integration to the
workspace's owners and admins and to its creator), so it is wider than
Wappie's own AI tab, which lists a person only their own keys, and only
the integrations they created unless they are an owner or an admin. A
person is a sub or `null`; no row carries an e-mail, a key, its suffix
or envelope, the sealed configuration's own key labels or hashes, or a
client's id.

| Member | From |
|---|---|
| `state_seq`, `snapshot_seq`, `measured_at` | as the numbers section's: `contract_workspaces.sections_seq`, the last snapshot numbered, the database's clock at the measure; a workspace with no snapshot numbered yet sends no section |
| `truncated` | a list over its bound (`provider_keys` over 200, `integrations` over 500) goes `[]` with `truncated`, never cut; a row left out, below, too |
| `accepts` | `[]` with the assistants switch off or in `read`; in `on` with the switch on `ai.provider_key_delete`, `ai.integration_narrow` and `ai.integration_revoke` |
| `ai_enabled` | the workspace's effective AI switch, as Wappie's connector answers it (`mcpview.Effective`): its own text, attachments and AI switches (or `WS_MCP_WORKSPACE_DEFAULT` while unset), the connector and its content, media and AI kill switches, the workspace not denied, and the enclave reader's workspaces; `false` with no local workspace |
| `server_off` | `WS_AI_OFF_FEATURES` and `WS_AI_OFF_PROVIDERS`, never `null` |
| `provider_keys[]` | every live `ai_keychain` row of the workspace (not deleted), whoever's, newest first: `owner` the sub of its person (`null` with none), `label` what `label.Name` lets leave (an id or a key's shape, as stored or as cleaned, is `null`; DS36) |
| `integrations[]` | every `mcp_connections` row of kind `ai` live at the measure, or ended within 90 days of it (a revoked one at its `revoked_at`, any other at its deadline; an older one is left out with no `truncated`), newest first |
| `integrations[].name` | `null`: Wappie stores none |
| `integrations[].created_by` | the sub of its creator, or `null` |
| `integrations[].status` | in this order: `ended` (revoked, expired, or live past its deadline), `paused` (a person's pause), `reseal`, `pending`, `active` |
| `integrations[].functions[]` | the sealed configuration's functions in the kit's order, each with its provider, `on` false when the row's own `ai_off` names it (the server's off lists are `server_off`) |
| `integrations[].cap` | never `null`: `limit` the least of the row's own cap and the sealed budget, `used` its charged tokens of the measure's month (UTC; never clamped to the limit), `period` `month` |
| `integrations[].items` | the numbers the sealed configuration covers |
| `integrations[].alerts[]` | the stored alerts, their empty function or provider `null` |
| `integrations[].ended_at`, `end_reason` | only beside `ended`: `revoked_at` (the deadline for one expired) and `revoke_reason`, `null` for one that a recovery ended: `credentials_revoked` is the kit's word since v0.16.0 and Wappie does not send it yet (`sentEndReasons`, DS67); one live past its deadline, before the janitor writes it, ends at its deadline, `expired` |

A workspace Wappie has no tenants row of sends true zeros: `ai_enabled`
false, empty lists, the server's own off lists. A row whose stored
configuration or alerts do not read, and a row the wire refuses alone,
is left out and the section goes `truncated`, with an ERROR once per run
(`section_invalid`), as the numbers section's rows. A section still over
the call's limit empties its larger list, then the other, with
`truncated`. A section that still fails is recorded
`local_invalid:<why>` and logged at ERROR once per run, never sent. Its
cadence and outcomes are the numbers section's, made due by 0056's
triggers and by every AI act ([the assistants switch](#the-assistants-switch)).

### The mcp section

R5 (the spec's 14.2 `mcp` section, the kit's `MCPSettings`; the plan's
3.2 and 3.3). Each recorded platform workspace's assistants
(`PUT /contract/v1/workspaces/{id}/settings/mcp`), measured in its own
transaction after it takes its `state_seq` on the workspace's one clock,
as the numbers section is (`Contract.MCPOf`): an act that holds the
record makes the measure wait and run again at a higher seq, and the
switches are read from the database, never from a process's cache, so a
section at or above a switch's result shows it. The section carries
every connection, seer, renewal waiting and old local token, unfiltered;
the platform narrows them before a person sees them (owners and admins
see the section, every member its switches, a consenter their own
connections and activity), and Wappie checks every command again. A
person is a sub or `null`; no row carries an e-mail, a key or its prefix,
a client's id, a redirect URL, a chat or a push name.

| Member | From |
|---|---|
| `state_seq`, `snapshot_seq`, `measured_at`, `accepts` | as the integrations section's; `accepts` the `mcp.*` kinds this binary runs, only in `on` with the assistants switch on |
| `truncated` | a list that says who or what has access over its bound (`connections` over 500, a connection's `items` over 1000, `renewals_waiting` over 5000, `legacy_tokens` over 200) goes `[]` with `truncated`, never cut; `activity` over 5000 keeps its newest days and a connection's `seen_by` over 5000 its first, with `truncated`; a row left out, below, too |
| `switches[]` | the four, `text`, `attachments`, `drafts`, `ai`: `set` the workspace's own `tenants.mcp_text`, `mcp_media`, `mcp_send`, `mcp_ai` (`null` while unset); `default` `WS_MCP_WORKSPACE_DEFAULT`; `operator` `allow` while the connector is on, the workspace not on `WS_MCP_DENY_TENANTS` and the switch's own kill switch on (`WS_MCP_CONTENT_ENABLED`, `WS_MCP_MEDIA_ENABLED`, `WS_MCP_SEND_ENABLED`, `WS_AI_ENABLED`), else `deny`; `effective` exactly Wappie's connector's gate (`mcpview.Effective`: the enclave reader's workspaces included, attachments and drafts riding on text, AI on attachments); `token_effective`, for text and attachments only, the switch (or the default) under the deny list alone, attachments riding on text; `changeable` while `operator` is `allow` |
| `switched_at`, `switched_by` | `tenants.mcp_switched_at` and the sub of `mcp_switched_by` (`null` with none, and only beside a time) |
| `server_allows` | `[]` with the connector off; else, in the kit's order: `metadata` (the hosted reader listed, or the enclave reader admits the workspace), `verified_reader` (the enclave reader admits it), `untested_clients` (`WS_MCP_CIMD_MODE=any`), `untested_text` (that, and the new-assistant e-mail can go), `own_chat_notes` (Wappie's own-chat gate: content, sending and own-chat on, the workspace not denied and the enclave reader's); never `direct_send` |
| `connections[]` | every `mcp_connections` row of another kind than `ai` live at the measure, or ended within 90 days of it (a revoked one at its `revoked_at`, any other at its deadline; an older one is left out with no `truncated`), newest first |
| `connections[].status` | as stored, but an active or reseal one past its deadline is `expired`, as Wappie's own list shows it before the janitor writes it; `ended_at` and `end_reason` only beside `revoked` and `expired`, as the integrations section's |
| `connections[].tier`, `verified_host`, `main_domain` | the limits tier its trust, locality and client give; the client's verified host, for a legacy row its redirect host allowlisted at consent (`WS_MCP_REDIRECT_HOSTS`), none for a token; `main_domain` the client host's registrable domain, `null` for a legacy row or a token |
| `connections[].name`, `calls_itself` | what `label.Name` lets leave of the stored client name and the name the client gave itself, else `null` |
| `connections[].consent`, `history_days`, `items`, `send_paused` | its consent (`text` for a content connection, `attachments`, `send` its send mode or `off`, `own_chat`, `groups`), its history window (`null` for none), the numbers its key is restricted to, and its sending pause |
| `connections[]` times, `budget_hits`, `consenter`, `seen_by` | `created_at`, `activated_at`, `first_used_at`, `last_used_at` (its last status check), `expires_at`; each limit's latest hit; the sub of who consented; the subs of who marked it seen, in the order they did |
| `renewals_waiting[]` | the live content connections waiting in reseal, counted by their consenter's sub, every consenter with none counted once as `null` |
| `legacy_tokens[]` | every live key named `MCP · …`, read-only, restricted to its numbers, with no deadline and no connection behind it (the old console's own rule, moved to the server): `id` the key's id, never its prefix, `name` what `label.Name` lets leave after `MCP · `, `created_by` the sub of its creator; always a list |
| `activity[]` | the outbound ledger of the last 30 days by the UTC day of each row and its connection, days with activity only: `drafts` the drafts a connection prepared that Wappie did not refuse, whatever became of them; `sends` the rows that left or whose outcome is not known (`uncertain`), never one still sending |

A workspace Wappie has no tenants row of sends true zeros: every switch
unset, neither effective nor changeable, empty lists, the server's own
`server_allows`. A row the wire refuses alone is left out and the section
goes `truncated`, with an ERROR once per run (`section_invalid`), as the
numbers section's rows; so is a connection whose stored host
`contract.ValidHost` refuses (never sent with its host nulled), and one
whose key is not restricted to its numbers. A seer with no sub is left
out, with `truncated` and an ERROR once per run too, so the console's
"seen by" never undercounts silently. A section over the call's limit
cuts first the lists that grant nothing: `activity`, its oldest days
first, then each connection's `seen_by` to its first 100; only then does
it empty the lists that say who or what has access, the largest first,
with `truncated`. A section that still fails is recorded
`local_invalid:<why>` and logged at ERROR once per run, never sent. Its
cadence and outcomes are the numbers section's, made due by 0056's
triggers ([the assistants switch](#the-assistants-switch)).

### The command feed and the ledger

The leader long-polls `GET /contract/v1/commands` with one request at a
time (a wait of 25 seconds), from `contract_settings_state.feed_cursor`
under the one generation the account feed adopted; the next request's
`after` is the acknowledgement, sent only once the page is committed. A
page that is not one the spec describes (its `next_after` behind the
cursor, a command at or before the cursor or past `next_after`, or `more`
not ending at its last command: one that would be asked again with its own
commands), or no answer, backs off from 2 seconds doubling to 20. A reset
of the account side between the follower's read of the state and its
request is not lost: the follower reads the state again first.

Each command of a page is decided in the spec's order (DS5): a body that
is not one well-formed object the kit can canonicalize, that names another
app, or whose MAC holds under neither the current nor the other secret
(each written to the security log as `contract_command_invalid`, naming no
person: the command's id, its cseq and why); a command of another
generation than its page (`invalid_command`, an ERROR, never a reset); one
whose MAC holds but that does not decode as a command (the platform signed
it: `invalid_command`, not a forgery), one the kit's `ValidateIn`
refuses for its workspace's kind (a workspace no document named with
`Validate` alone), or whose cseq is not its item's (`invalid_command`); one
issued over 30 days before the page was signed, unless delivered again, or
carried after its `expires_at` (`expired`); one whose `wseq` the memory has
passed with another id (`invalid_command`). Each is answered in the page's
transaction. A command refused before `ValidateIn` passed keeps no decoded
field, and an item whose id is no UUID gets no row: a malformed command
never blocks the feed. The id is the `id` member named exactly, as the kit
reads the command it verifies: an `ID` or `Id` beside it names nothing.

The ledger (`contract_commands`) keeps each command as received, its MAC
its proof, exactly 30 days from its take (decision 0056; 720 hours,
whatever the session's time zone and its daylight saving time): every read
ignores an older row, the leader trims every 5 minutes and every process's
maintenance hourly (DS4). A command delivered again with the same body
(its canonical form without `generation`, `cseq`, `secret` and `mac`) is a
replay: its result is posted again. Another body under the same id, from a
copy whose MAC holds, refuses an open row `invalid_command`; a forged copy
only reaches the security log.

**The executor** runs one row at a time, in take order, one open row per
workspace and producer. In `read` it answers every row `kind_not_accepted`
(R0) with the seq it was judged on; in `on` it judges and runs the kinds
below ([the kinds](#the-kinds)). A `wappie-cloud` row is Wappie Cloud's
([Wappie Cloud's installations section](#wappie-clouds-installations-section)). A run that fails with a store error waits
from 5 seconds doubling to a minute, holding back only its own workspace
and producer, and after 5 tries is answered `rate_limited` (`retry_after`
60) with an ERROR.

**A result in two steps** (`item.relink`, kit v0.11.0; DS57). Its first
result is `in_progress`, written in the transaction that starts the act,
with the seq it judged on; the row then counts as run, so the
workspace's next command runs while the person scans. The final result
replaces it only while it is still `in_progress` (a compare-and-set), is
undelivered afresh (its post's tries and rejection cleared), and is
posted in turn. An answer settles only the result it answered: the
settle compares `result_at`, so an `in_progress` whose post was in
flight when its final result replaced it never marks the final one
delivered, and neither does a park. A relink left `in_progress` (a
restart, another leader taking over) is answered by the leader's sweep,
at its start before any row runs and with each ledger trim, once nothing
pairs its number in this process: `state_changed` for a number deleted or
no longer logged out, else `connect_failed` (DS58). A started relink is
never run again.

**The results poster** posts the results not delivered
(`POST /contract/v1/commands/results`), at most 100 a call under 256 KiB,
at the round's pace, after dropping those of an old generation's commands.
Each is checked as the platform reads it first (the kit's `ValidateFor`
with its command's kind, `Validate` alone for a row with none); one that
fails is parked `local_invalid`, never sent, with an ERROR. `accepted` and
`duplicate` deliver it; a rejection parks it (`invalid_request` with an
ERROR; `not_found` and `conflict` are logged). No answer backs off from 2
seconds doubling to a minute, and so does a park or answers the ledger
cannot store, before the rows are read again.

**A reset.** A signed `gone` on the command feed, or a page of another
generation, resets the account, token and command state in one
transaction: the feed from 0, the `wseq` memory forgotten, the results not
delivered of the old generation's commands dropped, every section due
afresh, and the token feed from 0 with a new pass, as the token feed's own
reset; then the account and token long-polls are cut and the round
kicked. At most one reset a minute starts from the command feed and the
token feed together, since each resets the command state: one within a
minute of the last either started waits it out, logged at ERROR and
recorded `command_reset_loop` for `--check` (the platform's feeds on two
generations, or a `gone` that lasts, would reset everything once a
minute; the token feed's own records `token_reset_loop`). A reset that
finds the generation moved under it (another came first) resets nothing
and starts no wait. A reset of the account side cuts the command long-poll
the same way.

### The kinds

In the mode `on` the executor judges each row in this order, the first
check that fails answering it with the seq it was judged on (DS5, DS15):

1. its kind is one this binary runs for its section in this mode, and
   Wappie's producer's (`kind_not_accepted`; a `wappie-cloud` row only
   while Wappie Cloud is stale or off, never one delivered again);
2. its actor is followed with a document, and linked to a local account,
   and so is the person a flags kind's target names, whether or not
   `based_on.docs` names them (`not_held`; a person's kind with no seq);
3. every document it was drawn from is applied: `based_on.docs` at most the
   stored version of the current generation (`memberships_behind`,
   `retry_after` 5, the behind retry);
4. for a workspace's kind, the workspace is recorded, Wappie's, and open
   (`not_found`, `team_closed`; a tightening of the integrations section
   in a recorded workspace Wappie has no tenants row of goes on to its
   act, which answers it `ran` with nothing written, the platform's
   conformance fix 1: there is nothing to take away there, unless the
   record holds the team closed, which is `team_closed` first, as with a
   tenants row; judged again
   in the act's transaction,
   which holds the record, so a closing stored in between, by the
   freshness below for one, is `team_closed` too); then, for
   `item.flags_raise`, a read-only look at its target: an active,
   unexpired membership here, an active local account, and a stored
   document `active` with no later disablement seen than its own, else a
   final `not_found` before the freshness, so a suspended person is never
   answered `memberships_unconfirmed` (the platform's Q6; the act checks
   the membership again);
5. the freshness the kind asks (only logged at observe;
   `memberships_unconfirmed` with enforce): `item.sync_stop` and
   `item.sync_resume` the actor's in a team, as the socket's stop asks it;
   `item.flags_raise` the actor's and the target's in a team, and the
   actor's own stored status in a personal workspace, as Wappie's screen
   asks a raise (`RequireWidening`); `item.flags_drop` of read and
   `item.access_remove`, when the target reads the number or holds its
   key, the minute rule for its other key holders, in a team
   (`RequireBackups`, as the screen asks withholding Read); a drop of
   send or manage asks nothing (DS23);
6. then the kind, in one transaction: its target first (a deleted number,
   another workspace's, or an id that is none of Wappie's: `not_found`, as
   on Wappie's own screens), then the actor's local role and the stored
   document's role, both (`not_authorized` where they differ), then
   `params.before` against the value Wappie publishes, then the act, its
   result at the act's seq, and the documents it shows in due at once.
   The flags kinds differ (DS19, DS21, DS22): `item.flags_raise` answers
   a deleted number of the workspace `state_changed`, and a target who is
   not an active member here `not_found`, before the roles;
   `item.flags_drop` and `item.access_remove` run on a deleted number of
   the workspace, never compare `params.before` with the stored flags (a
   drop takes `before \ after` from them), and answer `ran` for a person
   with no membership row, after the roles.

| Kind | Local rule (Wappie's screens) | Document's role | Refusals of its own | Runs as |
|---|---|---|---|---|
| `item.rename` | Manage (owner, admin, or the Manage flag) | owner or admin; member only with the Manage flag | `state_changed` (`before` is not the label the snapshot publishes), `label_changed` with `{"cleaned": null}` (a label Wappie sets aside, as typed or as cleaned: a placeholder, an id, the number's own digits; nothing stored; kit v0.11.0, which supersedes DS10's `not_authorized`), `label_changed` (with the cleaned label) | `device.rename`, which stores a label set aside where the console's rename refuses it (DS10); the snapshot is due too |
| `item.sync_stop` | owner or admin by role | owner or admin | none: a paused number counts as done | `device.stop`: readers told, the event written, the pairing cancelled, the number stopped, its status broadcast, the notices pushed; `paused_by` names the actor. A number paused for no reader stays so, the app's pause, and the stop is `ran` |
| `item.sync_resume` | owner or admin by role | owner or admin | `state_changed` (not paused, a number that cannot run: no identity, logged out, banned; or one paused for no reader while no person holds its key), then `capacity_reached` (it waits for a place, and there is none for it) | `device.start` on a paused number, a move's pause included; its pause notices marked resumed in the lifting transaction; a start that fails, or runs past the start bound, keeps the pause lifted, and the supervisor starts the number (DS9) |
| `item.registration_delete` | owner or admin | owner or admin | `state_changed` (it linked) | `device.delete` of a registration: its pairing cancelled and stopped first, the row deleted |
| `item.sync_now` | Read, for a person, as the socket's own sync now asks it (a key keeps Manage) | any role | `item_busy` while this process pairs the number (a relink, the console's or Wappie's own; judged before the role and the rest, with the seconds left in WhatsApp's window), `paused`, `storage_paused`, `not_linked`, `read_only`, `connect_failed` (a start past the start bound too), `rate_limited` within the failed start wait (no start) | `device.start` on a number not paused (DS13): an owner or admin who does not read the number may not |
| `item.relink` | owner or admin by role | owner or admin | in this order, every one before any QR: `not_found` (a deleted number not recovered), `item_busy` (this process pairs it; before the role), `workspace_busy` (a move out of the workspace runs, `retry_after` 10 s; before the role, DS56), `not_authorized`, `expired` (past its `expires_at` by Wappie's clock, no `state_seq`), `state_changed` (not logged out), `item_busy` (a hold that is not stale), `read_only` (no full identity), `no_reader`, `number_held`, `capacity_reached` (it waits for a place, and there is none for it), `workspace_busy` (a move since the check), `state_changed` (a pause later than `based_on.state_seq`, or since the check); after the pairing starts, `workspace_busy` (a move started meanwhile, or a move of the number whose pause it shows while it runs, before the storage pause, DS56), `other_account`, `link_timeout`, `connect_failed`, `number_held`, `storage_paused`, `capacity_reached` (its place went meanwhile), `state_changed` (a stop, a deletion, a move that moved it away, a pause, or the actor no longer an active owner or admin meanwhile); never `app_only`. A finished move's pause is lifted as a person's | Wappie's own relink (`relink.Service`, the socket's pair frame with `relink`), with no step-up (the platform asks a sign-in at most 10 minutes old): `in_progress` at once, each QR to the pairing route, then `ran` in the attach's transaction (the number and snapshot due, capture on, the pause lifted, offline until its client connects, no `linked` event) or the end's code over the `in_progress` (DS54 to DS60) |
| `item.flags_raise` | owner or admin by role; an owner's flags only an owner's (Q58) | owner or admin; an owner's flags only an owner's | `state_changed` (`before` is not the stored flags, compared as a set; or the number was deleted since), `not_found` (the number gone or another workspace's; the target not an active member here) | `PUT …/permissions` with flags added: the flags written, never a key; `grant_needed` is never answered (send and manage need no seal, and the kit refuses a raise of read); the snapshot is due too |
| `item.flags_drop` | as the raise | as the raise | `last_reader` (the number, a deleted one included, would be left with no reader) | the flags `before` has and `after` has not are taken from the stored ones, so one raised since stays; a drop of read deletes every grant of the person on the number at every epoch, even when the flag was already gone; when Read goes or no flag is left (a drop of send or manage that takes the last one, with Read gone already, too: it deletes no grant), it ends whole (`access_lost`) every MCP connection of the person, metadata or content, and every AI integration they created that held the number, one holding other numbers too, and tells their readers after the commit (DS47, the platform's 0061); it runs on a deleted number of the workspace (DS21); a person with no membership row at all is `ran`, a suspended one's flags and grants go all the same (DS22) |
| `item.access_remove` | as the raise | as the raise | `last_reader` | every flag false with the row kept, so a key shared later gives no read or send; every grant of the person on the number deleted, a key holder's without read too; the person's own MCP connections and AI integrations that held the number end whole, as a drop of read's (DS47); the number and the membership as the drop's (DS20) |
| `person.sign_out_everywhere` | the actor | the actor | none | every session family of the actor begun before `issued_at` ends, its workspace sessions with it (the sockets close within a second), never a later one, an API key, an MCP or AI connection; `sessions_ended` counts the live sessions ended (DS11) |
| `person.notices_dismiss` | the actor's own notices | the actor | `state_changed` (a pause notice, or a recovery's, whose version rose stays; every other one is dismissed) | Wappie's own "seen", at the version shown |
| `ai.provider_key_delete` | the key's own person (Wappie's AI tab: only its owner deletes a key) | any role, and the actor is the key's person | `not_authorized` (another person's key, a deleted one included: the owner is judged before `deleted_at`, the platform's P7; or no role in the document) | `DeleteKeychainItem`'s write: the envelope emptied, the key marked deleted, every live AI integration that names it ended `ai_key_deleted` and its reader told after the commit; a deleted key of the actor's is `ran` with nothing written |
| `ai.integration_narrow` | its creator, an owner or an admin | its creator with any role, else owner or admin | `invalid_value` (a cap of 0, judged before anything of the target, the platform's P3), `not_found` (a connection of another kind) | `SetAIControls`'s narrowing: `paused` false to true sets the pause, `function:<id>` true to false switches the function off, `cap` sets a cap below the one the row shows (the least of its own and the sealed budget); one already paused, off or at or below that cap, and an ended integration, is `ran` with nothing written |
| `ai.integration_revoke` | its creator, an owner or an admin | its creator with any role, else owner or admin | `not_found` (a connection of another kind) | `RevokeAI`'s write: a live integration ended `revoked`, reason `console`, its reader told after the commit; with `delete_results` its stored results deleted, an ended one's too, as Wappie's AI tab deletes them |
| `mcp.connection_revoke` | an owner or an admin (Wappie's MCP tab) | owner or admin | `not_found` (an AI integration) | `Revoke`'s write (`endMCPConnectionTx`): a live connection ended `revoked`, reason `console`, its drafts waiting revoked, its key revoked, a content connection's service account removed, and its reader told after the commit; an ended one is `ran` with nothing more ended |
| `mcp.connection_seen` | any member (Wappie's banner) | any role | `not_found` (no connection of the id, or an AI integration: it is no tightening) | `MarkSeen`'s write (`markSeenTx`); an ended connection is marked too, and one seen already is `ran` with nothing written |
| `mcp.send_pause` | its consenter, an owner or an admin | its consenter with any role, else owner or admin | `not_found` (an AI integration) | `SetSendPaused`'s pause (`writeSendPausedTx`), its first time kept; one ended, past its deadline, with no sending or paused already is `ran` with nothing written |
| `mcp.send_resume` | only its consenter | its consenter with any role | `not_found` (no connection of the id, or an AI integration), `state_changed` (ended, past its deadline, with no sending, or not paused) | `SetSendPaused`'s resume: the pause lifted |
| `mcp.switch_on` | an owner (Wappie's switches route) | owner | in this order, after the retry gates: `owner_only`, `state_changed` (`before.set` is not the stored set, `null` for none), `operator_off` (the operator denies the switch or one it rides on: the connector off, the workspace denied, or that switch's own kill switch off), `switch_off` (a switch it rides on is off, set or by the default); a workspace Wappie has no tenants row of is `not_found` | the switch set `true` in the tenants row, with `mcp_switched_at` and `mcp_switched_by`; the others untouched, so a switch turned off with text stays off; this process's switches hold it at once (`WorkspaceSwitches.Put`) |
| `mcp.switch_off` | an owner | owner | `owner_only` | the switch and its dependents set `false` in one UPDATE of the tenants row, whatever their set (`null` included), when and by whom only when a column changed; `detail.also_off` the fixed dependents in the kit's order (`text`: `attachments`, `drafts`, `ai`; `attachments`: `ai`; `drafts` and `ai`: `[]`), a switch off already, a rerun and a workspace Wappie has no tenants row of (nothing written) too; this process's switches hold it at once |
| `mcp.legacy_token_revoke` | an owner or an admin (Wappie's key revoke) | owner or admin | `not_found` (a key that is no old local MCP token: a connection's key, any other key) | the key revoked (one revoked already is `ran`); the standing account it acts as removed too only when no other live key acts as it, no connection holds it, it is no number's last key holder (`sole_key_holders`), and on every number it holds a grant for at an epoch not retired a person holds the key at that epoch (an active account, an active deadline-free membership, Read); otherwise it stays, and the hourly janitor (`store.RemoveKeptLegacyAccounts`) removes it, with no command, once that holds, however long it takes: the revoked key, by which it finds the account, stays as long as the account does (the console cannot ask again: the revoked key leaves `legacy_tokens`), as it does an old token's account that Wappie's own key revoke left behind; the sockets on this process check their access again |

**The AI kinds** (R4; the spec's 14.7 `ai.*`) take the integrations
section's rows by the id the section sent (`target.row`, one of Wappie's
ids, else `not_found`), and have one gone rule (the platform's P7): a key
or an integration Wappie has no row of, or one ended or deleted, is `ran`
with nothing written, after the roles where the row is still there. Each
act holds the record, then the ledger row, the workspace's seq and the
tenants row, then the target `FOR UPDATE`, and makes the same writes in
the same statements as Wappie's own AI tab (the store's
`deleteKeychainItemTx`, `writeAIControlsTx` and `revokeAITx`, which the
tab's calls run too); the integrations section is due at once after each,
whatever it answered.

**The MCP kinds** (R5; the spec's 14.7 `mcp.*`) take the mcp section's
rows by the id the section sent (`target.row`, a connection's or an old
local token's id, never a prefix; one of Wappie's ids, else `not_found`)
or a switch (`target.switch`). The tightenings (`connection_revoke`,
`send_pause`, `switch_off`, `legacy_token_revoke`) have one gone rule (the
platform's P7): an id Wappie has no row of in the workspace, or a
workspace Wappie has no tenants row of, is `ran` with nothing written,
before the role; a row still there is judged by the role first, then
counts as done when what the kind takes away is gone already.
`connection_seen`, `send_resume` and `switch_on` are none: no row is
`not_found`. A closed team is `team_closed` before either. Each act holds
the record, then the ledger row, the workspace's seq and the tenants row,
then the target `FOR UPDATE` (`mcp_connections` or `api_keys`), and makes
the same writes as Wappie's own MCP tab (`endMCPConnectionTx`,
`markSeenTx`, `writeSendPausedTx`, the switches' UPDATE of the tenants
row, the key's revoke); the mcp section is due at once after each, and a
switch kind's integrations section too (its `ai_enabled` follows the
switches), whatever it answered. The switch kinds ask an owner by both
sides (`owner_only` for anyone else, the platform's P5); `switch_off` is
never held by `before` or the operator, `switch_on` is judged as the table
says, against the operator's own kill switches (the platform's P4).

**The relink** (`item.relink`, kit v0.11.0; the spec's 14.13) links a number
logged out by its phone, or by its deletion and recovered since, again into
the same row, as Wappie's own relink does: the same checks
(`relink.Service.Check`, whose table `can_relink` reads too), the same
pairing, the same same-account check before anything of the link is
stored. Its QRs go to `PUT /contract/v1/commands/{id}/pairing`
(`{"seq", "qr", "expires_at"}`) as WhatsApp gives them, at the leader's
pace, the first only once the `in_progress` was posted (the newest QR
held until then, DS57): the first within seconds, then one each rotation
(about every 20 seconds), `seq` rising with every QR, sent or not (a QR
stale while it waited is never sent), each `expires_at` the QR's own,
capped at 85 seconds ahead of Wappie's clock (the kit allows 90 on the
platform's; DS59) and at the window's end. `{"accepted": false}` is
delivered, never sent again; a signed `not_found` stops the PUTs and the
pairing waits on; any other failure is a WARN and the next rotation is
tried. A stop (`item.sync_stop`, which runs), a deletion and the end of
leadership cancel it; it ends `state_changed`, the pause kept. Each
rotation reads the number again, so one paused, deleted or whose storage
stopped by another process ends at the next QR, which is not sent.
While it pairs, a second relink and a sync now of the number are
`item_busy`, and so is Wappie's own transfer of the number, refused
before its pause, the relink left running. While a move out of the
workspace runs (the transfer's hold, seen by every process), a relink is
`workspace_busy`, `retry_after` 10 s, judged before the storage pause; a
move of the number itself, whose pause it shows, ends a pairing
`workspace_busy` too, and another number's move ends none.
Once the move has ended, its pause is one the relink lifts (DS56). A
contract `item.move_out` has no runner here yet. Once it has, a relink
meanwhile is `workspace_busy` as above. The move itself, while a relink
of its number pairs, answers `item_busy` only once the platform's
release that knows `item_busy` on `item.move_out` is live (the spec's
compatibility rule), and `workspace_busy` before that. Wappie's own
transfer is not on the contract wire and keeps `item_busy`.

**The flags kinds** (step 12b, DS18 to DS24, DS47) run on the write Wappie's
own permissions screen makes (`setDevicePermissionTx`), so the two agree
by construction, and `TestConsoleParityFlags` and
`TestConsoleParityOwnConnections` hold them to it. They
differ where the console's rules do: drop and remove run on a deleted
number, which the screen does not find (DS21), and a raise never touches
a key, where the screen's PUT without Read deletes a dormant one. Wappie
keeps no time per flag, so a drop retried late may undo a raise made
since on Wappie's screen (the owner's Q7), and its tightenings never
answer `state_changed`. Only an owner, by the local role and the
document's both, changes the flags of an owner (local, or named owner
by their document): an admin is `not_authorized` here and 403
`not_authorized` on Wappie's own screen (the owner's Q58). The socket's
`grant.revoke`, which changes no flag, reads its actor's role again
under the workspace's lock and refuses an admin on an owner the same
way, read fail-closed, with a `not_authorized` frame (DS48). On a
platform token's identity it answers `not_found`: a token is no person,
and its grants follow its record. When Read
goes (the stored
row had it: a drop of read, a remove, the screen's PUT without Read) or
no flag is left (a remove, the screen's PUT with every flag false, a
drop of the last flag left, send or manage, which deletes no key),
every live MCP connection the person consented to (metadata or content)
and every AI integration they created in the workspace that held the
number ends whole, `access_lost`, in the same transaction, also one that
holds other numbers (the owner's Q8 and the platform's decision 0061,
DS47): its key revoked, its drafts still waiting revoked, its service
account removed with its permissions and grants on every number. Its
reader is told after the commit as a revoke tells it (best effort; the
reader's 30-second re-tell is the backstop), and the person consents
again for the numbers they still read. Another person's connections,
workspace API keys and legacy MCP tokens keep the number, and so do
platform tokens, whose Read is their record's ([the token
feed](#the-token-feed)). A change that
keeps send or manage while Read was already gone (a raise, a drop of the
other) ends nothing, on the screen as in the acts, and nor does a
refusal (`last_reader`, an admin on an owner). A connection already live
whose person has no Read on a number it holds (given before 0061, or
left by a lost Read before F3 or a lone `grant.revoke` before F4) ends
at the check every start runs, whole and `access_lost`, its readers
told; a person waiting for a rotated number's new key keeps theirs
(DS48). So does one on a number nobody reads: one with no archive key,
or one whose key nobody holds. Every consent, metadata included, and
every renewal must name at least one number, and only numbers its
person reads at that moment (the flag and a grant at the current
epoch): one prepared before their Read went and recorded after is
refused (`key_unsuitable`, HTTP 422). A `grant.revoke` alone,
which leaves the Read flag, counts as Read taken away when the person
has the flag and it leaves them no grant at the number's current epoch
(0061): in its transaction it ends their connections that held the
number the same way, and their readers are told after the commit. A
rotation of the number's key, a grant replaced in the same transaction
and a dormant grant's revoke (no Read flag) do not count (DS48). A
`grant.revoke` of a connection's own account ends that connection
whole, and `grant.add` gives that account only a number its key names
and its person reads (`not_authorized` otherwise). Wappie's own PUT on
that account does the same: taking its Read or a grant ends the
connection, and anything past the consent is 403 `not_authorized`. The
check at every start also ends a connection whose own account no longer
reads a number its key names (DS48). The operator's
`reset-archive` counts as Read taken away from everyone: it ends every
live connection of the workspace first (DS48). After a `ran` that
wrote, this process's sockets check their access at once; the others
within their access loop.

The runners live in `internal/numberacts`, beside the relink, and reach
the socket server through `internal/wsapi/console_hooks.go`; parity tests
hold each to its frame. Every kind reads its number by the command's
workspace as well as under the workspace's row-level security. A start
(a resume's, a sync now's) waits at most the start bound for its number
to connect: the executor runs one row at a time for every workspace, and
a connect that keeps failing would hold the others for a minute and a
half. A sync now is any reader's, so after its start of a number fails,
a sync now of that number within the failed start wait starts nothing:
it is answered `rate_limited`, `retry_after` the seconds left, and the
platform issues it again then. A store error that is no verdict backs the row off (the run
backoff), holding back only its workspace's and producer's later rows;
after 5 tries it is answered `rate_limited`. The results go as in the
read release.

**Delivered again.** A tightening delivered `again` (after Wappie's own
restore: `person.sign_out_everywhere`, `item.flags_drop` and
`item.access_remove` among the kinds this binary runs) is never answered
with a retry. The platform keeps its first result,
takes the same outcome and code as a duplicate and any other as a
conflict, and never issues it again, so a retry would leave undone what
the tightening took away. Where a check would answer it with one (a mode
that does not run it yet, a document not yet applied, a team closed) or a
store error keeps failing, it waits the run backoff instead, its class
`again_` and the code (or the store error's), and is judged again until it
runs: `--check` shows it among the commands retrying, and at the fifth try
WARN gives way to one ERROR ("contract: a command delivered again keeps
waiting", recorded `command_stuck`). A kind this binary never runs is
answered as any other.

**The person's document** (`PUT /contract/v1/accounts/{sub}/settings`,
the kit's `WappiePersonSettings`), for each sub Wappie follows with a
document that is not closed, sent by the section sender on the person's
own clock (`contract_persons.seq`), as a section is sent (DS12):

| Member | From |
|---|---|
| `accepts` | `[]` in `read`; in `on` the person's two kinds |
| `signed_out_everywhere_at` | the latest `issued_at` of a `person.sign_out_everywhere` that ran |
| `notices` | the person's unseen notices of the platform workspaces where Wappie lets them in (the membership, the account and the workspace active, the membership not expired), never a local-only workspace's, the newest 300, as Wappie's own page lists them; with more, the document is `truncated` (a list cut to fit, the spec's 14.2), with no ERROR; among them, only while [its switch](#the-recovery-notices-switch) is on, the recovery's notice of the person's own account, while that account is active |
| `notices[].id`, `version` | the row's id in decimal; the pauses folded in for `sync_paused`, the recoveries for `credentials_revoked`, else 1 |
| `notices[].label` | the label stored with it; one stored before the label cutover only when today's rule gives the same text of the number now, else `null` |
| `notices[].params` | `actor` the sub of who raised it, `null` for someone with none, never a name; a `credentials_revoked` has no actor, only `recovered_at` and the eight counts, and `null` for its workspace, item, label and hint |

A notice the wire refuses is left out and the document marked
`truncated`, with an ERROR once. It is sent 2 seconds after one of the
person's notices changes (raised, seen, resumed or deleted), a change in a
workspace where they hold an unseen notice (a membership disabled hides
them all), or a change of an account's status (everyone's), at once after
one of their acts, at the leader's start and at a switch between `read`
and `on`, and 55 minutes after its last accepted one; `not_found` parks it
after the person not found time. An act makes the documents it shows in
due at once, a parked one too, for one try, or the console would never see
it shown. Before each, and in every process's hourly maintenance, a pause
notice whose number has been unpaused for the resume repair time is marked
resumed when its frame's mark was lost (DS17); a workspace with none to
mark takes no lock for it. The time is beyond the frame's own resume,
which may retry its connect for a minute and a half and then put the pause
back.

### The recovery notice's switch

A platform release before kit v0.13.0 does not know `credentials_revoked`,
and refuses the whole document that carries it. So the notice has a switch
of its own (`contract_settings_state.recovery_notice`, migration 0058, DS64),
which starts `off` and stays as it was left over a restart:

```
whatserverd contract recovery-notice on|off [-all]|status|closed -sub S
```

- **On** makes due now the document of everyone with a notice not seen yet.
  Turn it on once the platform says that its release reads the notice.
- **Off** stops the sending first, waiting for a document in the making, and
  then makes due now every document the platform may hold with the notice,
  so that each is sent again without it. A refusal of the notice that
  arrives after it does not park the person.
- **`off -all`** takes every document as one the platform may hold with the
  notice, whatever Wappie recorded: after a restore.
- **`closed -sub S`** takes a closed account off the list, once the platform
  said that it holds no document of theirs with the notice. Wappie sends it
  no document, so nothing else does.
- `on` and `off` print how many documents they made due, a parked one too
  for one try, and then what `status` prints. Run again the same way, they
  make due what is left.
- **`status`** prints the switch and since when, how many people have a
  notice not seen, and `documents the platform may hold with the notice: N`.
  While it is off, each of those is listed with why it is still there (due,
  failing, parked, or its account closed), and the last line is `not yet:
  the platform must not go back below its release that reads the notice`, or
  `done: the platform holds no document with the notice` once the platform
  accepted one without it for each. A line before it says so while settings
  are off.

Before the platform goes back below that release it asks for the switch off
and waits for `done`. The running server sends the documents, and only while
settings are `read` or `on`. A dismiss of a notice works with the switch off
too.

**After a restore, of Wappie's database or of the platform's, do not trust
`done` until `off -all` was run.** A restored copy of Wappie's has the switch
and the marks as they were then: it may say `done` while the platform holds
a notice sent since, or send the notice again to a platform that went back
([Restoring with the contract](deployment.md#restoring-with-the-contract)).
The platform's older copies may carry a notice Wappie took back since: with
the switch off, run `off -all` once Wappie follows the new generation, and
wait for `done`. The same after 0058 was taken down and applied again.

The way back below 0058 is its down-step ([Rolling back below
0058](deployment.md#rolling-back-below-0058)), with the switch off.

### contract settings status

Prints the mode, the command feed's cursor, first and last read and a
failing run's class, the results' failing run (while a result is not
delivered: only an answered post clears it), the last `invalid_command`,
the label cutover, the ledger's results over 30 days by outcome and code,
its open, retrying, undelivered and parked rows, each section: its
workspace's status, seq, last accepted, due time, failing run, `not_found`
run and park (`numbers sections: N` counts the numbers rows), how many
person documents are accepted and parked, and the assistants switch's
lines ([The assistants switch](#the-assistants-switch)). `--check` adds the
settings findings below, which `contract status --check` reports too; a
section this binary does not send is owed nothing.

## Person invitations into platform teams

In a team a platform document names (a `contract_workspaces` row of kind
`team`), person invitations (owner, admin or member) are neither issued nor
redeemed (the owner's decision, 2026-10-14): its people join through The
Happie Co, and until Wappie applies the platform's members (enforce) an
invitation there would add someone the platform does not know.

- Refused with `409 invitations_paused`: `POST /v1/auth/workspaces/invites`
  for a person, `POST .../invites/{id}/regenerate`, accepting a pending
  invitation (`POST /v1/auth/workspaces/accept-invite`) and an invited
  sign-up, and the operator's `whatserverd invite` ("invite: this team's
  people join through The Happie Co; person invitations are paused here
  until Wappie applies the platform's members (a service invitation still
  works: -role service)"). A redemption is refused before anything is spent:
  the code stays valid.
- **Service invitations stay open**, provisional ones included: they are
  Wappie's own integrations.
- **The record is the key**, in every mode, with or without a transport:
  neither a configuration nor a return to `off` reopens them. Only the
  0051 down-step, which drops the record, does
  ([rolling back below 0051](deployment.md#rolling-back-below-0051)).
- Personal workspaces and teams no document names are unchanged.
- `contract status` prints the pending person invitations of each team
  here, `open` or `paused (a platform team)`, and at `enforce` `refused
  (managed elsewhere)` for every one.
- At `enforce` the answer is `managed_elsewhere` instead, in every
  workspace ([below](#members-names-and-workspaces-at-enforce)).

## Members, names and workspaces at enforce

With the mode at `enforce` the platform decides who is in a workspace it
names, their roles and its name, so these acts answer
`409 managed_elsewhere` ("The Happie Co's console manages this workspace's
name, people and invitations; make this change there"). Nothing is written,
no code is spent and no step-up is asked. At `off` and `observe` none of
this binds.

- **In a workspace a document names** (a `contract_workspaces` row, team or
  personal), for every account: a person's role or status
  (`PUT /v1/auth/workspaces/members/{id}`, one that changes nothing
  included), a person's removal, either with `strand_deleted` whoever it
  names, and the workspace's name and avatar
  (`PUT /v1/auth/workspaces/current`). The members list answers with no
  `strand_override`. In a workspace no document names these work as before,
  for clean-up.
- **In every workspace, named or not:** issuing, regenerating or revealing
  a person's invitation, accepting one, an invited sign-up, and creating a
  workspace (`POST /v1/auth/workspaces`). A pending code stays unspent and
  can still be revoked.
- **The operator's commands:** `whatserverd invite` for a person ("invite:
  people join through The Happie Co's console (a service invitation still
  works: -role service)") and `whatserverd bootstrap` ("bootstrap:
  workspaces come from The Happie Co while the contract is at enforce;
  create it there"), which also refuses when it cannot read the mode.
- **Service accounts stay Wappie's:** they are invited, registered,
  disabled and removed as before. So are numbers and their permissions, and
  a person's own profile.
- **`GET /v1/auth/workspaces`** says `"managed": true` for each workspace
  the first point covers. The member is absent otherwise, in every other
  mode too.
- **The mode is read under the workspace's lock**, so a change that races
  the switch is either refused or committed before the first pass over that
  workspace, which corrects the members, their roles and a team's name. The
  documents carry no avatar and no personal workspace's name to apply, so
  one of those saved in that moment stays.

Back at `observe` all of it works again, but person invitations into
recorded teams, which are `invitations_paused` as before. In the hosted
build a platform account's own new workspaces and person invitations answer
`managed_elsewhere` in every mode (DS53 in [decisions](decisions.md)).

## The owners' acts

Two acts tell the other owners, through the platform's mail, from the
events above (spec 9.1):

- **The strand override** ([workspaces](workspaces.md#phase-2-membership-management-and-live-revocation)):
  an owner may remove or disable the last key holder of a deleted number
  anyway (`strand_deleted`), only where the platform mails the other
  owners: at `observe`, in a recorded team that is not closed. At `enforce`
  it is `managed_elsewhere` in every recorded workspace
  ([above](#members-names-and-workspaces-at-enforce)). Anywhere else the
  flag changes nothing. Each number stranded writes an
  `item.stranded` event and the other owners' `number_stranded` notice.
- **A move to Personal** stays the team's only owner's, when nobody else
  has access to the number (decision 0043). Its `item.moved_out` mails the
  team's other owners, who are none unless one joined between the check
  and the event; they get a `number_moved_out` notice as well.

## Entitlements and usage

The platform's fourth part (its spec, section 15; migration 0053): one
entitlements document per platform workspace, on a feed of its own with its
own acknowledgement, and a GET that computes it now. This release (E0)
**observes only**: it follows the feed, acknowledges it, sends the GETs and
logs what each document would do, with ids, enums and times only. Nothing a
document says is enforced, but for one switch: a platform token is refused
while `api` is off in a document that says `enforce`
([the api switch](#the-api-switch)). Wappie's own storage pause, its 72 hour and 105 %
accounting, its trial clock and its capacity writers stay as they are, and
no trim order ever runs.

```
whatserverd contract entitlements off|observe [--platform-told]
whatserverd contract entitlements usage off|on [--platform-told]
whatserverd contract entitlements hold|release -workspace <id> [--platform-told]
whatserverd contract entitlements status [--check]
```

- **The mode** is `off` until an operator switches it (the migration's
  default). `observe` needs the contract on (exit `3`, nothing changed,
  while it is off); `enforce` is refused (`contract entitlements: this
  release observes only (E0); nothing changed`). From the first page the
  platform reads Wappie's acknowledgements, and its doctor alerts on a
  document unacknowledged for 10 minutes (`contract_entitlements_unapplied`),
  so `off` after a first read needs `--platform-told` (exit `4` without
  it, nothing changed). The leader starts or stops the part within seconds
  of a switch (0053's trigger notifies the mode channel with
  `entitlements`). Each switch is reported to the platform's chat (Q54).
- **The usage switch** (`usage on`) is the usage sender's own, so usage can
  stay off while the follower runs; usage is sent only while the follower
  observes too.
- **The local brake** (spec 15.5; Q54): `hold` holds a workspace at
  observe, `release` lets it go; each is logged with ids only and reported
  to the platform's chat. In E0 a brake changes nothing else, and does not
  lift a token's `api_paused`; it is stored so that a later release
  inherits it.
- **A document that says `enforce`**, which the platform never sends before
  Wappie's E2 (P7), holds its workspace at observe at once, in the
  document's own transaction (`enforce_in_e0`), logs the ERROR "contract:
  entitlements enforce document held (E0)" (`workspace`, `version`,
  `trim_present`) and records `ent_enforce_in_e0`. The operator reports it
  to the platform's chat at once as an incident, then marks the hold told:
  `whatserverd contract entitlements hold -workspace <id> --platform-told`.
  An operator's hold the document finds in place becomes this one, not
  yet told. No hold is released while the workspace's document says
  `enforce`. A trim order it carries is stored with it and
  never run.

**The follower** long-polls the feed (25 seconds), from the cursor of its
own under the account side's one generation. A page of another
generation, a signed `gone`, or a GET's document of another generation is
a reset of the account, command and entitlements state in one transaction,
at most once a minute from this side ("contract: a second reset from the
entitlements feed within a minute waits", class `ent_reset_loop`). Each
document is judged alone (the kit's `Document`): a valid one is applied
only above the version held (or where a reset forgot it), kept for a
workspace no account document names yet (applied once one does), and a bad
one is refused alone: listed in the next acknowledgement, its workspace's
GET sent once, its freshness held where it was (every kept workspace's,
their GETs one every 10 seconds, when its `workspace_id` cannot be read).
After 15 minutes without a page: "contract: no entitlements feed page for
a long time" (`ent_feed_silent`).

**The acknowledgement** goes at once after a page that changed a switch, a
timeline or a trim, or refused a document; otherwise at most once a second,
and at least once a minute while the feed runs. Failing for 10 minutes:
"contract: entitlements acknowledgements fail" (`ent_ack_failing`).

**The GET computed now** goes for a workspace named with no document, after
a bad document, and after a reset; its answer of the version held gives
freshness only (the feed's bytes stay), a higher one is applied, a lower
one ignored. A signed `not_found` on a named workspace keeps its last
document, frozen, and asks no more until a document of it reaches the feed.
No GET goes while the account side holds no generation (after a signed
`gone`), and an answer of another generation resets only from the one the
GET went under: an answer that crossed a reset is dropped, its GET left
due. A failed GET waits 5 seconds, doubling to an hour.

**Freshness** of a workspace is the later of its last valid GET answer of
this generation and the feed's trusted `published_through` (from a page
with `more` false), held where a bad document held it. Each timeline step
whose time came is logged once: would fire while freshness was under 24
hours old at its `at`, frozen otherwise. Every minute each workspace's
total is compared with its document's `cap_bytes`, and a crossing either
way is logged, never a figure.

**The usage report** (spec 15.8 and 15.9; `wappie-storage/1`) goes while
entitlements observe and `usage` is `on`: every recorded platform workspace,
one at a time at the leader's pace, an empty one with `items: []`. Each is
measured from one REPEATABLE READ snapshot that locks only its own
`usage_seq` row (`contract_usage_seq`, no foreign key), never `tenants` or
`contract_workspaces`, so it never holds capture back; `usage_seq` is the
clock in milliseconds, or one more than the last, so it rises across a
restart and a clock step. A message's, a receipt's and a group change's own
`ts` date them; media and AI rows take their message's; an object takes the
newest date among the messages on its one number that reference it, and
goes to `shared_bytes` when several numbers or none do; chats, contacts and
group members are fixed. The items and `shared_bytes` must sum to the
workspace's totals in the same snapshot, else nothing is sent ("contract:
usage not measured", class `mismatch`, recorded `usage_mismatch`). A
measurement is bounded at 300 seconds (class `timeout`, the report stays
due). When a workspace is due, the earliest deadline first: a crossing of
its document's `allowance_bytes` or `cap_bytes` either way (within a
minute), a `requests.usage_after` later than its last report (within 10
minutes), a deletion, recovery, purge or move out of one of its numbers
(0053's notice on `wappie_contract_usage`, and a look at `item_events` every
minute for an event the last report's snapshot did not see, a notice lost),
a move of 1 % of its quota (at least 100 MB, and 100 MB while it holds no
document; coalesced to one report every 15 minutes), and at least every 6
hours. A report that got no answer waits 5 seconds, doubling to an hour, and
a signed `invalid_request` parks it for an hour ("contract: usage refused",
recorded `usage_invalid`); a trigger that holds meanwhile never brings the
retry forward. A report sent past its trigger's deadline, counted from when
that trigger first made it due, logs WARN "contract: usage report late"
(`workspace`, `trigger`): the scan's cost on the pilot is unmeasured, and
slice 20's counters are what guarantee the deadlines. A workspace whose GET
answered `not_found` is not reported until a document of it reaches the
feed again; each report of a workspace whose document says `closed`, or
that no account document names any more, sends its GET. Both `kept`
answers count as delivered. Each report is kept, written before its PUT
goes so a lost answer loses no report, at least 8 hours after its
`measured_at` (the spec's 15.8), then deleted: by the next send, and by
every process's hourly maintenance whatever the modes, so the last reports
go too once the contract, entitlements or usage is off, or nothing is sent
any more. That holds the platform's decision 0068's ceiling: a report kept
at most 30 days after a later report of its workspace was sent, or after
its reports stop. A report named in the basis of a trim order Wappie took
stays with that order's record of judgement (0068: 13 months after its
result), and at least until that order's result is recorded (15.8); Wappie
takes no trim order before E4. Its lines: "contract: usage started",
"contract: usage stopped", "contract: usage sent" (`workspace`,
`usage_seq`, `rule_version`, `kept`), WARN "contract: usage refused"
(`workspace`, `usage_seq`, `code`), WARN "contract: usage not measured"
(`workspace`, `class`), and the hourly maintenance's "usage reports
trimmed" (`rows`) and WARN "usage report trim failed" (`error`), never a
figure.

**Lock order.** `contract_state`, `contract_workspaces` (id order),
`contract_ent_state`, `contract_ent_docs` (id order): Restart's, the account
page's hook, a page's and a GET's; a usage measurement locks its own seq row
alone (`TestCommitEntPageLockOrder`). The reports kept are deleted in key
order (`workspace_id`, `usage_seq`), by a send and by the hourly maintenance
alike (`TestTrimUsageReportsLocksInKeyOrder`).

**Its lines** (INFO unless said; ids, enums and times only, never a figure,
a label or a document): "contract: entitlements started", "contract:
entitlements stopped", "contract: entitlements applied" (`seq`,
`workspace`, `version`, `mode`, `state`, `kept`), "contract: entitlements
would stop" (`workspace`, `version`, `switch`, `at`), "contract:
entitlements step would fire" and "contract: entitlements step frozen"
(`workspace`, `version`, `switch`, `at`, `fresh_age`), "contract:
entitlements cap would stop" and "contract: entitlements cap would lift"
(`workspace`, `version`, `direction`), WARN "contract: entitlements
document refused" (`seq`, `workspace` or `null`, `code`), "contract:
entitlements acknowledged" (`through`, `refused`), WARN "contract:
entitlements GET failed" (`workspace`, `class`), "contract: entitlements
not_found" (`workspace`), WARN "contract: entitlements foreign document"
(`workspace`), and the command's "contract: entitlements mode" (`mode`,
`platform_told`) and "contract: entitlements brake" (`workspace`, `held`,
`platform_told`). A held workspace's lines carry `held_at_observe=true`.

**`contract entitlements status`**, and `contract status`, print:
`entitlements: observe (since …)` or `entitlements: off`; `entitlements
usage: on (since …)` or `entitlements usage: off`; `entitlements feed:
cursor N, published_through …, last page …` (and `entitlements feed:
failing since … (<class>)`); `entitlements ack: through N at …, refusals
owed N`; `entitlements documents: N applied, N kept for workspaces not
named, N placeholders`; and one line per workspace, `<ws>: vN <mode>
<state> fresh …`, with ` held at observe`, ` not_found since …` and
` frozen` where they hold; then `entitlements usage reports: N
workspaces`, and one line per workspace, `<ws> usage: seq N at …, kept
<bool>, next due … (<trigger>)`, with `, stopped (not_found)` and `,
failing since … (<class>)` where they hold. Its `--check` findings, in
`contract status --check` too:

- `<ws>: an enforce document held at observe (E0), not yet reported to the
  platform`, in every mode, until the hold is told;
- `a document refused in the last 24 hours` (the platform alerts for 24
  hours);
- while observing, each counted from the later of its time and the switch:
  `entitlements feed silent for over 15 minutes`; `entitlements
  acknowledgement over 10 minutes old` (the platform alerts after 10
  minutes); `<ws>: no document after a GET was due for over 10 minutes`;
  `<ws>: freshness over 24 hours`;
- while observing: `<ws>: usage refused (invalid_request) since …`;
  `<ws>: usage report late (<trigger>) in the last 24 h`; and, while usage
  is on, `<ws>: no usage report for over 6 h 15 min`;
- `the entitlements part's state could not be read: …`.

### Trial codes, `item.linked`, `item.identity_updated` and the link check

The spec's 15.10 to 15.12 (E0 slice 19; migration 0054). What is written
here is written **whatever the entitlements mode says**: each number's
`placed_at`, and the rows of the two events. A code is made only when an
event or a link check goes, and only while `K_app` is usable; the link check
goes only while the workspace is named and entitlements observe.

```
whatserverd contract trial-key init
whatserverd contract trial-key check --probe
whatserverd contract trial-key suspend|resume [--platform-told]
```

**`K_app`** is 32 random bytes, sealed (THCSEAL) under Wappie's KMS key with
the encryption context `{wappie, prod, trial-codes, platform}`: the
contract secret's, but for its purpose, so the key policy must allow
`GenerateDataKey` and `Decrypt` under `trial-codes` (the owner's KMS step).
Its envelope is `contract_trial_key`'s one row, restored with the database,
never updated or deleted (a trigger refuses both: `the trial key is never
rotated (spec 15.10)`); 0054's down-step keeps it.

- **`trial-key init`**, run once as the service user, makes the 32 bytes
  (`crypto/rand`, checked by the kit), seals them, installs the envelope
  and clears the bytes; it never opens the envelope again, and prints `trial
  key: created` (and logs "contract: trial key created"), or `trial key:
  present` and refuses when one is installed.
  The kit runs it before its second snapshot, so the snapshot holds the key.
- **`trial-key check --probe`** proves the owner's KMS step with a throwaway
  data key, `GenerateDataKey` then `Decrypt` under `trial-codes`, as
  `contract-secret seal --check-kms` does; it reads no database and never the
  envelope. It prints `kms: ok`, or names the step that failed (`describe`,
  `generate`, `decrypt`) and its error's class.
- **`trial-key suspend`** stops every code (the spec's exposure step 1):
  links go as items with no code, link checks without codes; **`resume`**
  makes them again, and is refused while the installed envelope is on
  `WS_TRIAL_KEY_RETIRED`. Each logs "contract: trial codes" (`codes`,
  `platform_told`) and is reported to the platform's chat.
- **Only `wappie-api` opens the key**, in the leader (at its start, at once
  on 0054's `trial_key` notice when a key is installed or the codes switch,
  every minute beside it, and every 10 minutes while it is absent or does
  not open). It records each open, the envelope's sha256 and when (or the
  failure's class) in `contract_trial_key_state`, which `contract status`
  reads: no command opens it. An envelope whose sha256 is on
  `WS_TRIAL_KEY_RETIRED` (a list of sums kept in the runtime configuration,
  outside the database) is never opened, so a restore never brings an
  exposed key back into use. A key that does not open, or is retired, logs
  the ERROR "contract: trial key not used; links go with no code" (`class`)
  at most once an hour and records `trial_key`; a suspension logs "contract:
  trial codes suspended; links go with no code" once; an open logs
  "contract: trial key opened".

**Codes** are made at send time and never stored: the `e164` code of `+`
and the user part of the number's own phone-number JID, and the `wa_lid`
code of its LID's user part, each only when the identifier makes one (the
kit normalizes and refuses the rest). The identity is the paired session's
own (its store at the pairing, `PairSuccess`, a relink's attach), never one
a person typed or filled in from the LID map.

**`item.linked`** goes for a new pairing (and a retried pairing of a number
never linked), written by the pairing's hook in the background before the
success event goes: the session's identity, `placed_at` and the event, in
one transaction under the workspace's row, the person who paired it its
actor (a full key's pairing: actor null). It never fails the pairing: it is
retried three times (1, 5 and 30 seconds), then logs the ERROR "contract:
an item.linked could not be written; the catch-up covers the number" and
records `event_record`. A retry whose earlier try committed (its answer
lost) finds that row and writes nothing. A move to Personal records it in the destination,
the mover its actor, at the move's completion. A relink and a recovery are
no link (spec 15.11) and record none.

**`placed_at`** (spec 15.5) is the latest of the number's link, recovery
(a replayed one's own time, never earlier) and move in; a relink, a resume
and an unpause never move it. 0054 filled it from each number's creation,
latest recovery and latest move in.

**`item.identity_updated`** goes, `app` its actor:

- for a half of the identity learned after the link (a LID seen after
  pairing, a phone number learned later, or by a relink's attach), written
  with the identity inside a savepoint: a failed insert logs the ERROR
  "contract: an item.identity_updated could not be written; the catch-up
  covers the number", records `event_record`, and the identity (or the
  relink) still commits;
- in a document's apply (or the late apply of a naming), in its
  transaction (a page takes the workspace rows of its documents that may
  ask, in id order, before it applies any), for each linked number its
  `items` do not list, when the
  document has `state.trial_ends_at` and the last one applied had none,
  none was applied, or it is the first after a reset; or when its
  `requests.codes_after` is later than the last answered (then answered);
- in a recovery into a workspace whose applied document has
  `state.trial_ends_at`, for every linked number the document's `items` do
  not list, the recovered one included (P1's literal reading), the
  recoverer its actor;
- **the catch-up** (P2): when the key becomes usable (its first load, a
  resume, an open that works again, another key) and daily while it is,
  one for each live number with an identity of a named workspace whose
  events go now (observed, not paused), whose newest row of the two types
  went with no code: none at all, settled `not_sent`, delivered (settled)
  before the key in use was made, never owed (written while the contract
  was off, before its first observe or before the workspace was named), or
  parked `expired` (or `not_found` past its 29 days); a few a second (one
  every 300 milliseconds), each once ("contract: codes caught up",
  `workspace`, `count`). A number whose newest row is still owed, or parked
  `not_found` and still released by a release, is left to it; one parked
  for another refusal is left alone. Before each number it reads the key
  again (on a notice, or every minute), and stops at once on a suspension,
  a retired or failing key or another key ("contract: the codes' catch-up
  stopped: the trial key changed", `reason`). Housekeeping keeps a live
  number's newest row of the two types in its own workspace for this; a
  deleted or moved-out number's goes by the 30 days as any other.

A row whose number makes no code when it is sent (no usable key, codes
suspended, a retired envelope, an identity that makes none, a number gone)
settles `not_sent` and goes nowhere: "contract: an event goes with no code;
not sent" (`workspace`, `event`, `type`, `reason`: `no_key`, `suspended`,
`retired`, `does_not_open`, `no_identity`). Only a verdict settles a row: at
a leader's start the event sender waits for the key's first load (however
slow KMS is), and a row met before any load (a process that has not loaded
the key since it last led) stays owed, with the rows after it, for a later
pass. A process that stops leading forgets the key, so it never makes codes
from a state it no longer reads; its link checks go without codes until it
leads again.

**The link check** (spec 15.11, observe; Q57: "do not hold sync"). After a
pairing the check goes at once, with the number's codes (none without a
usable key: the place alone), and, beside it, when no document is held or
its freshness is over an hour, the GET computed now, awaited up to 10
seconds. History sync goes on whatever comes back. A move's check runs after
its preview and before its transaction opens, so it holds no workspace's
row: the GET when the destination's freshness is over an hour, then the
check, in one budget of 5 seconds; the move is never blocked. A relink asks
nothing: it follows the last applied document's `new_links`. Each check
logs "contract: link check" (`workspace`, `device`, `act`, `place`, `trial`,
`trial_ends_at_set`, `new_links`, `computed_at`), or WARN "contract: link
check failed" (`workspace`, `device`, `act`, `class`; a `rate_limited` or a
transport's failure, never retried), and what an enforcing release would
refuse: "contract: link would be refused (observe)" (`workspace`,
`device`, `act`: `link`, `relink` or `move`; `reason`: `not_found`,
`no_document`, `stale`, `new_links_off`, `allowance` (a move's bytes past the
destination's `allowance_bytes`), `no_place` (Wappie's own count of hosted
numbers at or above `places.total`, with `count=hosted_only`: E0 counts no
licence binding) or `used_up` (in a workspace on trial)), with
`held_at_observe=true` where a brake holds the workspace or its document
says `enforce`. No line carries a code, a JID or a figure. The checks of the
last 24 hours are kept (`contract_link_checks`, ids and enums) for `contract
status`.

**`contract status`** prints `trial key: opened by wappie-api at …`, `trial
key: none (items have no code)`, `trial key: does not open (<class>) at …`,
`trial key: retired (not used)` or `trial key: installed, not opened by
wappie-api yet`; `trial codes: on` or `trial codes: suspended since …`; and
`link checks (24 h): N answered, N failed; would refuse: N`. It never opens
the key. Its `--check` findings, only once a key is installed: `trial key
does not open (<class>)`; `a key row exists but wappie-api has recorded no
open of it`; and `the trial key's state could not be read: …`.

**Replacing an exposed key** (spec 15.10, in this order; no command beyond
these):

1. `whatserverd contract trial-key suspend --platform-told`.
2. Report the exposure to the platform's chat as an incident (0049).
3. Wait for the platform's word that it deleted every trial code it holds
   for Wappie.
4. Add the old envelope's sha256 to `WS_TRIAL_KEY_RETIRED` and restart
   `wappie-api`. No command prints it; read it as the table owner (a
   digest only, never the envelope): `SELECT encode(sha256(envelope),
   'hex') FROM contract_trial_key;`. It is also the sha256 `contract status`
   compares with wappie-api's last open.
5. As the table owner: disable `contract_trial_key_never_rotated`, delete
   the row, enable the trigger again; then `whatserverd contract trial-key
   init`. E0 keeps no other keyed hash, so nothing else is deleted.
6. `whatserverd contract trial-key resume`: the catch-up sends every
   number's new codes. Trials may start again, in the customer's favour.

## contract status

```
whatserverd contract status [--check]
```

Reads the database, what the server published of its secrets and the
sealed files; never calls the platform. It prints:

- the mode and since when, the transport;
- `secrets (server)`: the server's published load (pid, `loaded_at`,
  reloads, fingerprints, error), beside `secrets (files)`: the state file
  and the files' fingerprints;
- the generation and whether it is confirmed, the cursor, the age of
  `published_through`, the feed's last page and a failing run's class;
- the subs held and followed, the subscriptions, the round (`done` or
  `pending`), a failing run of PUTs, and the last ERROR's class;
- `apply`: which generation's dry run was read, when and by whom. At
  enforce, `applies pending`: the documents not wholly applied, when the
  oldest was stored and, in brackets, why it waits (`apply_failed`, its
  `apply_held`, or `no failure recorded`); `parts held`, each with its
  `sub`, its [`apply_held`](#applying-the-documents) and since when;
  `workspaces pending`, whose name or closing is not applied (a team's may
  stay, until a stored document has its name); and the orphan service
  accounts left with a number's last key, which nothing deletes by itself;
- `holds`: how many are open, the oldest, how many the platform was not told
  of (the ended ones too), and each open one with why
  ([by hand](#by-hand));
- the service accounts kept for their keys, the accounts and teams a
  document suspended;
- `closings`: how many are open, by [where they stand](#closing-an-account),
  how many people are forgotten here and still subscribed at the platform,
  and how many closings were cancelled;
- each platform workspace: its kind and status, when it was named, the age
  of its last accepted snapshot, its events pending, parked and coalesced,
  and its parks and failing runs;
- the entitlements part's lines ([entitlements and usage](#entitlements-and-usage)),
  and the trial key's, the codes switch's and the link checks' ([trial
  codes](#trial-codes-itemlinked-itemidentity_updated-and-the-link-check));
- Wappie Cloud's lines ([Wappie Cloud's installations section](#wappie-clouds-installations-section));
- the pending person invitations of each team here: `open`, `paused (a
  platform team)`, or at enforce `refused (managed elsewhere)`, every one;
- the token part, on lines that each start with `tokens ` (no line the
  kits read by its prefix): the token mode and since when, the token feed's
  cursor, `published_through`, last page and catching up, a failing run,
  the acknowledgement's last `through` accepted, the usage report's last,
  a reset's pass, the tokens held, unlisted and with a changed reading key,
  the open operator stops and the live tokens Wappie stopped itself
  (`apply_failed`; those of a token that ended are left to `tokens list`),
  and the slowest page commit.

No name, no email, no label, no secret, no figure of a report.

**`--check`** adds one `finding:` line per finding and exits 1 when there is
any (0 otherwise). The findings while the contract is on count each bound
from the later of its own time and the last switch of mode, so a switch is
clean until its bounds pass:

- `a contract ERROR in the last day: <class> at <time>`: one the leader
  recorded with an ERROR line (the `wappie` user cannot read the system
  journal). Its classes: `feed_silent`, `published_through_ahead`,
  `document_invalid`, `kind_changed`, `answer_conflict`, `round_incomplete`,
  `snapshot_parked`, `snapshot_invalid`, `event_parked`, `events_refused`,
  `event_actor_unknown`, the token part's `token_feed_silent`,
  `token_lookup_invalid` and `token_reset_loop`, the settings part's `command_invalid`,
  `command_stuck`, `command_reset_loop`, `section_invalid`, `section_parked`,
  `result_parked`, `person_invalid`, and the entitlements part's
  `ent_feed_silent`, `ent_reset_loop`, `ent_ack_failing`,
  `ent_enforce_in_e0`, `usage_mismatch`, `usage_invalid`, and slice 19's
  `trial_key`, `event_record`, the apply's `apply_failed`, and the closings'
  `closing_contradicted`, `closing_refused` and `closing_look`;
- `the mode is <mode>, and WS_CONTRACT_EXPECTED_MODE says <mode>`, at once,
  when the database's mode is the lower: a restored copy from before a
  switch, or a way back that `WS_CONTRACT_EXPECTED_MODE` was not told of;
- the memberships', in every mode:
  - `N removals held, the oldest since …: whatserverd contract holds`, at
    once, while a hold is open;
  - `N removals held or once held, not told to the platform`, at once, for
    the ended ones too, until `contract holds told`;
  - `sub S answers version V, older than the stored W, since …`, when that
    answer, the last one, came over 10 minutes after W was stored: the
    platform is behind the document it sent before, as after a restore of it
    with no new generation. One that came sooner may only have crossed W on
    its way, and is no finding, however long nobody asks again;
  - `a person holds every key kept service U keeps: have them open an old
    message, then contract services end`, at once. Any other kept service is
    a line and no finding: that state may last;
  - `the memberships' state could not be read: …`: the rest of the report
    goes on;
- the [closings](#closing-an-account)', at once unless said, their days
  counted from when each was first seen:
  - `N closings wait for approval, the first of their 30 days ends …`;
  - `closing S is not confirmed since …`, at enforce past 10 minutes;
  - `closing S is approved and not finished since … (<blockers>)`, 2 hours
    past its date, with what stops it, the bucket looked at too;
  - `closing S is past its 30 days`;
  - `N closings are open and the mode is observe: nothing goes on`;
  - `the stored document of S says closed and no closing is recorded`: at
    enforce past 10 minutes, for the next pass records it;
  - `closing S was cancelled and the platform still says closed`, past 24
    hours: `closings restart` takes it up again, or the platform sends the
    account as active;
  - `closing S is forgotten here and not unsubscribed since …`, past an
    hour;
  - `N numbers are held with no closing`: `contract closings` lists them;
  - `a closing is open and its alerts are off: …`, with why;
  - `the closings could not be read: …`: the rest of the report goes on;
- the memberships', at enforce only, each time counted from the later of its
  own and the switch:
  - `N documents not applied, the oldest stored … (<why>)`, past 10 minutes;
  - `sub S has a part held since … (<apply_held>)`, past 10 minutes;
  - `team W is closed at the platform and still open here, since …`, past 10
    minutes: its closing is not applied, and its members still have it. A
    name that waits is only in `workspaces pending`;
  - `the generation was confirmed and its dry run not read: contract apply
    -dry-run, then -read`, at once: until then every removal is held;
  - `team W has no active owner`, at once, for a platform team that is not
    closed;
  - `N people in teams have no platform account`, and `N service accounts
    have no known inviter`, at once: the dry run names them
    (`unlinked_member`, `service_inviter_unknown`);
- while the contract is on:
  - `the feed was last read … (the platform alerts after 10 minutes)`, past
    5 minutes;
  - `published_through is …`, past an hour;
  - `N held subs not followed: their PUTs have failed since …`, past
    15 minutes;
  - `workspace X has no snapshot accepted for over 60 minutes (the platform
    alerts after 90)`, for an open workspace named over 60 minutes ago;
  - `workspace X is parked since …: its snapshots are not sent`, and
    `workspace X has N events parked, the last at … (<codes>): they are not
    sent`: at once for a park since the switch, after 2 minutes for one from
    before it (the leader's start releases those);
  - `workspace X's events have had no verdict for over 60 minutes`, or
    `workspace X has N events pending for over 60 minutes, the oldest
    written at …: they are not delivered`;
- while the contract and the token mode are both on, each bound counted
  from the later of its own time and the token mode's switch:
  - `the token feed was last read …`, past 5 minutes;
  - `the token feed's published_through is …: tokens' send and manage are
    refused`, past an hour;
  - `token auth holds: no token page with more false has committed since
    the token mode's switch at …`, past 5 minutes;
  - `the token acknowledgement has failed since …`, past 5 minutes, and
    `the token usage report has failed since …`, past 15 minutes;
  - `N tokens unlisted by a reset's pass in the last day: refused here for
    good`;
  - `N tokens' reading key changed: their new grants are refused`, and `N
    tokens stopped here: a record of theirs could not be applied
    (apply_failed)`, both of live tokens only (one that ended clears them);
  - `a token page took N ms to commit at … (over a second)`, within the
    last hour;
- `the server's last secret load failed at step …`, `the server holds
  current=… other=…, the files are current=… other=…`, `a secret is
  installed but the server has published no load`, and `the server's
  published secrets cannot be read`;
- the settings part's ([settings and commands](#settings-and-commands)):
  - while settings are `read` or `on`: `settings are <mode> but the command
    feed was last read … (the console shows Wappie down after 2 minutes;
    the platform alerts after 10)`, past 2 minutes; `workspace X has no
    numbers section accepted for over 60 minutes (the console marks it
    stale after 90)`; and `workspace X's numbers section is parked since …:
    it is not sent (<class>)`, at once for a park since the switch, after 2
    minutes for one from before it;
  - `settings are off, but the platform has watched the command feed since
    …: it alerts contract_commands_silent`;
  - `an invalid_command was answered at … (the platform alerts for 24
    hours)`, within the day, at the take or by the executor;
  - `N results are parked (rejected invalid_request or local_invalid), the
    last at …: they are not delivered`;
  - `N results are not delivered, the oldest for over 5 minutes, since …
    (<class>)`;
  - `N commands have no result, the oldest taken over 10 minutes ago, at …`;
  - `N commands are retrying after store errors, the oldest taken at …
    (<class>)`, and `a command was answered rate_limited after 5 failed
    runs at …`, within the day;
  - while settings are `read` or `on`: `N person documents not accepted
    for over 60 minutes, the oldest since … (<class>)`, and `N person
    documents parked, the last at …: they are not sent`;
  - `the settings part's state could not be read: …`: the rest of the
    report goes on;
- Wappie Cloud's ([Wappie Cloud's installations section](#wappie-clouds-installations-section)):
  `Wappie Cloud is on but its heartbeat was last …`, past 120 seconds on
  the database's clock; `N wappie-cloud commands delivered again have
  waited over 5 minutes for Wappie Cloud`; and `Wappie Cloud's state could
  not be read: …`;
- `contract never observed but a secret is installed`: `events_from` is
  unset while the current secret file exists. A restore of Wappie's
  database from a backup taken before the first observe brings back `off`
  with homes of Wappie's choosing and nothing sent; only this finding says
  so, until `contract mode observe` runs again.

## The platform's two alerts, and Wappie's early warnings

The platform's hourly doctor mails the operator about an app that follows
accounts (from its first PUT until its DELETE):

| The platform's alert | When | Wappie's bound | Wappie's early warning (`--check`) |
|---|---|---|---|
| `contract_feed_silent` | the app has not read its feed (a signed feed request answered 200) for over 10 minutes | the follower long-polls continuously; a leader whose lock goes stops within 20 seconds, and another process tries the lock every 5 seconds; after a failure the feed is asked again within a minute | the feed's last page over 5 minutes ago |
| `contract_snapshots_stale` | an open workspace named in a followed account's document over 90 minutes ago, whose snapshot is missing or over 90 minutes old (personal and empty ones included) | every recorded workspace at the leader's start, 2 seconds after a change, at once when first named, and 55 minutes after its last accepted one | no accepted snapshot for 60 minutes |

An orphan subscription's workspaces are never recorded, so never sent a
snapshot: the sweep unsubscribes it within about 20 minutes of its last
PUT, well before 90.

## Logs

A contract log line holds subs, user ids, workspace ids, device ids, counts,
codes and classes: never an email, a name, a label, a hint, a phone number,
a secret, or an error's text that names an ARN. The ERRORs, each recorded
for `--check` where a class is given above: "contract: the socket failed its
peer checks; no request goes to it for a minute", "contract: secrets not
loaded; the contract is unavailable", "contract: secrets reload failed; the
secrets loaded before stay in use", "contract: no feed page for a long time",
"contract: published_through ahead of the clock; the last trusted one is
kept", "contract: a document cannot be stored", "contract: workspace kind
changed", "contract: an answer differs from the stored document of its
version", "contract: held subs still have no document of this generation;
their PUTs fail", "contract: a workspace's snapshot is parked", "contract: a
workspace's snapshot is not sent: Wappie would not send it", and the
events' ([contract events](contract-events.md#outcomes-parks-and-releases)).
The settings part's: "contract: commands refused invalid_command" (one per
page, with counts by why: `mac`, `another_app`, `malformed`, `generation`,
`invalid`, `cseq`), "contract: a command of another generation than its
page; refused invalid_command", "contract: a command was answered
rate_limited after its runs kept failing", "contract: results are parked:
Wappie would not post them", "contract: results are parked: the platform
refused them", "contract: a workspace's numbers section is not sent: Wappie
would not send it", "contract: a workspace's numbers section leaves out
rows the wire refuses: it goes truncated", "contract: a workspace's numbers
section is parked", "contract: a workspace's installations section is not
sent: Wappie would not send it", "contract: a workspace's installations
section is parked", "contract: a workspace's integrations section is not
sent: Wappie would not send it", "contract: a workspace's integrations
section leaves out rows the wire refuses: it goes truncated", "contract: a
workspace's integrations section is parked", "contract: a workspace's mcp
section is not sent: Wappie would not send it", "contract: a workspace's
mcp section leaves out rows the wire refuses: it goes truncated",
"contract: a workspace's mcp section leaves out who saw a connection with
no sub: it goes truncated", "contract: a workspace's mcp section is
parked", "contract: a second reset from the command feed
within a minute waits", "contract: a command taken could not be read;
refused invalid_command", "contract: a command delivered again keeps
waiting", "contract: a person's document is not sent:
Wappie would not send it", "contract: a person's notices are left out: the
wire refuses them" and "contract: a person's document is parked" (the last
with no class: its `--check` line says it). The entitlements part's:
"contract: no entitlements feed page for a long time", "contract: a second
reset from the entitlements feed within a minute waits", "contract:
entitlements acknowledgements fail" and "contract: entitlements enforce
document held (E0)" ([entitlements and usage](#entitlements-and-usage)).
The relink's lines (INFO unless said) name its command's id, its number,
a code and a `seq`, never a QR, an account or a phone number: "relink
started", "relink attached", "relink refused" (with its code and stage),
"contract: a relink ran", "contract: a relink ended", "relink: the
platform takes no more QRs for the command", WARN "relink: a QR was not
delivered", WARN "contract: a relink's final result could not be
written", and the sweep's "contract: a relink left in progress was
answered". No QR is ever logged (`PairingQR` prints none either).
Three more have no class of their own: "contract: could not publish the
loaded secrets; the installer will not see this load" (`--check`'s
fingerprint findings show it), "contract: a feed document cannot be read;
it is skipped" (its sub's version is forgotten, so the round asks again,
and `round_incomplete` if that keeps failing), and "contract: a new
account's document names no personal workspace" (the sign-up is refused
`503 platform_unavailable`).

The apply's lines, at enforce only: INFO "contract apply: applied" (the
version and what it changed, in counts) and "contract apply: another change
is in the way; it is tried again"; WARN "contract apply: a part waits" (its
`apply_held`, once for as long as it stays the same), "contract apply:
operator disable stands", "contract apply: failed; it is tried again" and
"contract apply: orphan service accounts left"; and one ERROR, recorded,
"contract apply: keeps failing", for a person, a workspace, the holds, the
sweep or the pass itself (`what`) that failed for 10 minutes. Another ERROR,
not recorded, comes at each pass until an operator looks: "contract apply: an
open closing names another workspace, with deleted numbers: it is not
replaced" (`personal_mismatch`). So does "contract closing: the database
refuses to forget the person; nothing is written" (its `sqlstate`, `table` and
`constraint`; `closing_refused`, recorded), once a closing's last step runs.
The other ERRORs of the closings come once for as long as they stay: "contract closing: the platform
does not say again that the account is closed; nothing goes on"
(`closing_contradicted`, recorded) and "contract closing: the look for the
person in every workspace took too long; they are not forgotten"
(`closing_look`, recorded). The two recorded of a last step are recorded again
every 12 hours while they stay. Every other
step that does not go on is WARN "contract closing: a step does not go on; it
is tried again", once too: its `class` is one of a failure's, or `files` (the
bucket could not be read), `unsettled`, `mismatch`, `active` or
`numbers_left`. A failure's `class` is `busy`, `timeout`,
`sqlstate_` and the code, or `other`, never its message. A refused sign-in is
WARN "contract: sign-in refused" (`reason` `account_disabled`,
`account_closed`, `stale`, `not_applied` or `unread`).

The token part's (migration 0061; [the token feed](#the-token-feed)): "contract: a token record could not be applied; its
token is stopped here" (class `token_apply_failed`: even its narrowings
failed, so Wappie stops the token itself, `apply_failed`, reported as
`suspended {local_rule}`, until a later version applies), "contract: a
token record brings another reading key than the one pinned; its new
grants are refused" (class `token_reading_key_changed`), "contract: the
token feed's published_through is ahead of the clock; the last trusted one
is kept", and "contract: a good token record's hash does not decode", which
Validate rules out (the record is passed over). Each names a token by its
id, selector and version, never by its record's JSON. The token follower's
own: "contract: no token feed page for a long time" (class
`token_feed_silent`) and "contract: a second reset from the token feed
within a minute waits" (class `token_reset_loop`). The lookups' (above): "contract: the platform
answered a token lookup with a record Wappie cannot use; it is asked again
later" (class `token_lookup_invalid`), once for each lookup, with its kind
(`id` or `selector`), never its token or selector; and WARN "contract: a
token lookup got no answer", INFO "contract: the token lookups answer
again".

**Lock order.** Every transaction that touches several of the contract's
rows takes them in one order: `contract_state`, then `contract_accounts`
by sub and `contract_workspaces` by id, then the workspace (`FOR KEY
SHARE`, behind a purge's `FOR UPDATE`), then its `item_events` rows in
`seq` order, with a retry on a deadlock. The token part's writers take
`contract_token_state` after `contract_state` (a token commit never takes
`contract_state`), then the workspace rows, then the tokens by id and their
perms, workspace by workspace (decision DB25). So a token page waits for a
write that holds one of its workspaces (a number's deletion or move-out, a
grant, permission or member change), and its narrowings land when that
write ends: a move-out's statements may run for up to 120 seconds. The
stops come after the tokens: a stop or a lift takes its token's row, then
the mark of what retention let go (`contract_token_stops_let_go`, shared),
then its stop; retention takes the mark after every workspace's token
rows and before the stops. A command takes the stop record's file lock
before any of them. The selectors' dates (`contract_token_dates`) come
after the stops. The lookups write after their calls, never during them,
in a transaction of their own that takes no workspace or token row: the
token's sticky row, then its selector's stops, then its selector's date,
in the applier's order. The end of a closing takes its person's row before
any of them, and looks through every workspace with only that held: the
look grows with the workspaces there are, and no sign-in waits for it.

## What enforce adds

At `enforce` the server applies the stored documents
([who applies, and when](#who-applies-and-when); DS61 in
[decisions](decisions.md)). Only `contract mode enforce` switches to it
([the switch](#the-switch-to-enforce-and-the-way-back)), and every apply
refuses in any other mode with nothing written. What an operator runs beside
it is [the dry run](#the-dry-run-contract-apply), which writes nothing,
[the ask](#asking-the-platform-again-contract-ask) and
[the commands by hand](#by-hand), which work in any mode.

### Applying the documents

What a stored document of the current generation says of one person is
made so in one transaction per account:

- a team it lists that Wappie lacks is created, with the platform's id and
  name; the person is in each listed team with the document's role, active.
  A demotion ends their sessions there and expires the invitations they
  made, the last owner's too;
- their membership in a recorded workspace it does not list goes, with every
  effect of a removal and their saved AI keys there (a [held
  one](#held-removals) keeps those, but a closed account's); for a closed
  account, in every team.
  Never their personal workspace, a service account's place or a membership
  with a deadline;
- a team's name follows the document at the highest `wversion`, and its
  closure suspends it; open again it is active only if the contract
  suspended it. A personal workspace is never renamed. The document that
  raised a team's `wversion` may be replaced before it is applied: while
  the documents that list the team are all older, `applied_wversion` stays
  at theirs and the team stays pending, so the name is not lost.

Nothing is applied from an absence: no document, one of another
generation, or one that does not name exactly one personal workspace,
first, changes nobody. No freshness is asked: a stored removal applies
however old it is.

A document applies whole but for what must wait, which
`contract_accounts.apply_held` names and the next pass takes again:

| `apply_held` | What waits |
|---|---|
| `workspace_moving` | the change in a workspace a number is moving out of |
| `workspace_busy` | the change in a workspace whose row another transaction keeps |
| `return_unsettled` | the return of a held person in a generation that is not settled |
| `no_tenant` | a listed team with no workspace here yet |
| `enable_unproven` | an account the document makes active without the disable Wappie saw |
| `personal_mismatch` | the personal workspace, when the document names another than the local one; or the record of a closing, when an open one of the same `sub` names another workspace that has deleted numbers (an ERROR at each pass too: an operator decides) |

An apply holds the contract's state while it runs, and storing a document
waits for it, so its waits are short: 500 milliseconds for a workspace's
row, then it does without that workspace; 2 seconds for any other lock and
10 seconds in all, then it writes nothing and the next pass tries again. An
operator's command waits 5 seconds for a lock.

### Who applies, and when

- **The leader's pass** applies everything stored and not wholly applied:
  the workspaces that are ahead, the people, the open holds that end by
  themselves, then, at the leader's start and every hour, the orphan service
  accounts. It starts as soon as a feed page, the round or an ask stores a
  document, or the mode changes, and every minute beside that. The feed
  never waits for it. One that fails, or waits for another change, does not
  stop the others; it goes last in the next pass, and after 10 minutes of
  failures it is one ERROR ("contract apply: keeps failing", class
  `apply_failed`). So is a pass that cannot go on at all.
- **Before it answers a person**, the process that serves them applies that
  person's own document: a returning sign-in, a link, a new account's first
  session, an act's GET and a step-up's. With nothing pending for them it
  takes no lock, so another's change never keeps them waiting.
- **A returning sign-in, or a link, is refused** with no session when the
  document is not `active` (`403 account_disabled`); when it could not be
  applied, a number moving out of a team they were removed from say (`503
  memberships_unconfirmed`, `Retry-After: 60`); and when the platform did
  not answer, unless the last trusted `published_through` vouches for the
  person within the hour: then their last document counts, and is applied
  the same way. A link refused so stands: the next sign-in finds the account
  linked. A sign-in that the platform's "sign out everywhere" overtook is
  answered `503` too, and the next one works; when its document comes only
  after the session began, the session ends with the others.
- **A team's own change that waits**, its new name say, refuses nobody: the
  leader applies it. A closing refuses its people until it is applied, since
  the team is still open to them.
- **An act let through looks at its session again**, for the document its own
  GET brought may have ended it (a recovery, a "sign out everywhere") or
  changed its role: a socket closes, a route answers `401`, or `403
  not_authorized` for another role, and the act is not done.
- **What it ends, it tells.** Once committed, an apply ends the relinks of
  who lost a membership, wakes this process's sockets, which close, and has
  the readers of the connections that ended told, without waiting for them
  (the 30-second re-tell is the backstop). Another process's sockets close
  within a second.
- **A maintenance start applies nothing.** It stores the document a sign-in
  gets, and refuses the sign-in (`503`) when applying it would change
  anything. The next normal start applies what waited.

### Suspension, recovery and closing

- **`status` other than `active`** disables the person as the contract's
  (`users.disabled_by`). Every session, API key, assistant, AI connection
  and pending invitation of theirs ends, in every workspace. Memberships,
  flags and key envelopes stay: they still count as a holder of their
  numbers, and nothing is held for a suspension.
- **`active`** enables the person only if the contract disabled them, and
  only when the document carries the latest `disabled_at` Wappie saw or a
  later one: one of a platform restored to before the disable has none, and
  waits (`enable_unproven`). Nothing that ended comes back. An operator's
  own disable is never lifted. A disable and an enable between two passes
  still end what the person began or made before that disable.
- **`sessions_revoked_at`** ends each session whose family began before it,
  or whose sign-in through id. Wappie began to verify before it
  (`sessions.verified_at`, 0058; without one, only when it began counts), and
  nothing else.
- **`credentials_revoked_at`** (a recovery) ends, beside that, what the
  person made before it: API keys, assistants, AI connections (reason
  `credentials_revoked`), saved AI keys, pending invitations, and the
  standing service accounts they invited. Something made after it counts
  too when a session of theirs from before it, by that same rule, was alive
  in that workspace then: such a session goes on making things until the
  recovery is applied. Who invited a service account is kept for as long as
  the account (`contract_service_inviters`), and not only while its
  invitation is.
- **`closed`** suspends the person, takes them out of every team, with
  their saved AI keys there, a [held removal's](#held-removals) too, and
  records the closing once (`contract_closings`). Their personal workspace,
  its numbers and saved AI keys, and the person go by
  [a closing's steps](#closing-an-account), and only once an operator
  approved it. The record of a closing that ended is kept for
  13 months. The first key id. gave us for the person (`platform_key_pins`)
  goes 13 months after the closing was seen, once the account is gone, and a
  security event 13 months after it was recorded
  ([how long they stay](platform-sign-in.md#how-long-they-stay)). While the record stands, no number of that
  workspace is purged, logged out or recovered, one deleted before the
  closing included, until an operator approves it.
  The record's time (`seen_at`) is when the document was stored, at
  `observe` too.
- **Any other status ends a closing.** A document that is not closed, or an
  answer that says so without replacing the stored one, takes back the
  closing's confirmation and approval as soon as it is stored, in every
  mode; so does another generation, but for a person of whom only the account
  is left, for a [hold](#held-removals), and whose closing is over 90 days
  old: no copy the platform goes back to is from before it. Applied, a
  document that is not closed brings back, paused, the numbers the closing
  had deleted, gives those the person had deleted their 30 days again, at
  least 7 from then, and deletes the record. A number whose purge had begun cannot come back: what is left
  of it is held, and only an operator's `purge-deleted -device ID -now`, or
  its active owner's [purge at once](devices.md#purging-at-once), goes on
  with it. When a client still holds a number, its phone is linked again as
  another, or the workspace is left (`workspace_busy`, `workspace_moving`),
  the whole of it waits for the next pass, and nothing is purged meanwhile.

In a workspace the pass had to leave (`workspace_busy`,
`workspace_moving`), sessions and API keys end all the same, a
connection's key included; only a key whose row another transaction holds
at that moment, as a move does with those of its person, waits too. The
rest waits, and the revocation time is not marked applied until all of it
is done.

A person removed by the console keeps their saved AI keys there, and so
does one whose removal is held. When they are back, those made before the
latest `credentials_revoked_at` applied end with the return, as a
recovery's. A closing deletes a held person's. It does not reach those a
removal by the console left: they stay, and nobody can read them.

**A service account a recovery stops** loses every API key acting as it.
It is then removed, unless it holds the key of a number and epoch, a
deleted number's too, that no active person holds with Read. Such a one is
**kept**: a member with its key envelopes and Read alone, no key and no way
to get one, and no new number (`contract_kept_services`). It counts in the
item's `other_backups`, but not for Wappie's own refusals: nobody opens
anything with it, so the last person beside it is the number's last reader
(`last_device_reader`). Once the person whose recovery stopped it is
forgotten, it is kept for nobody (`sub=forgotten`). Nothing removes it by
itself, and the console cannot either: a removal, a disable, a revoked key and any change of its
flags answer 409 `service_kept` (`conflict` on the socket). An operator
ends it, and is refused while a key it keeps has no active person. A row
that says one has it proves nothing, so a person first opens an old message
of each number.

**The recovery's notice.** What a recovery ended is stored for its person,
in counts only (`contract_person_notices`, kind `credentials_revoked`):
sessions, API keys (the stopped service accounts' included), assistants,
AI connections, saved AI keys, service accounts removed and kept, and
invitations. A recovery that ended nothing stores none. One not seen yet
takes the next one's counts, and its version rises. The person's document
carries it only while [its switch](#the-recovery-notices-switch) is on; off,
it says nothing of it. Housekeeping deletes it 30 days after it was seen.

**Orphans.** A sweep revokes the API keys acting as a service account with
no membership in the workspace (`orphan_service`), and deletes the key
envelopes and empties the saved AI keys it still has there, one workspace
at a time. It never touches a person, nor an account that nothing shows to
be a service. The envelopes of a number, deleted or not, that no active
person holds with Read stay, and each sweep reports how many numbers they
are (`orphan_last_key`), for an operator.

An operator can lift a suspension, whoever made it, or make a document's
their own so that no document lifts it; the same of a closed team. At
enforce a lift is refused while the document still asks for the
suspension.

### Held removals

A removal is never refused for what it leaves behind. The person goes at
once, and their key envelopes and flags in the workspace are kept aside,
sealed, in a hold (`contract_holds`), when:

- a number, live or deleted, would be left with no person able to read it
  (`strands`): a service account's key is no person's;
- the team would have no active owner (`last_owner`);
- the generation is not settled (`unsettled`): not confirmed, or its dry
  run not read by an operator. An operator's own removal never is.

Their saved AI keys stay where they are, sealed by their own browser:
nobody out of the workspace reads them, and the AI connections that used
them ended. The removal's line then says `keychain=0`. A closed account's
do not stay: they are the person's own credential and go with the person,
in a hold open before the closing too, while the number's key stays held. In
a generation that is not settled they wait for it.

A held person is not a member, reader, key holder or backup anywhere, and
no other way in works while the hold is open. The numbers go on capturing.
For each number stranded, `item.stranded` is recorded with the removal,
once, by the app, with no cause; the team's other active owners get a
`number_stranded` notice of a deleted one. A hold's end sends nothing.

A hold ends as:

- `returned`: a settled document lists the person again, or an operator lifts
  it. Every envelope and flag is back as it was, and the saved AI keys are
  theirs again. At enforce a lift needs the document to list the person, and
  gives its role; at `observe` and `off` it gives back the role they had;
- `released`: an operator deletes the keys for good, the saved AI keys with
  them. It needs a confirmed generation (at enforce, a settled one), a signed
  answer of the platform newer than the hold and at most 5 minutes old that
  is the stored document and leaves the person out, and the right count of
  the numbers that become unreadable. Over 13 months after the person's
  closing the platform answers `not_found` for ever: when nothing but the
  account is left of them, the answer that confirmed the closing stands for a
  new one. A live number nobody can read any more,
  and whose current key no other open hold keeps, stops, with the cause
  `no_reader`;
- `gone`: no number's key was left to keep. The pass ends such a hold by
  itself once the generation is settled, but never the last owner's. The
  removal is then as any settled one, and the saved AI keys go.

Nothing deletes a held key by itself, but its number's purge: another
person's row for the key proves nothing. An ended hold's row, ids and
counts only, is deleted after 13 months. Each command that changed
something records who ran it (`contract_operator_acts`), for 13 months.

### The dry run: contract apply

```
whatserverd contract apply -dry-run [-sub S]
whatserverd contract apply -read HEX -by NAME
```

`-dry-run`, in any mode, prints what a first pass at enforce would do, one
line each, and writes nothing. It is the engine itself, run without
writing (DS62 in [decisions](decisions.md)): it goes over every recorded
workspace, every person Wappie holds, the open holds and the orphan
service accounts, in a pass's order, each step after what the ones before
would have changed. It ignores how far each document was applied, so what
somebody changed here by hand since shows too, and with the generation
confirmed it plans as if it were read. Ids, codes and counts only.

| Line | |
|---|---|
| `person` | a person gone over, with the document's status, whether it names their personal workspace (`personal=match`, `mismatch` or `none`), and its teams |
| `team_created`, `team_renamed`, `team_closed`, `team_reopened` | the team itself; created or renamed, `wversion=` is the version its name comes from, since no line has a name |
| `member_added`, `member_enabled`, `role_changed` | a place in a team |
| `member_lost` | a removal, with everything it ends; `held=` says why it would be held, and `stranded=` how many numbers it leaves with no reader |
| `account_suspended`, `account_enabled`, `sessions_ended`, `credentials_stopped`, `closing_seen` | the account; `window=` counts what an older session made after the recovery |
| `closing_ended` | a closing that a document ends; `numbers=` is how many come back |
| `service_removed`, `service_kept`, `orphan_service` | a service account |
| `hold_ends` | an open hold, `as=returned` or `gone`; `keychain=` counts the saved AI keys that go with its end |
| `part_held` | what would wait, with the `apply_held` above; with `workspace_moving`, what waits for the move has its own lines too |
| `hold_open` | a hold that stays |
| `hold_saved_keys` | a hold that stays, whose `keychain=` saved AI keys go: the account is closed |
| `person_missing` | a person with no document of this generation |
| `operator_disable` | the document says active, and an operator disabled them |
| `team_ownerless` | an open team left with no active owner here |
| `unlinked_member` | a person in a platform's team with no `sub`: no document can list or remove them |
| `service_inviter_unknown` | a standing service account nobody knows the inviter of: no recovery stops it |
| `credentials_unproven` | things made after a revocation over 30 days old, when the sessions that would say who made them are deleted |
| `orphan_last_key` | an orphan's key of a number no person reads |
| `kept_service` | a service account kept for its keys |

Then the generation, the totals and the digest:

```
generation G confirmed=true
2 people, 0 actions, 0 held, 0 findings
digest <64 hex>
```

The findings, which a person must look at, are the lines from
`person_missing` to `orphan_last_key`; `held` counts `part_held`,
`hold_open` and each `member_lost` that would be held, which is an action
too; `person` and `kept_service` count as neither. The digest is the
SHA-256 of the generation and every line, in byte order. Exit `0` whatever
it lists. With `-sub` it is one person, as things are now (what is applied
already does not show), and has no digest; what the pass does to their open
holds is in the whole dry run only. The digest is what
[the switch](#the-switch-to-enforce-and-the-way-back) takes. One read while a
number moves is another once the move ends: read it again.

`-read`, at enforce only, says that an operator read the dry run of a new
generation, after the platform was restored: that settles the generation.
It takes the dry run again under the lock every document takes, and is
refused (exit `3`, nothing changed) when its digest is another, with the
new lines, when the generation is not confirmed, or while a person has no
document of it. It applies nothing: the next pass does.

### Asking the platform again: contract ask

```
whatserverd contract ask [-wait 2m]
```

No command calls the platform, so this one asks the leader, by a notice in
the database, to GET the document of every person Wappie holds, one at a
time at the round's pace, and waits until each answered since, with the
document stored here: `asked N, answered N`, exit `0`. Someone whose
answer is another version is printed at once, `behind: sub S answers
version V, stored W`, and someone still silent at the end `waiting: sub S
has not answered`; both exit `1`. A feed page is no answer about a person.
With the contract off it exits `3`.

### By hand

```
whatserverd contract holds [-all] [-sub S]
whatserverd contract holds told H -by NAME
whatserverd contract holds lift H -by NAME
whatserverd contract holds release H [-unreadable N -by NAME]
whatserverd contract member remove -workspace W (-sub S | -user U) (-dry-run | -by NAME)
whatserverd contract account lift|adopt -sub S -by NAME
whatserverd contract team lift|adopt -workspace W -by NAME
whatserverd contract services
whatserverd contract services end -workspace W -user U [-confirmed -by NAME]
whatserverd contract services inviter -workspace W -user U (-sub S | -none) -by NAME
```

They need the database alone, so they work with the server stopped, with
no socket and no secret (DS63); only `holds release` needs the running
server and an answer of the platform. `-by` is a short name in lower case,
never an address, and goes in `contract_operator_acts` with what changed.
Exit `0` done, or already so; `1` a failure; `2` bad arguments; `3`
refused, and nothing changed. A workspace that is busy, as in a move, is a
refusal after 5 seconds.

- **`holds`** lists the open holds, the oldest first, with why, how many
  numbers, keys and saved AI keys each keeps, when the platform was told and
  last answered about the person, and what a release would do to each number:
  `unreadable`, `another person can read it` or `also in hold H`. It ends by
  saying that an owner may have confirmed such a removal on Members, which no
  document tells: the platform's activity log shows `member.removed_anyway`.
  With `-sub` it lists one person's alone, and prints `no open hold for sub
  S` when none is open, and the mode when it is not `enforce`, where no
  document is applied and so none holds a removal: what the platform asks
  before it closes an account.
  **`told`** records that the platform was told.
- **`holds lift`** gives the person back their place, flags and keys. At
  enforce it is refused unless the document lists them. At `observe`, while
  the document still leaves them out, the dry run lists them as lost.
- **`holds release`** is the only command that destroys: the held keys and
  the person's saved AI keys there. Without `-unreadable` it says which
  numbers nobody will be able to read afterwards, and stops there. With it,
  it asks the platform about the person and waits up to 30 seconds for the
  answer; with none, or one that lists them, the hold stays (but for a
  [closed person](#held-removals) of over 13 months ago).
- **`member remove`** removes a person from a team as a document would,
  with the same effects, event and hold: for a removal the platform tells
  while the contract is at `observe` or off. At enforce a person with a
  `sub` is the platform's to remove. `-user` is for an `unlinked_member`,
  in any mode, and is refused when the removal would need a hold: no
  document could ever repeat it. `-dry-run` prints the `member_lost` line.
- **`account lift`** and **`team lift`** undo a suspension, whoever made
  it, and **`adopt`** makes a document's the operator's own, which no
  document lifts and which lets 0057's down-step run. What a suspension
  ended does not come back. At enforce a lift is refused while the document
  still asks for it; one of an account that waits for its proof
  (`enable_unproven`) goes, with a warning to ask the platform.
- **`services`** lists the kept service accounts and those with no known
  inviter. **`services end`** says what goes, and with `-confirmed` ends a
  kept one with its keys. **`services inviter`** says who invited a
  standing one, or with `-none` that the operator did. A recovery of that
  person since the invitation stops the account with the next pass at
  enforce, also one applied before this was said.

### Closing an account

```
whatserverd contract closings [-all] [-check-rollback]
whatserverd contract closings show S
whatserverd contract closings approve S [-numbers N -by NAME [-now]]
whatserverd contract closings cancel S -by NAME [-partly]
whatserverd contract closings restart S -by NAME
whatserverd contract snapshot WORKSPACE
```

Nothing of a person whose account was closed at the platform is deleted
before an operator approved it by name. `S` is the person's `sub`. The exit
statuses are [those above](#by-hand), and every refusal leaves everything as
it was. Ids, counts and times only: never a name, an address or a phone
number. They need the database, and `approve` the running server and a new
answer of the platform too.

At `enforce` the leader takes each closing as far as it goes by itself, one
step at a time, in a loop of its own that no suspension waits for. Every step
reads everything again, refuses with nothing written, and is tried again:

1. it asks the platform about the person: at once, every 5 minutes while a
   step waits for the answer and every 30 minutes otherwise, less often, up to
   an hour, while no document comes. No step goes on without a signed answer
   under 5 minutes old that the account is closed, or before the stored
   document is wholly applied;
2. it deletes the person's numbers, one by one, each held back: no date
   purges it. Then the closing is confirmed, and waits for an operator;
3. once it is approved, the janitor purges the numbers from the closing's
   date on;
4. with no number left, it takes what is left of the person out of each other
   workspace, looks at the bucket, asks the platform one last time, and
   deletes the personal workspace and the account. A file under the
   workspace's prefix that no row names, or a bucket that could not be read,
   keeps them: nothing is ever deleted by its prefix, and an operator decides
   on such a file. What keeps the person is logged once, and it is tried again
   after 5 minutes, then less often, up to every 30. While
   `WS_DELETED_NUMBER_PURGE=hold` this step does not run at all;
5. the [sweep](#sign-in-the-round-and-the-sweep) unsubscribes them. A late sign-in of theirs is
   refused and subscribes us to them again, until the next sweep.

An answer that the account is not closed, while the stored document says it
is, is an ERROR (`closing_contradicted`), and nothing goes on. A maintenance
start moves no closing, and neither does `observe`.

A closing stands at one of these:

| State | What it is |
|---|---|
| `not_recorded` | the stored document says closed and no closing is recorded: at `observe` it stays so, at `enforce` until the next pass |
| `seen` | the account is disabled; its numbers are not all deleted, or the platform did not say again that it is closed |
| `waiting` | confirmed, and waiting for an operator: nothing is purged |
| `approved` | its numbers are purged from the closing's date on |
| `held` | approved, and nothing is left but the account a [hold](#held-removals) elsewhere needs: its id and keys, disabled, with no name or address |
| `cancelled` | an operator undid it, and the platform still says closed |
| `forgotten` | the account and its personal workspace are gone, and the platform still sends us the `sub` |
| `done` | unsubscribed: only this record is left, and [until their own 13 months](platform-sign-in.md#how-long-they-stay) the key pin and the security events |

An account emptied so (`only the account is left`) goes back to `seen` when its
approval no longer counts, as after the platform's new generation, and then
needs a new one like any other; `approve` says that only the account is left.

- **`closings`** lists them, the first seen first: `closing sub=… user=…
  workspace=… state=… seen=… numbers=… purged=… purge_due=… days_left=…
  answered=…`. `numbers` are those deleted and not purged yet, and `purged`
  those gone whole since the closing was seen. The numbers and the account must
  be gone 30 days after the
  closing was first seen, and `days_left` counts to there, `0` once they are
  over. `on hold: mode observe` follows an open one below `enforce`, where no
  step goes on; there, a line also says of an open one that `the platform's
  document no longer says closed`: it ends at `enforce`, or with `cancel`. It
  leaves out those `done` but with `-all`, and also lists the numbers held
  back, or half purged, that no open closing explains, with the `sub` to
  `cancel`, which gives them back. For one in a team, where only a restore's
  `-leave-excluded` leaves it, it names an owner's recovery and `whatserverd
  devices purge-deleted -device ID -now`, which logs it out of WhatsApp
  first. `no closing` when there is nothing.
- **`closings show`** adds each time, each number with its dates, who
  deleted it, its WhatsApp logout (`confirmed`, `no session` or `N of 3
  failed`) and whether its purge began; what each team loses with the person
  (their saved AI keys, and the assistants they made with those' send and
  usage records); the numbers of each team that nobody else can read; their
  open holds; live billing; the files under the workspace's prefix that no
  row names; and every blocker, what stops the account from going now:
  `not_allowed` (the approval, its date, the mode or the platform's fresh
  answer is missing), `numbers_left`, `logout_waits`, `objects_left`,
  `files_left`, `events_left`, `assistants_left`, `billing_live`, `moving`,
  `still_member`, `traces_left`, `hold_open` and `purges_held`
  (`WS_DELETED_NUMBER_PURGE=hold`). `not_allowed` goes by an answer of the last
  hour, as the purge does; the step itself asks anew. A bucket that could not
  be read is said, and never taken for an empty one; with none configured the
  account never goes, and `files_left` says so. Two are met by the leader's
  last step alone, and shown for a day after it recorded them, while no other
  ERROR was recorded since: `refused_by_database` and `look_too_long`. With
  none of these on a closing past its date, `status --check` says `nothing seen
  here blocks it`: the server's log has why, in its lines `contract closing: …`.
  A number purged since the closing was seen is listed as `purged whole`.
- **`closings approve`** without `-numbers` says what goes for good and from
  when, and stops there (exit `3`). With it, it has the running server ask the
  platform about the person, waits up to 30 seconds for the answer, and gives
  each number the closing's date: 28 days after the closing was first seen, or
  now if that is past or with `-now`. A number the person had deleted before
  keeps its own date if that is sooner and still to come: each is named with
  its date, before the approval and after it, and a cancel saves it only until
  then. One whose own date passed while the closing waited goes on the
  closing's, never at once, and that date ends with the closing. It is refused with nothing approved
  when the closing is `not confirmed yet`, when there is `no fresh answer from
  the platform` or it `now answers something else`, when the generation is not
  settled, below `enforce`, when it was cancelled, when the numbers are not `N`,
  and while a subscription, a checkout or a billing event is live in the
  workspace. The first approver stands: a second approval changes nothing,
  unless `-now` brings the date nearer. While `WS_DELETED_NUMBER_PURGE=hold` it
  warns that nothing is purged and nobody forgotten.
- **`closings cancel`** undoes a closing in any mode, until the name and
  address are gone: its numbers come back paused, those the person had deleted
  stay deleted, with their 30 days again and at least 7 from then, and the account is enabled unless an operator had disabled it.
  What the suspension ended does not come back. Once a number's purge began it
  is refused, naming each such number, and `-partly` saves the rest: a number
  half purged [stays so](#suspension-recovery-and-closing). While the
  platform's document still says closed the person cannot sign in through it,
  and the record stays, `cancelled`, so that it is not applied again. The
  numbers that came back are in the [deletion
  ledger](deployment.md#deleted-numbers-and-the-deletion-ledger) when it
  returns, or a warning says that it could not be written: run `whatserverd deletions export-ledger` then,
  before any restore. Of a closing cancelled already it changes nothing, but
  that numbers still held back, as a restored copy may leave them, come back;
  `restart` takes that closing up again instead. While the platform says closed and no closing is recorded
  yet, `cancel` and `restart` say so and change nothing.
- **`closings restart`** has a cancelled closing, or one approved by
  mistake, begin again: it is confirmed anew and needs a new approval, and the
  30 days do not begin again. `contract account lift` is refused for the
  account of an open closing: cancel it.
- **`closings -check-rollback`** says whether a closing stops a return to the
  release before these commands, which asks a number's date alone and purges on
  it with no approval. It exits `0` with `no closing stops a rollback`, or `3`
  with each one that does: approved, emptied, or with a number on a date. It
  also names each open closing with numbers the person had deleted, and stops
  for none: this release holds them back while the closing is open, and `the
  older release purges` them on their own dates, at once if past, unless
  `WS_DELETED_NUMBER_PURGE=hold`. It names too each with numbers not logged out
  of WhatsApp yet: `the older release logs` them out within the hour, whatever
  that setting, so a cancel after it gives them back to be linked again.
- **`contract snapshot`** makes the [access snapshot](#access-snapshots) of
  one workspace due at once, in place of its backoff, and prints that time:
  only one measured after it counts, also when one was on its way. The platform
  asks for it before it closes an account. It is refused for a workspace no
  document named, a parked one, and with the contract off.

### Not in this release

- the reconciliation of the pilot's team and the retirement of the teams no
  document names.

## Timings

Each value below is the code's, and `TestContractDocsMatchTheCode` and
`TestContractTimingsMatchTheDocs` fail when one moves without this table.

| Timing | Value | What |
|---|---|---|
| fresh | 1 hour | a sub is fresh after its last document or a trusted `published_through` |
| backup fresh | 1 minute | a remaining key holder's stored document counts for the minute rule |
| clock skew | 5 minutes | the furthest a platform time may be past the database's clock |
| call bound | 5 seconds | each call made while a person waits: a sign-in's PUT, a hook's GETs, a refused sign-up's DELETE |
| call timeout | 15 seconds | the kit's bound on every other call |
| feed grace | 15 seconds | the kit's bound on a long-poll, past its wait |
| peer checks | 1 minute | a socket that failed its peer checks gets no request |
| hot path | 1 minute | below enforce, a send's or a group act's background check, at most once per session, act and number (per connection and number for `mcp.send`) |
| hot path bound | 5 seconds | one such background check, which reads the stored freshness only |
| mode cache | 5 seconds | how long a process trusts the mode it read; past it, only while the read fails |
| stale retry | 10 seconds | at enforce, a stale person's acts after a GET that got no document, refused with no call |
| shared GET | 30 seconds | at enforce, a GET a stale person's acts share, its document's storing included |
| pace | 100 milliseconds | between two of the leader's calls, whichever they are: the round's PUTs, the sweep's DELETEs and the senders' calls take turns |
| orphan | 15 minutes | a subscription of a sub Wappie does not hold, before the sweep |
| sweep | 5 minutes | how often the sweep runs |
| round | 1 minute | how often a round that is done is asked again |
| apply every | 1 minute | how often the leader looks for documents not applied, beside what wakes it at once |
| apply late | 10 minutes | how long one apply may keep failing before its ERROR |
| closings every | 1 minute | how often the leader looks at the open closings |
| closing ask | 30 minutes | between two asks about a closing with no step to take |
| closing step ask | 5 minutes | the same while a step waits for the answer |
| closing ask backoff | 1 hour | the longest wait after asks about a closing that got no document, each twice the one before |
| closing end | 5 minutes to 30 minutes | between two tries to delete a person that the same things keep |
| closing files | 3 minutes | one look at the bucket before a person is deleted |
| orphan sweep | 1 hour | how often the pass sweeps the orphan service accounts, beside the leader's start |
| leader retry | 5 seconds | how often a process that does not lead tries the lock |
| heartbeat | 10 seconds | how often the lock's connection is checked |
| long-poll | 25 seconds | the feed's wait |
| feed backoff | 2 seconds to 1 minute | after a feed call that got no page, or a round that left subs |
| feed silent | 15 minutes | without a page, before the follower's ERROR, the token follower's likewise |
| token long-poll | 25 seconds | the token feed's wait |
| token backoff | 1 second to 5 seconds | after a token feed call that got no page |
| token stale start | 1 hour | a stored token read this old at a leader's first page holds token auth until it has caught up |
| token commit | 1 second | a token page's commit from its receipt, past which it is recorded |
| judge | 1 minute | the token judge's pass when nothing wakes it |
| token ack spacing | 1 second | the least between two token acknowledgements, but after a narrowing or a reset's pass, and for what did not fit the one before |
| token ack every | 1 minute | the most between two token acknowledgements while the token feed runs |
| token ack backoff | 1 second to 30 seconds | after an acknowledgement that was not accepted |
| token usage | 1 minute | the least between two token usage reports |
| lookup | 1 minute | how often the leader looks for lookups due |
| lookup retry | 15 minutes | after a lookup that got no answer |
| lookup backoff | 15 minutes to 24 hours | after a signed answer whose record Wappie cannot use, doubled each time |
| warn | 1 minute | the follower's and the senders' WARN for a run of failures, at most once |
| round failing | 15 minutes | the round's PUTs failing, before its ERROR |
| debounce | 2 seconds | a snapshot after the first change of a run |
| snapshot | 55 minutes | the next snapshot after one accepted |
| snapshot backoff | 5 seconds to 1 hour | after a snapshot that was not accepted |
| labels | 1 hour | a workspace's "contract: snapshot labels" line, at most once |
| snapshot not found | 24 hours | a workspace's snapshot refused `not_found`, before it parks |
| event backoff | 5 seconds to 1 hour | after a batch that got no verdict |
| event scan | 5 minutes | how often every queue is looked at, beside the notices |
| event not found | 24 hours | a queue refused `not_found`, before its rows park |
| event expiry | 29 days | after it occurred, an event not delivered is parked `expired` |
| load retry | 30 seconds | the lazy secret load's wait, at first |
| load retry for | 10 minutes | how long the lazy load waits only that |
| load retry late | 5 minutes | the lazy secret load's wait, after them |
| check feed | 5 minutes | `--check`: the feed's last page |
| check snapshot | 1 hour | `--check`: a workspace's last accepted snapshot |
| check published | 1 hour | `--check`: `published_through` |
| check errors | 24 hours | `--check`: a contract ERROR |
| check round | 15 minutes | `--check`: the round's PUTs failing |
| check parked | 2 minutes | `--check`: a park from before the switch |
| check events | 1 hour | `--check`: a queue with no verdict, or events pending |
| command long-poll | 25 seconds | the command feed's wait |
| command backoff | 2 seconds to 20 seconds | after a command feed call that got no page |
| reset floor | 1 minute | between two resets the command feed or the token feed starts, and between two the entitlements feed starts |
| section debounce | 2 seconds | a numbers section after the first change of a run |
| connection debounce | 30 seconds | a numbers section after a connection that only flipped between online and offline |
| section | 55 minutes | the next numbers section after one accepted |
| section backoff | 5 seconds to 1 hour | after a numbers section that was not accepted |
| section not found | 24 hours | a numbers section refused `not_found`, before it parks |
| pairing look | 10 seconds | how often the pending rows' pairing is compared with the last section sent |
| results backoff | 2 seconds to 1 minute | after a results post that got no answer |
| settings idle | 30 seconds | the longest the executor and the results poster wait without looking |
| run backoff | 5 seconds to 1 minute | after a command's run that failed with a store error; after 5 tries it is answered `rate_limited`, `retry_after` 60 |
| ledger | 30 days | a command's ledger row, from its take, never less and never more |
| ledger trim | 5 minutes | how often the leader trims the ledger (and every process's hourly maintenance) |
| check apply | 10 minutes | `--check`: a stored document, a part of one or a team's closing not applied at enforce; and how long after a document an older answer still counts as one that crossed it |
| closing late | 2 hours | `--check`: an approved closing past its date and not finished |
| check closing | 10 minutes | `--check`: a closed account not recorded, or a closing not confirmed, at enforce |
| check cancelled | 24 hours | `--check`: a closing cancelled while the platform still says closed |
| check forgotten | 1 hour | `--check`: a person forgotten here and still subscribed |
| check commands | 2 minutes | `--check`: the command feed's last page, while settings are read or on |
| check results | 5 minutes | `--check`: the oldest result not delivered |
| check taken | 10 minutes | `--check`: the oldest command with no result |
| check section | 1 hour | `--check`: a workspace's last accepted numbers section |
| behind retry | 5 seconds | `memberships_behind`'s `retry_after` |
| person not found | 24 hours | a person's document refused `not_found`, before it parks |
| resume repair | 10 minutes | a number unpaused this long, before a pause notice its frame left open is marked resumed |
| start bound | 15 seconds | a console resume's or sync now's start, before it is cut |
| failed start wait | 1 minute | after a console sync now's start of a number failed, before this process starts that number for a sync now again |
| check person | 1 hour | `--check`: a person's last accepted document |
| cloud fresh | 2 minutes | Wappie Cloud's heartbeat keeps it fresh, on the database's clock |
| cloud look | 5 seconds | how often the section sender looks at Wappie Cloud's freshness |
| cloud wait | 5 seconds | an installations section whose Cloud document is below its seq, before the sender looks again |
| check cloud again | 5 minutes | `--check`: a `wappie-cloud` row delivered again, open |
| check assistants again | 5 minutes | `--check`: an `ai.*` or `mcp.*` row delivered again, open |
| integrations ended | 90 days | an ended AI integration stays in its workspace's integrations section after it ended, then is left out with no `truncated` |
| connections ended | 90 days | an ended assistant's connection stays in its workspace's mcp section after it ended, then is left out with no `truncated` |
| activity window | 30 days | the mcp section's `activity` counts the outbound ledger this far back from the measure |
| relink window | 160 seconds | WhatsApp's window for a relink's scan, and the most `item_busy`'s `retry_after` says while it pairs |
| relink session | 175 seconds | a relink's pairing session, past the window, so the last QR's end is told from a failure |
| QR ahead | 85 seconds | the furthest a QR's `expires_at` is sent ahead of Wappie's clock (the kit's 90 seconds less 5 for the platform's clock) |
| pairing hold | 3 minutes | after a relink's first QR the platform takes no more of its QRs (`accepted: false`) |
| entitlements long-poll | 25 seconds | the entitlements feed's wait |
| entitlements backoff | 2 seconds to 1 minute | after an entitlements feed call that got no page |
| entitlements silent | 15 minutes | without an entitlements page, before the follower's ERROR |
| ack every | 1 second | the least time between two acknowledgements that are not urgent |
| ack at least | 1 minute | the most time between two acknowledgements while the feed runs |
| ack failing | 10 minutes | the acknowledgements failing, before their ERROR |
| GET backoff | 5 seconds to 1 hour | after a GET computed now that got no document |
| GET pace | 10 seconds | between two GETs a bad document whose `workspace_id` cannot be read made due |
| timeline look | 30 seconds | how often the steps whose time came are logged |
| cap look | 1 minute | how often each workspace's total is compared with its `cap_bytes` |
| entitlements idle | 30 seconds | the longest the acknowledgement and the GETs wait without looking |
| trial retry | 10 minutes | between two opens of a `K_app` that is absent or does not open |
| trial poll | 1 minute | how often `wappie-api` reads the key's state beside its notices |
| trial error | 1 hour | between two ERRORs of a `K_app` that does not open or is retired |
| catch-up daily | 24 hours | the codes' catch-up while the key is usable, beside its becoming usable |
| catch-up pace | 300 milliseconds | between two of the catch-up's events |
| link GET wait | 10 seconds | the longest a pairing's link check awaits the GET it asked |
| move check | 5 seconds | a move's GET and link check together, before its transaction |
| link fresh | 1 hour | the freshness past which a link or a move asks the GET first |
| check entitlements feed | 15 minutes | `--check`: the entitlements feed's last page, while observing |
| check acknowledgement | 10 minutes | `--check`: the last acknowledgement accepted, while observing |
| check GET | 10 minutes | `--check`: a workspace with no document since its GET was due |
| check freshness | 24 hours | `--check`: a workspace's document's freshness |
| usage look | 1 minute | how often each workspace's usage triggers are looked at |
| usage floor | 6 hours | the longest between two usage reports of a workspace |
| usage coalesce | 15 minutes | the 1 % trigger's least time between two reports |
| usage backoff | 5 seconds to 1 hour | after a usage report that got no answer |
| usage invalid | 1 hour | a usage report refused `invalid_request`, before it goes again |
| usage crossing | 1 minute | a crossing's deadline, past which a report is late |
| usage after | 10 minutes | a `usage_after`'s deadline, past which a report is late |
| usage kept | 8 hours | a usage report sent, kept after its `measured_at`, then deleted by the next send or the hourly maintenance, whatever the modes (0068) |
| check usage | 375 minutes | `--check`: a workspace's last usage report, while usage is on |
| check token feed | 5 minutes | `--check`: the token feed's last page |
| check token published | 1 hour | `--check`: the token feed's `published_through` |
| check token held | 5 minutes | `--check`: token auth held since the token mode's switch |
| check token acks | 5 minutes | `--check`: the token acknowledgement failing |
| check token usage | 15 minutes | `--check`: the token usage report failing |
| check token commit | 1 hour | `--check`: how far back a slow token commit is told |
| stop record lock | 5 seconds | `tokens suspend` and `tokens lift`: the wait for the stop record's lock |
