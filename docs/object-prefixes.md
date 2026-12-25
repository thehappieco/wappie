# Objects a move leaves under another workspace's prefix

An attachment's object key starts with the workspace that stored it:
`WORKSPACE/ab/abcd…` (`media.ObjectKey`). [Moving a number to
Personal](device-personal-transfer.md) changes the workspace of its rows and
not the keys, so its objects stay under the prefix of the Team it left, S,
while the rows that name them are in Personal, T. A prefix therefore does not
say who owns an object. Only the rows do.

| Part | State |
|---|---|
| The data check accepts a recorded move | built |
| `reset` no longer suggests emptying a workspace's prefix | built |
| [A keep list](#the-keep-list) for objects nothing may delete | proposed, needs a migration |
| [Moving the objects to T's prefix](#the-re-prefix) | plan only, after the console redirect, a release of its own |

## Three kinds of object under S's prefix

1. **Named by S.** Ordinary.
2. **Named by T, through a recorded move.** Live files of T. Nothing of S names
   them, so a check of S alone sees objects no row names.
3. **Named by no row in any workspace.** The pilot has some, from its first
   import. They stay until the owner says otherwise in their own words.

Kinds 2 and 3 look the same from S. So nothing may ever delete by prefix, or
delete "what S does not name".

## How a move is recorded

`TransferPersonal` is the only code that changes a number's workspace. In the
same transaction it writes `device_transfers` (0036): the number, S, T, who and
when. Both workspaces can read the row under row-level security. That record is
enough for the data check, so the interim change has no migration.

The check uses the pair S → T, not the number. A workspace stores a file once,
so another of T's numbers that receives the same file names the object the move
brought (`AdoptExisting`), and that key is as legitimate as the first.

Two limits:

- **The record goes with the number.** `device_transfers` cascades when the
  number is purged. The purge deletes its objects too, but one whose delete
  failed, or one another of T's numbers adopted, is then under S's prefix with
  no record, and the check reports it again. That is a false alarm, not a
  loss. The keep list's migration can end it, with a table of pairs that has
  no foreign key to `devices`.
- **One step only.** A move goes from a Team to a Personal, and a Personal
  cannot be a source, so no number moves twice. A later kind of move that
  allows it must carry the earlier record along. Until then a key two moves
  away stays a problem.

## What each part does with these keys

| Part | Kind 2: moved | Kind 3: no row |
|---|---|---|
| Data check | Accepted on both sides, and still read, hashed and measured | A problem, as before (`not_in_database`) |
| Orphan pass | Not selected: it lists T's `storage_objects`, and T's `media` names the key | Not selected: it lists rows, never the bucket |
| Retention, reset and purge of S | S has no row for the key, so nothing happens | Not reached: they take keys from `media` |
| Retention, reset and purge of T | Deletes the object once T's last reference goes and no other workspace claims it, as it should: the prefix plays no part | Not reached |
| Migrations | None deletes an object. One that touches `storage_objects` must not drop T's claim | No row to touch |

`TestAMovedNumbersObjectsAreNoOrphans` holds the orphan pass and
`DeleteObject` to this, for both kinds and both workspaces.

### The gap in kind 3

A kind 3 object has no row today, but one can appear. If a number in S receives
a message whose file is, byte for byte, one of these objects, the worker
downloads it, reserves the same content-addressed key and writes the same
bytes. The object now has a row. When that message is later deleted, by
retention, a reset or a purge, `DeleteObject` removes the object like any
other. A probe of the store confirmed it.

This needs the same encrypted file to arrive again in S, so it is unlikely, and
no datacheck change opens or closes it. But "never without the owner's yes" is
a guarantee, and today's code does not give one. The keep list does.

## The data check

Two counters are new in each workspace's object set, and left out when zero, so
a database with no move gives the manifest it gave before:

- `named_elsewhere` (S): the part of `not_in_database` that T names through a
  recorded move.
- `outside_recorded` (T): the part of `outside_prefix` that lies under the
  prefix of a workspace a number came from.

`not_in_database` and `outside_prefix` keep their meaning and their values, so
an expected set pinned on them still matches. Only the problem count changes:
the recorded part no longer counts, and `-strict` no longer fails on it.

Accepting a key is not skipping it. Before this change the check left keys
outside the prefix out of its merge, so a lost object of a move went unseen.
Now each one is looked for:

- gone from the bucket: `missing`, in T's set;
- other bytes or another size: `hash_mismatch` or `size_mismatch`;
- no `storage_objects` row in T: `no_storage_row`. That row is the claim that
  stops S from deleting the object.

A check of T alone (`-workspace T`) reads the moved objects one by one, since
its listing does not reach them. `-sums` and `-sizes` still hold only what is
under the listed prefix.

Still a problem: a key under another workspace's prefix with no recorded move,
and every kind 3 object. `-strict` on a bucket that has kind 3 objects
therefore still exits 3, until the keep list exists.

**Before the release that carries this**, confirm the record on the server,
read-only: as each side of the move, `device_transfers` must hold the pair.
Without it the check changes nothing and still reports the keys.

## The keep list

A proposal, for the owner's side to accept before anyone builds it. It should
land before the re-prefix, which is the first thing that deletes under S's
prefix.

- **Table** `kept_objects(object_key PRIMARY KEY, reason, kept_at)`, with no
  foreign key, so no workspace's or number's deletion empties it.
- **`Storage.DeleteObject`** is the one path from the server to a physical
  delete. Under the object lock it already takes, it reads the list. For a
  listed key it releases the workspace's claim, as it does when another
  workspace holds one, and never calls the bucket.
- **Adding** takes the same lock, so a delete in progress ends first. The
  operator's command reads the keys from a file, and refuses one the bucket
  lacks or a row names.
- **Removing** is a separate command that names each key and records whose yes
  it was. Nothing else removes one, and no command takes a prefix.
- **The data check** counts them apart (`kept`) and as no problem, and a kept
  object that is missing or altered as one. Then `-strict` can pass.
- **Kits** that delete from the bucket directly do not go through
  `DeleteObject`. Their rule: only from a list of keys, never a prefix, after
  subtracting the keep list and every key any workspace's rows name.

Tests: a kept key survives the whole path of the gap above (received again,
then deleted by retention, by a reset, by a purge and by the orphan pass); a
key added while a delete holds the lock; the workspace's charge is released;
deleting the workspace leaves the list; the add command's refusals.

## The re-prefix

Not before the console redirect, and in a release of its own. **Nothing here is
built.** It copies each kind 2 object to T's prefix, points T's rows at the
copy, and only then deletes the old key. The new key is the old one with T in
place of S.

The run keeps a list, one line per object: old key, new key, size, SHA-256 and
the step reached. Every step reads it, and it is the only source of what may be
deleted.

### Order

1. **Snapshot** of the database and the bucket, checked, with its copy off the
   machine. Then a manifest and `-sums`.
2. **List.** T's keys under S's prefix through the recorded pair, from
   `storage_objects` and `media`. The count must equal the check's
   `outside_recorded`, and no key may be on the keep list. Stop on either.
3. **Copy** each object to its new key, never over an existing object with
   other bytes. The disk must have room for a second copy of all of them.
4. **Verify** each copy by reading it back in full: its SHA-256 and size must
   equal the old object's and, for a content-addressed key, the key's own name.
5. **Switch the rows**, with capture and workers stopped
   ([maintenance start](deployment.md#maintenance-start)). First list again and
   put anything new through 3 and 4. Then, in one transaction under T's lock,
   set `media.object_key`, insert the new `storage_objects` rows and delete the
   old ones.
6. **Check** the manifests before and after, still in maintenance. A failure
   goes back (below). Only a pass lets the server start.
7. **Delete the old keys**, later and on the owner's yes to the list. Each key
   must be on the list, not kept, named by no row and claimed by no workspace,
   and its copy must verify again right then. Never by prefix.
8. **Final check.** `named_elsewhere` and `outside_recorded` are 0, and under
   S's prefix exactly the kind 3 objects remain, equal to the pinned list by
   key and hash.

Between 5 and 7 the old objects have no row, exactly like kind 3. The run's
list is then the only thing that tells them apart, so it is copied off the
machine before the switch.

### What the switch must respect

- `storage_objects` refuses a changed key (0037): insert and delete, in key
  order, so the object locks are taken as everywhere else.
- `media` refuses writes for a deleted number outside the quarantine scope
  (`WS002`). A number waiting for its purge has objects too.
- Both claims exist for a moment. Without `app.storage_reconcile`, as
  `TransferPersonal` sets it, a workspace near its limit would refuse the
  switch. T's totals must be the same before and after.
- For a content-addressed file the new key equals `media.content_key`, so the
  orphan pass sees it as referenced from the moment it has a claim.
- If S still claims an old key, its delete waits for S, as `DeleteObject`
  already ensures. T still gets its copy.
- The media row digest covers `object_key`, so today's `compare` would report
  every moved row. Allowing the whole digest to differ would hide real damage.
  So, before the run, `object_key` leaves the row digest for a digest of its
  own, with a second one over the key without its workspace. A new
  expectation, `re-prefix`, declares only the first digest, the object sets
  and the two counters. The second digest, and all else, must stay equal. That
  changes the manifest's format.

### Going back

- Before 7: the reverse switch from the same list. The old objects are still
  there. The copies are then deleted by the list.
- After 7: copy back from the new keys, verify, and switch back. The snapshot
  is the last resort, since it loses what arrived after it.

### Tests

| Test | Holds |
|---|---|
| Whole run on a seeded move | Every attachment opens before, during and after; manifests pass `re-prefix` |
| Stopped after each step, then run again | It ends the same, with nothing copied or deleted twice |
| A copy with other bytes, short, or missing | The switch refuses, and no row changes |
| A new key that already holds other bytes | The copy refuses |
| Kind 3 objects beside the moved ones | Same keys and hashes after every step, and after a second run |
| A key both S and T claim | T gets its copy; the old object stays until S releases it |
| A file another of T's numbers adopted | Every row that names the old key is switched |
| A number waiting for its purge | Switched, and its later purge deletes the new objects |
| T at its storage limit | The switch passes, and the totals do not change |
| A message deleted between copy and switch | Its old object is deleted once, and its copy is removed by the list |
| A file received between copy and switch | The second listing catches it |
| The orphan pass at every step | It selects no old key, new key or kind 3 object that is still needed |
| The delete step given an unlisted, kept or named key, or a prefix | Refused |
| The way back, before and after the delete | The manifest equals the first one |
| One field changed in one media row during the switch | `compare -expect re-prefix` fails |

A rehearsal on a restored copy of the snapshot comes before the server, with
the time and disk it took.
