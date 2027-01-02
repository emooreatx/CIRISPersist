# The sealed keys of rooms and calls: what a host does with each error

For a host that calls `Engine::open_mls_state(path)`, as CIRISEdge and CIRISServer do. On the new store (feature `ceg`) the keys are in the
engine's own store, apart for each path, and no file is made at `path`. A SQLite file of an earlier release that is there is taken over by the first open.
How it works is at the head of `src/store/ceg/tables/sealed_pairs.rs`.

**Four rules.**

- An error never means "there are no keys". Do not begin anew on one, and do not go on with an empty state in memory as if the device had no rooms.
- Nothing is lost by an error: what is refused is not changed, so the same call can be made again. (The one exception is a deletion that the host has ordered and that is not at its end: `sealed_file_not_deleted`.)
- **Do not take the file at `path` away to be rid of an error.** Where nothing else tells of a store, a path without a file is a new one, and it opens empty. The table says where moving the
  file is right. Put nothing else there either.
- Deleting the file at `path` does not delete the keys that are in the store. `Engine::delete_mls_state(path)` does.

**How to tell them apart.** They are `KVError::Backend(text)`, and `text` begins with the name and a colon (`to_string()` puts `encrypted-kv: backend error: ` before it). Compare the name, not the words behind it. A text
without such a name is a fault of the store or the disk: show it, and open again later. Hand it on to
whoever shows the error: one word for all of them hides what has to be done.

## At the open

| Name | What happened | What the host does |
|---|---|---|
| `sealed_file_in_use` | Somebody else has the old file open: another process, or an older release that still runs. | Close that one, and open again. |
| `sealed_move_full` | The disk became full while the old file was taken over. The file is still the one in use. | Make room, and open again. It goes on. |
| `sealed_file_not_deleted`, `sealed_file_shared` | A deletion was ordered, was cut off, and cannot go on by itself: the text says why. (`sealed_file_in_use` and `sealed_file_unread` can say this too.) | See "If it is cut off" below. When the deletion is at its end the path opens empty. |
| `sealed_store_not_begun` | The store could not be written: a full disk, a fault of the disk. | Look at the reason in the text, and open again. |
| `sealed_file_unread` | The old file, or what is at its path, could not be read: no right to it, a folder, a link to a volume that is not there, no SQLite file, or a database of somebody else, which is not touched. | Put that right, and open again. If the file is lost for good: take away the folder or link that stands there, and call `delete_mls_state`; while it is there, that refuses too. |
| `sealed_file_damaged` | SQLite finds the old file damaged, or the record that tells the right key is missing in it. Nothing was taken from it. | Put a good copy of the file there, and open again. Keep the damaged one for somebody to look at. If there is no good copy: `delete_mls_state`. |
| `sealed_move_differs` | What was copied is not what the file has. This should not happen. The file is still the one in use. | Open again. If it stays, report it, and keep the file. |
| `sealed_file_put_back` | The keys are in the store, and at the path is a file that is not what is left of their move: an old copy put back, or a file that another store moved. | **Do not call `delete_mls_state`: it deletes both.** Move the file away, and open again: the store opens with the keys it has. |
| `sealed_file_gone` | The old file went away while it was being copied. The store has only a part. | Put the file back, and open again. If it is lost: `delete_mls_state`. |
| `sealed_store_gone` | The file says that its keys were moved, and this store does not have them: another store, or an older copy of it. | Bring back the store that belongs to the file. If it is lost: `delete_mls_state`. |
| `sealed_store_damaged` | The keys are here, and the record that tells the right key is lost, with its copy. | Bring back a copy of the whole store, if there is one. If not: `delete_mls_state`. |
| `sealed_store_deleted_elsewhere` | The host has deleted this path's store by another path, after the folder had moved. The text says when. Its keys are gone. | If the path is used still: `delete_mls_state` for it too, and it begins anew. If not: nothing. |
| `sealed_store_of_a_copy` | The main store was put back from a copy, and these keys came with it, or are in a file that the newer store had moved. They are older than the rooms. | Judge the copy, and call `Engine::copy_was_judged`. Or `delete_mls_state` for this path alone, at once. See "A copy of the main store". |
| `sealed_store_unsure` | Nobody can tell whether this path had keys: records of the store were lost or are damaged, or the store's folder has moved. | See below. |

**`sealed_store_unsure` after a loss.** The store has lost records (`News::records_lost`), and that of this path may be among them. This does not pass by itself: from then on every path that the
store does not know is refused, also one that never had keys. In this order:

1. If there is a copy of the whole store from before the loss, bring that back instead.
2. **Open every path that the host knows.** A store whose record is lost and whose emptied file is still at its path is found by that file, and is whole again.
3. For a path that is still refused: **one call of `delete_mls_state` opens it again.** If it had keys, its rooms have to be joined anew. If it was never used, the call costs nothing. It takes no other
   path's keys.
4. Only if the keys that nobody can name are given up, for every path: `delete_unnamed_mls_states` (below). From then on no path is refused for this loss.

It can also come without a loss, where all files have moved together and the host has several of one name (`r1/s.db`, `r2/s.db`): a new `r3/s.db` is refused until `r2/s.db` was opened. So open the
known paths first, then new ones. Do not delete anything for it.

Not by a name, but by the kind of `KVError`:

| Kind | What happened | What the host does |
|---|---|---|
| `ContentKeyMissing` | The content master is missing at the moment. | Wait or bring it back (`Engine::bring_back_content_master`). **Never `delete_mls_state`**: the keys open again when the master is back. |
| `ContentMasterMadeAnew` | The master was lost, and the host has ordered a new one. The keys are under the old one. | If the old master can still be found: `Engine::bring_back_content_master`. If it is gone for good: `delete_mls_state`. |
| `HardwareCustodyUnavailable` | The key in the device's hardware cannot be reached. | Try again later. Only if the hardware is replaced or wiped for good: `delete_mls_state`. |
| `WrongPassphrase` | The keys are there, and under another key than this device has: the file or the store of another device. | Bring the two together that belong together. |

## While it is open

| Name or kind | What happened | What the host does |
|---|---|---|
| `sealed_store_deleted` | The store was deleted by `delete_mls_state`, and this handle is an old one. | Drop the handle, and open again. |
| `KVError::AuthFailure` | One pair is damaged, or lies in another one's place. The others are well. | That room has to be joined anew. Delete the pair or write over it. It is not "there is none". |

## `Engine::delete_mls_state(path)`

**It is right** when the keys cannot be had any more, as the tables say, and when a person wants them gone: leaving for good, wiping a device. It needs no key. Persist never calls it by itself.

**What it deletes.** Only what is known to be this path's: the store whose record names the path, or that the mark in the file at the path names; and that file, with what SQLite has beside it, and a link that
led to it. A store is found by the whole path, and else by the way from the engine's folder to it, for an app's folder can move. Where the store had been opened by other paths before, each of those is
`sealed_store_deleted_elsewhere` from then on, and never empty.

**Where nothing is known to be this path's, it deletes no keys.** It writes down that the host has said that this path has none, so the path opens. An empty file there stays as it is.

Any other file stays as it is, to the last byte (`sealed_file_unread`), and so does what is beside it: a journal of somebody's write that was cut off is not played back. An open does not touch such a file
either. One file of ours looks the same: one whose tables are only in its write-ahead file. No release of Persist makes one, but another program that was used on the file can. Open it once, and then delete it.

**What it answers**, `MlsStateDeleted`:

- `was_there`: whether there was anything of this path. Both are good: after either one the path begins empty. It never speaks of another path's store.
- `without_record`: so many stores were left of which nobody can say whose they are, for their records are lost. This path's old keys may be among them: they are sealed, and only who has the master can
  read them. `News::unfinished` has them as `sealed_pairs_without_record`. If it is not 0 and the keys have to be gone: the next section.

**If it is cut off** (the process ends, the power goes), nobody has to call again. The order is written down before the first byte goes, and the next start of the engine goes on with it, and so does each open and
each deletion of a path. Until it is at its end the path does not open, and `News::unfinished` has `sealed_pairs_being_deleted`. For that time the store's files have the path in clear, and the file's
old bytes can be there still. If the whole folder of the app has moved meanwhile, it goes on there. (In one short moment, when the file is gone
and that is not written down yet, it waits instead: `delete_mls_state` for the path, as it is now, ends it.)

Without a new call it takes only the file that was ordered to go: all its bytes are as they were, or it has the number that the deletion wrote into it before it took anything away. Where that is not certain nothing is touched, the deletion
waits, and the open says `sealed_file_not_deleted`:

| What has changed before the next start | What the host does |
|---|---|
| The folder of the file is not there, as with a volume that is mounted later | Mount it, and open again: it goes on. If the volume is lost for good: `delete_mls_state` for the same path |
| At the path is another file now (an old one was put back, or something else) | If that one is not to go: move it away, and open again. If it is to go too: `delete_mls_state` for this path |
| The path was a link, and the link is gone or leads elsewhere | `delete_mls_state` for the same path, or for the file itself if the link leads elsewhere |
| The engine's folder alone has moved, and not the file | `delete_mls_state` **for the path that was ordered to go, where it was then**. Not for the path of a file that lies beside the folder now: that one is another file, and the call would delete it |

So a new call is a new order: whatever is ours at that path goes. And a file put back with just the same bytes as the one that was to go is that file, and is wiped with the rest. A volume that is missing can only be seen where its folder is missing:
a mount point that is there and empty looks as if the file had been wiped. So mount the volumes before the engine starts.

If the folder of a file is not there at the time of the order itself, the store is deleted and the file is not. An old file that was never taken over would then open with its keys when it comes back. Mount it first, or call again when it is there.

**What is lost.** The keys, for good: no backup in the store, no undoing.

- The device is out of every room and call whose keys were there. **Each room has to be joined anew**: a member who can adds the device again. The call tells nobody, so the host sees to that.
- What was sent to a room and not opened yet can not be opened with these keys any more, and what is sent before the device is added again is not for it.
- If the host kept something else at that path, that is gone too. CIRISServer keeps its sessions in such a store: who was remembered has to sign in again.

So ask a person before it, except where nothing was ever kept at the path.

**Its own errors.** With all but the last nothing was deleted.

| Name or kind | What happened | What the host does |
|---|---|---|
| `sealed_file_in_use` | Somebody else has the file open. | Close that one, and call again. |
| `sealed_file_shared` | The file also has tables of somebody else. | Take them out, or name the right path. |
| `sealed_file_unread` | The file cannot be looked at, or nothing says that it is a store. | If it is not needed, take it away. |
| `sealed_file_copied` | The file is a copy of what is left of another path's store, and that path has its own still. | To be rid of the copy, take it away: it has no keys. To delete the store, call with its own path. If this path is the original and a copy of it was opened since: open this path once, and call again. |
| `sealed_store_unsure` | The file leads to a store whose record is lost. It may be a copy, and only the record could tell. | Open every path that the host knows, the originals first: that writes the record anew. Then call again. If none of them opens and the keys are given up: take the file away, and call `delete_unnamed_mls_states`. |
| `KVError::InvalidArgument` | The path is the engine's own store. | Name another one. |
| `sealed_file_not_deleted` | The file could not be overwritten or deleted. The keys in the store are still there, but **the file may be damaged now, or some of it gone**. | Put the cause right. The next call or the next start goes on. |

A handle that is open at the time fails from then on: `sealed_store_deleted`, and on SQLite an error of SQLite's.

## `Engine::delete_unnamed_mls_states()`

**Before it: open every path that the host knows.** A store whose record is lost and whose emptied file is still at its path is whole again after that, and is not deleted here. **What this call deletes does not come back.**

It deletes every store that has no record that can be read, in one commit: the keys in them can be those of any path. A store that a handle has open at the time is not among them: Persist knows its path by the handle, and writes its record anew.
So does each open and each deletion of any path. **Do not close a handle that works to call this**: for a store that began here, and never had a file, that handle is the last thing that knows the path. And it is the host's word that the loss is judged. From then on a path that the store does not know begins
empty again, and is not `sealed_store_unsure` any more, **also a path that had keys**. If more is lost later, that is a new loss, and it begins again.

It is right for a device that is to be wiped (call `delete_mls_state` for each path first, then this), and where `without_record` is not 0 and nobody wants those keys back. Persist never calls it by itself. A path that is refused
because files have moved stays refused: that is no loss, and opening the known paths ends it.

It answers `UnnamedMlsStatesDeleted`: how many `stores`, and how many `pairs` were in them. Each store has one pair of its own, by which the right key is known, so a store that was never used counts as one. Two zeros are good: there were none, and the
loss is judged all the same.

## A copy of the main store

What `Engine::copy_store` makes **has these keys, as they were at that moment**, for they are in the store itself (`COPY.md` has the rest). The files at the paths are not in it. Where the node has a software key, who has the copy can read them.

**When a copy is put back, its keys are older than the rooms**: what was sent since used some of them, and to go on with them would use those a second time. So:

1. **They do not open.** Each open of such a path says `sealed_store_of_a_copy`, at every start, until the copy is judged. `News::from_a_copy` counts them in `room_states_held`. Do not work around it.
2. **`Engine::copy_was_judged()` deletes them all.** From then on their paths begin anew, and `room_states_deleted` says how many it were. **Have the device added to those rooms again.** Keys that were no room's, such as sessions, are gone too.
3. `delete_mls_state(path)` does the same for one path, without waiting for the rest.

What a host finds at its paths after a start on a copy:

| The path | What the open gives |
|---|---|
| had its store when the copy was made, also if that was deleted since | `sealed_store_of_a_copy` until the copy is judged, then empty |
| its old file was taken over after the copy was made | `sealed_store_gone`: the emptied file is there, and its keys are only in the newer store. `delete_mls_state`, and it begins anew. If the file could not be emptied: `sealed_store_of_a_copy`, also when the copy is judged, and the same call |
| got its store later, without a file | **It opens empty**, and nothing says that there was one. The device has to be added to those rooms again too |
| its old file was not taken over yet | The file is taken over, as at any first open |
| is new | It opens. What is made on the copy is not of the copy, and stays when it is judged |

The store writes down at the first start which keys came with the copy, before any path opens. If both copies of that record are damaged before the copy is judged, every store that is there then counts as one that came with it.

If a state had been moved from a SQLite file, what is left of that file goes at the next open of its path: where it is only the host knows. Until then `News::unfinished` has `sealed_pairs_being_deleted`. So open every path once after `copy_was_judged`.

**A folder that was copied by other means than `copy_store`**, or a snapshot of the whole machine, looks like the store itself, and these keys open. Who puts one back calls `delete_mls_state` for every path of rooms and calls before anything is sent.

## Files that the host itself has open

**A path given to these calls must not be a database that the host has open itself**, through a SQLite of its own in the same process. Each call reads the file before it lets SQLite open it, and on Linux and macOS the closing of any handle of a file takes away the
locks that this process has on it, also those of the host's SQLite. Then two can write at once, and the file can be damaged. SQLite cannot notice that. Between Persist's own connections it cannot happen: every look at such a file and every connection to it is made under one lock of
the process, and a look closes its handle before SQLite opens the file. An open handle of `open_mls_state` has no file open. (By reading; no test can show that it never happens.)

A file with our tables and one of the host's is refused (`sealed_file_shared`). One case is not seen: a write that takes the host's last table out of such a file, and that was cut off. Then the file looks like ours alone, and a deletion takes it. No
file of ours was ever shared like that.

## Good to know

- **The emptied file** stays at the path, a few kilobytes without keys. It keeps an older release from beginning an empty store there. It can go when nobody will go back to one. The store opens without it.
- **A file that could not be emptied** still has its keys, sealed: where the store's volume does not keep syncs, and where pairs were lost in the store. The log says so. What the host deletes later can still be in that file: the move is tried again about once a minute while pairs change, and at each open. A change never waits for it.
- **Where the emptied file is** stands in the store only sealed, and a copy of that file opens it. That is how a copy is told from the file itself.
- **A file of 63.11.0 or earlier** needs nothing but its first open. That it is ours says its table, by name and columns, and then the pair in it that tells the right key: that one has to open under this device's master before a byte of the file is changed. From then on it says so by its mark.
- **Nobody waits long for a deletion that is held up.** A start tries each once, and does not wait for who has a file open. An open waits about two seconds, and only for a deletion of its own path.
- **Not tested:** Windows, macOS and phones; two processes on one store; a path that is no valid text; a power cut in the middle of a deletion, other than by ending the process.
- **Against somebody who can write the store's files** the seal keeps the keys secret. It does not stop an older value of a pair from being put back.
