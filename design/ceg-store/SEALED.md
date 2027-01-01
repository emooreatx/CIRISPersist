# The sealed keys of rooms and calls: what a host does with each error

For a host that calls `Engine::open_mls_state(path)`, as CIRISEdge and CIRISServer do. On the new store (feature `ceg`) the keys are in the
engine's own store, apart for each path, and no file is made at `path`. A SQLite file of an earlier release that is there is taken over by the first open.
How it works is at the head of `src/store/ceg/tables/sealed_pairs.rs`.

**Four rules.**

- An error never means "there are no keys". Do not begin anew on one, and do not go on with an empty state in memory as if the device had no rooms.
- Nothing is lost by an error: what is refused is not changed, so the same call can be made again. (`sealed_file_not_deleted` is the one exception.)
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
| `sealed_store_not_begun` | The store could not be written: a full disk, a fault of the disk. | Look at the reason in the text, and open again. |
| `sealed_file_unread` | The old file, or what is at its path, could not be read: no right to it, a folder, a link to a volume that is not there, no SQLite file. | Put that right, and open again. If the file is lost for good: take away the folder or link that stands there, and call `delete_mls_state`; while it is there, that refuses too. |
| `sealed_file_damaged` | SQLite finds the old file damaged, or the record that tells the right key is missing in it. Nothing was taken from it. | Put a good copy of the file there, and open again. Keep the damaged one for somebody to look at. If there is no good copy: `delete_mls_state`. |
| `sealed_move_differs` | What was copied is not what the file has. This should not happen. The file is still the one in use. | Open again. If it stays, report it, and keep the file. |
| `sealed_file_put_back` | The keys are in the store, and at the path is a file that is not what is left of their move: an old copy put back, or a file that another store moved. | **Do not call `delete_mls_state`: it deletes both.** Move the file away, and open again: the store opens with the keys it has. |
| `sealed_file_gone` | The old file went away while it was being copied. The store has only a part. | Put the file back, and open again. If it is lost: `delete_mls_state`. |
| `sealed_store_gone` | The file says that its keys were moved, and this store does not have them: another store, or an older copy of it. | Bring back the store that belongs to the file. If it is lost: `delete_mls_state`. |
| `sealed_store_damaged` | The keys are here, and the record that tells the right key is lost, with its copy. | Bring back a copy of the whole store, if there is one. If not: `delete_mls_state`. |
| `sealed_store_unsure` | Nobody can tell whether this path had keys: records of the store were lost or are damaged, or the store's folder has moved. | See below. |

`sealed_store_unsure` needs somebody who knows. If the host's own records say that this path was never used, or a person says that its keys can go, call `delete_mls_state`:
that is the word that it begins anew, and keys of other paths stay. If the store's folder has moved, first open the other paths that the host uses: that can settle it. If the path has to have
keys, bring back a copy of the store from before the loss.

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

**It is right** when the keys cannot be had any more, as the tables say, and when a person wants them gone: leaving for good, wiping a device. It needs no key. It deletes the
keys of this path in the store, and the file at the path with what SQLite has beside it. Keys of other paths and everything else in the store stay. Persist never calls it by itself.

**What is lost.** The keys, for good: no backup in the store, no undoing.

- The device is out of every room and call whose keys were there. **Each room has to be joined anew**: a member who can adds the device again. The call tells nobody, so the host sees to that.
- What was sent to a room and not opened yet can not be opened with these keys any more, and what is sent before the device is added again is not for it.
- If the host kept something else at that path, that is gone too. CIRISServer keeps its sessions in such a store: who was remembered has to sign in again.

So ask a person before it, except where nothing was ever kept at the path.

**Its own errors.** `sealed_file_in_use`, `sealed_file_unread`: as above, and nothing was deleted. `sealed_file_shared`: the file also has tables of somebody else, and nothing was deleted; the
host takes its own out, or names the right path. `sealed_file_not_deleted`: the file could not be overwritten or deleted, as on a volume that is read only; the keys in the store are still there, but
**the file may be damaged now, or some of it gone**; put the cause right and call again. `KVError::InvalidArgument`: the path is the engine's own store.

It answers `true` if there was anything to delete, and `false` if not; both are good.

## Good to know

- **The emptied file** stays at the path, a few kilobytes without keys. It keeps an older release from beginning an empty store there. It can go when nobody will go back to one. The store opens without it.
- **A file that could not be emptied** still has its keys, sealed: where the store's volume does not keep syncs, and where pairs were lost in the store. The log says so. What the host deletes later can still be in that file.
- **Against somebody who can write the store's files** the seal keeps the keys secret. It does not stop an older value of a pair from being put back.
