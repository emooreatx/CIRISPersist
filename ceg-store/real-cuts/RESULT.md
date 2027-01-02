# What the power cuts showed

## Since then: the store has a way round f2fs

`src/files/f2fs.rs` makes f2fs write a checkpoint with each sync. All below this section is from before that. Both on f2fs as the kernel has it,
each cut that showed nothing wrong also cut a second time, three times over:

| what | runs | one cut | a second cut | lost syncs, both |
|---|---|---|---|---|
| store, with the way round | 407 | 0 of 162,614 | 2 of 487,842 | 2 |
| SQLite `FULL` | 497 | 71 of 198,619 | 26 of 595,644 | 48 |
| store, an earlier run with other seeds | 224 | 0 of 89,193 | 0 of 267,579 | 0 |
| SQLite `FULL`, in that run | 250 | 55 of 99,902 | 20 of 299,541 | 33 |

"Lost syncs": wrong disks with the same seed and the same checkpoint before the first cut are counted as one. Nine of SQLite's 26 do not open. Of four
of them the place is known: before the first row was confirmed. The other 17 miss confirmed rows.

**The two of the store after a second cut** are fault 2, and no way round it is known. In both the mount's recovery wrote the inode of one file over that of another, in the
chain it had just read, and the cut tore that block of 4096 bytes between two sectors. f2fs has no checksum there, so the next mount took the mixture for an inode. With
whole blocks the store had nothing wrong. Of SQLite's 26 disks 14 have such a torn block and 12 have none.

Both were opened again, and **neither loss is silent**:

- One had the log of the statements lost whole. The store does not open: "the log of statements is lost whole. It can be begun anew (`begin_lost_anew`), and its files are set aside". With that
  leave it opens, says `statements_lost` and `BegunAnew`, names the file it set aside, and says all of it again at the next open. So a host knows that it has to fetch again.
- The other had a damaged index. The store opens, says so (`index_broke`), and has made it again from the log. Nothing is missing, and `check` finds nothing.

**What it takes:** a drive that tears inside a block of 4096 bytes, and a second cut in the recovery of the first. What phones have: Linux takes a block of 512 or 4096 bytes from an eMMC card, as the card
says (`drivers/mmc/core/mmc.c`, 6.12), and UFS says its own. A mail on QEMU's list says that UFS 4.1 allows none below 4096; the standard itself was not at hand. A device that reports 512 may tear
there as far as the system knows. What either promises for 4096 bytes when the power goes was not found.

**What a commit costs** (a row of 300 bytes with 2 names and 7 keys, a new store in a file on a runner's disk, 1,500 commits, three rounds):

| | at the middle | KB written | writes | flushes |
|---|---|---|---|---|
| store, ext4 | 0.72 to 0.91 ms | 29 | 4.4 | 2.2 |
| store, f2fs with the way round | 0.76 to 0.80 ms | 38 | 7.7 | 3.3 |
| store, f2fs, folder syncs left out | 0.50 to 0.51 ms | 19 | 4.5 | 1.1 |
| SQLite `FULL` with 7 indexes, ext4 | 0.30 to 0.33 ms | 49 | 2.7 | 1.5 |
| SQLite `FULL` with 7 indexes, f2fs | 0.24 to 0.25 ms | 45 | 2.5 | 1.0 |

ext4 is not touched by the way round. **The flushes are the number to look at:** that runner's own disk is mounted without barriers, so a flush costs
next to nothing there. On a phone each costs something, and no phone was measured. Another runner gave times half as long again, and SQLite's three times as long.

**The same state in other works**, second cuts included where not said otherwise. The bare file layer on f2fs: 0 of 84,916; with writes of 28 KB and more, where
f2fs puts the block at the old end of the file somewhere else: 0 of 116,681. The store with `fsync_mode=nobarrier`: 0 of 21,841, but see the section on that mode. ext4: 0 of 29,162, xfs: 0 of 7,731, btrfs: 0 of 9,290.

**The folder syncs are guarded now, on f2fs:** without them the store had 89 wrong of 25,228, one cut each. On ext4, xfs and btrfs it still
shows nothing, and there is a reason: the fsync of a new file keeps its name there too. The store relies on its folder syncs all the same, for no standard
says that. The crate's own tests of `files/system.rs` turn red without them (six of seven), and `proof_cuts` shows that on a disk which
loses names the store loses rows.

**A fault of the test that was found on the way.** When its device goes, `dm-log-writes` writes what no flush had covered before what it had not
written down yet, and not behind it. f2fs sends discards at the unmount. So near the end of a log blocks that were in use looked discarded. That can only make a
disk worse than it can be: where nothing was wrong it stays so. But **the numbers for f2fs below, SQLite's among them, may have some wrong disks that are
none**, most of all after a second cut, where the log is short. The four faults below were each seen in the kernel's trace or its source, not in
these numbers alone. `prepare.sh` mends it, and a second log must now lead to its disk too, as the first always had to.

## Where the bytes of one commit go

`real-cuts spent` gives each block that reaches the device to its file, and `real-cuts asked` counts what the store asks of its files and of the memory. Ids and keys are hashes, as in
Persist. Names are those of older rows, drawn at random, which is the hard case. SQLite has the same bytes and an index for each key, and **none for the names**, so it has less to do with the
widest shape.

KB at the device per commit of one row, the mean of 640 commits with their flushes, 20,000 rows before, the default settings, one run each:

| the row | store, ext4 | SQLite `FULL`, ext4 | store, f2fs | SQLite `FULL`, f2fs |
|---|---|---|---|---|
| no name, no key, 300 bytes | 33 | 33 | 45 | 13 |
| 1 name, 3 keys, 300 bytes | 47 | 44 | 54 | 34 |
| **2 names, 7 keys, 300 bytes: an ordinary statement** | 61 | 75 | 68 | 65 |
| 30 names, 10 keys, 2,000 bytes: the widest | 222 | 115 | 221 | 106 |
| an ordinary one, 1,000 rows before | 34 | 60 | 43 | 50 |
| an ordinary one, 100,000 rows before | 75 | 76 | 80 | 66 |

Of an ordinary statement's 61 KB on ext4 the index has 41, the log 4.4 and the file system's own 16; on f2fs that last part is 22, for the checkpoints.

**The log's record** for a row of 300 bytes has 480: the head 120 (40 that every kind has, the number 8, when it was held first 8, the two ids 64), the row 304, the record of the
end 56. A row with very many names and keys has a longer one, for what is kept of it after an erasure has to fit.

**What a flush of the index writes:** every id and key of the 64 new rows is a hash and falls into another leaf, so it is nearly all of those leaves and the branches above
them, and 30 to 70 blocks of redb's own lists of free pages and its allocator. For an ordinary statement that is 207 blocks of 4 KB with 1,000 rows, 646 with 20,000 and 773 with 100,000.
One commit of one such row that is flushed by itself writes 29 with 1,000 rows: of `keys` 5, `named` 2, `by row` 2, `rows`, `statements`, `voices` and `meta` one each, 7 branches, 6 of redb's own, 1 of
our checksums, and the rest by rounding. With 20,000 rows it is 42, 18 of them branches.

**Between two flushes the index writes nothing as long as what has changed fits into half of its cache.** With the 8 MB of the default, and 10 keys:

| names in each row | 1,000 rows | 20,000 | 100,000 |
|---|---|---|---|
| 5 | 18 KB, none between | 62 | 85 |
| 10 | 24, none | 84 | 126 |
| 20 | 34, none | 133 | 218 |
| 30 | 42, none | 192 | 318 |
| 40 | 49, none | 254 | 414 |
| 60 | 60, a little | 407 | 618 |

These are KB that the index asks of its file per commit. An ordinary statement goes over by next to nothing: 23 blocks in 315 commits with 20,000 rows, 367 with 100,000. A larger cache does not change much: the widest shape has 192,
165, 161 and 161 KB with 8, 16, 32 and 64 MB at 20,000 rows, and 318, 262, 232 and 227 at 100,000.

**The memory the store holds**, its own heap at the most, with a cache of 8, 16, 32 and 64 MB: an ordinary statement 8.7, 10, 10 and 10 MB with 20,000 rows, and 8.9, 16, 16 and 16 with
100,000; the widest shape with 100,000 rows 10, 19, 35 and 68.

**The index made again from the log** on the runner, which is what the next open after a kill costs where `durability()` is not `Synced`: 20,000 ordinary statements 0.7 s, 200,000 statements
21 to 25 s. With a cache of 64 MB 0.5 s and 15 to 16 s. A phone was not measured. The index's file has 35 MB with 20,000 such rows and 139 MB with 100,000.

**An earlier state of this page had 650 KB for a commit on ext4, 230 KB on f2fs, and 4 to 5 ms. That was a fault of the measurement:** the rows were bytes at random, and the test's rule takes the numbers of
names and keys from the first ones, so each had some 127 of both. A state after that had ids that count up, which is kinder to the index than hashes are.

## f2fs with `fsync_mode=nobarrier`

An fsync sends no flush in this mode; a checkpoint does, by the source of 5.10 to 7.0 and of Android's common kernels 5.10, 5.15, 6.1, 6.6 and 6.12. **The store can lose a confirmed row there
all the same**, if another program makes a checkpoint at the wrong moment:

| neighbour on the volume | work | mode | runs | one cut | a second cut |
|---|---|---|---|---|---|
| in every second run, seldom syncs | store | `nobarrier` | 381 | 0 of 151,989 | 0 of 455,967 |
| a checkpoint nearly all the time | store | `nobarrier` | 360 | **6 of 143,916** | not made |
| the same | files | `nobarrier` | 1,784 | 0 of 713,234 | not made |
| the same | store | the default | 218 | 0 of 87,195 | not made |
| the same | files | the default | 694 | 0 of 277,379 | not made |

The six are two lost syncs, and both recordings show the same:

1. The log grows within a block that it has. The neighbour's checkpoint writes the inode with the new length, and now f2fs has nothing marked as dirty.
2. The store's fsync writes the bytes in place. The inode has nothing new, so there is no node block, and in this mode no flush.
3. The store's folder sync finds nothing dirty, and f2fs leaves the checkpoint out. The row is confirmed, and its bytes were never flushed.

In the default mode the fsync flushes in step 2. So `durability()` stays `BestEffort` for `fsync_mode=nobarrier`.

## f2fs with its checkpoints off

Android mounts `/data` with `checkpoint=disable` after an update of the system, until the start has been confirmed. In that state a sync keeps nothing:

- By the source a folder sync writes no checkpoint (5.10 to 7.0). An fsync writes the file's data, but neither its node block nor a flush (5.15 to 7.0); in 5.10 it writes nothing.
  So the way round does nothing there.
- Run on kernel 7.0: the store lost confirmed rows on 73,285 of 74,677 disks, in all 369 runs. SQLite `FULL` on 57,378 of 58,330: its file is not there.
- By the source a clean unmount writes no checkpoint either. So if the system goes back to the state before the update, what was confirmed
  since then is gone, **and what was erased since then is there again**. This was not run as a test.

`Store::durability` says `BestEffort` there, which is right: no call of a program helps. It is asked once, at the open, and does not
change when the system switches the checkpoints on again under an open store.

## What the store needs from `/proc/self/mountinfo`

One read of the whole file at each open, on Linux and Android only. Of each line it takes the place of the mount (field 5), the kind of the file system and the
options of the volume (the first and third field after ` - `). The deepest mount above the store's folder counts. It looks for the kind `f2fs`, and for
`nobarrier`, `barrier=0`, and on f2fs `fsync_mode=nobarrier` and `checkpoint=disable`.

If the file cannot be read, or has no line for the folder, `durability()` is `NotKnown`. Then the way round is on, whatever the file system is, and after the process
was killed the next open makes the index again from the log. So nothing is less safe without the file; it costs flushes and slower opens.

Whether an app on a phone may read it was not tested. To see it there: run `Store::durability` in the app, and read its `/proc/self/mountinfo` for the line of `/data`.

`statfs` would tell f2fs by its number without that file, and `rustix`, which is in the tree already, has it. It does not tell the options of the mount, so `durability()` would stay
`NotKnown`; it could only spare the way round where the volume is not f2fs.

**What is not seen:** a file system that lies on top of f2fs (`overlay`, `fuse`, `sdcardfs`) has its own name in the mounts. The store takes it for one that keeps its syncs, and the way round is off. This is
read from the code, not run.

Made on 2027-01-01 from the code in this folder and `ceg-store` at `be2d416b8`. [README.md](README.md) says how it works.

## In short

- **ext4, ext4 with `data=writeback`, xfs and btrfs: nothing was lost and nothing that was erased came back.** 239,930 disks with the store and
  299,412 with the bare file layer, second cuts included.
- **f2fs of this kernel loses synced data.** The bare file layer shows it without the store, and SQLite loses rows there too. Four faults of f2fs
  were found. Two are mended upstream, two are not as far as we know. At least one more lost sync is not explained.
- With the upstream fixes and no file kept inside its inode, the store had nothing wrong on f2fs after one cut, in
  75,941 disks. After a second cut in f2fs's own recovery it had.
- Leaving out all syncs or the file syncs turns the store's test red everywhere. **Leaving out the folder syncs alone does not**, see below.
- SQLite with `synchronous=NORMAL` loses confirmed rows on every file system.

## The machine

GitHub's `ubuntu-latest`: Ubuntu 26.04.1, kernel `7.0.0-1024-azure` (source `linux-azure 7.0.0-1024.25`), 4 processors, 15 GB. mke2fs 1.47.2,
mkfs.xfs 6.18.0, btrfs-progs 6.17.1, mkfs.f2fs 1.16.0. `dm-log-writes` was built from upstream `fdb5a411458580d7ff35043e74e65f586c7ecbc6`.

How to read the tables: "24 of 5,943" is 24 wrong disks of 5,943. Wrong is any answer to the reader's questions in README.md that is not right.
A disk that the file system could not mount is not counted as wrong, and has a column of its own. Each seed has 120 steps and 400 cuts. Wrong disks
come in groups, for many cuts of one seed meet the same lost sync. So the numbers are no rates.

## ext4, xfs and btrfs

| what | `All` | `Flushed` | `Some` | `Blocks` | `Torn` | a second cut | not mounted |
|---|---|---|---|---|---|---|---|
| store, ext4 | 0 of 11,893 | 0 of 11,900 | 0 of 11,893 | 0 of 11,895 | 0 of 11,893 | 0 of 29,658 | 7 |
| store, ext4-writeback | 0 of 9,280 | 0 of 9,281 | 0 of 9,281 | 0 of 9,280 | 0 of 9,281 | 0 of 23,040 | 5 |
| store, xfs | 0 of 5,073 | 0 of 5,076 | 0 of 5,072 | 0 of 5,074 | 0 of 5,077 | 0 of 12,462 | 7 |
| store, btrfs | 0 of 5,828 | 0 of 5,829 | 0 of 5,830 | 0 of 5,821 | 0 of 5,825 | 0 of 14,388 | 16 |
| files, ext4 | 0 of 12,507 | 0 of 12,507 | 0 of 12,511 | 0 of 12,502 | 0 of 12,513 | 0 of 31,209 | 31 |
| files, ext4-writeback | 0 of 12,639 | 0 of 12,639 | 0 of 12,640 | 0 of 12,638 | 0 of 12,640 | 0 of 31,491 | 44 |
| files, xfs | 0 of 5,940 | 0 of 5,934 | 0 of 5,936 | 0 of 5,938 | 0 of 5,935 | 0 of 14,685 | 0 |
| files, btrfs | 0 of 8,909 | 0 of 8,905 | 0 of 8,908 | 0 of 8,919 | 0 of 8,905 | 0 of 22,062 | 128 |

"ext4" is `data=ordered`, the default.

## f2fs as the kernel has it

| what | `All` | `Flushed` | `Some` | `Blocks` | `Torn` | a second cut | not mounted |
|---|---|---|---|---|---|---|---|
| store, default | 24 of 5,943 | 27 of 5,941 | 67 of 5,945 | 64 of 5,947 | 15 of 5,947 | 293 of 14,571 | 0 |
| files, default | 689 of 7,367 | 866 of 7,364 | 510 of 7,368 | 493 of 7,371 | 353 of 7,362 | 674 of 16,725 | 0 |
| store, `fsync_mode=strict` | 7 of 1,970 | 12 of 1,966 | 19 of 1,967 | 14 of 1,969 | 4 of 1,968 | 130 of 4,716 | 0 |
| files, `fsync_mode=strict` | 372 of 4,348 | 454 of 4,338 | 283 of 4,345 | 294 of 4,338 | 175 of 4,348 | 379 of 9,879 | 0 |
| store, `nobarrier` | 1,574 of 2,558 | 1,898 of 2,557 | 2,193 of 2,557 | 2,188 of 2,552 | 1,123 of 2,556 | 315 of 1,743 | 0 |
| files, `nobarrier` | 991 of 3,347 | 1,132 of 3,345 | 1,414 of 3,340 | 1,429 of 3,346 | 757 of 3,342 | 108 of 5,325 | 0 |
| store, each sync followed by another | 0 of 2,873 | 0 of 2,865 | 13 of 2,868 | 20 of 2,867 | 4 of 2,865 | 85 of 6,858 | 0 |
| files, each sync followed by another | 0 of 4,160 | 0 of 4,162 | 2 of 4,160 | 2 of 4,160 | 0 of 4,161 | 425 of 10,197 | 0 |

`posix` is the default `fsync_mode`. With `nobarrier` an fsync sends no flush, so it is a counter-example: it shows what the test says when a sync
does nothing. Some phones mount so: the fstab files that LineageOS has for two families of Pixels say `fsync_mode=nobarrier` for `/data` (read, not tried).

What the store said on the default f2fs, most of it after a second cut: confirmed things missing (up to 15 in one disk), damage told, a log lost whole, an erased
name or text back (at most 10 disks), half of a step (1 disk).

## The faults of f2fs

1. **The first fsync after a checkpoint does not wait for its node block.** Seen in the kernel's block trace. Upstream mended it on 2026-11-17
   (`4c9dc6e8b04f`). The same lines are in 4.19 to 7.0 (read). In an earlier run of 4,800 cuts with the bare file layer 379 disks were wrong, and 4 with only that line changed.
2. **The mount's recovery is not safe against a second cut.** Its first node writes go over the chain of fsynced nodes that it is still reading.
   Mainline has the same code (read). We know of no fix.
3. **A small file that outgrows its inode.** A cut during that sync can leave the new inode without the data block, and bytes that an earlier sync had
   made safe are zeros. It shows only in `Some`, `Blocks` and `Torn`. With `noinline_data` it is gone. We know of no fix.
4. **A new length is not written** when an append ends at a multiple of 4096, in a block the file had, and in the same clock tick as the last write of
   the inode. Upstream mended it on 2026-12-03 (`3ef37c421f2a`). The same lines are in 4.19 to 7.2 (read).

The third of the three fixes is `238e14eb7226`.

| what | `All` | `Flushed` | `Some` | `Blocks` | `Torn` | a second cut | not mounted |
|---|---|---|---|---|---|---|---|
| files, built by us, no fix | 615 of 6,423 | 761 of 6,430 | 435 of 6,416 | 466 of 6,413 | 315 of 6,417 | 567 of 14,574 | 0 |
| store, three fixes | 0 of 7,332 | 0 of 7,334 | 34 of 7,328 | 51 of 7,324 | 11 of 7,329 | 334 of 18,063 | 0 |
| files, three fixes | 0 of 10,121 | 0 of 10,128 | 6 of 10,120 | 14 of 10,122 | 3 of 10,114 | 1,158 of 25,086 | 0 |
| store, three fixes, `noinline_data` | 0 of 15,188 | 0 of 15,192 | 0 of 15,190 | 0 of 15,188 | 0 of 15,183 | - | 0 |
| the same, other seeds cut twice | 0 of 3,092 | 0 of 3,087 | 0 of 3,082 | 0 of 3,087 | 0 of 3,098 | 160 of 7,485 | 0 |
| files, three fixes, `noinline_data` | 0 of 17,680 | 0 of 17,678 | 0 of 17,677 | 0 of 17,675 | 0 of 17,675 | - | 0 |
| files, a fourth fix, `strict` | 961 of 6,588 | 927 of 6,585 | 1,320 of 6,598 | 1,311 of 6,590 | 1,852 of 6,588 | 426 of 13,164 | 0 |

One file that grows by 200 bytes, each time synced, on f2fs as it is with `noinline_data`: 9 wrong of 7,387. With 5 ms
between the steps: 2 of 2,000.

**Not explained:**

- SQLite `FULL` on the f2fs with three fixes: one commit of 2 rows is lost in 16 disks, all of seed 49. The block log shows the sync of the WAL return
  with the data written and the new length not. f2fs was writing other dirty pages at that moment, and a checkpoint came right after.
  In the store's and the files' runs on that f2fs nothing like it was seen (`All` and `Flushed`: 0 wrong). That does not show that it cannot happen to them.
- The fourth fix is our own adaptation of an upstream change for `fsync_mode=strict`. With it the bare files are worse than without.
- After a second cut some files had a length from before a synced truncate. That may be fault 2. It was not looked at one by one.

## Against the words of `src/files/mod.rs`

On ext4, xfs and btrfs there was no difference. On f2fs as it is:

| what it says | what was seen |
|---|---|
| `sync`: every earlier write and truncate is safe | synced bytes were missing, zeros or older ones; a synced truncate was undone |
| `open`: the name is safe, with what was synced in the file | files with a safe name were there and shorter than what was synced, down to 0 bytes |
| `SystemFiles` says `Durability::Synced` | not true there. The file layer cannot see it: each call returned without an error |

"A delete is not safe when it returns" is right, and the store lives with it.

## Can the test fail?

An `LD_PRELOAD` takes syncs out of the writer. No second cuts here.

| what | `All` | `Flushed` | `Some` | `Blocks` | `Torn` | a second cut | not mounted |
|---|---|---|---|---|---|---|---|
| store, ext4, without all syncs | 215 of 230 | 208 of 224 | 216 of 237 | 217 of 237 | 191 of 236 | - | 0 |
| store, ext4-writeback, without all syncs | 208 of 225 | 201 of 218 | 213 of 231 | 207 of 225 | 178 of 227 | - | 0 |
| store, xfs, without all syncs | 425 of 470 | 412 of 468 | 411 of 457 | 416 of 463 | 419 of 462 | - | 0 |
| store, btrfs, without all syncs | 1,006 of 1,040 | 1,015 of 1,040 | 994 of 1,018 | 1,000 of 1,019 | 751 of 1,027 | - | 206 |
| store, f2fs, without all syncs | 2,594 of 2,795 | 2,586 of 2,792 | 2,624 of 2,789 | 2,627 of 2,793 | 2,623 of 2,792 | - | 0 |
| store, f2fs with three fixes, without all syncs | 3,502 of 3,763 | 3,490 of 3,762 | 3,554 of 3,761 | 3,562 of 3,762 | 3,533 of 3,762 | - | 0 |
| store, ext4, without file syncs | 204 of 223 | 213 of 227 | 203 of 221 | 207 of 228 | 200 of 220 | - | 0 |
| store, ext4-writeback, without file syncs | 198 of 222 | 215 of 229 | 205 of 223 | 202 of 224 | 199 of 220 | - | 0 |
| store, xfs, without file syncs | 218 of 240 | 217 of 240 | 216 of 240 | 218 of 239 | 215 of 240 | - | 0 |
| store, btrfs, without file syncs | 241 of 261 | 246 of 262 | 245 of 258 | 234 of 258 | 231 of 253 | - | 6 |
| store, f2fs, without file syncs | 219 of 239 | 224 of 239 | 216 of 239 | 226 of 239 | 213 of 238 | - | 0 |
| store, f2fs with three fixes, without file syncs | 363 of 392 | 368 of 394 | 361 of 394 | 358 of 388 | 369 of 396 | - | 0 |
| store, ext4, without folder syncs | 0 of 5,341 | 0 of 5,343 | 0 of 5,345 | 0 of 5,343 | 0 of 5,341 | - | 1 |
| store, ext4-writeback, without folder syncs | 0 of 5,378 | 0 of 5,379 | 0 of 5,378 | 0 of 5,379 | 0 of 5,379 | - | 1 |
| store, xfs, without folder syncs | 0 of 2,237 | 0 of 2,236 | 0 of 2,234 | 0 of 2,238 | 0 of 2,236 | - | 0 |
| store, btrfs, without folder syncs | 0 of 2,767 | 0 of 2,768 | 0 of 2,777 | 0 of 2,765 | 0 of 2,770 | - | 11 |
| store, f2fs, without folder syncs | 5 of 3,739 | 4 of 3,737 | 28 of 3,738 | 31 of 3,740 | 7 of 3,732 | - | 0 |
| store, f2fs with three fixes, without folder syncs | 0 of 4,740 | 0 of 4,742 | 24 of 4,739 | 33 of 4,744 | 7 of 4,745 | - | 0 |
| files, ext4, without all syncs | 14,069 of 15,360 | 14,004 of 15,360 | 14,214 of 15,360 | 14,239 of 15,360 | 10,493 of 15,360 | - | 17 |
| files, ext4-writeback, without all syncs | 13,894 of 15,216 | 13,883 of 15,216 | 14,045 of 15,210 | 14,113 of 15,212 | 10,298 of 15,207 | - | 12 |
| files, xfs, without all syncs | 6,187 of 7,222 | 6,194 of 7,223 | 6,268 of 7,223 | 6,225 of 7,221 | 6,270 of 7,225 | - | 0 |
| files, btrfs, without all syncs | 9,502 of 9,720 | 9,474 of 9,716 | 9,548 of 9,705 | 9,561 of 9,706 | 5,981 of 9,696 | - | 2583 |
| files, f2fs, without all syncs | 7,364 of 7,814 | 7,417 of 7,817 | 7,447 of 7,797 | 7,451 of 7,798 | 7,438 of 7,803 | - | 0 |
| files, f2fs with three fixes, without all syncs | 11,718 of 12,424 | 11,781 of 12,424 | 11,857 of 12,439 | 11,907 of 12,437 | 11,871 of 12,421 | - | 0 |
| files, ext4, without folder syncs | 7,138 of 18,171 | 7,142 of 18,172 | 9,193 of 18,181 | 9,087 of 18,175 | 5,239 of 18,174 | - | 5 |
| files, ext4-writeback, without folder syncs | 6,955 of 18,002 | 7,042 of 18,001 | 9,083 of 18,001 | 8,943 of 18,000 | 5,165 of 18,000 | - | 6 |
| files, xfs, without folder syncs | 2,503 of 7,464 | 2,513 of 7,471 | 3,376 of 7,465 | 3,378 of 7,465 | 3,672 of 7,464 | - | 0 |
| files, btrfs, without folder syncs | 9,023 of 10,867 | 8,976 of 10,870 | 9,511 of 10,865 | 9,449 of 10,866 | 8,960 of 10,868 | - | 230 |
| files, f2fs, without folder syncs | 4,934 of 6,708 | 4,953 of 6,702 | 5,202 of 6,710 | 5,125 of 6,706 | 5,375 of 6,699 | - | 0 |
| files, f2fs with three fixes, without folder syncs | 7,199 of 9,975 | 7,176 of 9,980 | 7,651 of 9,975 | 7,526 of 9,982 | 7,959 of 9,961 | - | 0 |

**The folder syncs:** without them the bare file layer is wrong in many disks on each file system, so the layer needs them for what it promises. The
store shows nothing wrong on ext4, xfs and btrfs, and on f2fs no more than with them. So this test does not guard the store's folder syncs: if they
were lost in a change, only the run on the bare files would turn red. Why the store gets by without them here was not looked into.

## SQLite, for comparison

Rows in transactions, WAL, one process. "Wrong" is nearly always confirmed rows that are missing.

| what | `All` | `Flushed` | `Some` | `Blocks` | `Torn` | a second cut | not mounted |
|---|---|---|---|---|---|---|---|
| `NORMAL`, ext4 | 6,127 of 7,677 | 6,058 of 7,677 | 6,112 of 7,669 | 6,093 of 7,667 | 4,069 of 7,674 | - | 6 |
| `NORMAL`, xfs | 3,605 of 4,296 | 3,656 of 4,299 | 3,610 of 4,282 | 3,640 of 4,282 | 3,666 of 4,297 | - | 0 |
| `NORMAL`, btrfs | 4,914 of 6,124 | 4,926 of 6,124 | 4,958 of 6,128 | 4,991 of 6,120 | 3,265 of 6,108 | - | 1315 |
| `NORMAL`, f2fs | 3,762 of 4,488 | 3,848 of 4,489 | 3,819 of 4,495 | 3,860 of 4,491 | 2,166 of 4,485 | - | 0 |
| `NORMAL`, f2fs with three fixes | 5,454 of 6,480 | 5,487 of 6,480 | 5,221 of 6,457 | 5,519 of 6,461 | 2,782 of 6,465 | - | 0 |
| `NORMAL`, f2fs `nobarrier` | 3,894 of 4,539 | 4,032 of 4,540 | 3,701 of 4,510 | 3,979 of 4,514 | 2,117 of 4,510 | - | 0 |
| `FULL`, ext4 | 0 of 6,188 | 0 of 6,190 | 0 of 6,186 | 0 of 6,186 | 0 of 6,187 | - | 1 |
| `FULL`, xfs | 0 of 2,657 | 0 of 2,656 | 0 of 2,652 | 0 of 2,659 | 0 of 2,652 | - | 0 |
| `FULL`, btrfs | 0 of 3,831 | 0 of 3,826 | 0 of 3,829 | 0 of 3,826 | 0 of 3,825 | - | 45 |
| `FULL`, f2fs | 6 of 2,996 | 3 of 3,003 | 2 of 3,016 | 1 of 3,018 | 2 of 2,993 | - | 0 |
| `FULL`, f2fs with three fixes | 0 of 4,316 | 1 of 4,315 | 1 of 4,309 | 1 of 4,315 | 13 of 4,291 | - | 0 |
| `FULL`, f2fs `nobarrier` | 3,665 of 3,884 | 3,703 of 3,878 | 3,745 of 3,878 | 3,733 of 3,870 | 1,872 of 3,873 | - | 0 |

With `NORMAL` up to all 300 rows of a run were missing. That is what SQLite's own documentation says of `NORMAL` in WAL.

## Erased texts on the medium

In no file, but still in some block of the disk at the end of the run, where a file system does not write in place or has a journal:
ext4 463 of 8,351, `writeback` 342 of 6,457, xfs 6 of 3,683, btrfs 3,559 of 4,155, f2fs 0 of 4,245.
f2fs has 0 because it discards what it frees, and the disk here drops what is discarded. With `nodiscard` it was 46 of 172 in an earlier run. The store promises nothing about this.

## Where the numbers are from

All from one run of `realcuts.yml`, but for six lines. In that run these gave no result: the store on ext4 and on ext4 `writeback` without all
syncs and without file syncs, and SQLite `NORMAL` on ext4 and on xfs. The log did not lead to the disk, so the program stopped. The reason: a file system
may change a page while it is on its way to the disk, and then `dm-log-writes` has other bytes than the disk. With `stable_writes` on, the store on
ext4 without syncs had a result in three of three tries, and with it off in none of three. For the other lines the reason is concluded from that. It is on since then, and the six lines are from a run with it.
The other numbers were made with it off. In each of those runs the log led to the disk.

## Not tried

Android's kernels, its encryption and real phones; real drives; f2fs with a fix for faults 2 and 3; a full disk; a writer that is killed and then a power cut;
xfs, btrfs and ext4 with other mount options than named here; second cuts with syncs left out.
