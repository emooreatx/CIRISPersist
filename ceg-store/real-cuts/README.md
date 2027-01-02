# Power cuts under real file systems

The store's other tests cut the power on a disk of their own making (`src/sim/`). This one does it under the file systems of a real
Linux kernel: ext4, xfs, btrfs and f2fs. What came out is in [RESULT.md](RESULT.md).

## How it works

1. A new file system is made on a small disk in memory. Between the two is `dm-log-writes`, a part of the kernel. It writes down every
   write, flush, FUA and discard, in order.
2. A writer works on it in a process of its own. All that it does follows from a seed. After each call that the store confirmed it puts a
   mark into the same log. So it is known what had been promised at each place.
3. From the log many disks are made that a power cut can have left. Each is mounted, so the file system does its own recovery first. Then
   the store is opened and a reader, who knows the seed, looks at all of it.

What the reader asks:

- Is everything there that was confirmed, whole? Is anything there that was never written? Is half of a batch there?
- Is a text that was confirmed as erased, replaced or removed given again? Is anything of it in any file of the folder, before the store is
  opened and after?
- Does the open tell of damage, though there is none? Does the index say what the log says?
- Does more work, a close and another open do what they should?

After one cut in six the store, or SQLite, is opened with a second log under it, and the power is cut three more times in that mount and that open.

After each run the whole log is played back and compared with the real disk. If they differ, the program stops and gives no result. A second log that
does not lead to its disk is counted, and no cut is made from it.

"At 3 places" in the output: wrong disks with the same seed and the same checkpoint before the first cut are most likely one lost sync, and count as one.

## Which disks

What is before the last flush is always there, and so is every FUA write before the cut. Of the other writes:

| kind | what is there |
|---|---|
| `All` | each one up to the cut |
| `Flushed` | none |
| `Some` | each by chance |
| `Blocks` | each block of 4096 bytes by chance |
| `Torn` | as `Some`, and one is torn at a sector of 512 bytes; or a FUA write that was under way is torn |

Half of the cuts are right after a mark, where the last promise is youngest.

`f2fs` has no checksum in its node blocks, so it relies on whole blocks of 4096 bytes. A wrong disk of the kind `Torn` says little there.

## How to run it

It needs Linux, root, and about 2 GB of memory. On Ubuntu with sudo:

```
./prepare.sh
sudo ./real-cuts run volume=f2fs seeds=1..13 cuts=400 minutes=10
```

`./all.sh ext4`, `./all.sh others`, `./all.sh f2fs` and `./all.sh f2fs-mended` make all that is in RESULT.md. The last one puts other
f2fs modules into the running kernel, so run it only on a machine that you can throw away. `realcuts.yml` does it on GitHub's machines: put it into
`.github/workflows`.

Settings of `run`, each as `name=value`:

| name | what |
|---|---|
| `volume` | `ext4`, `ext4-writeback`, `xfs`, `btrfs`, `f2fs`, `f2fs-strict`, `f2fs-nobarrier` (`fsync_mode=nobarrier`), `f2fs-no-flush-at-all` (the option `nobarrier`), `f2fs-no-checkpoint` (`checkpoint=disable`), `f2fs-nodiscard`, `f2fs-noinline`, `f2fs-noipu` |
| `work` | `store`; `files`, the file layer alone against the words of `src/files/mod.rs`; `files-big`, the same with writes of 28 KB and more; `append`, one file that grows; `sqlite-normal`; `sqlite-full` |
| `seeds`, `steps`, `cuts` | `1..13` are twelve seeds; steps of one; cuts of one |
| `second` | one cut in so many gets a second one; 0: none |
| `beside` | one seed in so many has another program writing on the same volume; 0: none |
| `busy` | 1: that program hurries, and syncs all of the volume often; 2: it does nothing else, nearly without a pause |
| `mistake` | `all`, `folders`, `files`: these syncs are left out. `twice` is no mistake, see below. `range`: a file's bytes are written and its inode is not. On f2fs `folders` also leaves out the store's way round its faults |
| `pause` | milliseconds after each step; with a pause some faults of f2fs do not show |
| `stable` | 0: a page may be changed while it is on its way to the disk. Then the log is not always what the disk has |
| `minutes` | no more cuts after that |
| `keep` | a folder for the disk and the log of the first seeds in which something was wrong |
| `explain` | 1: print the log around what was wrong |
| `only`, `from` | make certain disks again, see below |

It ends with 1 if anything was wrong.

`sudo ./price.sh <folder on a real disk>` measures what a commit costs on ext4 and f2fs: its time, and the writes and flushes that reach the device.

`real-cuts plain` asks a simpler question with none of this in between: the disk is copied after each confirmed step, and the copies are
mounted. That finds what never came to the disk, and not what came and was not flushed.

## To make one disk again

The log of a run is another one each time, for the file system has threads of its own. So a seed alone is not enough. Run with `keep=`,
unpack the file it leaves, and give the recipe that was printed:

```
mkdir one && tar -C one --zstd -xf kept/f2fs-store-none-seed1-steps120.tar.zst
sudo ./real-cuts run volume=f2fs seeds=1 from=one only=1346:Some:12904170647396062766 explain=1
```

## The module that is built

`prepare.sh` builds `dm-log-writes` from a newer kernel. Up to Linux 7.0 it can write a flush down before the writes that an earlier one
had covered, if the two overlap. Then something that was safe looks as if it were not. It also mends the order in which the last writes and discards are
written down when the device goes, which no kernel that we looked at has right.

`mended-f2fs.sh` builds the running kernel's own f2fs from Ubuntu's source: as it is, and with upstream's fixes. RESULT.md says why.

## The crate's tests where no volume keeps a sync

Some tests in `ceg-store/tests` want a volume that is known to keep a sync, and say so if the usual place for such folders is on none: GitHub's machines are mounted without barriers, and a container's
own layer and a `/tmp` in memory are not known to. This makes one:

```
truncate -s 8G /var/tmp/synced && mkfs.ext4 -q /var/tmp/synced && sudo mkdir -p /mnt/synced
sudo mount /var/tmp/synced /mnt/synced && sudo chmod 1777 /mnt/synced && export TMPDIR=/mnt/synced
```

## What it cannot show

- A plain write that arrived before an earlier FUA write of the same place, between two flushes. The log puts the plain one behind, though
  it may have been first. Each run counts such places. There were none.
- A page that is changed while it is on its way to the disk. `dm-log-writes` copies the page, and the disk reads it a little later, so the
  two can differ. The logged device therefore asks the file system not to do that (`queue/stable_writes`).
- A drive that lies about a flush. Here each flush is kept.
- How often a real drive loses what was not flushed. The disks here are possible, not likely.
- A process that is killed and then a power cut. The writer is never killed.
- Real Android: its kernels, its mount options together, its encryption.
- A full disk.
