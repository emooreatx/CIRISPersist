//! A sync that holds on f2fs, the file system of most Android phones.
//!
//! An fsync there writes the file's own node block and no more, and the next mount takes up the chain of those blocks. That has faults, in
//! every kernel from 4.19 to 7.0 at least. They were found with real power cuts: `real-cuts/RESULT.md`.
//!
//! 1. The first fsync behind a checkpoint does not wait for its node block.
//! 2. The mount that takes up the chain writes over it, so a second power cut in that mount breaks it.
//! 3. A small file lies inside its inode. When it outgrows that, a cut in the next fsync can leave the inode without the block that has
//!    the bytes now. So bytes are gone that an earlier sync had made safe.
//! 4. A new length is not written if the file was changed in the same tick of the clock before and no new block was needed.
//!
//! **The way round: what a sync confirms is in a checkpoint.** A sync of any folder makes one. It is written whole or not, and a mount
//! begins with the last one, so nothing confirmed hangs on the chain. In this order:
//!
//! - If the file may have outgrown its inode since it was last confirmed: a checkpoint first. Then the fsync finds the bytes in their
//!   block and the inode that says so safe (3).
//! - The time of the file's last change is set. So the inode has something new to write, and with it the length (4). Without that the
//!   checkpoint too would be left out as one with nothing to do.
//! - The fsync. It writes the bytes, in place where they have one, and waits.
//! - The checkpoint (1, 2).
//!
//! One thing is left of (2): if the drive can tear a block of 4096 bytes, a second cut in the mount's recovery can mix the inodes of two files. f2fs relies
//! on whole blocks there, and nothing here can change it.
//!
//! The price is a checkpoint for each sync, two flushes more, and one more checkpoint once in the life of a file that grows: `real-cuts/RESULT.md`.
//!
//! The order is kept here, apart from the system's calls, so that the simulated disk can have the same faults: [`crate::sim::SimFiles::f2fs`].
use crate::Result;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

/// A file shorter than this is surely inside its inode's block or may be; one that is longer is not. The most that fits is 3,692 bytes.
const BLOCK: u64 = 4096;
/// A file that is shorter than this has not outgrown its inode: with every extra that an inode can have, more than this fits.
const FITS: u64 = 2048;

/// What a sync is made of.
pub(crate) trait Steps {
    fn size(&self) -> Result<u64>;
    /// The time of the last change is now.
    fn touch(&self) -> Result<()>;
    fn fsync(&self) -> Result<()>;
    /// Sync a folder of the volume.
    fn checkpoint(&self) -> Result<()>;
    /// The same before the fsync, for a file that may have outgrown its inode.
    fn settle(&self) -> Result<()> {
        self.checkpoint()
    }
}

/// What is known of an open file: whether everything of it that was ever confirmed is safe in blocks of its own.
pub(crate) struct Settled(AtomicBool);

impl Settled {
    /// `made`: the file is new, so nothing in it was confirmed.
    pub fn new(made: bool) -> Self {
        Settled(AtomicBool::new(made))
    }

    pub fn sync(&self, file: &impl Steps) -> Result<()> {
        let size = file.size()?;
        // after an error it is not known
        if !self.0.swap(false, SeqCst) && size > FITS {
            file.settle()?;
        }
        file.touch()?;
        file.fsync()?;
        file.checkpoint()?;
        self.0.store(size >= BLOCK, SeqCst);
        Ok(())
    }
}
