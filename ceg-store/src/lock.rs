//! One process at a time: `<store>/lock`.
//!
//! The lock is the system's (`flock`, on Windows `LockFileEx`), on the open file and not on its being there:
//! when its process ends in any way the system lets it go. The file itself stays; deleting it would let two
//! processes each hold a lock on a file of the same name.
//!
//! It is let go by saying so, not only by closing the file. On Unix a child that is being started has a copy of
//! every open file until its own program begins, and the lock is held as long as there is a copy: a store that was
//! closed would be `Locked` for a moment more, though nobody has it. An explicit unlock counts for all copies at
//! once. On Windows a child gets no copy (`std` opens files that are not inherited), but how soon the system lets
//! go of the lock of a closed file "depends upon available system resources", and Microsoft recommends the same.
//!
//! What stays: if the process is killed while it starts a child, the lock is held until that child's program
//! begins.
//!
//! A process made by `fork` that starts no program of its own shares the lock. It is let go when the process that
//! took it says so, or when both have ended. The child cannot let it go by dropping its copy of this.
//!
//! **Where the system refuses `flock`.** Persist met `EPERM` for it on iPhones (CIRISPersist#100). There the lock is the
//! one of `fcntl`, which SQLite takes on every Unix, those phones included. It belongs to the process and not to the
//! open file, and two things follow:
//! - the system lets the same process have it twice, so what this process holds is written down in [`HELD`];
//! - it is gone as soon as the process closes *any* copy of the file. So the file is not even opened where [`HELD`] has
//!   it, and it is closed before its place there is given back.
//!
//! If that one is refused as well, an iPhone goes on with [`HELD`] alone, for no other program gets at the files of an
//! app; [`Lock::keeps_others_out`] says so. Everywhere else the store does not open.
use crate::{Error, Result};
use std::{fs, io, path::Path};

/// How the lock is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum By {
    /// On the open file: `flock`, `LockFileEx`.
    File,
    /// For this process: `fcntl`.
    #[cfg(unix)]
    Process,
    /// The system has no lock for us. Only this process knows.
    #[cfg(unix)]
    Nobody,
}

/// The store's lock. It is let go when this is dropped, or when the process ends.
#[derive(Debug)]
pub struct Lock {
    /// `None` only while it is being let go.
    file: Option<fs::File>,
    by: By,
    /// The process that took it. A copy in a forked child is not the child's to let go.
    process: u32,
}

impl Drop for Lock {
    fn drop(&mut self) {
        let Some(file) = self.file.take().filter(|_| self.process == std::process::id()) else {
            return;
        };
        match self.by {
            // if this fails, closing the file does it
            By::File => drop(fs4::fs_std::FileExt::unlock(&file)),
            #[cfg(unix)]
            By::Process | By::Nobody => by_process::let_go(file),
        }
    }
}

impl Lock {
    /// Take the lock of the store in this folder, without waiting. `Error::Locked`: somebody has it, in
    /// another process or in this one.
    pub fn take(folder: &Path) -> Result<Lock> {
        let path = folder.join("lock");
        // one at a time, for the whole of it: to open the file and close it again would let go what another thread took
        #[cfg(unix)]
        let mut held = by_process::held();
        #[cfg(unix)]
        if by_process::has(&held, &path) {
            return Err(Error::Locked);
        }
        let file = fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path);
        let file = file.map_err(|e| match e.kind() {
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => Error::Full,
            _ => Error::Io(e),
        })?;
        let by = match by_file(&file) {
            Ok(true) => By::File,
            Ok(false) => return Err(Error::Locked),
            #[cfg(unix)]
            Err(e) if by_process::refused(&e) => by_process::take(&mut held, &file, e)?,
            Err(e) => return Err(e.into()),
        };
        Ok(Lock { file: Some(file), by, process: std::process::id() })
    }

    /// Whether the system keeps other processes out. `false`: it refused every lock, and only this process knows of it.
    pub fn keeps_others_out(&self) -> bool {
        #[cfg(unix)]
        return self.by != By::Nobody;
        #[cfg(not(unix))]
        true
    }
}

fn by_file(file: &fs::File) -> io::Result<bool> {
    #[cfg(all(test, unix))]
    tests::refuses("flock")?;
    fs4::fs_std::FileExt::try_lock_exclusive(file)
}

/// The lock that belongs to the process.
#[cfg(unix)]
mod by_process {
    use super::By;
    use crate::{Error, Result};
    use rustix::{fs::FlockOperation, io::Errno};
    use std::{fs, io, os::unix::fs::MetadataExt, path::Path, sync};

    /// A file, by its volume and its number there, and the process that holds it: after a `fork` the child has this list too.
    type Id = (u64, u64, u32);
    pub(super) type Held = sync::MutexGuard<'static, Vec<Id>>;

    /// What this process holds so.
    static HELD: sync::Mutex<Vec<Id>> = sync::Mutex::new(Vec::new());

    pub(super) fn held() -> Held {
        HELD.lock().unwrap_or_else(sync::PoisonError::into_inner)
    }

    fn id(of: &fs::Metadata) -> Id {
        (of.dev(), of.ino(), std::process::id())
    }

    pub(super) fn has(held: &Held, path: &Path) -> bool {
        !held.is_empty() && fs::metadata(path).is_ok_and(|of| held.contains(&id(&of)))
    }

    /// The system does not do this at all, or not for us. Who finds it taken hears something else.
    pub(super) fn refused(e: &io::Error) -> bool {
        let no = [Errno::PERM, Errno::NOTSUP, Errno::OPNOTSUPP, Errno::NOSYS];
        e.raw_os_error().is_some_and(|e| no.iter().any(|no| no.raw_os_error() == e))
    }

    /// `first`: what was said to the other lock.
    pub(super) fn take(held: &mut Held, file: &fs::File, first: io::Error) -> Result<By> {
        let by = match lock(file) {
            Ok(()) => By::Process,
            // POSIX has either for a lock that another process has
            Err(Errno::AGAIN | Errno::ACCESS) => return Err(Error::Locked),
            Err(e) if refused(&e.into()) && alone() => By::Nobody,
            Err(_) => return Err(first.into()),
        };
        held.push(id(&file.metadata()?));
        Ok(by)
    }

    pub(super) fn let_go(file: fs::File) {
        let mut held = held();
        let id = file.metadata().map(|of| id(&of));
        // closing it lets go of the lock, and nobody takes it before it is closed
        drop(file);
        held.retain(|held| id.as_ref().is_ok_and(|id| id != held));
    }

    fn lock(file: &fs::File) -> std::result::Result<(), Errno> {
        #[cfg(test)]
        super::tests::refuses("fcntl").map_err(|_| Errno::PERM)?;
        rustix::fs::fcntl_lock(file, FlockOperation::NonBlockingLockExclusive)
    }

    /// Whether no other program gets at our files.
    fn alone() -> bool {
        #[cfg(test)]
        if let Some(alone) = super::tests::alone() {
            return alone;
        }
        cfg!(target_os = "ios")
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::path::PathBuf;
    use std::process::Command;

    thread_local! {
        /// The locks that the system refuses this thread, and whether nobody else gets at the files.
        static REFUSED: Cell<(&'static [&'static str], Option<bool>)> = const { Cell::new((&[], None)) };
    }

    pub(super) fn refuses(which: &str) -> io::Result<()> {
        match REFUSED.get().0.contains(&which) {
            true => Err(rustix::io::Errno::PERM.into()),
            false => Ok(()),
        }
    }

    pub(super) fn alone() -> Option<bool> {
        REFUSED.get().1
    }

    fn folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ceg-lock-{name}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn locked(dir: &Path) -> bool {
        match Lock::take(dir) {
            Ok(_) => false,
            Err(Error::Locked) => true,
            Err(e) => panic!("{e}"),
        }
    }

    /// The same question, asked by another process to which `flock` is refused as well.
    fn locked_for_another(dir: &Path) -> bool {
        let mut c = Command::new(std::env::current_exe().unwrap());
        let c = c.args(["--exact", "lock::tests::asked_by_another_process", "--nocapture"]).env("CEG_LOCK_OF", dir);
        let said = c.output().unwrap();
        let said = String::from_utf8_lossy(&said.stdout).into_owned();
        assert_ne!(said.contains("IT IS LOCKED"), said.contains("IT IS FREE"), "{said}");
        said.contains("IT IS LOCKED")
    }

    #[test]
    fn asked_by_another_process() {
        let Some(dir) = std::env::var_os("CEG_LOCK_OF") else { return };
        REFUSED.set((&["flock"], None));
        println!("{}", if locked(Path::new(&dir)) { "IT IS LOCKED" } else { "IT IS FREE" });
    }

    /// A copy of the open file is what a child has after `fork`.
    #[test]
    fn only_who_took_it_lets_it_go() {
        let dir = folder("copy");
        let lock = Lock::take(&dir).unwrap();
        let copy = |process| Lock { file: lock.file.as_ref().unwrap().try_clone().ok(), by: By::File, process };
        drop(copy(lock.process + 1));
        assert!(locked(&dir), "a child let go of its parent's lock");
        let child = copy(lock.process + 1);
        drop(lock);
        Lock::take(&dir).expect("a child keeps the lock that its parent let go");
        drop(child);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Where `flock` is refused the other lock keeps everybody out, this process and others, until it is let go. Being
    /// asked for does not let go of it.
    #[test]
    fn without_flock_the_lock_of_the_process_holds() {
        REFUSED.set((&["flock"], None));
        let (dir, other) = (folder("process"), folder("process-2"));
        for _ in 0..3 {
            let lock = Lock::take(&dir).unwrap();
            assert!(lock.by == By::Process && lock.keeps_others_out());
            assert!(!locked_for_another(&other), "another folder is free");
            assert!(locked(&dir) && locked(&dir), "this process got it twice");
            assert!(locked_for_another(&dir), "another process got it");
            drop(lock);
            assert!(!locked_for_another(&dir), "it was let go");
        }
        [dir, other].iter().for_each(|dir| fs::remove_dir_all(dir).unwrap());
    }

    /// Threads that take it and let it go never hold it at the same time, and another process never finds it free while
    /// one has it.
    #[test]
    fn without_flock_threads_take_turns() {
        use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
        let (dir, inside, taken) = (folder("threads"), AtomicU32::new(0), AtomicU32::new(0));
        std::thread::scope(|s| {
            for n in 0..4 {
                let (dir, inside, taken) = (&dir, &inside, &taken);
                s.spawn(move || {
                    REFUSED.set((&["flock"], None));
                    let mut mine = 0;
                    while mine < 200 {
                        let Ok(_lock) = Lock::take(dir) else { continue };
                        assert_eq!(inside.fetch_add(1, SeqCst), 0, "two have it");
                        if n == 0 && mine % 20 == 0 {
                            assert!(locked_for_another(dir), "another process got it");
                        }
                        inside.fetch_sub(1, SeqCst);
                        (mine, _) = (mine + 1, taken.fetch_add(1, SeqCst));
                    }
                });
            }
        });
        assert_eq!(taken.into_inner(), 800);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Both are refused: only where nobody else gets at the files it goes on, says so, and this process has it once.
    #[test]
    fn without_any_lock_only_a_phone_goes_on() {
        let dir = folder("none");
        REFUSED.set((&["flock", "fcntl"], Some(false)));
        assert!(matches!(Lock::take(&dir), Err(Error::Io(e)) if e.kind() == io::ErrorKind::PermissionDenied));
        REFUSED.set((&["flock", "fcntl"], Some(true)));
        let lock = Lock::take(&dir).unwrap();
        assert!(!lock.keeps_others_out());
        assert!(locked(&dir), "this process got it twice");
        drop(lock);
        assert!(!locked(&dir), "it was let go");
        fs::remove_dir_all(&dir).unwrap();
    }
}
