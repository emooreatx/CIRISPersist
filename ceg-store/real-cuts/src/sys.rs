//! What std has not: mounting, the device mapper's message, loop devices, and copying a file with holes.
use std::{
    ffi::CString,
    fs, io,
    os::{fd::AsRawFd, unix::fs::FileExt},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

pub const BLOCK: usize = 4096;

fn c(s: &str) -> CString {
    CString::new(s).unwrap()
}

fn check(r: i32) -> io::Result<()> {
    match r {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

pub fn mount(device: &Path, on: &Path, kind: &str, options: &str) -> io::Result<()> {
    // `phone`: f2fs as it tunes itself on a volume of more than 16 GB. On a smaller one it always writes in place (super.c, f2fs_tuning_parameters)
    let (phone, options) =
        options.strip_prefix("phone").map_or((false, options), |o| (true, o.trim_start_matches(',')));
    let (d, o, k, opt) = (c(device.to_str().unwrap()), c(on.to_str().unwrap()), c(kind), c(options));
    // SAFETY: four strings that end in zero and live through the call
    check(unsafe { libc::mount(d.as_ptr(), o.as_ptr(), k.as_ptr(), 0, opt.as_ptr().cast()) })?;
    if phone {
        let policy = Path::new("/sys/fs/f2fs").join(device.file_name().unwrap()).join("ipu_policy");
        let was = fs::read_to_string(&policy)?;
        fs::write(&policy, "16")?;
        assert_eq!(fs::read_to_string(&policy)?.trim(), "16");
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| println!("ipu_policy was {}, is 16", was.trim()));
    }
    Ok(())
}

pub fn unmount(on: &Path) -> io::Result<()> {
    let o = c(on.to_str().unwrap());
    for _ in 0..500 {
        // SAFETY: a string that ends in zero and lives through the call
        match check(unsafe { libc::umount2(o.as_ptr(), 0) }) {
            Err(e) if e.raw_os_error() == Some(libc::EBUSY) => std::thread::sleep(Duration::from_millis(10)),
            done => return done,
        }
    }
    Err(io::Error::other("still busy after 5 s"))
}

/// Run a command, and panic with its words if it fails.
pub fn run(program: &str, args: &[&str]) -> String {
    let out = Command::new(program).args(args).output().unwrap_or_else(|e| panic!("{program}: {e}"));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{program} {args:?}: {err}");
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// A loop device over a file. It goes when this is dropped.
pub struct Loop(pub PathBuf);

impl Loop {
    pub fn of(file: &Path) -> Self {
        Loop(run("losetup", &["-f", "--show", file.to_str().unwrap()]).into())
    }

    /// The file was changed beside the device: forget what the device has in memory.
    pub fn forget(&self) -> io::Result<()> {
        const BLKFLSBUF: libc::c_ulong = 0x1261;
        let f = fs::File::open(&self.0)?;
        // SAFETY: a request that takes no argument, on an open device
        check(unsafe { libc::ioctl(f.as_raw_fd(), BLKFLSBUF as _, 0) })
    }
}

impl Drop for Loop {
    fn drop(&mut self) {
        _ = Command::new("losetup").args(["-d", self.0.to_str().unwrap()]).status();
    }
}

/// A `dm-log-writes` device over a device, which writes down in another what is done to it.
pub struct Logged {
    pub name: String,
    pub device: PathBuf,
}

impl Logged {
    /// `stable`: a page that is on its way to the disk is not changed before it is there. Without that the log can have other bytes of it
    /// than the disk: `dm-log-writes` copies the page, and the disk reads it a little later.
    pub fn new(name: &str, on: &Path, log: &Path, stable: bool) -> Self {
        let sectors = run("blockdev", &["--getsz", on.to_str().unwrap()]);
        let table = format!("0 {sectors} log-writes {} {}", on.display(), log.display());
        run("dmsetup", &["create", name, "--noudevrules", "--noudevsync", "--table", &table]);
        // the kernel makes this name by itself; the one in /dev/mapper would be udev's work, which is stopped
        let minor = run("dmsetup", &["info", "-c", "--noheadings", "-o", "minor", name]);
        let logged = Logged { name: name.to_owned(), device: format!("/dev/dm-{minor}").into() };
        // without a cache a file system's flushes do not come down to the log, and nothing here means anything
        let queue = PathBuf::from("/sys/block").join(format!("dm-{minor}")).join("queue");
        let cache = fs::read_to_string(queue.join("write_cache")).unwrap();
        assert_eq!(cache.trim(), "write back", "the logged device has no cache that can be flushed");
        let pages = queue.join("stable_writes");
        fs::write(&pages, if stable { "1" } else { "0" }).unwrap();
        assert_eq!(fs::read_to_string(pages).unwrap().trim() == "1", stable);
        logged
    }

    pub fn end(self) {}
}

impl Drop for Logged {
    fn drop(&mut self) {
        for _ in 0..200 {
            let done = Command::new("dmsetup").args(["remove", "--noudevrules", "--noudevsync", &self.name]).output();
            if done.is_ok_and(|d| d.status.success()) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        eprintln!("the device {} does not go", self.name);
    }
}

/// Puts marks into the log of a [`Logged`] device. Without a name it does nothing.
pub struct Marker {
    name: Option<String>,
    control: Option<fs::File>,
}

impl Marker {
    pub fn new(name: Option<&str>) -> Self {
        let control = name.map(|_| fs::File::options().read(true).write(true).open("/dev/mapper/control").unwrap());
        Marker { name: name.map(str::to_owned), control }
    }

    /// What was done before this call is before the mark in the log, as far as it was flushed.
    pub fn mark(&self, text: &str) {
        let (Some(name), Some(control)) = (&self.name, &self.control) else { return };
        // struct dm_ioctl (312 bytes), struct dm_target_msg (a sector of 8 bytes, then the text)
        const HEAD: usize = 312;
        const DM_TARGET_MSG: libc::c_ulong = 3 << 30 | (HEAD as libc::c_ulong) << 16 | 0xfd << 8 | 14;
        // for who has the kernel write down what it does
        _ = fs::write("/sys/kernel/tracing/trace_marker", text);
        let message = format!("mark {text}\0");
        let size = (HEAD + 8 + message.len()).next_multiple_of(8).max(4096);
        let mut b = vec![0u64; size / 8];
        // SAFETY: the same bytes, seen as such
        let bytes = unsafe { std::slice::from_raw_parts_mut(b.as_mut_ptr().cast::<u8>(), size) };
        let mut put = |at: usize, v: u32| bytes[at..at + 4].copy_from_slice(&v.to_ne_bytes());
        put(0, 4);
        put(12, size as u32);
        put(16, HEAD as u32);
        bytes[48..48 + name.len()].copy_from_slice(name.as_bytes());
        bytes[HEAD + 8..HEAD + 8 + message.len()].copy_from_slice(message.as_bytes());
        // SAFETY: the buffer is as long as it says, and lives through the call
        check(unsafe { libc::ioctl(control.as_raw_fd(), DM_TARGET_MSG as _, b.as_mut_ptr()) }).expect("a mark");
    }
}

/// The parts of a file that are no holes: from, to.
pub fn parts(f: &fs::File) -> Vec<(u64, u64)> {
    let (mut all, mut at) = (vec![], 0i64);
    loop {
        // SAFETY: plain numbers
        let from = unsafe { libc::lseek(f.as_raw_fd(), at, libc::SEEK_DATA) };
        if from < 0 {
            return all;
        }
        // SAFETY: plain numbers
        at = unsafe { libc::lseek(f.as_raw_fd(), from, libc::SEEK_HOLE) };
        all.push((from as u64, at as u64));
    }
}

/// Make this part of a file a hole.
pub fn punch(f: &fs::File, at: u64, len: u64) -> io::Result<()> {
    let how = libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE;
    // SAFETY: plain numbers
    check(unsafe { libc::fallocate(f.as_raw_fd(), how, at as i64, len as i64) })
}

/// Make `to` the same as `from`, which is as long. Holes stay holes.
pub fn copy(from: &fs::File, to: &fs::File) -> io::Result<()> {
    let len = from.metadata()?.len();
    to.set_len(len)?;
    punch(to, 0, len)?;
    let mut b = vec![0; 1 << 20];
    for (mut at, end) in parts(from) {
        while at < end {
            let n = ((end - at) as usize).min(b.len());
            from.read_exact_at(&mut b[..n], at)?;
            to.write_all_at(&b[..n], at)?;
            at += n as u64;
        }
    }
    Ok(())
}

/// [`copy`], and blocks of zeros become holes.
pub fn copy_thin(from: &fs::File, to: &fs::File) -> io::Result<()> {
    let len = from.metadata()?.len();
    to.set_len(len)?;
    punch(to, 0, len)?;
    let mut b = [0; BLOCK];
    for (from_at, end) in parts(from) {
        for at in (from_at..end).step_by(BLOCK) {
            from.read_exact_at(&mut b, at)?;
            if b.iter().any(|x| *x != 0) {
                to.write_all_at(&b, at)?;
            }
        }
    }
    Ok(())
}

/// The first place at which two files of the same length differ.
pub fn differ(a: &fs::File, b: &fs::File) -> io::Result<Option<u64>> {
    let (mut x, mut y) = ([0; BLOCK], [0; BLOCK]);
    for (from, end) in parts(a).into_iter().chain(parts(b)) {
        for at in (from..end).step_by(BLOCK) {
            a.read_exact_at(&mut x, at)?;
            b.read_exact_at(&mut y, at)?;
            if x != y {
                return Ok(Some(at));
            }
        }
    }
    Ok(None)
}

pub fn read_all(folder: &Path, all: &mut Vec<(PathBuf, Vec<u8>)>) -> io::Result<()> {
    for entry in fs::read_dir(folder)? {
        let path = entry?.path();
        match path.is_dir() {
            true => read_all(&path, all)?,
            false => {
                let bytes =
                    fs::read(&path).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
                all.push((path, bytes));
            }
        }
    }
    Ok(())
}
