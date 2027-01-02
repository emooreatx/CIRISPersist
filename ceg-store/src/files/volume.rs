//! What a sync is worth on the volume that a store lies on. Linux and Android say it in `/proc/self/mountinfo`; it is read once, when the
//! files are opened, and only there. Everywhere else a sync is taken at its word, as `system.rs` says.
//!
//! What this looks for, and no more:
//!
//! - **f2fs**, for its syncs need help: see [`super::f2fs`].
//! - **A volume that is mounted not to send a sync on to the drive**: `nobarrier` or `barrier=0` on any file system, and on f2fs
//!   `checkpoint=disable` and `fsync_mode=nobarrier`. A checkpoint does flush with the last of these, but another program's checkpoint can
//!   make f2fs leave out ours, and then nothing has flushed what was written in place: `real-cuts/RESULT.md` has the cuts that show it.
//!
//! Where that file cannot be read, or names no volume for the folder, nothing is guessed: [`Durability::NotKnown`], and each file is synced as if it
//! were on f2fs, which is right everywhere and only costs more.
use super::Durability;
use std::path::{Path, PathBuf};

/// What is known of a volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Volume {
    /// Its syncs need help, or may need it.
    pub f2fs: bool,
    pub durability: Durability,
}

const PLAIN: Volume = Volume { f2fs: false, durability: Durability::Synced };
const NOT_KNOWN: Volume = Volume { f2fs: true, durability: Durability::NotKnown };

impl Volume {
    /// The volume of this folder, which is there.
    pub fn of(folder: &Path) -> Volume {
        if !cfg!(any(target_os = "linux", target_os = "android")) {
            return PLAIN;
        }
        match (std::fs::read("/proc/self/mountinfo"), folder.canonicalize()) {
            (Ok(mounts), Ok(folder)) => Volume::read(&String::from_utf8_lossy(&mounts), &folder),
            _ => NOT_KNOWN,
        }
    }

    /// A line of `mounts` is: number, number above, device, the part of the volume that is mounted, **where**, options of this mount, more
    /// of them or none, `-`, **the file system**, the device's name, **the options of the volume**.
    fn read(mounts: &str, folder: &Path) -> Volume {
        let mut best: Option<(usize, Volume)> = None;
        for line in mounts.lines() {
            let Some((mount, volume)) = line.split_once(" - ") else { continue };
            let Some(at) = mount.split(' ').nth(4).map(unescaped) else { continue };
            let mut volume = volume.split(' ');
            let (Some(kind), Some(options)) = (volume.next(), volume.nth(1)) else { continue };
            let deep = at.components().count();
            // of two at one place the later one hides the other
            if folder.starts_with(&at) && best.is_none_or(|b| b.0 <= deep) {
                best = Some((deep, Volume::with(kind, options)));
            }
        }
        best.map_or(NOT_KNOWN, |b| b.1)
    }

    fn with(kind: &str, options: &str) -> Volume {
        let f2fs = kind == "f2fs";
        let drops = |o: &str| match o {
            "nobarrier" | "barrier=0" => true,
            "fsync_mode=nobarrier" => f2fs,
            o => f2fs && o.starts_with("checkpoint=disable"),
        };
        let durability = if options.split(',').any(drops) { Durability::BestEffort } else { Durability::Synced };
        Volume { f2fs, durability }
    }
}

/// A space, a tab, a line's end and `\` are written there as `\` and three octal digits.
fn unescaped(name: &str) -> PathBuf {
    let mut parts = name.split('\\');
    let mut out = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        match part.get(..3).and_then(|n| u8::from_str_radix(n, 8).ok()) {
            Some(b) => {
                out.push(b.into());
                out.push_str(&part[3..]);
            }
            None => {
                out.push('\\');
                out.push_str(part);
            }
        }
    }
    out.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MOUNTS: &str = "\
22 1 254:5 / / ro,relatime shared:1 - ext4 /dev/root ro,seclabel
40 22 254:40 / /data rw,nosuid,nodev,noatime shared:34 - f2fs /dev/block/dm-40 rw,seclabel,background_gc=on,fsync_mode=posix,checkpoint_merge
41 40 0:50 / /data/data rw,nosuid shared:35 - tmpfs tmpfs rw,seclabel
42 41 254:40 /data/org.example /data/data/org.example rw,nosuid shared:36 - f2fs /dev/block/dm-40 rw,seclabel,fsync_mode=posix
50 22 8:1 / /mnt/a\\040b rw - ext4 /dev/sda1 rw,nobarrier
51 22 8:2 / /mnt/pixel rw - f2fs /dev/sda2 rw,fsync_mode=nobarrier,alloc_mode=default
52 22 8:3 / /mnt/off rw - f2fs /dev/sda3 rw,checkpoint=disable:10%
53 22 8:4 / /mnt/none rw - f2fs /dev/sda4 rw,nobarrier
54 22 8:5 / /mnt/old rw - ext3 /dev/sda5 rw,barrier=0
60 22 8:6 / /mnt/twice rw - f2fs /dev/sda6 rw
61 60 8:7 / /mnt/twice rw master:1 propagate_from:2 - xfs /dev/sda7 rw
62 22 8:8 / /mnt/name rw - ext4 /dev/nobarrier rw,fsync_mode=nobarrier
";

    /// By the deepest mount that the folder is in, and of two at one place by the later.
    #[test]
    fn a_volume_is_told_by_its_mount() {
        let (synced, poor) = (Durability::Synced, Durability::BestEffort);
        for (folder, f2fs, durability) in [
            ("/srv/a", false, synced),
            ("/data/other", true, synced),
            // the name begins alike and the folder is another one
            ("/data2/other", false, synced),
            ("/data/data/some", false, synced),
            ("/data/data/org.example/files/ceg", true, synced),
            ("/mnt/a b/c", false, poor),
            ("/mnt/pixel/x", true, poor),
            ("/mnt/off", true, poor),
            ("/mnt/none/x", true, poor),
            ("/mnt/old/x", false, poor),
            ("/mnt/twice/x", false, synced),
            ("/mnt/name/x", false, synced),
        ] {
            assert_eq!(Volume::read(MOUNTS, Path::new(folder)), Volume { f2fs, durability }, "{folder}");
        }
    }

    /// Nothing is guessed: neither where there is no such line nor where a line is none.
    #[test]
    fn what_cannot_be_read_is_not_known() {
        for mounts in ["", "40 22 254:40 / / rw", "40 22 - f2fs", "40 22 8:1 / /data rw - f2fs /dev/a rw"] {
            assert_eq!(Volume::read(mounts, Path::new("/srv/a")), NOT_KNOWN, "{mounts}");
        }
        assert_eq!(
            Volume::of(Path::new("/no/such/folder")).durability == Durability::NotKnown,
            cfg!(target_os = "linux")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn this_machine_says_it() {
        assert_ne!(Volume::of(&std::env::temp_dir()).durability, Durability::NotKnown);
    }

    #[test]
    fn what_is_no_escape_stays() {
        assert_eq!(unescaped("/a\\040b\\134c\\x\\0"), Path::new("/a b\\c\\x\\0"));
    }
}
