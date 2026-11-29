use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use rustix::fs::{
    Access, AtFlags, FileType, Mode, OFlags, RenameFlags, accessat, fchmod, fstatvfs, open, openat,
    renameat_with, statat, unlinkat,
};
use rustix::io::Errno;
use ssh_key::rand_core::{OsRng, RngCore};

use crate::display::printable;

pub const ROOM_MARGIN_BYTES: u64 = 1024 * 1024;
const TEMP_ATTEMPTS: usize = 8;
const TEMP_RANDOM_BYTES: usize = 8;

#[derive(Debug, thiserror::Error)]
pub enum SaveError {
    #[error("give --output the name of a file, not of a directory")]
    NoName,
    #[error("{path} is a symbolic link; give the name of a regular file")]
    Symlink { path: String },
    #[error("{path} exists and is not a regular file")]
    NotRegular { path: String },
    #[error("{path} exists; pass --force to replace it")]
    Exists { path: String },
    #[error("cannot open the directory of {path}: {errno}")]
    Directory { path: String, errno: Errno },
    #[error("cannot create files in the directory of {path}: {errno}")]
    NotWritable { path: String, errno: Errno },
    #[error(
        "not enough free space for {path}: the recording needs {needed} bytes with a margin of 1 MiB, the file system has {free} bytes free"
    )]
    NoRoom {
        path: String,
        needed: u64,
        free: u64,
    },
    #[error("cannot read the free space of the file system of {path}: {errno}")]
    FreeSpace { path: String, errno: Errno },
    #[error("cannot look at {path}: {errno}")]
    Inspect { path: String, errno: Errno },
    #[error("cannot create a temporary file next to {path}: {errno}")]
    Temporary { path: String, errno: Errno },
    #[error("no randomness for the name of the temporary file")]
    Entropy,
    #[error("cannot write the recording next to {path}: {source}")]
    Write {
        path: String,
        source: std::io::Error,
    },
    #[error(
        "the file system of {path} cannot rename a file exclusively, so the recording cannot be put in place without the risk of following or overwriting what appeared there; save it in another directory, or redirect standard output instead of --output"
    )]
    Unsupported { path: String },
    #[error("cannot put the recording in place at {path}: {errno}")]
    Rename { path: String, errno: Errno },
    #[error(
        "{path} changed while the recording was being saved and was put back, but it could not be restored: the recording is now at {path} and what was there before is in {temporary} ({errno})"
    )]
    Restore {
        path: String,
        temporary: String,
        errno: Errno,
    },
    #[error(
        "the recording is at {path}, but the file it replaced could not be removed from {temporary}: {errno}"
    )]
    Leftover {
        path: String,
        temporary: String,
        errno: Errno,
    },
    #[error("cannot remove the temporary file {temporary}: {errno}")]
    Discard { temporary: String, errno: Errno },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replace {
    Never,
    RegularFile,
}

pub struct Target {
    dir: OwnedFd,
    name: OsString,
    shown: String,
    replace: Replace,
}

pub struct Pending {
    target: Target,
    temporary: OsString,
    file: Option<File>,
    ours: bool,
}

fn shown_path(path: &Path) -> String {
    printable(&path.display().to_string())
}

fn names_a_file(path: &Path) -> bool {
    let bytes = path.as_os_str().as_bytes();
    !bytes.is_empty()
        && !bytes.ends_with(b"/")
        && !bytes.ends_with(b"/.")
        && !bytes.ends_with(b"/..")
        && bytes != b"."
        && bytes != b".."
}

pub fn check(path: &Path, replace: Replace) -> Result<Target, SaveError> {
    let name = path
        .file_name()
        .filter(|_| names_a_file(path))
        .ok_or(SaveError::NoName)?;
    let shown = shown_path(path);
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let dir = open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| SaveError::Directory {
        path: shown.clone(),
        errno,
    })?;
    let target = Target {
        dir,
        name: name.to_owned(),
        shown,
        replace,
    };
    target.inspect()?;
    match accessat(
        &target.dir,
        ".",
        Access::WRITE_OK | Access::EXEC_OK,
        AtFlags::EACCESS,
    ) {
        Err(errno) if [Errno::ACCESS, Errno::PERM, Errno::ROFS].contains(&errno) => {
            Err(SaveError::NotWritable {
                path: target.shown.clone(),
                errno,
            })
        }
        _ => Ok(target),
    }
}

pub fn free_bytes(dir: &OwnedFd) -> Result<u64, Errno> {
    let stat = fstatvfs(dir)?;
    let unit = if stat.f_frsize > 0 {
        stat.f_frsize
    } else {
        stat.f_bsize
    };
    Ok(stat.f_bavail.saturating_mul(unit))
}

impl Target {
    pub fn ensure_room(
        &self,
        size: u64,
        free: &dyn Fn(&OwnedFd) -> Result<u64, Errno>,
    ) -> Result<(), SaveError> {
        let free = free(&self.dir).map_err(|errno| SaveError::FreeSpace {
            path: self.shown.clone(),
            errno,
        })?;
        let needed = size.saturating_add(ROOM_MARGIN_BYTES);
        if free < needed {
            return Err(SaveError::NoRoom {
                path: self.shown.clone(),
                needed,
                free,
            });
        }
        Ok(())
    }

    fn kind_of(&self, name: &OsStr) -> Result<Option<FileType>, Errno> {
        match statat(&self.dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => Ok(Some(FileType::from_raw_mode(stat.st_mode))),
            Err(Errno::NOENT) => Ok(None),
            Err(errno) => Err(errno),
        }
    }

    fn refusal(&self, kind: FileType) -> SaveError {
        let path = self.shown.clone();
        match kind {
            FileType::Symlink => SaveError::Symlink { path },
            FileType::RegularFile => SaveError::Exists { path },
            _ => SaveError::NotRegular { path },
        }
    }

    fn inspect(&self) -> Result<(), SaveError> {
        let kind = self
            .kind_of(&self.name)
            .map_err(|errno| SaveError::Inspect {
                path: self.shown.clone(),
                errno,
            })?;
        match (kind, self.replace) {
            (None, _) | (Some(FileType::RegularFile), Replace::RegularFile) => Ok(()),
            (Some(kind), _) => Err(self.refusal(kind)),
        }
    }

    pub fn create(self) -> Result<Pending, SaveError> {
        for _ in 0..TEMP_ATTEMPTS {
            let temporary = temporary_name()?;
            match openat(
                &self.dir,
                &temporary,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            ) {
                Ok(fd) => {
                    let mut pending = Pending {
                        target: self,
                        temporary,
                        file: None,
                        ours: true,
                    };
                    if let Err(errno) = fchmod(&fd, Mode::RUSR | Mode::WUSR) {
                        drop(fd);
                        let failure = SaveError::Temporary {
                            path: pending.target.shown.clone(),
                            errno,
                        };
                        return Err(pending.discard().err().unwrap_or(failure));
                    }
                    pending.file = Some(File::from(fd));
                    return Ok(pending);
                }
                Err(Errno::EXIST) => {}
                Err(errno) => {
                    return Err(SaveError::Temporary {
                        path: self.shown.clone(),
                        errno,
                    });
                }
            }
        }
        Err(SaveError::Temporary {
            path: self.shown.clone(),
            errno: Errno::EXIST,
        })
    }
}

fn temporary_name() -> Result<OsString, SaveError> {
    let mut bytes = [0_u8; TEMP_RANDOM_BYTES];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| SaveError::Entropy)?;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(OsString::from(format!(".jaunt-recording-{hex}.part")))
}

fn rename_failure(shown: &str, errno: Errno) -> SaveError {
    let path = shown.to_owned();
    if [Errno::INVAL, Errno::NOSYS, Errno::NOTSUP, Errno::OPNOTSUPP].contains(&errno) {
        SaveError::Unsupported { path }
    } else {
        SaveError::Rename { path, errno }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Exchanged {
    Replaced,
    RemovePrevious,
    SwapBack,
}

fn after_exchange(previous: &Result<Option<FileType>, Errno>) -> Exchanged {
    match previous {
        Ok(None) => Exchanged::Replaced,
        Ok(Some(FileType::RegularFile)) => Exchanged::RemovePrevious,
        _ => Exchanged::SwapBack,
    }
}

impl Pending {
    pub fn writer(&mut self) -> Result<&mut File, SaveError> {
        let shown = self.target.shown.clone();
        self.file.as_mut().ok_or(SaveError::Write {
            path: shown,
            source: std::io::Error::other("the temporary file is closed"),
        })
    }

    fn temporary_shown(&self) -> String {
        printable(&self.temporary.to_string_lossy())
    }

    pub fn discard(mut self) -> Result<(), SaveError> {
        self.remove()
    }

    fn remove(&mut self) -> Result<(), SaveError> {
        self.file = None;
        if !self.ours {
            return Ok(());
        }
        self.ours = false;
        match unlinkat(&self.target.dir, &self.temporary, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(errno) => Err(SaveError::Discard {
                temporary: self.temporary_shown(),
                errno,
            }),
        }
    }

    pub fn commit(mut self) -> Result<(), SaveError> {
        let synced = match self.file.take() {
            Some(file) => file.sync_all().map_err(|source| SaveError::Write {
                path: self.target.shown.clone(),
                source,
            }),
            None => Err(SaveError::Write {
                path: self.target.shown.clone(),
                source: std::io::Error::other("the temporary file is closed"),
            }),
        };
        let placed = synced.and_then(|()| match self.target.replace {
            Replace::Never => self.place_new(),
            Replace::RegularFile => self.replace_regular(),
        });
        match placed {
            Ok(()) => Ok(()),
            Err(err) => match self.remove() {
                Ok(()) => Err(err),
                Err(discard) => Err(SaveError::Write {
                    path: self.target.shown.clone(),
                    source: std::io::Error::other(format!("{err}; {discard}")),
                }),
            },
        }
    }

    fn place_new(&mut self) -> Result<(), SaveError> {
        let target = &self.target;
        match renameat_with(
            &target.dir,
            &self.temporary,
            &target.dir,
            &target.name,
            RenameFlags::NOREPLACE,
        ) {
            Ok(()) => {
                self.ours = false;
                Ok(())
            }
            Err(Errno::EXIST) => match target.kind_of(&target.name) {
                Ok(Some(kind)) => Err(target.refusal(kind)),
                _ => Err(SaveError::Exists {
                    path: target.shown.clone(),
                }),
            },
            Err(errno) => Err(rename_failure(&target.shown, errno)),
        }
    }

    fn replace_regular(&mut self) -> Result<(), SaveError> {
        let target = &self.target;
        match renameat_with(
            &target.dir,
            &self.temporary,
            &target.dir,
            &target.name,
            RenameFlags::EXCHANGE,
        ) {
            Ok(()) => {}
            Err(Errno::NOENT) => return self.place_new(),
            Err(errno) => {
                return Err(match target.kind_of(&target.name) {
                    Ok(Some(kind)) if kind != FileType::RegularFile => target.refusal(kind),
                    _ => rename_failure(&target.shown, errno),
                });
            }
        }
        self.ours = false;
        let previous = target.kind_of(&self.temporary);
        match after_exchange(&previous) {
            Exchanged::Replaced => return Ok(()),
            Exchanged::RemovePrevious => {
                return unlinkat(&target.dir, &self.temporary, AtFlags::empty()).map_err(|errno| {
                    SaveError::Leftover {
                        path: target.shown.clone(),
                        temporary: self.temporary_shown(),
                        errno,
                    }
                });
            }
            Exchanged::SwapBack => {}
        }
        match renameat_with(
            &target.dir,
            &self.temporary,
            &target.dir,
            &target.name,
            RenameFlags::EXCHANGE,
        ) {
            Ok(()) => {
                self.ours = true;
                Err(match previous {
                    Ok(Some(kind)) => target.refusal(kind),
                    _ => SaveError::NotRegular {
                        path: target.shown.clone(),
                    },
                })
            }
            Err(errno) => Err(SaveError::Restore {
                path: target.shown.clone(),
                temporary: self.temporary_shown(),
                errno,
            }),
        }
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        drop(self.remove());
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::Path;

    use rustix::fs::FileType;
    use rustix::io::Errno;

    use super::{
        Exchanged, ROOM_MARGIN_BYTES, Replace, SaveError, after_exchange, check, rename_failure,
    };

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn save(path: &Path, replace: Replace, bytes: &[u8]) -> Result<(), SaveError> {
        let mut pending = check(path, replace)?.create()?;
        pending.writer()?.write_all(bytes).unwrap();
        pending.commit()
    }

    #[test]
    fn a_new_file_gets_mode_0600_and_exactly_the_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out.cast");
        let bytes = b"\0\xff\xfe{\"version\":2}\n\x1b]52;c;x\x07";
        save(&path, Replace::Never, bytes).unwrap();
        assert_eq!(fs::read(&path).unwrap(), bytes);
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o600);
        assert_eq!(names(dir.path()), ["out.cast"]);
    }

    #[test]
    fn an_existing_file_is_replaced_only_when_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out.cast");
        fs::write(&path, b"old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            save(&path, Replace::Never, b"new"),
            Err(SaveError::Exists { .. })
        ));
        assert_eq!(fs::read(&path).unwrap(), b"old");
        save(&path, Replace::RegularFile, b"new").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o600);
        assert_eq!(names(dir.path()), ["out.cast"]);
    }

    #[test]
    fn a_symlink_a_directory_a_fifo_or_no_file_name_is_refused_before_anything_is_created() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        fs::write(&outside, b"keep").unwrap();
        let link = dir.path().join("link.cast");
        symlink(&outside, &link).unwrap();
        let dangling = dir.path().join("dangling.cast");
        symlink(dir.path().join("missing"), &dangling).unwrap();
        let sub = dir.path().join("sub");
        fs::create_dir(&sub).unwrap();
        let fifo = dir.path().join("fifo");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        for replace in [Replace::Never, Replace::RegularFile] {
            assert!(matches!(
                check(&link, replace),
                Err(SaveError::Symlink { .. })
            ));
            assert!(matches!(
                check(&dangling, replace),
                Err(SaveError::Symlink { .. })
            ));
            assert!(matches!(
                check(&sub, replace),
                Err(SaveError::NotRegular { .. })
            ));
            assert!(matches!(
                check(&fifo, replace),
                Err(SaveError::NotRegular { .. })
            ));
        }
        for bad in ["", "sub/", "sub/.", "sub/..", ".", "..", "/"] {
            assert!(
                matches!(
                    check(Path::new(bad), Replace::Never),
                    Err(SaveError::NoName)
                ),
                "{bad}"
            );
        }
        assert!(matches!(
            check(&dir.path().join("missing/out.cast"), Replace::Never),
            Err(SaveError::Directory { .. })
        ));
        assert_eq!(fs::read(&outside).unwrap(), b"keep");
        assert_eq!(
            names(dir.path()),
            ["dangling.cast", "fifo", "link.cast", "outside", "sub"]
        );
    }

    #[test]
    fn a_symlink_or_directory_that_appears_before_the_rename_is_refused_and_nothing_is_followed() {
        for replace in [Replace::Never, Replace::RegularFile] {
            let dir = tempfile::tempdir().unwrap();
            let outside = dir.path().join("outside");
            fs::write(&outside, b"keep").unwrap();
            let path = dir.path().join("out.cast");
            if replace == Replace::RegularFile {
                fs::write(&path, b"old").unwrap();
            }
            let mut pending = check(&path, replace).unwrap().create().unwrap();
            pending.writer().unwrap().write_all(b"recording").unwrap();
            if path.exists() {
                fs::remove_file(&path).unwrap();
            }
            symlink(&outside, &path).unwrap();
            let refused = pending.commit();
            assert!(
                matches!(refused, Err(SaveError::Symlink { .. })),
                "{replace:?}: {refused:?}"
            );
            assert_eq!(fs::read(&outside).unwrap(), b"keep");
            assert!(
                fs::symlink_metadata(&path)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert_eq!(names(dir.path()), ["out.cast", "outside"]);

            fs::remove_file(&path).unwrap();
            if replace == Replace::RegularFile {
                fs::write(&path, b"old").unwrap();
            }
            let mut pending = check(&path, replace).unwrap().create().unwrap();
            pending.writer().unwrap().write_all(b"recording").unwrap();
            if path.exists() {
                fs::remove_file(&path).unwrap();
            }
            fs::create_dir(&path).unwrap();
            assert!(matches!(
                pending.commit(),
                Err(SaveError::NotRegular { .. })
            ));
            assert!(path.is_dir());
            assert_eq!(names(dir.path()), ["out.cast", "outside"]);
        }
    }

    #[test]
    fn an_exchange_that_left_nothing_behind_is_a_finished_replace() {
        assert_eq!(after_exchange(&Ok(None)), Exchanged::Replaced);
        assert_eq!(
            after_exchange(&Ok(Some(FileType::RegularFile))),
            Exchanged::RemovePrevious
        );
        for previous in [
            Ok(Some(FileType::Symlink)),
            Ok(Some(FileType::Directory)),
            Ok(Some(FileType::Fifo)),
            Err(Errno::ACCESS),
        ] {
            assert_eq!(
                after_exchange(&previous),
                Exchanged::SwapBack,
                "{previous:?}"
            );
        }
    }

    #[test]
    fn a_file_system_without_exclusive_rename_is_named_with_the_workaround() {
        for errno in [Errno::INVAL, Errno::NOSYS, Errno::NOTSUP, Errno::OPNOTSUPP] {
            let refused = rename_failure("out.cast", errno);
            assert!(
                matches!(refused, SaveError::Unsupported { .. }),
                "{errno:?}"
            );
            assert!(refused.to_string().contains("redirect standard output"));
        }
        assert!(matches!(
            rename_failure("out.cast", Errno::ACCESS),
            SaveError::Rename { .. }
        ));
    }

    #[test]
    fn the_temporary_file_has_mode_0600_while_it_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let mut pending = check(&dir.path().join("out.cast"), Replace::Never)
            .unwrap()
            .create()
            .unwrap();
        pending.writer().unwrap().write_all(b"part").unwrap();
        let temporary = dir.path().join(&names(dir.path())[0]);
        assert!(names(dir.path())[0].starts_with(".jaunt-recording-"));
        assert_eq!(
            fs::symlink_metadata(&temporary)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o600
        );
        pending.discard().unwrap();
    }

    #[test]
    fn a_directory_that_cannot_be_written_is_refused_before_anything_starts() {
        if rustix::process::geteuid().is_root() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let locked = dir.path().join("locked");
        fs::create_dir(&locked).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o500)).unwrap();
        let refused = check(&locked.join("out.cast"), Replace::Never);
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(refused, Err(SaveError::NotWritable { .. })));
    }

    #[test]
    fn a_file_system_without_room_for_the_recording_and_a_margin_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let target = check(&dir.path().join("out.cast"), Replace::Never).unwrap();
        let free = |bytes: u64| move |_: &std::os::fd::OwnedFd| -> Result<u64, Errno> { Ok(bytes) };
        assert!(
            target
                .ensure_room(1000, &free(1000 + ROOM_MARGIN_BYTES))
                .is_ok()
        );
        let refused = target.ensure_room(1001, &free(1000 + ROOM_MARGIN_BYTES));
        assert!(
            matches!(refused, Err(SaveError::NoRoom { .. })),
            "{refused:?}"
        );
        assert!(matches!(
            target.ensure_room(0, &|_: &std::os::fd::OwnedFd| Err(Errno::IO)),
            Err(SaveError::FreeSpace { .. })
        ));
        assert!(target.ensure_room(u64::MAX, &free(u64::MAX)).is_ok());
        assert!(target.ensure_room(1, &super::free_bytes).is_ok());
        assert!(names(dir.path()).is_empty());
    }

    #[test]
    fn an_abandoned_or_discarded_save_leaves_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out.cast");
        let mut pending = check(&path, Replace::Never).unwrap().create().unwrap();
        pending.writer().unwrap().write_all(b"half").unwrap();
        assert_eq!(names(dir.path()).len(), 1);
        pending.discard().unwrap();
        assert!(names(dir.path()).is_empty());
        let mut pending = check(&path, Replace::Never).unwrap().create().unwrap();
        pending.writer().unwrap().write_all(b"half").unwrap();
        drop(pending);
        assert!(names(dir.path()).is_empty());
    }
}
