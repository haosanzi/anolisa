//! Store the task scope the user establishes for each native session.

use std::fs::{self, DirBuilder, File};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};

use asc_intent::drift::Task;
use clap::ValueEnum;
use nix::sys::stat::Mode;
use rustix::fs::{FlockOperation, OFlags, flock, open};
use sha2::{Digest as _, Sha256};

use super::IntentFailure;

const SNAPSHOT_BYTES: usize = 4096;
const STORAGE: IntentFailure = IntentFailure::Session("cannot access private task state");

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(super) enum Runtime {
    Cosh,
    Qoder,
}

impl Runtime {
    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::Cosh => "cosh",
            Self::Qoder => "qoder",
        }
    }
}

pub(super) fn valid_session_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

pub(super) struct Snapshot {
    pub(super) task: Option<Task>,
    pub(super) revision: String,
}

impl Snapshot {
    /// Commit only against the version that was presented to the user.
    pub(super) fn save(
        host: Runtime,
        session: &str,
        task: &Task,
        expected_revision: Option<&str>,
    ) -> Result<(), IntentFailure> {
        let directory = directory(true)?.ok_or(STORAGE)?;
        let path = path(&directory, host, session);
        let lock = open(
            path.with_extension("lock"),
            OFlags::CREATE | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        )
        .map_err(|_| STORAGE)?;
        flock(&lock, FlockOperation::NonBlockingLockExclusive).map_err(|_| STORAGE)?;
        let current = Self::read(host, session)?;
        if current.as_ref().map(|stored| stored.revision.as_str()) != expected_revision {
            return Err(IntentFailure::Session(
                "the task changed before this update was applied",
            ));
        }
        let raw = serde_json::to_vec(task).map_err(|_| STORAGE)?;
        if raw.len() > SNAPSHOT_BYTES {
            return Err(STORAGE);
        }
        let mut pending = tempfile::NamedTempFile::new_in(&directory).map_err(|_| STORAGE)?;
        pending.as_file_mut().write_all(&raw).map_err(|_| STORAGE)?;
        pending.persist(path).map_err(|_| STORAGE)?;
        Ok(())
    }

    fn parse(raw: &str) -> Result<Self, IntentFailure> {
        if raw.len() > SNAPSHOT_BYTES {
            return Err(STORAGE);
        }
        let task = serde_json::from_str::<Option<Task>>(raw).map_err(|_| STORAGE)?;
        let revision = format!("{:x}", Sha256::digest(raw.as_bytes()));
        Ok(Self { task, revision })
    }

    pub(super) fn read(host: Runtime, session: &str) -> Result<Option<Self>, IntentFailure> {
        let Some(directory) = directory(false)? else {
            return Ok(None);
        };
        let path = path(&directory, host, session);
        let mut raw = String::new();
        let file = match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_file() && owned_private(&metadata) => {
                File::open(path).map_err(|_| STORAGE)?
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            _ => return Err(STORAGE),
        };
        file.take(SNAPSHOT_BYTES as u64 + 1)
            .read_to_string(&mut raw)
            .map_err(|_| STORAGE)?;
        Self::parse(&raw).map(Some)
    }
}

fn path(directory: &Path, host: Runtime, session: &str) -> PathBuf {
    let key = Sha256::digest(session.as_bytes());
    directory.join(format!("{}-{key:x}.json", host.name()))
}

fn owned_private(metadata: &fs::Metadata) -> bool {
    metadata.uid() == nix::unistd::geteuid().as_raw()
        && !Mode::from_bits_truncate(metadata.mode()).intersects(Mode::S_IRWXG | Mode::S_IRWXO)
}

fn directory(create: bool) -> Result<Option<PathBuf>, IntentFailure> {
    let state = dirs::state_dir().ok_or(STORAGE)?;
    let directory = state.join("agent-sec-core/intent-drift");
    if create {
        DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&directory)
            .map_err(|_| STORAGE)?;
    }
    match fs::symlink_metadata(&directory) {
        Ok(metadata) if metadata.is_dir() && owned_private(&metadata) => Ok(Some(directory)),
        Err(error) if !create && error.kind() == io::ErrorKind::NotFound => Ok(None),
        _ => Err(STORAGE),
    }
}
