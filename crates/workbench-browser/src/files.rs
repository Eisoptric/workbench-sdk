//! Where the browser's screenshots and recordings go.
use std::ffi::{OsStr, OsString};
use std::io::{self, Write as _};
use std::path::{Component, Path, PathBuf};

use crate::{js, now_millis};
use serde_json::Value;

/// A folder-name prefix for a recording: one plain name, or a new one when none is given.
pub(crate) fn recording_name(raw: Option<&Value>) -> String {
    let given = raw
        .and_then(Value::as_str)
        .map(js::trim)
        .unwrap_or_default();
    let plain: String = given
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '_' | '.' | '-') {
                character
            } else {
                '_'
            }
        })
        .collect();
    let plain = plain.trim_start_matches('.');
    if plain.is_empty() {
        format!("recording-{:x}", now_millis())
    } else {
        plain.to_owned()
    }
}

/// A new folder for a recording, held open for as long as it runs. It has the plain name when nothing has that name yet;
/// whatever is there already, a link included, is left alone, and the name gets a random ending.
pub(crate) fn recording_dir(
    data_dir: &Path,
    raw: Option<&Value>,
) -> Result<(PathBuf, ConfinedDir), String> {
    let workspace = workspace_dir(data_dir).map_err(|error| error.to_string())?;
    let recordings = workspace
        .open_or_create_dir(OsStr::new("recordings"))
        .map_err(|error| error.to_string())?;
    let plain = recording_name(raw);
    let mut name = plain.clone();
    for _ in 0..16 {
        match recordings.create_dir(OsStr::new(&name)) {
            Ok(directory) => {
                let path = data_dir.join("workspace").join("recordings").join(name);
                return Ok((path, directory));
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let ending = random_suffix().map_err(|error| error.to_string())?;
                name = format!("{plain}-{ending}");
            }
            Err(error) => return Err(error.to_string()),
        }
    }
    Err("Could not create a new recording directory.".to_owned())
}

/// `file` resolved against `root` by its spelling alone, without touching the disk.
fn resolved(root: &Path, file: &str) -> PathBuf {
    let mut path = root.to_path_buf();
    for part in Path::new(file).components() {
        match part {
            Component::Prefix(_) | Component::RootDir => {
                path = PathBuf::from(part.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                path.pop();
            }
            Component::Normal(name) => path.push(name),
        }
    }
    path
}

/// Where a screenshot goes by spelling alone; the write enforces containment on open handles.
async fn screenshot_path(data_dir: &Path, file: &str) -> Result<PathBuf, String> {
    let workspace = data_dir.join("workspace");
    let target = resolved(&workspace, file);
    let refused = || screenshot_refused(&workspace);
    if target == workspace || !target.starts_with(&workspace) {
        return Err(refused());
    }
    Ok(target)
}

/// Saves a screenshot and says where.
pub(crate) async fn save_screenshot(
    data_dir: &Path,
    file: &str,
    bytes: &[u8],
) -> Result<Value, String> {
    let target = screenshot_path(data_dir, file).await?;
    let workspace_path = data_dir.join("workspace");
    let relative = target
        .strip_prefix(&workspace_path)
        .map_err(|_| screenshot_refused(&workspace_path))?;
    let name = relative
        .file_name()
        .ok_or_else(|| screenshot_refused(&workspace_path))?;
    let mut directory = workspace_dir(data_dir).map_err(|error| error.to_string())?;
    if let Some(parent) = relative.parent() {
        for component in parent.components() {
            let Component::Normal(part) = component else {
                return Err(screenshot_refused(&workspace_path));
            };
            directory = directory
                .open_or_create_dir(part)
                .map_err(|_| screenshot_refused(&workspace_path))?;
        }
    }
    directory
        .write_replacing(name, bytes)
        .map_err(|error| error.to_string())?;
    Ok(serde_json::json!({ "file": target.to_string_lossy(), "bytes": bytes.len() }))
}

fn screenshot_refused(workspace: &Path) -> String {
    format!(
        "A screenshot can only be saved in the workspace ({}).",
        workspace.display()
    )
}

fn random_suffix() -> io::Result<String> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|error| io::Error::other(error.to_string()))?;
    Ok(format!("{:032x}", u128::from_ne_bytes(bytes)))
}

fn temporary_name() -> io::Result<OsString> {
    Ok(format!(".workbench-browser-{}.tmp", random_suffix()?).into())
}

fn workspace_dir(data_dir: &Path) -> io::Result<ConfinedDir> {
    std::fs::create_dir_all(data_dir)?;
    let canonical = std::fs::canonicalize(data_dir)?;
    ConfinedDir::open_ambient(&canonical)?.open_or_create_dir(OsStr::new("workspace"))
}

#[cfg(unix)]
pub(crate) struct ConfinedDir {
    file: rustix::fd::OwnedFd,
}

#[cfg(unix)]
impl ConfinedDir {
    fn directory_flags() -> rustix::fs::OFlags {
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC
    }

    fn open_ambient(path: &Path) -> io::Result<Self> {
        let file = rustix::fs::open(path, Self::directory_flags(), rustix::fs::Mode::empty())
            .map_err(io::Error::from)?;
        Ok(Self { file })
    }

    fn open_dir(&self, name: &OsStr) -> io::Result<Self> {
        let file = rustix::fs::openat(
            &self.file,
            name,
            Self::directory_flags(),
            rustix::fs::Mode::empty(),
        )
        .map_err(io::Error::from)?;
        Ok(Self { file })
    }

    fn open_or_create_dir(&self, name: &OsStr) -> io::Result<Self> {
        match rustix::fs::mkdirat(
            &self.file,
            name,
            rustix::fs::Mode::from_bits_truncate(0o755),
        ) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => self.open_dir(name),
            Err(error) => Err(io::Error::from(error)),
        }
    }

    fn create_dir(&self, name: &OsStr) -> io::Result<Self> {
        rustix::fs::mkdirat(
            &self.file,
            name,
            rustix::fs::Mode::from_bits_truncate(0o755),
        )
        .map_err(io::Error::from)?;
        self.open_dir(name)
    }

    /// A new file in the folder; a name that is taken, by a link too, is refused.
    pub(crate) fn create_new(&self, name: &OsStr) -> io::Result<std::fs::File> {
        let flags = rustix::fs::OFlags::WRONLY
            | rustix::fs::OFlags::CREATE
            | rustix::fs::OFlags::EXCL
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC;
        let file = rustix::fs::openat(
            &self.file,
            name,
            flags,
            rustix::fs::Mode::from_bits_truncate(0o600),
        )
        .map_err(io::Error::from)?;
        Ok(std::fs::File::from(file))
    }

    /// Removes a file from the folder.
    pub(crate) fn remove(&self, name: &OsStr) -> io::Result<()> {
        rustix::fs::unlinkat(&self.file, name, rustix::fs::AtFlags::empty())
            .map_err(io::Error::from)
    }

    /// Whether the disk the folder is on has `required` bytes free.
    pub(crate) fn has_free_space(&self, required: u64) -> bool {
        required == 0
            || rustix::fs::fstatvfs(&self.file)
                .is_ok_and(|disk| disk.f_bavail.saturating_mul(disk.f_frsize) >= required)
    }

    fn write_replacing(&self, name: &OsStr, bytes: &[u8]) -> io::Result<()> {
        for _ in 0..16 {
            let temporary = temporary_name()?;
            match self.write_new(&temporary, bytes) {
                Ok(()) => {
                    let result = rustix::fs::renameat(&self.file, &temporary, &self.file, name)
                        .map_err(io::Error::from);
                    if result.is_err() {
                        let _ = self.remove(&temporary);
                    }
                    return result;
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not create a screenshot staging file",
        ))
    }
}

#[cfg(windows)]
pub(crate) struct ConfinedDir {
    path: PathBuf,
    /// Omitting delete sharing prevents any checked directory component from being swapped.
    handles: Vec<std::sync::Arc<std::fs::File>>,
}

#[cfg(windows)]
impl ConfinedDir {
    fn open_ambient(path: &Path) -> io::Result<Self> {
        let handle = open_windows_dir(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            handles: vec![std::sync::Arc::new(handle)],
        })
    }

    fn open_dir(&self, name: &OsStr) -> io::Result<Self> {
        let path = self.path.join(name);
        let handle = open_windows_dir(&path)?;
        let mut handles = self.handles.clone();
        handles.push(std::sync::Arc::new(handle));
        Ok(Self { path, handles })
    }

    fn open_or_create_dir(&self, name: &OsStr) -> io::Result<Self> {
        match std::fs::create_dir(self.path.join(name)) {
            Ok(()) => self.open_dir(name),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => self.open_dir(name),
            Err(error) => Err(error),
        }
    }

    fn create_dir(&self, name: &OsStr) -> io::Result<Self> {
        std::fs::create_dir(self.path.join(name))?;
        self.open_dir(name)
    }

    /// A new file in the folder; a name that is taken, by a link too, is refused.
    pub(crate) fn create_new(&self, name: &OsStr) -> io::Result<std::fs::File> {
        use std::os::windows::fs::OpenOptionsExt;

        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(WINDOWS_SHARE_READ_WRITE)
            .custom_flags(WINDOWS_OPEN_REPARSE_POINT)
            .open(self.path.join(name))
    }

    /// Removes a file from the folder.
    pub(crate) fn remove(&self, name: &OsStr) -> io::Result<()> {
        std::fs::remove_file(self.path.join(name))
    }

    /// Whether the disk the folder is on has `required` bytes free.
    pub(crate) fn has_free_space(&self, required: u64) -> bool {
        if required == 0 {
            return true;
        }
        // The folder's path is resolved, and so spelled `\\?\C:\…`, where a disk is listed as `C:\`.
        let text = self.path.to_string_lossy();
        let folder = Path::new(text.strip_prefix(r"\\?\").unwrap_or(&text));
        sysinfo::Disks::new_with_refreshed_list().is_ok_and(|disks| {
            disks
                .iter()
                .filter(|disk| folder.starts_with(disk.mount_point()))
                .max_by_key(|disk| disk.mount_point().components().count())
                .is_some_and(|disk| disk.available_space() >= required)
        })
    }

    fn write_replacing(&self, name: &OsStr, bytes: &[u8]) -> io::Result<()> {
        for _ in 0..16 {
            let temporary = temporary_name()?;
            match self.write_new(&temporary, bytes) {
                Ok(()) => {
                    let target = self.path.join(name);
                    match std::fs::remove_file(&target) {
                        Ok(()) => {}
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(error) => {
                            let _ = self.remove(&temporary);
                            return Err(error);
                        }
                    }
                    let result = std::fs::rename(self.path.join(&temporary), target);
                    if result.is_err() {
                        let _ = self.remove(&temporary);
                    }
                    return result;
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not create a screenshot staging file",
        ))
    }
}

impl ConfinedDir {
    /// Writes a new file; when that fails partway, what was written is removed, so the name is free for another try.
    pub(crate) fn write_new(&self, name: &OsStr, bytes: &[u8]) -> io::Result<()> {
        let mut file = self.create_new(name)?;
        let written = file.write_all(bytes);
        drop(file);
        if written.is_err() {
            let _ = self.remove(name);
        }
        written
    }
}

#[cfg(windows)]
const WINDOWS_SHARE_READ_WRITE: u32 = 0x0000_0001 | 0x0000_0002;
#[cfg(windows)]
const WINDOWS_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const WINDOWS_BACKUP_SEMANTICS: u32 = 0x0200_0000;
#[cfg(windows)]
const WINDOWS_REPARSE_ATTRIBUTE: u32 = 0x0000_0400;

#[cfg(windows)]
fn open_windows_dir(path: &Path) -> io::Result<std::fs::File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    let file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(WINDOWS_SHARE_READ_WRITE)
        .custom_flags(WINDOWS_BACKUP_SEMANTICS | WINDOWS_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_dir() || metadata.file_attributes() & WINDOWS_REPARSE_ATTRIBUTE != 0 {
        return Err(io::Error::other("artifact directory is a link"));
    }
    Ok(file)
}

#[cfg(not(any(unix, windows)))]
compile_error!("workbench-browser artifact writes require Unix or Windows filesystem support");

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::symlink;

    use super::save_screenshot;

    #[tokio::test]
    async fn screenshot_parent_links_are_refused() {
        let data = tempfile::tempdir().unwrap();
        let outside = data.path().join("outside");
        let workspace = data.path().join("workspace");
        std::fs::create_dir(&outside).unwrap();
        std::fs::create_dir(&workspace).unwrap();
        symlink(&outside, workspace.join("linked")).unwrap();

        assert!(
            save_screenshot(data.path(), "linked/shot.png", b"image")
                .await
                .is_err()
        );
        assert!(!outside.join("shot.png").exists());
    }

    #[tokio::test]
    async fn screenshot_file_links_are_replaced_safely() {
        let data = tempfile::tempdir().unwrap();
        let workspace = data.path().join("workspace");
        let victim = data.path().join("victim.txt");
        std::fs::create_dir(&workspace).unwrap();
        std::fs::write(&victim, b"unchanged").unwrap();
        symlink(&victim, workspace.join("shot.png")).unwrap();

        save_screenshot(data.path(), "shot.png", b"image")
            .await
            .unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"unchanged");
        assert_eq!(std::fs::read(workspace.join("shot.png")).unwrap(), b"image");
    }

    #[tokio::test]
    async fn screenshots_still_create_and_replace_regular_files() {
        let data = tempfile::tempdir().unwrap();
        save_screenshot(data.path(), "nested/shot.png", b"first")
            .await
            .unwrap();
        save_screenshot(data.path(), "nested/shot.png", b"second")
            .await
            .unwrap();

        assert_eq!(
            std::fs::read(data.path().join("workspace/nested/shot.png")).unwrap(),
            b"second"
        );
    }
}
