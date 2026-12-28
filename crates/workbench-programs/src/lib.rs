//! Resumable SHA-512-verified archive downloads, system `tar` unpacking, and bounded CLI probing.
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha512};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::process::Command;

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Attempts at a download before returning an error and waiting for the caller to retry.
const DOWNLOAD_ATTEMPTS: u32 = 5;
/// A connection that sends nothing for this long is treated as dropped, and the download resumes.
const DOWNLOAD_STALL: Duration = Duration::from_secs(60);
/// All requests and retry waits for one download must finish within this time.
const DOWNLOAD_DEADLINE: Duration = Duration::from_secs(30 * 60);
/// Program archives larger than this are not accepted, even when their expected size is trusted.
const MAX_DOWNLOAD_SIZE: u64 = 4 * 1024 * 1024 * 1024;

/// A download in progress, or how the last one ended.
#[derive(Clone, Debug)]
pub struct Progress {
    pub state: &'static str,
    pub received: u64,
    pub total: u64,
    pub error: Option<String>,
}

/// A program's answer to a question about itself.
#[derive(Clone, Debug)]
pub struct Answer {
    /// None when it could not start or ran out of time.
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// This computer as npm platform packages name it (e.g. `darwin-arm64`, `win32-x64`, `linux-x64`).
pub fn platform() -> String {
    let system = match std::env::consts::OS {
        "macos" => "darwin",
        "windows" => "win32",
        other => other,
    };
    let architecture = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "x64",
        other => other,
    };
    format!("{system}-{architecture}")
}

/// Runs a program and waits for its answer. Dropping the future ends it.
pub async fn ask_program(
    file: &Path,
    args: &[&str],
    configure: impl FnOnce(&mut Command),
    timeout: Duration,
) -> Answer {
    let mut command = Command::new(file);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    configure(&mut command);
    #[cfg(windows)]
    command.creation_flags(0x0800_0000);
    match tokio::time::timeout(timeout, command.output()).await {
        Ok(Ok(output)) => Answer {
            code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        },
        Ok(Err(error)) => Answer {
            code: None,
            stdout: String::new(),
            stderr: error.to_string(),
        },
        Err(_) => Answer {
            code: None,
            stdout: String::new(),
            stderr: "it did not answer in time".to_owned(),
        },
    }
}

/// Marks a file executable on Unix platforms; no-op on Windows.
#[cfg(unix)]
pub async fn make_executable(file: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    tokio::fs::set_permissions(file, std::fs::Permissions::from_mode(0o755)).await
}

/// Marks a file executable on Unix platforms; no-op on Windows.
#[cfg(not(unix))]
pub async fn make_executable(_file: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Downloads exactly `expected_size` bytes into `archive`, resuming dropped connections via HTTP
/// Range requests. The expected size must be nonzero and no greater than 4 GiB.
pub async fn fetch_resumable(
    url: &str,
    expected_size: u64,
    archive: &Path,
    progress: &Arc<Mutex<Progress>>,
    mut on_retry: impl FnMut(&str),
) -> Result<(), String> {
    validate_expected_size(expected_size)?;
    fetch_within(
        url,
        expected_size,
        archive,
        progress,
        DOWNLOAD_DEADLINE,
        &mut on_retry,
    )
    .await
}

/// The download itself, its requests and waits together within `limit`.
async fn fetch_within(
    url: &str,
    expected_size: u64,
    archive: &Path,
    progress: &Arc<Mutex<Progress>>,
    limit: Duration,
    on_retry: &mut impl FnMut(&str),
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + limit;
    let partial = partial_path(archive);
    let archive_length = bounded_partial_length(archive, expected_size).await?;
    let partial_length = bounded_partial_length(&partial, expected_size).await?;
    if archive_length == Some(expected_size) {
        remove_if_present(&partial).await?;
        let mut shown = locked(progress);
        shown.total = expected_size;
        shown.received = expected_size;
        return Ok(());
    }

    let resume_from = match (archive_length, partial_length) {
        (Some(archive_bytes), Some(partial_bytes)) if archive_bytes >= partial_bytes => {
            Some(archive)
        }
        (Some(_), Some(_)) => Some(partial.as_path()),
        (Some(_), None) => Some(archive),
        (None, Some(_)) => Some(partial.as_path()),
        (None, None) => None,
    };
    let mut pending = PendingDownload::new(archive)?;
    let mut have = 0;
    if let Some(source_path) = resume_from {
        let source = tokio::fs::File::open(source_path)
            .await
            .map_err(|error| error.to_string())?;
        let mut source = source.take(expected_size + 1);
        have = tokio::io::copy(&mut source, pending.file_mut()?)
            .await
            .map_err(|error| error.to_string())?;
        if have > expected_size {
            remove_if_present(source_path).await?;
            return Err("the saved partial download exceeded its expected size".to_owned());
        }
        remove_if_present(archive).await?;
        remove_if_present(&partial).await?;
    }
    {
        let mut shown = locked(progress);
        shown.total = expected_size;
        shown.received = have;
    }
    if have == expected_size {
        return pending.persist(archive).await;
    }

    let client = reqwest::Client::builder()
        .read_timeout(DOWNLOAD_STALL)
        .build()
        .map_err(|error| error.to_string())?;
    let attempts = async {
        let mut last_error = String::new();
        for attempt in 1..=DOWNLOAD_ATTEMPTS {
            match fetch_once(
                &client,
                url,
                expected_size,
                &mut pending,
                progress,
                &mut have,
            )
            .await
            {
                Ok(true) => return Ok(None),
                Ok(false) => last_error = "the connection closed early".to_owned(),
                Err(AttemptError::Retry(error)) => last_error = error,
                Err(AttemptError::Reject(error)) => return Err(error),
            }
            if attempt < DOWNLOAD_ATTEMPTS {
                on_retry(&last_error);
                tokio::time::sleep(Duration::from_secs(2 * u64::from(attempt))).await;
            }
        }
        Ok(Some(format!("the download kept failing ({last_error})")))
    };
    let failed = match tokio::time::timeout_at(deadline, attempts).await {
        Ok(ended) => match ended? {
            None => return pending.persist(archive).await,
            Some(failed) => failed,
        },
        Err(_) => format!(
            "the download did not finish within {} minutes",
            limit.as_secs() / 60
        ),
    };
    if have == 0 {
        return Err(failed);
    }
    // A slow connection gets there over several tries, so what arrived is kept when the time runs out too.
    pending.keep(have, &partial).await?;
    Err(format!(
        "{failed}. What arrived is kept privately: press Download again to resume."
    ))
}

/// One request for the rest of the file. True when the whole file arrived.
async fn fetch_once(
    client: &reqwest::Client,
    url: &str,
    expected_size: u64,
    pending: &mut PendingDownload,
    progress: &Arc<Mutex<Progress>>,
    have: &mut u64,
) -> Result<bool, AttemptError> {
    let mut request = client.get(url);
    if *have > 0 {
        request = request.header("range", format!("bytes={}-", *have));
    }
    let mut response = request
        .send()
        .await
        .map_err(|error| AttemptError::Retry(error.to_string()))?;
    let status = response.status().as_u16();
    if status == 416 {
        pending.reset().await.map_err(AttemptError::Reject)?;
        *have = 0;
        return Ok(false);
    }
    if !response.status().is_success() {
        return Err(AttemptError::Retry(format!(
            "the registry answered {status}"
        )));
    }
    let resuming = *have > 0 && status == 206;
    if !resuming {
        pending.reset().await.map_err(AttemptError::Reject)?;
        *have = 0;
    }
    if let Some(length) = response.content_length() {
        checked_download_end(*have, length, expected_size).map_err(AttemptError::Reject)?;
    }
    {
        let mut shown = locked(progress);
        shown.total = expected_size;
        shown.received = *have;
    }
    let mut failed = None;
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let chunk_length = u64::try_from(chunk.len()).map_err(|_| {
                    AttemptError::Reject("a response chunk was too large to measure".to_owned())
                })?;
                let next = checked_download_end(*have, chunk_length, expected_size)
                    .map_err(AttemptError::Reject)?;
                pending
                    .file_mut()
                    .map_err(AttemptError::Reject)?
                    .write_all(&chunk)
                    .await
                    .map_err(|error| AttemptError::Reject(error.to_string()))?;
                *have = next;
                locked(progress).received = next;
            }
            Ok(None) => break,
            // What arrived stays, for the next attempt to resume from.
            Err(error) => {
                failed = Some(error.to_string());
                break;
            }
        }
    }
    pending
        .file_mut()
        .map_err(AttemptError::Reject)?
        .flush()
        .await
        .map_err(|error| AttemptError::Reject(error.to_string()))?;
    if let Some(error) = failed {
        return Err(AttemptError::Retry(error));
    }
    Ok(*have == expected_size)
}

/// Whether another request may help, or the download is refused for good.
enum AttemptError {
    Retry(String),
    Reject(String),
}

/// What has arrived so far, in a private file beside the archive that is removed unless it is moved into place.
struct PendingDownload {
    // Field order ensures the file closes before TempPath tries to remove it on cancellation.
    file: Option<tokio::fs::File>,
    path: Option<tempfile::TempPath>,
}

impl PendingDownload {
    /// An empty file in the archive's folder.
    fn new(archive: &Path) -> Result<Self, String> {
        let parent = archive
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let temporary = tempfile::Builder::new()
            .prefix(".workbench-download-")
            .tempfile_in(parent)
            .map_err(|error| error.to_string())?;
        let (file, path) = temporary.into_parts();
        Ok(Self {
            file: Some(tokio::fs::File::from_std(file)),
            path: Some(path),
        })
    }

    /// The file, while it is open.
    fn file_mut(&mut self) -> Result<&mut tokio::fs::File, String> {
        self.file
            .as_mut()
            .ok_or_else(|| "the temporary download file is closed".to_owned())
    }

    /// Empties the file, to start over.
    async fn reset(&mut self) -> Result<(), String> {
        let file = self.file_mut()?;
        file.set_len(0).await.map_err(|error| error.to_string())?;
        file.seek(std::io::SeekFrom::Start(0))
            .await
            .map_err(|error| error.to_string())?;
        Ok(())
    }

    /// Keeps the first `length` bytes for a later try: a write that was cut off may have left more.
    async fn keep(mut self, length: u64, destination: &Path) -> Result<(), String> {
        self.file_mut()?
            .set_len(length)
            .await
            .map_err(|error| error.to_string())?;
        self.persist(destination).await
    }

    /// Moves the finished file to its place.
    async fn persist(mut self, destination: &Path) -> Result<(), String> {
        let mut file = self
            .file
            .take()
            .ok_or_else(|| "the temporary download file is closed".to_owned())?;
        file.flush().await.map_err(|error| error.to_string())?;
        file.sync_all().await.map_err(|error| error.to_string())?;
        drop(file);
        self.path
            .take()
            .ok_or_else(|| "the temporary download path is unavailable".to_owned())?
            .persist(destination)
            .map_err(|error| error.error.to_string())?;
        Ok(())
    }
}

/// Refuses a size that is unknown or beyond the limit.
fn validate_expected_size(expected_size: u64) -> Result<(), String> {
    if expected_size == 0 {
        return Err("the expected download size must be known and nonzero".to_owned());
    }
    if expected_size > MAX_DOWNLOAD_SIZE {
        return Err(format!(
            "the expected download size exceeds the {} byte limit",
            MAX_DOWNLOAD_SIZE
        ));
    }
    Ok(())
}

/// How much there is after `additional` more bytes; more than expected is refused.
fn checked_download_end(received: u64, additional: u64, expected_size: u64) -> Result<u64, String> {
    let end = received
        .checked_add(additional)
        .ok_or_else(|| "the download size overflowed".to_owned())?;
    if end > expected_size {
        return Err(format!(
            "the server sent more than the expected {expected_size} bytes"
        ));
    }
    Ok(end)
}

/// Where an unfinished download is kept for the next try.
fn partial_path(archive: &Path) -> PathBuf {
    let mut path = archive.as_os_str().to_os_string();
    path.push(".part");
    PathBuf::from(path)
}

/// The size of what an earlier try left; a file larger than the whole download is removed.
async fn bounded_partial_length(path: &Path, expected_size: u64) -> Result<Option<u64>, String> {
    let metadata = match tokio::fs::symlink_metadata(path).await {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    if !metadata.file_type().is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if metadata.len() > expected_size {
        tokio::fs::remove_file(path)
            .await
            .map_err(|error| error.to_string())?;
        return Ok(None);
    }
    Ok(Some(metadata.len()))
}

/// Removes a file that may not be there.
async fn remove_if_present(path: &Path) -> Result<(), String> {
    match tokio::fs::remove_file(path).await {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.to_string()),
    }
}

/// A file's SHA-512 encoded as standard base64, matching npm's SRI integrity format.
pub async fn sha512_base64(file: &Path) -> std::io::Result<String> {
    let mut hash = Sha512::new();
    let mut source = tokio::fs::File::open(file).await?;
    let mut chunk = vec![0_u8; 256 * 1024];
    loop {
        let read = source.read(&mut chunk).await?;
        if read == 0 {
            return Ok(STANDARD.encode(hash.finalize()));
        }
        hash.update(&chunk[..read]);
    }
}

/// Unpacks a `.tgz` (or `.zip` via bsdtar on Windows) with the system's `tar`.
pub async fn untar(archive: &Path, destination: &Path) -> Result<(), String> {
    let tar = if cfg!(windows) {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        PathBuf::from(root).join("System32").join("tar.exe")
    } else {
        PathBuf::from("tar")
    };
    let archive = archive.to_string_lossy();
    let destination = destination.to_string_lossy();
    let answer = ask_program(
        &tar,
        &["-xzf", &archive, "-C", &destination],
        |_| {},
        Duration::from_secs(600),
    )
    .await;
    if answer.code == Some(0) {
        return Ok(());
    }
    let detail = answer.stderr.trim();
    Err(format!(
        "tar could not unpack the package: {}",
        if detail.is_empty() {
            format!("exit {}", answer.code.unwrap_or(-1))
        } else {
            detail.to_owned()
        }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expected_download_sizes_are_bounded() {
        assert!(validate_expected_size(0).is_err());
        assert!(validate_expected_size(MAX_DOWNLOAD_SIZE).is_ok());
        assert!(validate_expected_size(MAX_DOWNLOAD_SIZE + 1).is_err());
    }

    #[test]
    fn download_writes_stop_at_expected_size() {
        assert_eq!(checked_download_end(4, 6, 10).expect("exact end"), 10);
        assert!(checked_download_end(4, 7, 10).is_err());
        assert!(checked_download_end(1, u64::MAX, 10).is_err());
    }

    #[tokio::test]
    async fn sha512_matches_known_digest() {
        let dir = tempfile::tempdir().expect("temp dir");
        let file = dir.path().join("sample.txt");
        tokio::fs::write(&file, b"hello").await.expect("write");
        let digest = sha512_base64(&file).await.expect("hash");
        assert_eq!(
            digest,
            "m3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw=="
        );
    }

    /// A server on this computer that says the file has ten bytes: a plain request gets the first four and then
    /// nothing, and a request for the rest, from the fifth on, gets it.
    async fn slow_server() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a port");
        let address = listener.local_addr().expect("an address");
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut request = vec![0; 4096];
                    let read = stream.read(&mut request).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&request[..read]).to_lowercase();
                    let answer: &[u8] = if request.contains("range: bytes=4-") {
                        b"HTTP/1.1 206 Partial Content\r\ncontent-length: 6\r\n\r\n456789"
                    } else {
                        b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n0123"
                    };
                    let _ = stream.write_all(answer).await;
                    tokio::time::sleep(Duration::from_secs(30)).await;
                });
            }
        });
        format!("http://{address}/")
    }

    #[tokio::test]
    async fn a_download_that_runs_out_of_time_is_resumed_by_the_next() {
        let folder = tempfile::tempdir().expect("temp dir");
        let archive = folder.path().join("program.tgz");
        let url = slow_server().await;
        let progress = Arc::new(Mutex::new(Progress {
            state: "downloading",
            received: 0,
            total: 0,
            error: None,
        }));
        let limit = Duration::from_secs(1);
        let error = fetch_within(&url, 10, &archive, &progress, limit, &mut |_| {})
            .await
            .expect_err("the server stops halfway");
        assert!(error.contains("did not finish"), "{error}");
        assert!(!archive.exists(), "an unfinished file is not the archive");
        assert_eq!(
            std::fs::read(partial_path(&archive)).expect("what arrived"),
            b"0123"
        );
        fetch_resumable(&url, 10, &archive, &progress, |_| {})
            .await
            .expect("the rest");
        assert_eq!(std::fs::read(&archive).expect("the archive"), b"0123456789");
        assert_eq!(
            std::fs::read_dir(folder.path()).expect("a folder").count(),
            1,
            "nothing else is left behind"
        );
    }
}
