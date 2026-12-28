//! The browser an agent drives. Pages are read as text with element ids rather than as pixels, so actions name what they
//! mean. Set in Settings → General → Agent browser:
//! - "workbench" (default): Chrome without a window, its page streaming live into the app's Browser panel;
//! - "system": a visible Chrome window, with the app's own profile, never the user's;
//! - "safari": a Safari automation window on macOS, through safaridriver.
//!
//! Every way a cursor drawn in the page moves to what the agent points at and ripples when it clicks.
mod cdp;
mod chrome;
mod files;
pub(crate) mod js;
mod pace;
pub(crate) mod public_address;
mod public_proxy;
mod safari;

pub use pace::Pace;

use std::ffi::OsStr;
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use tokio::process::Child;
use tokio::sync::{Mutex as AsyncMutex, broadcast, oneshot};
use tokio::task::JoinHandle;

pub(crate) fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(crate) fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as i64)
}

pub(crate) fn launch_env(command: &mut tokio::process::Command) {
    const OWN: [&str; 3] = [
        "WORKBENCH_DESKTOP_ATTACHED",
        "WORKBENCH_DESKTOP_PID",
        "WORKBENCH_RUNTIME_TOKEN",
    ];
    for (key, _) in std::env::vars_os() {
        let name = key.to_string_lossy();
        if name.starts_with("ELECTRON_") || OWN.contains(&name.as_ref()) {
            command.env_remove(&key);
        }
    }
}

pub(crate) fn no_window(_command: &mut tokio::process::Command) {
    #[cfg(windows)]
    _command.creation_flags(0x0800_0000);
}

pub(crate) async fn assert_public_host(url: &url::Url) -> Result<(), String> {
    const NOT_ALLOWED: &str = "That address is not allowed";
    let host = url
        .host_str()
        .unwrap_or_default()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if public_address::is_private_host(host) {
        return Err(NOT_ALLOWED.to_owned());
    }
    let addresses: Vec<_> = tokio::net::lookup_host((host, 0))
        .await
        .map_err(|_| format!("Could not resolve {host}"))?
        .map(|address| address.ip())
        .collect();
    if addresses.is_empty()
        || addresses
            .iter()
            .any(|address| public_address::is_private_host(&address.to_string()))
    {
        return Err(NOT_ALLOWED.to_owned());
    }
    Ok(())
}

use chrome::Chrome;
use safari::Safari;

/// How long the browser stays open after the last call.
const IDLE: Duration = Duration::from_secs(5 * 60);
/// Frames a slow viewer may fall behind by before it skips some.
const FRAME_BUFFER: usize = 8;
/// How long a program gets to end by itself when asked to.
const GRACE: Duration = Duration::from_secs(2);
/// A recording ends independently of browser activity after this long.
pub(crate) const RECORDING_MAX_DURATION: Duration = Duration::from_secs(30 * 60);
/// Ten frames per second for the full recording duration.
const RECORDING_MAX_FRAMES: u64 = 18_000;
/// Encoded frames and their ffmpeg manifest may occupy at most 512 MiB.
const RECORDING_MAX_BYTES: u64 = 512 * 1024 * 1024;
/// Recording stops before consuming the last GiB on its filesystem.
const RECORDING_MIN_FREE_BYTES: u64 = 1024 * 1024 * 1024;

/// Which browser the agent uses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    Workbench,
    System,
    Safari,
}

impl Mode {
    /// The setting's value; anything unknown is the default.
    pub fn parse(value: Option<&str>) -> Self {
        match value {
            Some("system") => Self::System,
            Some("safari") => Self::Safari,
            _ => Self::Workbench,
        }
    }

    /// The name the setting and the live view use.
    fn name(self) -> &'static str {
        match self {
            Self::Workbench => "workbench",
            Self::System => "system",
            Self::Safari => "safari",
        }
    }
}

/// The page's address and title as last seen.
#[derive(Clone)]
pub(crate) struct Page {
    pub url: String,
    pub title: String,
}

impl Default for Page {
    fn default() -> Self {
        Self {
            url: "about:blank".to_owned(),
            title: String::new(),
        }
    }
}

/// Where a recording stops by itself.
#[derive(Clone, Copy)]
struct RecordingLimits {
    duration: Duration,
    frames: u64,
    bytes: u64,
    minimum_free_bytes: u64,
}

const RECORDING_LIMITS: RecordingLimits = RecordingLimits {
    duration: RECORDING_MAX_DURATION,
    frames: RECORDING_MAX_FRAMES,
    bytes: RECORDING_MAX_BYTES,
    minimum_free_bytes: RECORDING_MIN_FREE_BYTES,
};

/// A recording in progress, with its bounded ffmpeg manifest streamed to disk.
pub(crate) struct Recording {
    pub folder: PathBuf,
    directory: files::ConfinedDir,
    pub frames: u64,
    pub started: Instant,
    bytes: u64,
    frame_duration: &'static str,
    limits: RecordingLimits,
    manifest: File,
    /// How much of the manifest is whole entries.
    listed: u64,
}

impl Recording {
    /// Starts a recording in a new folder named after `name`, each frame shown for `frame_duration` seconds.
    pub async fn start(
        data_dir: &Path,
        name: Option<&Value>,
        frame_duration: &'static str,
    ) -> Result<Self, String> {
        Self::start_with_limits(data_dir, name, frame_duration, RECORDING_LIMITS).await
    }

    /// The same with other limits, for the tests.
    async fn start_with_limits(
        data_dir: &Path,
        name: Option<&Value>,
        frame_duration: &'static str,
        limits: RecordingLimits,
    ) -> Result<Self, String> {
        let (folder, directory) = files::recording_dir(data_dir, name)?;
        if !directory.has_free_space(limits.minimum_free_bytes) {
            return Err("Not enough free disk space to start a recording.".to_owned());
        }
        let manifest = directory
            .create_new(OsStr::new("frames.txt"))
            .map_err(|error| error.to_string())?;
        Ok(Self {
            folder,
            directory,
            frames: 0,
            started: Instant::now(),
            bytes: 0,
            frame_duration,
            limits,
            manifest,
            listed: 0,
        })
    }

    /// Saves the next frame, returning why the recording must stop when a quota is reached.
    pub fn add(&mut self, extension: &str, bytes: &[u8]) -> Option<&'static str> {
        if self.started.elapsed() >= self.limits.duration {
            return Some("duration limit reached");
        }
        if self.frames >= self.limits.frames {
            return Some("frame limit reached");
        }
        let name = format!("frame-{:05}.{extension}", self.frames + 1);
        let line = format!("file '{name}'\nduration {}\n", self.frame_duration);
        let Some(added_bytes) = u64::try_from(bytes.len())
            .ok()
            .and_then(|size| u64::try_from(line.len()).ok()?.checked_add(size))
        else {
            return Some("byte limit reached");
        };
        if self
            .bytes
            .checked_add(added_bytes)
            .is_none_or(|total| total > self.limits.bytes)
        {
            return Some("byte limit reached");
        }
        let Some(required_space) = self.limits.minimum_free_bytes.checked_add(added_bytes) else {
            return Some("minimum free-space limit reached");
        };
        if !self.directory.has_free_space(required_space) {
            return Some("minimum free-space limit reached");
        }
        let name = OsStr::new(&name);
        if self.directory.write_new(name, bytes).is_err() {
            // One frame that could not be saved is left out; the next may be.
            return None;
        }
        if self.manifest.write_all(line.as_bytes()).is_err() {
            // The list keeps only whole entries, so that what was recorded can still be played.
            let _ = self.manifest.set_len(self.listed);
            let _ = self.directory.remove(name);
            return Some("recording manifest could not be written");
        }
        self.listed += line.len() as u64;
        self.frames += 1;
        self.bytes += added_bytes;
        None
    }

    /// Flushes the streamed ffmpeg list and says what was recorded and whether a quota stopped it.
    pub fn finish(mut self, stopped: Option<&str>) -> Result<Value, String> {
        self.manifest.flush().map_err(|error| error.to_string())?;
        let tenths = (self.started.elapsed().as_millis() as f64 / 100.0).round();
        let mut result = json!({
            "recording": self.folder.to_string_lossy(),
            "frames": self.frames,
            "bytes": self.bytes,
            "seconds": tenths / 10.0,
        });
        if let Some(stopped) = stopped {
            result["stopped"] = json!(stopped);
        }
        Ok(result)
    }
}

/// Who watches the page, and how frames reach them.
pub(crate) struct Viewers {
    frames: broadcast::Sender<Arc<Value>>,
    count: AtomicUsize,
}

impl Viewers {
    /// Whether anyone wants frames.
    pub fn watched(&self) -> bool {
        self.count.load(Ordering::Relaxed) > 0
    }

    /// Hands a frame to whoever watches.
    pub fn emit(&self, frame: Value) {
        let _ = self.frames.send(Arc::new(frame));
    }
}

/// A program the browser depends on, ended when asked to or when it ends by itself.
pub(crate) struct Supervised {
    stop: oneshot::Sender<()>,
    done: JoinHandle<()>,
}

impl Supervised {
    /// Watches a program; `on_exit` runs when it has ended.
    pub fn watch(mut child: Child, on_exit: impl FnOnce() + Send + 'static) -> Self {
        let (stop, stopping) = oneshot::channel();
        let done = tokio::spawn(async move {
            tokio::select! {
                _ = child.wait() => {}
                _ = stopping => {
                    // A program asked to end through its own protocol gets a moment first.
                    if tokio::time::timeout(GRACE, child.wait()).await.is_err() {
                        let _ = child.kill().await;
                    }
                }
            }
            on_exit();
        });
        Self { stop, done }
    }

    /// Whether the program has ended by itself.
    #[cfg(not(unix))]
    pub fn ended(&self) -> bool {
        self.done.is_finished()
    }

    /// Ends the program and waits until it has.
    pub async fn end(self) {
        let _ = self.stop.send(());
        let _ = self.done.await;
    }
}

struct Inner {
    mode: Mutex<Mode>,
    /// One tool at a time: snapshot ids are only good for the next action, and one call starts the browser.
    busy: AsyncMutex<()>,
    chrome: Arc<Chrome>,
    safari: Arc<Safari>,
    viewers: Arc<Viewers>,
    idle_after: Duration,
    idle: Mutex<Option<JoinHandle<()>>>,
}

/// The agent's browser of a data folder. It closes itself when idle.
#[derive(Clone)]
pub struct Browser {
    inner: Arc<Inner>,
}

/// One viewer of the page. Frames stop being made once the last one goes.
pub struct Viewer {
    frames: broadcast::Receiver<Arc<Value>>,
    browser: Browser,
}

impl Viewer {
    /// The next frame. A viewer that fell behind gets the newest instead of the ones it missed.
    pub async fn next(&mut self) -> Option<Arc<Value>> {
        loop {
            match self.frames.recv().await {
                Ok(frame) => return Some(frame),
                Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }
}

impl Drop for Viewer {
    fn drop(&mut self) {
        self.browser
            .inner
            .viewers
            .count
            .fetch_sub(1, Ordering::Relaxed);
        self.browser.sync_frames();
    }
}

impl Browser {
    /// The browser of `data_dir`. `safari_endpoint` is a running WebDriver server to use instead of safaridriver (tests).
    pub fn new(data_dir: &Path, safari_endpoint: Option<String>) -> Self {
        Self::with_idle(data_dir, safari_endpoint, IDLE)
    }

    /// The same with its own idle time (tests).
    pub fn with_idle(
        data_dir: &Path,
        safari_endpoint: Option<String>,
        idle_after: Duration,
    ) -> Self {
        let (frames, _) = broadcast::channel(FRAME_BUFFER);
        let viewers = Arc::new(Viewers {
            frames,
            count: AtomicUsize::new(0),
        });
        Self {
            inner: Arc::new(Inner {
                mode: Mutex::new(Mode::Workbench),
                busy: AsyncMutex::new(()),
                chrome: Arc::new(Chrome::new(data_dir, Arc::clone(&viewers))),
                safari: Arc::new(Safari::new(data_dir, Arc::clone(&viewers), safari_endpoint)),
                viewers,
                idle_after,
                idle: Mutex::new(None),
            }),
        }
    }

    fn mode(&self) -> Mode {
        *locked(&self.inner.mode)
    }

    /// Which browser to use from the next launch; a running browser of the other kind is closed.
    pub async fn set_mode(&self, mode: Mode) {
        if mode == self.mode() {
            return;
        }
        let _busy = self.inner.busy.lock().await;
        *locked(&self.inner.mode) = mode;
        self.inner.chrome.close().await;
        self.inner.safari.close().await;
    }

    /// What the live view shows when it opens.
    pub fn state(&self) -> Value {
        let mode = self.mode();
        let (open, page) = if mode == Mode::Safari {
            self.inner.safari.state()
        } else {
            self.inner.chrome.state()
        };
        json!({ "open": open, "mode": mode.name(), "url": page.url, "title": page.title })
    }

    /// Starts watching the page; frames come while the browser is open.
    pub fn watch(&self) -> Viewer {
        let frames = self.inner.viewers.frames.subscribe();
        self.inner.viewers.count.fetch_add(1, Ordering::Relaxed);
        self.sync_frames();
        Viewer {
            frames,
            browser: self.clone(),
        }
    }

    /// Makes frames while a viewer or a recording needs them.
    fn sync_frames(&self) {
        let chrome = Arc::clone(&self.inner.chrome);
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move { chrome.sync_frames().await });
        }
        self.inner.safari.sync_frames();
    }

    /// Runs one of the browser tools.
    pub async fn run(&self, tool: &str, args: &Value) -> Result<Value, String> {
        self.touch();
        let _busy = self.inner.busy.lock().await;
        if self.mode() == Mode::Safari {
            self.inner.safari.run(tool, args).await
        } else {
            self.inner.chrome.run(tool, args, self.mode()).await
        }
    }

    /// Closes the browser, as idleness and quitting do.
    pub async fn close(&self) {
        let _busy = self.inner.busy.lock().await;
        self.inner.safari.close().await;
        self.inner.chrome.close().await;
    }

    /// Starts the idle time over.
    fn touch(&self) {
        let browser = self.clone();
        let after = self.inner.idle_after;
        let timer = tokio::spawn(async move {
            tokio::time::sleep(after).await;
            // On its own task: the next call's touch ends this timer, which must not cut a close short.
            tokio::spawn(async move { browser.close().await });
        });
        if let Some(previous) = locked(&self.inner.idle).replace(timer) {
            previous.abort();
        }
    }
}

/// The pause between an action and reading the page, so what it caused shows.
pub(crate) async fn settle(milliseconds: u64) {
    tokio::time::sleep(Duration::from_millis(milliseconds)).await;
}

/// `direction` and how many pixels a scroll goes, as [x, y].
pub(crate) fn scroll_by(args: &Value) -> (String, f64, f64) {
    use crate::js;
    let given = js::text(args.get("direction"));
    let direction = if ["up", "down", "left", "right"].contains(&given.as_str()) {
        given
    } else {
        "down".to_owned()
    };
    let pixels = js::number(args.get("pixels"));
    let amount = if pixels.is_nan() || pixels == 0.0 {
        600.0
    } else {
        pixels
    }
    .clamp(100.0, 5000.0);
    let x = match direction.as_str() {
        "left" => -amount,
        "right" => amount,
        _ => 0.0,
    };
    let y = match direction.as_str() {
        "up" => -amount,
        "down" => amount,
        _ => 0.0,
    };
    (direction, x, y)
}

/// A number as JSON has it: whole numbers without a fraction.
pub(crate) fn plain_number(value: f64) -> Value {
    if value.fract() == 0.0 && value.abs() < 1e15 {
        json!(value as i64)
    } else {
        json!(value)
    }
}

#[cfg(test)]
mod recording_tests {
    use super::*;

    fn limits() -> RecordingLimits {
        RecordingLimits {
            duration: Duration::from_secs(60),
            frames: 2,
            bytes: 1024,
            minimum_free_bytes: 0,
        }
    }

    #[tokio::test]
    async fn recording_streams_a_frame_and_stops_at_the_frame_limit() {
        let data = tempfile::tempdir().unwrap();
        let name = json!("bounded");
        let mut limits = limits();
        limits.frames = 1;
        let mut recording = Recording::start_with_limits(data.path(), Some(&name), "0.1", limits)
            .await
            .unwrap();

        assert_eq!(recording.add("jpg", &[1, 2, 3]), None);
        assert_eq!(recording.add("jpg", &[4]), Some("frame limit reached"));
        let result = recording.finish(Some("frame limit reached")).unwrap();
        let manifest =
            std::fs::read_to_string(data.path().join("workspace/recordings/bounded/frames.txt"))
                .unwrap();

        assert_eq!(result["frames"], 1);
        assert_eq!(result["stopped"], "frame limit reached");
        assert_eq!(manifest, "file 'frame-00001.jpg'\nduration 0.1\n");
    }

    #[tokio::test]
    async fn recording_rejects_frames_over_the_byte_limit() {
        let data = tempfile::tempdir().unwrap();
        let mut limits = limits();
        limits.bytes = 1;
        let mut recording = Recording::start_with_limits(data.path(), None, "0.1", limits)
            .await
            .unwrap();

        assert_eq!(recording.add("jpg", &[1, 2]), Some("byte limit reached"));
        assert_eq!(recording.frames, 0);
    }

    #[tokio::test]
    async fn recording_rejects_frames_after_the_duration_limit() {
        let data = tempfile::tempdir().unwrap();
        let mut limits = limits();
        limits.duration = Duration::ZERO;
        let mut recording = Recording::start_with_limits(data.path(), None, "0.1", limits)
            .await
            .unwrap();

        assert_eq!(recording.add("jpg", &[1]), Some("duration limit reached"));
        assert_eq!(recording.frames, 0);
    }

    #[tokio::test]
    async fn recording_requires_the_free_space_reserve() {
        let data = tempfile::tempdir().unwrap();
        let mut limits = limits();
        limits.minimum_free_bytes = u64::MAX;

        let result = Recording::start_with_limits(data.path(), None, "0.1", limits).await;

        assert!(result.is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn recording_links_never_receive_artifact_bytes() {
        use std::os::unix::fs::symlink;

        let data = tempfile::tempdir().unwrap();
        let recordings = data.path().join("workspace/recordings");
        let outside = data.path().join("outside");
        std::fs::create_dir_all(&recordings).unwrap();
        std::fs::create_dir(&outside).unwrap();
        symlink(&outside, recordings.join("named")).unwrap();

        let name = json!("named");
        let mut recording = Recording::start_with_limits(data.path(), Some(&name), "0.1", limits())
            .await
            .unwrap();
        assert_ne!(recording.folder, recordings.join("named"));

        let victim = data.path().join("victim.txt");
        std::fs::write(&victim, b"unchanged").unwrap();
        symlink(&victim, recording.folder.join("frame-00001.jpg")).unwrap();
        recording.add("jpg", b"frame");
        assert_eq!(recording.frames, 0);
        assert_eq!(std::fs::read(&victim).unwrap(), b"unchanged");

        // The list was opened when the recording started, so a link put in its place gets nothing.
        std::fs::remove_file(recording.folder.join("frames.txt")).unwrap();
        symlink(&victim, recording.folder.join("frames.txt")).unwrap();
        std::fs::remove_file(recording.folder.join("frame-00001.jpg")).unwrap();
        assert_eq!(recording.add("jpg", b"frame"), None);
        assert_eq!(recording.frames, 1);
        recording.finish(None).unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"unchanged");
        assert!(!outside.join("frame-00001.jpg").exists());
        assert!(!outside.join("frames.txt").exists());
    }

    #[tokio::test]
    async fn a_recording_keeps_its_name_and_another_of_that_name_gets_a_new_folder() {
        let data = tempfile::tempdir().unwrap();
        let name = json!("demo");
        let start = || Recording::start_with_limits(data.path(), Some(&name), "0.1", limits());
        let first = start().await.unwrap();
        let second = start().await.unwrap();
        let recordings = data.path().join("workspace/recordings");
        assert_eq!(first.folder, recordings.join("demo"));
        let other = second.folder.file_name().unwrap().to_string_lossy();
        assert!(other.starts_with("demo-"), "{other}");
    }
}
