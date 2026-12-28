//! One Chrome DevTools Protocol connection: numbered requests over a parent-owned pipe (or a Windows websocket),
//! with session routing and events.
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

#[cfg(not(unix))]
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
#[cfg(any(unix, test))]
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::sync::{mpsc, oneshot};
#[cfg(not(unix))]
use tokio_tungstenite::tungstenite::Message;
#[cfg(not(unix))]
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

/// How long a command may take; a page that never settles must not hold the agent for good.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(120);
/// A full-page screenshot arrives as one message.
const LARGEST_MESSAGE: usize = 512 * 1024 * 1024;

type Waiter = oneshot::Sender<Result<Value, String>>;
#[cfg(any(unix, test))]
type PipeReader = Box<dyn AsyncRead + Send + Unpin>;
#[cfg(any(unix, test))]
type PipeWriter = Box<dyn AsyncWrite + Send + Unpin>;

/// The private transport Chrome was launched with.
pub(crate) enum CdpTransport {
    #[cfg(any(unix, test))]
    Pipe {
        reader: PipeReader,
        writer: PipeWriter,
    },
    #[cfg(not(unix))]
    WebSocket(String),
}

#[cfg(any(unix, test))]
impl CdpTransport {
    /// The two ends of the pipe the browser was started with.
    pub(crate) fn pipe(
        reader: impl AsyncRead + Send + Unpin + 'static,
        writer: impl AsyncWrite + Send + Unpin + 'static,
    ) -> Self {
        Self::Pipe {
            reader: Box::new(reader),
            writer: Box::new(writer),
        }
    }
}

/// Something the browser reported on its own.
pub(crate) struct CdpEvent {
    pub method: String,
    pub params: Value,
    pub session: Option<String>,
}

/// A connection to the browser. It ends when the browser does.
pub(crate) struct Cdp {
    next: AtomicU64,
    pending: Arc<Mutex<HashMap<u64, Waiter>>>,
    outgoing: mpsc::UnboundedSender<String>,
}

impl Cdp {
    /// Connects, and gives the events to handle alongside the connection.
    pub async fn connect(
        transport: CdpTransport,
    ) -> Result<(Self, mpsc::UnboundedReceiver<CdpEvent>), String> {
        let (outgoing, mut to_send) = mpsc::unbounded_channel::<String>();
        let (incoming, mut received_messages) = mpsc::unbounded_channel::<String>();
        match transport {
            #[cfg(any(unix, test))]
            CdpTransport::Pipe { mut writer, reader } => {
                tokio::spawn(async move {
                    while let Some(mut message) = to_send.recv().await {
                        message.push('\0');
                        if writer.write_all(message.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                });
                tokio::spawn(async move {
                    let mut reader = BufReader::new(reader);
                    while let Some(message) = read_message(&mut reader, LARGEST_MESSAGE).await {
                        let Ok(message) = String::from_utf8(message) else {
                            continue;
                        };
                        if incoming.send(message).is_err() {
                            break;
                        }
                    }
                });
            }
            #[cfg(not(unix))]
            CdpTransport::WebSocket(url) => {
                let config = WebSocketConfig::default()
                    .max_message_size(Some(LARGEST_MESSAGE))
                    .max_frame_size(Some(LARGEST_MESSAGE));
                let (socket, _) =
                    tokio_tungstenite::connect_async_with_config(url, Some(config), false)
                        .await
                        .map_err(|_| "Could not connect to the browser".to_owned())?;
                let (mut sink, mut stream) = socket.split();
                tokio::spawn(async move {
                    while let Some(message) = to_send.recv().await {
                        if sink.send(Message::text(message)).await.is_err() {
                            break;
                        }
                    }
                });
                tokio::spawn(async move {
                    while let Some(Ok(message)) = stream.next().await {
                        let Message::Text(text) = message else {
                            continue;
                        };
                        if incoming.send(text.to_string()).is_err() {
                            break;
                        }
                    }
                });
            }
        }
        let (events, received) = mpsc::unbounded_channel();
        let pending: Arc<Mutex<HashMap<u64, Waiter>>> = Arc::default();
        let answers = Arc::clone(&pending);
        tokio::spawn(async move {
            while let Some(text) = received_messages.recv().await {
                let Ok(message) = serde_json::from_str::<Value>(&text) else {
                    continue;
                };
                if let Some(id) = message.get("id").and_then(Value::as_u64) {
                    let waiter = lock(&answers).remove(&id);
                    if let Some(waiter) = waiter {
                        let _ = waiter.send(match message.get("error") {
                            Some(error) => Err(error
                                .get("message")
                                .and_then(Value::as_str)
                                .unwrap_or("The browser refused a command")
                                .to_owned()),
                            None => Ok(message.get("result").cloned().unwrap_or(json!({}))),
                        });
                    }
                } else if let Some(method) = message.get("method").and_then(Value::as_str) {
                    let _ = events.send(CdpEvent {
                        method: method.to_owned(),
                        params: message.get("params").cloned().unwrap_or(json!({})),
                        session: message
                            .get("sessionId")
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                    });
                }
            }
            // Dropping the waiters tells whoever waits that the browser is gone.
            lock(&answers).clear();
        });
        Ok((
            Self {
                next: AtomicU64::new(1),
                pending,
                outgoing,
            },
            received,
        ))
    }

    /// Sends a command without waiting for its answer, for what must not hold up the events.
    pub fn post(&self, method: &str, params: Value, session: Option<&str>) {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let _ = self.outgoing.send(command(id, method, params, session));
    }

    /// Sends a command and waits for its answer.
    pub async fn send(
        &self,
        method: &str,
        params: Value,
        session: Option<&str>,
    ) -> Result<Value, String> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (waiter, answer) = oneshot::channel();
        lock(&self.pending).insert(id, waiter);
        if self
            .outgoing
            .send(command(id, method, params, session))
            .is_err()
        {
            lock(&self.pending).remove(&id);
            return Err("The browser has closed".to_owned());
        }
        match tokio::time::timeout(COMMAND_TIMEOUT, answer).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err("The browser has closed".to_owned()),
            Err(_) => {
                lock(&self.pending).remove(&id);
                Err(format!("The browser did not answer {method} in time"))
            }
        }
    }
}

/// The next message on the pipe without the zero that ends it; none once the pipe closes or a message is larger than
/// `largest`, of which no more than that is ever held.
#[cfg(any(unix, test))]
async fn read_message(reader: &mut (impl AsyncBufRead + Unpin), largest: usize) -> Option<Vec<u8>> {
    let mut message = Vec::new();
    let limit = u64::try_from(largest).ok()?.checked_add(1)?;
    reader.take(limit).read_until(0, &mut message).await.ok()?;
    (message.pop() == Some(0)).then_some(message)
}

/// A command as the protocol has it.
fn command(id: u64, method: &str, params: Value, session: Option<&str>) -> String {
    let mut body = json!({ "id": id, "method": method, "params": params });
    if let Some(session) = session {
        body["sessionId"] = json!(session);
    }
    body.to_string()
}

/// Locks the table of waiters; a panic elsewhere leaves it usable.
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pipe_transport_frames_commands_answers_and_events() {
        let (sdk, browser) = tokio::io::duplex(4096);
        let (sdk_reader, sdk_writer) = tokio::io::split(sdk);
        let (browser_reader, mut browser_writer) = tokio::io::split(browser);
        let (cdp, mut events) = Cdp::connect(CdpTransport::pipe(sdk_reader, sdk_writer))
            .await
            .unwrap();
        let browser = tokio::spawn(async move {
            let mut reader = BufReader::new(browser_reader);
            let mut request = Vec::new();
            reader.read_until(0, &mut request).await.unwrap();
            assert_eq!(request.pop(), Some(0));
            let request: Value = serde_json::from_slice(&request).unwrap();
            assert_eq!(request["id"], 1);
            assert_eq!(request["method"], "Target.getTargets");
            assert_eq!(request["params"], json!({ "discover": true }));
            browser_writer
                .write_all(
                    b"{\"id\":1,\"result\":{\"targetInfos\":[\"page\"]}}\0{\"method\":\"Page.loadEventFired\",\"params\":{},\"sessionId\":\"session-1\"}\0",
                )
                .await
                .unwrap();
        });
        let answer = cdp
            .send("Target.getTargets", json!({ "discover": true }), None)
            .await
            .unwrap();
        assert_eq!(answer["targetInfos"], json!(["page"]));
        let event = events.recv().await.unwrap();
        assert_eq!(event.method, "Page.loadEventFired");
        assert_eq!(event.params, json!({}));
        assert_eq!(event.session.as_deref(), Some("session-1"));
        browser.await.unwrap();
    }

    #[tokio::test]
    async fn a_message_over_the_limit_is_refused_and_one_at_it_is_read() {
        let mut fits: &[u8] = b"1234\0next\0";
        assert_eq!(
            read_message(&mut fits, 4).await.as_deref(),
            Some(&b"1234"[..])
        );
        assert_eq!(
            read_message(&mut fits, 4).await.as_deref(),
            Some(&b"next"[..])
        );
        assert_eq!(read_message(&mut fits, 4).await, None);
        // The limit holds while reading: the rest of a message that never ends stays unread.
        let mut endless: &[u8] = &[b'a'; 100];
        assert_eq!(read_message(&mut endless, 4).await, None);
        assert_eq!(endless.len(), 95);
    }
}
