//! A loopback HTTP proxy that binds the browser's connections to public DNS answers.
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use url::Url;

use crate::public_address::is_private_host;

/// The largest request header the proxy reads.
const HEADER_LIMIT: usize = 64 * 1024;
/// How long one address of a host may take to answer before the next is tried.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const NOT_ALLOWED: &str = "That address is not allowed";

/// A proxy that listens only on this computer and permits connections only to public addresses.
pub(crate) struct PublicProxy {
    address: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    done: Option<JoinHandle<()>>,
}

impl PublicProxy {
    /// Starts listening on a free port.
    pub async fn start() -> Result<Self, String> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|error| format!("Could not start the browser's network guard: {error}"))?;
        let address = listener
            .local_addr()
            .map_err(|error| format!("Could not start the browser's network guard: {error}"))?;
        let (stop, mut stopping) = oneshot::channel();
        let done = tokio::spawn(async move {
            loop {
                tokio::select! {
                    accepted = listener.accept() => match accepted {
                        Ok((client, _)) => {
                            tokio::spawn(async move {
                                let _ = serve(client).await;
                            });
                        }
                        Err(_) => break,
                    },
                    _ = &mut stopping => break,
                }
            }
        });
        Ok(Self {
            address,
            stop: Some(stop),
            done: Some(done),
        })
    }

    /// The authority browsers use for both their HTTP and HTTPS proxy settings.
    pub fn authority(&self) -> String {
        self.address.to_string()
    }

    /// Stops listening; connections already open end with the browser.
    pub async fn end(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(done) = self.done.take() {
            let _ = done.await;
        }
    }
}

impl Drop for PublicProxy {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(done) = self.done.take() {
            done.abort();
        }
    }
}

/// Where a request goes: through as it is, or sent on with its first line rewritten for the server.
enum Target {
    Tunnel {
        host: String,
        port: u16,
    },
    Forward {
        host: String,
        port: u16,
        first_line: String,
    },
}

/// A request as read so far, up to the end of its headers and perhaps beyond.
struct Request {
    bytes: Vec<u8>,
    header_end: usize,
    line_end: usize,
    target: Target,
}

/// Serves one connection of the browser.
async fn serve(mut client: TcpStream) -> Result<(), String> {
    let request = match read_request(&mut client).await {
        Ok(request) => request,
        Err(error) => {
            respond(&mut client, "400 Bad Request").await;
            return Err(error);
        }
    };
    let (host, port) = match &request.target {
        Target::Tunnel { host, port } | Target::Forward { host, port, .. } => (host, *port),
    };
    let mut upstream = match connect_public(host, port).await {
        Ok(upstream) => upstream,
        Err(error) => {
            respond(&mut client, "502 Bad Gateway").await;
            return Err(error);
        }
    };

    match request.target {
        Target::Tunnel { .. } => {
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .map_err(|error| error.to_string())?;
            upstream
                .write_all(&request.bytes[request.header_end..])
                .await
                .map_err(|error| error.to_string())?;
        }
        Target::Forward { first_line, .. } => {
            let headers = &request.bytes[request.line_end + 2..request.header_end - 2];
            upstream
                .write_all(first_line.as_bytes())
                .await
                .map_err(|error| error.to_string())?;
            upstream
                .write_all(headers)
                .await
                .map_err(|error| error.to_string())?;
            if has_upgrade_header(headers) {
                upstream
                    .write_all(b"\r\n")
                    .await
                    .map_err(|error| error.to_string())?;
            } else {
                // One origin per plain-HTTP proxy connection keeps later requests from bypassing validation.
                upstream
                    .write_all(b"Connection: close\r\n\r\n")
                    .await
                    .map_err(|error| error.to_string())?;
            }
            upstream
                .write_all(&request.bytes[request.header_end..])
                .await
                .map_err(|error| error.to_string())?;
        }
    }
    tokio::io::copy_bidirectional(&mut client, &mut upstream)
        .await
        .map_err(|error| error.to_string())?;
    Ok(())
}

/// Whether the request asks to change protocols, as a websocket does.
fn has_upgrade_header(headers: &[u8]) -> bool {
    headers.split(|byte| *byte == b'\n').any(|line| {
        line.iter()
            .position(|byte| *byte == b':')
            .is_some_and(|colon| line[..colon].eq_ignore_ascii_case(b"upgrade"))
    })
}

/// Reads a request up to the end of its headers.
async fn read_request(client: &mut TcpStream) -> Result<Request, String> {
    let mut bytes = Vec::new();
    let header_end = loop {
        if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
            break end + 4;
        }
        if bytes.len() >= HEADER_LIMIT {
            return Err("Browser proxy request headers are too large".to_owned());
        }
        let mut chunk = [0_u8; 4096];
        let read = client
            .read(&mut chunk)
            .await
            .map_err(|error| error.to_string())?;
        if read == 0 {
            return Err("Browser proxy request ended before its headers".to_owned());
        }
        bytes.extend_from_slice(&chunk[..read]);
    };
    let line_end = bytes[..header_end]
        .windows(2)
        .position(|part| part == b"\r\n")
        .ok_or("Browser proxy request has no request line")?;
    let line = std::str::from_utf8(&bytes[..line_end])
        .map_err(|_| "Browser proxy request line is invalid")?;
    let target = parse_target(line)?;
    Ok(Request {
        bytes,
        header_end,
        line_end,
        target,
    })
}

/// What a request line asks for.
fn parse_target(line: &str) -> Result<Target, String> {
    let mut parts = line.split_ascii_whitespace();
    let method = parts.next().unwrap_or_default();
    let raw = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();
    if method.is_empty()
        || raw.is_empty()
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
        || parts.next().is_some()
    {
        return Err("Browser proxy request line is invalid".to_owned());
    }
    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_authority(raw)?;
        return Ok(Target::Tunnel { host, port });
    }

    let url = Url::parse(raw).map_err(|_| "Browser proxy target is invalid")?;
    let port = match url.scheme() {
        "http" | "ws" => url.port().unwrap_or(80),
        _ => return Err("Browser proxy target is invalid".to_owned()),
    };
    let host = url
        .host_str()
        .filter(|host| !host.is_empty())
        .ok_or("Browser proxy target is invalid")?
        .to_owned();
    let mut path = if url.path().is_empty() {
        "/".to_owned()
    } else {
        url.path().to_owned()
    };
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }
    Ok(Target::Forward {
        host,
        port,
        first_line: format!("{method} {path} {version}\r\n"),
    })
}

/// The host and port of a CONNECT request.
fn parse_authority(raw: &str) -> Result<(String, u16), String> {
    let url =
        Url::parse(&format!("http://{raw}/")).map_err(|_| "Browser proxy target is invalid")?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("Browser proxy target is invalid".to_owned());
    }
    let host = url
        .host_str()
        .filter(|host| !host.is_empty())
        .ok_or("Browser proxy target is invalid")?
        .to_owned();
    // Read from the text: an http address leaves its own usual port, 80, out.
    let port = raw
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse().ok())
        .ok_or("Browser proxy target must include a port")?;
    Ok((host, port))
}

/// Resolves once, checks every answer, and connects directly to one of those checked socket addresses.
async fn connect_public(hostname: &str, port: u16) -> Result<TcpStream, String> {
    let host = hostname.trim_start_matches('[').trim_end_matches(']');
    if is_private_host(host) {
        return Err(NOT_ALLOWED.to_owned());
    }
    let addresses: Vec<_> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| format!("Could not resolve {host}"))?
        .collect();
    let addresses = checked_addresses(addresses)?;
    let mut last_error = None;
    for address in addresses {
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(address)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => last_error = Some(error.to_string()),
            Err(_) => last_error = Some("it did not answer in time".to_owned()),
        }
    }
    Err(last_error.map_or_else(
        || format!("Could not resolve {host}"),
        |error| format!("Could not connect to {host}: {error}"),
    ))
}

/// The addresses a name led to, refused as a whole when any of them is not public.
fn checked_addresses(addresses: Vec<SocketAddr>) -> Result<Vec<SocketAddr>, String> {
    if addresses.is_empty()
        || addresses
            .iter()
            .any(|address| is_private_host(&address.ip().to_string()))
    {
        return Err(NOT_ALLOWED.to_owned());
    }
    Ok(addresses)
}

/// Answers with a status and nothing else.
async fn respond(client: &mut TcpStream, status: &str) {
    let response = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = client.write_all(response.as_bytes()).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_parses_standard_browser_targets() {
        let Target::Tunnel { host, port } =
            parse_target("CONNECT example.com:443 HTTP/1.1").unwrap()
        else {
            panic!("CONNECT was not parsed as a tunnel");
        };
        assert_eq!((host.as_str(), port), ("example.com", 443));

        for (line, expected) in [
            ("CONNECT example.com:80 HTTP/1.1", ("example.com", 80)),
            (
                "CONNECT [2606:4700::1111]:443 HTTP/1.1",
                ("[2606:4700::1111]", 443),
            ),
        ] {
            let Target::Tunnel { host, port } = parse_target(line).unwrap() else {
                panic!("CONNECT was not parsed as a tunnel");
            };
            assert_eq!((host.as_str(), port), expected);
        }
        assert!(parse_target("CONNECT example.com HTTP/1.1").is_err());
        assert!(parse_target("CONNECT [2606:4700::1111] HTTP/1.1").is_err());

        let Target::Forward {
            host,
            port,
            first_line,
        } = parse_target("GET http://example.com/a?b=c HTTP/1.1").unwrap()
        else {
            panic!("HTTP was not parsed as a forwarded request");
        };
        assert_eq!((host.as_str(), port), ("example.com", 80));
        assert_eq!(first_line, "GET /a?b=c HTTP/1.1\r\n");
        assert!(has_upgrade_header(
            b"Host: example.com\r\nUpgrade: websocket\r\n"
        ));
    }

    #[test]
    fn any_private_dns_answer_is_refused() {
        let public = "93.184.216.34:443".parse().unwrap();
        let private = "127.0.0.1:443".parse().unwrap();
        assert!(checked_addresses(vec![public]).is_ok());
        assert_eq!(
            checked_addresses(vec![public, private]).unwrap_err(),
            NOT_ALLOWED
        );
    }
}
