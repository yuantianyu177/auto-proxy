use super::{GatewayCredential, HANDSHAKE_TIMEOUT, connect_destination};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full, combinators::BoxBody};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode,
    body::Incoming,
    client::conn::http1 as client_http1,
    header::{CONNECTION, HOST, HeaderName, HeaderValue, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION},
    server::conn::http1 as server_http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::net::SocketAddr;
use std::{
    convert::Infallible,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{net::TcpStream, task::JoinHandle, time::timeout};
use tokio_util::sync::CancellationToken;

const PROXY_CONNECTION: HeaderName = HeaderName::from_static("proxy-connection");
const KEEP_ALIVE: HeaderName = HeaderName::from_static("keep-alive");
const TRAILER: HeaderName = HeaderName::from_static("trailer");
const TRANSFER_ENCODING: HeaderName = HeaderName::from_static("transfer-encoding");
const UPGRADE: HeaderName = HeaderName::from_static("upgrade");
const TE: HeaderName = HeaderName::from_static("te");
type BoxError = Box<dyn std::error::Error + Send + Sync>;
type HttpBody = BoxBody<Bytes, BoxError>;

#[derive(Default)]
struct ConnectionTasks(Mutex<Vec<JoinHandle<()>>>);

impl ConnectionTasks {
    fn register(&self, task: JoinHandle<()>) {
        let mut tasks = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Completed HTTP upstream drivers no longer own any sockets. Reap
        // their handles opportunistically so a long-lived downstream
        // keep-alive connection cannot grow this registry without bound.
        tasks.retain(|registered| !registered.is_finished());
        tasks.push(task);
    }

    fn take_all(&self) -> Vec<JoinHandle<()>> {
        std::mem::take(
            &mut *self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
}

impl Drop for ConnectionTasks {
    fn drop(&mut self) {
        let tasks = self
            .0
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for task in tasks.drain(..) {
            task.abort();
        }
    }
}

/// Own a freshly spawned upstream driver until it is registered with the
/// connection-wide task set. Dropping a request future at any await point must
/// abort the driver instead of detaching it from gateway shutdown.
struct PendingConnectionTask(Option<JoinHandle<()>>);

impl PendingConnectionTask {
    fn new(task: JoinHandle<()>) -> Self {
        Self(Some(task))
    }

    fn register(mut self, tasks: &ConnectionTasks) {
        tasks.register(self.0.take().expect("pending task is present"));
    }
}

impl Drop for PendingConnectionTask {
    fn drop(&mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
        }
    }
}

fn boxed_full(value: impl Into<Bytes>) -> HttpBody {
    Full::new(value.into())
        .map_err(|never: Infallible| match never {})
        .boxed()
}

fn boxed_empty() -> HttpBody {
    Empty::<Bytes>::new()
        .map_err(|never: Infallible| match never {})
        .boxed()
}

fn boxed_incoming(body: Incoming) -> HttpBody {
    body.map_err(|error| -> BoxError { Box::new(error) })
        .boxed()
}

fn simple_response(status: StatusCode, body: &'static str) -> Response<HttpBody> {
    Response::builder()
        .status(status)
        .header(CONNECTION, "close")
        .body(boxed_full(body))
        .expect("static HTTP response is valid")
}

fn authentication_required() -> Response<HttpBody> {
    Response::builder()
        .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
        .header(PROXY_AUTHENTICATE, "Basic realm=\"ap\"")
        .header(CONNECTION, "close")
        .body(boxed_empty())
        .expect("static HTTP response is valid")
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let nominated = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect::<Vec<_>>();
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        CONNECTION,
        KEEP_ALIVE,
        PROXY_CONNECTION,
        PROXY_AUTHENTICATE,
        PROXY_AUTHORIZATION,
        TE,
        TRAILER,
        TRANSFER_ENCODING,
        UPGRADE,
    ] {
        headers.remove(name);
    }
}

pub(super) async fn serve_http(
    stream: TcpStream,
    upstream: Option<SocketAddr>,
    credential: GatewayCredential,
    cancel: CancellationToken,
) {
    let tasks = Arc::new(ConnectionTasks::default());
    let service_tasks = Arc::clone(&tasks);
    let service = service_fn(move |request| {
        handle_http_request(
            request,
            upstream,
            credential.clone(),
            Arc::clone(&service_tasks),
        )
    });
    let mut builder = server_http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(HANDSHAKE_TIMEOUT)
        .keep_alive(true);
    let connection = builder
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades();
    tokio::pin!(connection);
    let cancelled = tokio::select! {
        _ = cancel.cancelled() => true,
        _ = &mut connection => false,
    };
    let mut registered = tasks.take_all();
    if cancelled {
        for task in &registered {
            task.abort();
        }
    }
    while let Some(mut task) = registered.pop() {
        if cancelled {
            let _ = task.await;
            continue;
        }
        tokio::select! {
            _ = cancel.cancelled() => {
                task.abort();
                for pending in &registered {
                    pending.abort();
                }
                let _ = task.await;
                for pending in registered {
                    let _ = pending.await;
                }
                return;
            }
            _ = &mut task => {}
        }
    }
}

async fn handle_http_request(
    mut request: Request<Incoming>,
    upstream: Option<SocketAddr>,
    credential: GatewayCredential,
    tasks: Arc<ConnectionTasks>,
) -> Result<Response<HttpBody>, Infallible> {
    let supplied: Vec<_> = request
        .headers()
        .get_all(PROXY_AUTHORIZATION)
        .iter()
        .collect();
    let authenticated = supplied.len() == 1
        && supplied[0]
            .to_str()
            .ok()
            .is_some_and(|value| credential.http_matches(value.as_bytes()));
    if !authenticated {
        return Ok(authentication_required());
    }

    strip_hop_by_hop(request.headers_mut());

    if request.method() == Method::CONNECT {
        if request.uri().scheme().is_some() || request.uri().authority().is_none() {
            return Ok(simple_response(
                StatusCode::BAD_REQUEST,
                "CONNECT target must use authority-form\n",
            ));
        }
        Ok(forward_http_connect(request, upstream, tasks).await)
    } else {
        if request.uri().scheme().is_none() || request.uri().authority().is_none() {
            return Ok(simple_response(
                StatusCode::BAD_REQUEST,
                "proxy request target must use absolute-form\n",
            ));
        }
        Ok(forward_http_request(request, upstream, tasks).await)
    }
}

async fn open_http_upstream(
    stream: TcpStream,
) -> std::io::Result<(
    client_http1::SendRequest<HttpBody>,
    client_http1::Connection<TokioIo<TcpStream>, HttpBody>,
)> {
    client_http1::handshake::<_, HttpBody>(TokioIo::new(stream))
        .await
        .map_err(std::io::Error::other)
}

fn http_destination(uri: &hyper::Uri, connect: bool) -> Option<(String, u16)> {
    let authority = uri.authority()?;
    if authority.as_str().contains('@') {
        return None;
    }
    let port = if connect {
        authority.port_u16()?
    } else {
        if uri.scheme_str() != Some("http") {
            return None;
        }
        // An explicitly invalid port must not silently fall back to port 80.
        let explicit_port = authority.as_str().strip_prefix(authority.host())?;
        match explicit_port {
            "" => 80,
            _ => authority.port_u16()?,
        }
    };
    let host = authority
        .host()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((host.to_owned(), port))
}

async fn send_http_upstream_request(
    sender: &mut client_http1::SendRequest<HttpBody>,
    request: Request<HttpBody>,
    limit: Duration,
) -> std::result::Result<Response<Incoming>, ()> {
    match timeout(limit, sender.send_request(request)).await {
        Ok(Ok(response)) => Ok(response),
        Ok(Err(_)) | Err(_) => Err(()),
    }
}

async fn forward_http_request(
    mut request: Request<Incoming>,
    upstream: Option<SocketAddr>,
    tasks: Arc<ConnectionTasks>,
) -> Response<HttpBody> {
    // A fresh upstream connection per request makes downstream keep-alive safe:
    // every downstream request returns through the authentication path.
    let destination = if let Some(upstream) = upstream {
        connect_destination(&upstream.ip().to_string(), upstream.port()).await
    } else {
        let Some((host, port)) = http_destination(request.uri(), false) else {
            return simple_response(
                StatusCode::BAD_REQUEST,
                "invalid HTTP destination; use CONNECT for HTTPS\n",
            );
        };
        let authority = request.uri().authority().expect("validated authority");
        let host_header = HeaderValue::from_str(authority.as_str()).expect("valid URI authority");
        let path = request
            .uri()
            .path_and_query()
            .map(|path| path.as_str())
            .unwrap_or("/");
        let uri = path.parse().expect("valid origin-form URI");
        *request.uri_mut() = uri;
        request.headers_mut().insert(HOST, host_header);
        connect_destination(&host, port).await
    };
    let Ok(stream) = destination else {
        return simple_response(StatusCode::BAD_GATEWAY, "destination unavailable\n");
    };
    let Ok((mut sender, connection)) = open_http_upstream(stream).await else {
        return simple_response(StatusCode::BAD_GATEWAY, "upstream proxy unavailable\n");
    };
    let connection_task = PendingConnectionTask::new(tokio::spawn(async move {
        let _ = connection.await;
    }));

    let request = request.map(boxed_incoming);
    match send_http_upstream_request(&mut sender, request, HANDSHAKE_TIMEOUT).await {
        Ok(mut response) => {
            connection_task.register(&tasks);
            strip_hop_by_hop(response.headers_mut());
            response.map(boxed_incoming)
        }
        Err(()) => simple_response(StatusCode::BAD_GATEWAY, "upstream proxy error\n"),
    }
}

async fn forward_http_connect(
    mut request: Request<Incoming>,
    upstream: Option<SocketAddr>,
    tasks: Arc<ConnectionTasks>,
) -> Response<HttpBody> {
    let Some(upstream) = upstream else {
        return forward_direct_connect(request, tasks).await;
    };
    let downstream_upgrade = hyper::upgrade::on(&mut request);
    let Ok(stream) = connect_destination(&upstream.ip().to_string(), upstream.port()).await else {
        return simple_response(StatusCode::BAD_GATEWAY, "upstream proxy unavailable\n");
    };
    let Ok((mut sender, connection)) = open_http_upstream(stream).await else {
        return simple_response(StatusCode::BAD_GATEWAY, "upstream proxy unavailable\n");
    };
    let connection_task = PendingConnectionTask::new(tokio::spawn(async move {
        // The upstream CONNECT response transfers ownership of the underlying
        // socket through Hyper's upgrade channel. Driving the plain
        // connection future would close it as soon as the HTTP exchange ends.
        let _ = connection.with_upgrades().await;
    }));

    let (parts, _body) = request.into_parts();
    let upstream_request = Request::from_parts(parts, boxed_empty());
    let mut response =
        match send_http_upstream_request(&mut sender, upstream_request, HANDSHAKE_TIMEOUT).await {
            Ok(response) => {
                connection_task.register(&tasks);
                response
            }
            Err(()) => return simple_response(StatusCode::BAD_GATEWAY, "upstream proxy error\n"),
        };

    if response.status().is_success() {
        let upstream_upgrade = hyper::upgrade::on(&mut response);
        tasks.register(tokio::spawn(async move {
            let upgraded = timeout(HANDSHAKE_TIMEOUT, async {
                tokio::try_join!(downstream_upgrade, upstream_upgrade)
            })
            .await;
            let Ok(Ok((downstream, upstream))) = upgraded else {
                return;
            };
            let mut downstream = TokioIo::new(downstream);
            let mut upstream = TokioIo::new(upstream);
            let _ = tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await;
        }));
    }

    strip_hop_by_hop(response.headers_mut());

    response.map(|body| {
        body.map_err(|error| -> BoxError { Box::new(error) })
            .boxed()
    })
}

async fn forward_direct_connect(
    mut request: Request<Incoming>,
    tasks: Arc<ConnectionTasks>,
) -> Response<HttpBody> {
    let Some((host, port)) = http_destination(request.uri(), true) else {
        return simple_response(
            StatusCode::BAD_REQUEST,
            "CONNECT requires a valid host and port\n",
        );
    };
    let Ok(mut destination) = connect_destination(&host, port).await else {
        return simple_response(StatusCode::BAD_GATEWAY, "destination unavailable\n");
    };
    let upgrade = hyper::upgrade::on(&mut request);
    tasks.register(tokio::spawn(async move {
        let Ok(Ok(client)) = timeout(HANDSHAKE_TIMEOUT, upgrade).await else {
            return;
        };
        let mut client = TokioIo::new(client);
        let _ = tokio::io::copy_bidirectional(&mut client, &mut destination).await;
    }));
    Response::new(boxed_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::net::TcpListener;
    #[test]
    fn direct_http_destinations_validate_ports_schemes_and_ipv6() {
        for (uri, connect, host, port) in [
            ("http://example.test/path", false, "example.test", 80),
            ("http://[::1]:8080/", false, "::1", 8080),
            ("http://[::1]/", false, "::1", 80),
            ("example.test:443", true, "example.test", 443),
            ("[::1]:443", true, "::1", 443),
        ] {
            assert_eq!(
                http_destination(&uri.parse().unwrap(), connect),
                Some((host.into(), port))
            );
        }
        for (uri, connect) in [
            ("http://example.test:0/", false),
            ("http://example.test:99999/", false),
            ("http://example.test:invalid/", false),
            ("http://user@example.test/", false),
            ("https://example.test/", false),
            ("ftp://example.test/", false),
            ("example.test:0", true),
            ("example.test:99999", true),
            ("user@example.test:443", true),
        ] {
            // Some malformed authorities are rejected by Hyper before dispatch.
            if let Ok(uri) = uri.parse() {
                assert_eq!(http_destination(&uri, connect), None, "accepted {uri}");
            }
        }
    }

    #[tokio::test]
    async fn http_upstream_response_headers_have_a_deadline() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });
        let stream = TcpStream::connect(address).await.unwrap();
        let (mut sender, connection) = client_http1::handshake::<_, HttpBody>(TokioIo::new(stream))
            .await
            .unwrap();
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = Request::builder()
            .method(Method::CONNECT)
            .uri("example.test:443")
            .body(boxed_empty())
            .unwrap();

        assert!(
            send_http_upstream_request(&mut sender, request, Duration::from_millis(25))
                .await
                .is_err()
        );
        driver.abort();
        peer.abort();
    }
}
