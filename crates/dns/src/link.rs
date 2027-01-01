//! Connections to servers. Each carries many questions at the same time, and is used until
//! one of both sides ends it.

use crate::dnscrypt::Dnscrypt;
use crate::tls::{self, Tls};
use crate::wire;
use anyhow::{Context, Result, bail, ensure};
use bytes::{Buf, Bytes};
use http::{Method, Request, StatusCode, header};
use quinn::crypto::rustls::QuicClientConfig;
use snitch_core::dns::{Protocol, Server};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

/// Of a message. Larger ones do not fit into the two bytes before them either.
const LARGEST: usize = 65_535;
/// How long one address may take before the next one is tried, too.
const NEXT_ADDRESS: Duration = Duration::from_millis(300);
/// After that a lost packet is sent again.
const AGAIN: Duration = Duration::from_secs(1);
const IDLE: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub enum Link {
    /// A new socket for each question, as its port is what makes an answer hard to forge.
    Udp(SocketAddr),
    Stream(Stream),
    Http(h2::client::SendRequest<Bytes>, Arc<str>, Alive),
    Quic(quinn::Connection),
    Http3(h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>, Arc<str>, Alive),
    Dnscrypt(Arc<Dnscrypt>),
}

/// Of the task that moves the bytes: when that has ended, so has the connection.
#[derive(Clone)]
pub struct Alive(Arc<tokio::task::AbortHandle>);

impl Alive {
    fn start(task: impl Future<Output = ()> + Send + 'static) -> Self {
        Self(Arc::new(tokio::spawn(task).abort_handle()))
    }
}

/// Random bytes of the system.
pub fn random<const LENGTH: usize>() -> [u8; LENGTH] {
    let mut bytes = [0; LENGTH];
    // SAFETY: the buffer is as long as said. So few bytes never come in parts.
    let read = unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), LENGTH, 0) };
    assert_eq!(read, LENGTH as isize, "the system has no random numbers");
    bytes
}

fn unspecified(peer: SocketAddr) -> SocketAddr {
    match peer {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    }
}

/// The first address that answers, and the connection.
pub async fn connect(server: &Server, tls: &Arc<Tls>) -> Result<(Link, SocketAddr)> {
    let mut waiting = tokio::task::JoinSet::new();
    let mut addresses = server.addresses.iter().copied();
    let mut problem = None;
    loop {
        let next = addresses.next();
        if let Some(address) = next {
            let (server, tls) = (server.clone(), tls.clone());
            waiting.spawn(async move { Ok((open(&server, address, &tls).await?, address)) });
        }
        let done = if next.is_some() {
            match timeout(NEXT_ADDRESS, waiting.join_next()).await {
                Ok(done) => done,
                Err(_) => continue,
            }
        } else {
            waiting.join_next().await
        };
        match done {
            Some(Ok(Ok(link))) => return Ok(link),
            // The first one says most: later ones may be for IPv6, which is not there.
            Some(Ok(Err(one))) => problem = problem.or(Some(one)),
            Some(Err(one)) => problem = problem.or(Some(one.into())),
            None if next.is_none() => break,
            None => {}
        }
    }
    Err(problem.unwrap_or_else(|| anyhow::anyhow!("the address of the server is not known")))
}

async fn open(server: &Server, address: SocketAddr, tls: &Tls) -> Result<Link> {
    let path = || Arc::from(format!("https://{}{}", authority(server), server.path));
    Ok(match server.protocol {
        Protocol::Udp => Link::Udp(address),
        Protocol::Tcp => Link::Stream(Stream::new(tcp(address).await?)),
        Protocol::Tls => {
            let stream = tcp(address).await?;
            let connector = tokio_rustls::TlsConnector::from(tls.plain.clone());
            Link::Stream(Stream::new(connector.connect(tls::name(&server.host)?, stream).await?))
        }
        Protocol::Https => {
            let stream = tcp(address).await?;
            let connector = tokio_rustls::TlsConnector::from(tls.http.clone());
            let stream = connector.connect(tls::name(&server.host)?, stream).await?;
            ensure!(
                stream.get_ref().1.alpn_protocol() == Some(b"h2"),
                "the server does not speak HTTP/2"
            );
            let (send, connection) = h2::client::handshake(stream).await?;
            Link::Http(send, path(), Alive::start(async move { drop(connection.await) }))
        }
        Protocol::Quic => Link::Quic(quic(server, address, tls.quic.clone()).await?),
        Protocol::Http3 => {
            let connection = quic(server, address, tls.http3.clone()).await?;
            let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(connection)).await?;
            let alive = Alive::start(async move {
                let _ = std::future::poll_fn(|context| driver.poll_close(context)).await;
            });
            Link::Http3(send, path(), alive)
        }
        Protocol::Dnscrypt => Link::Dnscrypt(Arc::new(Dnscrypt::new(server, address).await?)),
    })
}

fn authority(server: &Server) -> String {
    let host = match server.host.parse::<Ipv6Addr>() {
        Ok(address) => format!("[{address}]"),
        Err(_) => server.host.clone(),
    };
    if server.port == 443 { host } else { format!("{host}:{}", server.port) }
}

async fn tcp(address: SocketAddr) -> Result<TcpStream> {
    let stream = TcpStream::connect(address).await?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

async fn quic(
    server: &Server,
    address: SocketAddr,
    config: Arc<rustls::ClientConfig>,
) -> Result<quinn::Connection> {
    let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(config)?));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(IDLE.try_into()?));
    // Servers must not open any.
    transport.max_concurrent_bidi_streams(0u8.into());
    config.transport_config(Arc::new(transport));
    let endpoint = quinn::Endpoint::client(unspecified(address))?;
    Ok(endpoint.connect_with(config, address, &server.host)?.await?)
}

impl Link {
    /// Is it there for more than one question?
    pub fn lasts(&self) -> bool {
        !matches!(self, Self::Udp(_))
    }

    /// As far as is known.
    pub fn is_open(&self) -> bool {
        match self {
            Self::Stream(stream) => !stream.questions.is_closed(),
            Self::Quic(connection) => connection.close_reason().is_none(),
            Self::Dnscrypt(link) => link.is_valid(),
            Self::Http(_, _, alive) | Self::Http3(_, _, alive) => !alive.0.is_finished(),
            Self::Udp(_) => true,
        }
    }

    /// The answer as it came. Its number means nothing.
    pub async fn ask(self, query: Vec<u8>) -> Result<Vec<u8>> {
        match self {
            Self::Udp(address) => udp(address, query).await,
            Self::Stream(stream) => stream.ask(query).await,
            Self::Http(send, url, _) => http(send, &url, query).await,
            Self::Quic(connection) => {
                let (mut send, mut receive) = connection.open_bi().await?;
                send.write_all(&framed(&query)).await?;
                send.finish()?;
                let answer = receive.read_to_end(LARGEST + 2).await?;
                let length = wire::word(&answer, 0).context("an empty answer")?;
                Ok(answer.get(2..2 + usize::from(length)).context("a broken answer")?.to_vec())
            }
            Self::Http3(send, url, _) => http3(send, &url, query).await,
            Self::Dnscrypt(link) => link.ask(&query).await,
        }
    }
}

/// With its length before it.
pub fn framed(message: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(message.len() + 2);
    bytes.extend((message.len() as u16).to_be_bytes());
    bytes.extend(message);
    bytes
}

pub async fn read_framed(stream: &mut (impl AsyncRead + Unpin)) -> std::io::Result<Vec<u8>> {
    let length = stream.read_u16().await?;
    let mut message = vec![0; length.into()];
    stream.read_exact(&mut message).await?;
    Ok(message)
}

/// Sends a packet, twice if nothing comes, until `fits` takes an answer.
pub async fn datagram<T>(
    address: SocketAddr,
    packet: &[u8],
    mut fits: impl FnMut(&[u8]) -> Option<T>,
) -> Result<T> {
    let socket = UdpSocket::bind(unspecified(address)).await?;
    socket.connect(address).await?;
    let mut buffer = vec![0; LARGEST];
    for _ in 0..3 {
        socket.send(packet).await?;
        let answer = async {
            loop {
                let length = socket.recv(&mut buffer).await?;
                // Others may send something, too, hoping that it is taken for the answer.
                if let Some(answer) = fits(&buffer[..length]) {
                    return std::io::Result::Ok(answer);
                }
            }
        };
        if let Ok(answer) = timeout(AGAIN, answer).await {
            return Ok(answer?);
        }
    }
    bail!("no answer")
}

async fn udp(address: SocketAddr, mut query: Vec<u8>) -> Result<Vec<u8>> {
    let id: [u8; 2] = random();
    query[..2].copy_from_slice(&id);
    let fits = |data: &[u8]| {
        let same = data.get(..2) == Some(&id) && data.len() > 12;
        // The name, too. Its letters are all small, and come back so or as others.
        let length = 16.min(query.len()).min(data.len());
        (same && data[12..length].eq_ignore_ascii_case(&query[12..length])).then(|| data.to_vec())
    };
    let answer = datagram(address, &query, fits).await?;
    if wire::is_cut(&answer) {
        return Stream::new(tcp(address).await?).ask(query).await;
    }
    Ok(answer)
}

fn request(url: &str, length: usize) -> Result<Request<()>> {
    let kind = "application/dns-message";
    Ok(Request::builder()
        .method(Method::POST)
        .uri(url)
        .header(header::CONTENT_TYPE, kind)
        .header(header::ACCEPT, kind)
        .header(header::CONTENT_LENGTH, length)
        .body(())?)
}

fn check(status: StatusCode) -> Result<()> {
    ensure!(status == StatusCode::OK, "the server answered {status}");
    Ok(())
}

async fn http(send: h2::client::SendRequest<Bytes>, url: &str, query: Vec<u8>) -> Result<Vec<u8>> {
    let mut send = send.ready().await?;
    let (answer, mut body) = send.send_request(request(url, query.len())?, false)?;
    body.send_data(query.into(), true)?;
    let answer = answer.await?;
    check(answer.status())?;
    let mut body = answer.into_body();
    let mut message = Vec::new();
    while let Some(part) = body.data().await {
        let part = part?;
        body.flow_control().release_capacity(part.len())?;
        ensure!(message.len() + part.len() <= LARGEST, "an endless answer");
        message.extend(part);
    }
    Ok(message)
}

async fn http3(
    mut send: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    url: &str,
    query: Vec<u8>,
) -> Result<Vec<u8>> {
    let mut stream = send.send_request(request(url, query.len())?).await?;
    stream.send_data(query.into()).await?;
    stream.finish().await?;
    check(stream.recv_response().await?.status())?;
    let mut message = Vec::new();
    while let Some(mut part) = stream.recv_data().await? {
        ensure!(message.len() + part.remaining() <= LARGEST, "an endless answer");
        while part.has_remaining() {
            let length = part.chunk().len();
            message.extend(part.chunk());
            part.advance(length);
        }
    }
    Ok(message)
}

type Waiting = Arc<Mutex<HashMap<u16, oneshot::Sender<Vec<u8>>>>>;

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// TCP, maybe with TLS: answers come in any order, and carry the number of the question.
#[derive(Clone)]
pub struct Stream {
    questions: mpsc::Sender<Vec<u8>>,
    waiting: Waiting,
    next: Arc<AtomicU16>,
}

/// Nobody waits for this answer any more, also if the question was given up.
struct Place<'a>(&'a Waiting, u16);

impl Drop for Place<'_> {
    fn drop(&mut self) {
        lock(self.0).remove(&self.1);
    }
}

impl Stream {
    pub fn new(stream: impl AsyncRead + AsyncWrite + Send + 'static) -> Self {
        let (mut read, mut write) = tokio::io::split(stream);
        let (questions, mut queue) = mpsc::channel::<Vec<u8>>(64);
        let waiting = Waiting::default();
        let answers = waiting.clone();
        tokio::spawn(async move {
            let writing = async {
                while let Some(question) = queue.recv().await {
                    if write.write_all(&question).await.is_err() || write.flush().await.is_err() {
                        break;
                    }
                }
            };
            let reading = async {
                while let Ok(answer) = read_framed(&mut read).await {
                    let id = wire::word(&answer, 0).unwrap_or(0);
                    if let Some(place) = lock(&answers).remove(&id) {
                        let _ = place.send(answer);
                    }
                }
            };
            tokio::select! { () = writing => {}, () = reading => {} }
            // Whoever waits hears that nothing comes.
            drop(queue);
            lock(&answers).clear();
        });
        Self { questions, waiting, next: Arc::new(AtomicU16::new(u16::from_ne_bytes(random()))) }
    }

    async fn ask(&self, mut query: Vec<u8>) -> Result<Vec<u8>> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        query[..2].copy_from_slice(&id.to_be_bytes());
        let (place, answer) = oneshot::channel();
        lock(&self.waiting).insert(id, place);
        let _place = Place(&self.waiting, id);
        let closed = "the server closed the connection";
        self.questions.send(framed(&query)).await.ok().context(closed)?;
        answer.await.context(closed)
    }
}
