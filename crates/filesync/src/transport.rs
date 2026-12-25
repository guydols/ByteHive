use crate::protocol::{
    self, Message, MAX_DECOMPRESSED_BYTES, MAX_FRAME_BYTES, PRE_APPROVAL_MAX_DECOMPRESSED_BYTES,
    PRE_APPROVAL_MAX_FRAME_BYTES, SEND_QUEUE_DEPTH,
};
use crossbeam_channel::{
    SendTimeoutError, bounded, Receiver, Sender, TryRecvError, TrySendError,
};
use log::{debug, warn};
use parking_lot::Mutex;
use rustls::{ClientConnection, ServerConnection, StreamOwned};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, SystemTime};

pub type Frame = Arc<Vec<u8>>;

/// True when a session error came from heartbeat liveness (stale peer or
/// suspend/resume gap): TimedOut kind, or a message mentioning "heartbeat".
/// Used for the reconnect fast-path (skip backoff once).
pub fn is_heartbeat_timeout(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::TimedOut || e.to_string().contains("heartbeat")
}
const READ_POLL_MS: u64 = 5;
const RECV_CHANNEL_DEPTH: usize = 1024;

/// App-level heartbeat: send Ping after this long without any outbound
/// traffic, treat the peer as dead after this long without ANY inbound
/// traffic. 30 s timeout tolerates one missed ping + slow disk; suspend
/// recovery is still fast because the wall-clock gap trips the timeout on
/// the next maintenance check after resume.
pub const HEARTBEAT_INTERVAL_SECS: u64 = 15;
pub const HEARTBEAT_TIMEOUT_SECS: u64 = 30;
/// Blocking recv loops poll with this timeout so heartbeat maintenance runs
/// even while idle (also keeps suspend-resume detection latency ≤ 2 s).
pub const HEARTBEAT_POLL_SECS: u64 = 2;
/// TCP read/write timeout applied during the TLS handshake so an unapproved
/// or stalled peer cannot pin a handler thread forever before Hello.
pub const HANDSHAKE_TIMEOUT_SECS: u64 = 10;

/// Grace window where recent outbound progress suppresses the recv timeout.
///
/// Rationale: a bulk uploader on a slow link may fill the TCP path (io_loop
/// blocked in `write_all`, send queue full) so no inbound frames arrive for
/// a while even though bytes are flowing out. `last_send` proves the app
/// recently queued data the peer should receive; give the peer time to
/// answer (Ping/Pong, acks) instead of tripping a false timeout. Once sends
/// stall too (queue full, `last_send` goes stale) the timeout trips
/// normally, so a truly dead peer is still detected. We deliberately do NOT
/// bump `last_recv` on send — that would hide a dead peer.
pub const SEND_PROGRESS_GRACE_SECS: u64 = 30;

enum TlsStream {
    Server(StreamOwned<ServerConnection, TcpStream>),
    Client(StreamOwned<ClientConnection, TcpStream>),
}

impl TlsStream {
    fn tcp(&self) -> &TcpStream {
        match self {
            Self::Server(s) => s.get_ref(),
            Self::Client(s) => s.get_ref(),
        }
    }
}

impl Read for TlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Server(s) => s.read(buf),
            Self::Client(s) => s.read(buf),
        }
    }
}

impl Write for TlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Server(s) => s.write(buf),
            Self::Client(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Server(s) => s.flush(),
            Self::Client(s) => s.flush(),
        }
    }
}

/// Write a frame, updating the actual write-progress timestamp on every
/// successful socket write/flush. Under backpressure a producer can be
/// blocked waiting for queue space while the io_loop is still draining bytes
/// to the peer; those writes prove the link is alive and suppress false
/// heartbeat timeouts.
fn write_frame_tracked(
    tls: &mut TlsStream,
    frame: &[u8],
    last_send_wall: &Mutex<SystemTime>,
) -> io::Result<()> {
    use std::io::Write;
    let mut remaining = frame;
    while !remaining.is_empty() {
        match tls.write(remaining) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write frame to TLS stream",
                ))
            }
            Ok(n) => {
                remaining = &remaining[n..];
                *last_send_wall.lock() = SystemTime::now();
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    tls.flush()?;
    *last_send_wall.lock() = SystemTime::now();
    Ok(())
}

/// Best-effort TLS close_notify + flush so the peer sees a clean shutdown
/// instead of a raw TCP EOF ("peer closed connection without sending TLS
/// close_notify").
fn close_notify_and_flush(tls: &mut TlsStream) {
    match tls {
        TlsStream::Server(s) => {
            s.conn.send_close_notify();
            let _ = s.flush();
        }
        TlsStream::Client(c) => {
            c.conn.send_close_notify();
            let _ = c.flush();
        }
    }
}

struct FrameReader {
    hdr: [u8; 4],
    hdr_pos: usize,
    body: Vec<u8>,
    body_pos: usize,
    body_len: usize,
}

impl FrameReader {
    fn new() -> Self {
        Self {
            hdr: [0u8; 4],
            hdr_pos: 0,
            body: Vec::new(),
            body_pos: 0,
            body_len: 0,
        }
    }

    fn poll(&mut self, r: &mut impl Read) -> io::Result<Option<Message>> {
        self.poll_with_limits(r, MAX_FRAME_BYTES, MAX_DECOMPRESSED_BYTES)
    }

    fn poll_with_limits(
        &mut self,
        r: &mut impl Read,
        max_frame: usize,
        max_decompressed: usize,
    ) -> io::Result<Option<Message>> {
        while self.hdr_pos < 4 {
            match r.read(&mut self.hdr[self.hdr_pos..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "connection closed",
                    ))
                }
                Ok(n) => self.hdr_pos += n,
                Err(e) if is_timeout(&e) => return Ok(None),
                Err(e) => return Err(e),
            }
        }

        if self.body.is_empty() {
            let len = u32::from_be_bytes(self.hdr) as usize;
            if len > max_frame {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("incoming frame {len} B > MAX_FRAME_BYTES {max_frame} B"),
                ));
            }
            self.body_len = len;
            self.body = vec![0u8; len];
            self.body_pos = 0;
        }

        while self.body_pos < self.body_len {
            match r.read(&mut self.body[self.body_pos..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "connection closed",
                    ))
                }
                Ok(n) => self.body_pos += n,
                Err(e) if is_timeout(&e) => return Ok(None),
                Err(e) => return Err(e),
            }
        }

        let msg = protocol::decode_frame_body_with_limit(&self.body, max_decompressed)?;

        self.hdr_pos = 0;
        self.body.clear();
        self.body_pos = 0;
        self.body_len = 0;

        Ok(Some(msg))
    }
}

#[inline]
fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

fn io_loop(
    mut tls: TlsStream,
    recv_tx: Sender<io::Result<Message>>,
    send_rx: Receiver<Option<Frame>>,
    last_recv_wall: Arc<Mutex<SystemTime>>,
    last_send_wall: Arc<Mutex<SystemTime>>,
    frame_limit: Arc<AtomicUsize>,
    decompressed_limit: Arc<AtomicUsize>,
) {
    debug!(
        "tls-io: thread started (send_depth={SEND_QUEUE_DEPTH} recv_depth={RECV_CHANNEL_DEPTH})"
    );
    let mut reader = FrameReader::new();

    loop {
        loop {
            match send_rx.try_recv() {
                Ok(Some(frame)) => {
                    if let Err(e) = write_frame_tracked(&mut tls, &frame, &last_send_wall) {
                        debug!("tls-io: write error (kind={:?}): {e}", e.kind());
                        let _ = recv_tx.send(Err(e));
                        return;
                    }
                }
                Ok(None) => {
                    debug!("tls-io: shutdown signal received, flushing and exiting");
                    close_notify_and_flush(&mut tls);
                    return;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    debug!("tls-io: send_rx disconnected, exiting");
                    close_notify_and_flush(&mut tls);
                    return;
                }
            }
        }

        let max_frame = frame_limit.load(Ordering::Relaxed);
        let max_decompressed = decompressed_limit.load(Ordering::Relaxed);
        match reader.poll_with_limits(&mut tls, max_frame, max_decompressed) {
            Ok(Some(msg)) => {
                // Wall-clock liveness: ANY inbound frame (data, Ping, Pong)
                // proves the peer path is alive. Instant can't be used here —
                // it pauses during suspend so it can't detect resume gaps.
                *last_recv_wall.lock() = SystemTime::now();
                match msg {
                    // Auto-reply in the io thread: zero app churn, no recv
                    // loop match arms need changing. Swallow both so the app
                    // only ever sees data messages.
                    Message::Ping => {
                        match protocol::serialise_message(&Message::Pong) {
                            Ok(frame) => {
                                if let Err(e) =
                                    write_frame_tracked(&mut tls, &frame, &last_send_wall)
                                {
                                    debug!("tls-io: pong write error (kind={:?}): {e}", e.kind());
                                    let _ = recv_tx.send(Err(e));
                                    return;
                                }
                            }
                            Err(e) => {
                                debug!("tls-io: pong serialise error: {e}");
                            }
                        }
                    }
                    Message::Pong => {}
                    msg => {
                        if recv_tx.send(Ok(msg)).is_err() {
                            debug!("tls-io: recv_tx consumer gone, exiting");
                            return;
                        }
                    }
                }
            }
            Ok(None) => {}
            Err(e) => {
                debug!("tls-io: read error (kind={:?}): {e}", e.kind());
                let _ = recv_tx.send(Err(e));
                return;
            }
        }
    }
}

pub struct Connection {
    recv_rx: Mutex<Receiver<io::Result<Message>>>,
    send_tx: Sender<Option<Frame>>,
    last_send_wall: Arc<Mutex<SystemTime>>,
    last_recv_wall: Arc<Mutex<SystemTime>>,
    frame_limit: Arc<AtomicUsize>,
    decompressed_limit: Arc<AtomicUsize>,
    pub peer_cert: Option<Vec<u8>>,
}

impl Connection {
    pub fn new_server(
        stream: TcpStream,
        tls_config: Arc<rustls::ServerConfig>,
    ) -> io::Result<Self> {
        let tls_conn = ServerConnection::new(tls_config)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        Self::from_tls_with_limits(
            TlsStream::Server(StreamOwned::new(tls_conn, stream)),
            PRE_APPROVAL_MAX_FRAME_BYTES,
            PRE_APPROVAL_MAX_DECOMPRESSED_BYTES,
        )
    }

    pub fn new_client(
        stream: TcpStream,
        tls_config: Arc<rustls::ClientConfig>,
        server_name: rustls::pki_types::ServerName<'static>,
    ) -> io::Result<Self> {
        let tls_conn = ClientConnection::new(tls_config, server_name)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        Self::from_tls_with_limits(
            TlsStream::Client(StreamOwned::new(tls_conn, stream)),
            MAX_FRAME_BYTES,
            MAX_DECOMPRESSED_BYTES,
        )
    }

    /// Client connection starting with the small pre-approval frame limits;
    /// callers raise them with [`Connection::set_default_limits`] after bind.
    pub fn new_client_pre_approval(
        stream: TcpStream,
        tls_config: Arc<rustls::ClientConfig>,
        server_name: rustls::pki_types::ServerName<'static>,
    ) -> io::Result<Self> {
        let tls_conn = ClientConnection::new(tls_config, server_name)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        Self::from_tls_with_limits(
            TlsStream::Client(StreamOwned::new(tls_conn, stream)),
            PRE_APPROVAL_MAX_FRAME_BYTES,
            PRE_APPROVAL_MAX_DECOMPRESSED_BYTES,
        )
    }

    fn from_tls_with_limits(
        mut tls: TlsStream,
        initial_frame_limit: usize,
        initial_decompressed_limit: usize,
    ) -> io::Result<Self> {
        debug!("tls: completing TLS handshake (blocking)");
        // Pre-handshake timeouts are set by the caller; keep them bounded here
        // as a belt-and-braces default too.
        let _ = tls
            .tcp()
            .set_read_timeout(Some(Duration::from_secs(HANDSHAKE_TIMEOUT_SECS)));
        let _ = tls
            .tcp()
            .set_write_timeout(Some(Duration::from_secs(HANDSHAKE_TIMEOUT_SECS)));
        tls.flush()?;
        debug!(
            "tls: TLS handshake complete, setting read poll timeout to {} ms",
            READ_POLL_MS
        );

        tls.tcp()
            .set_read_timeout(Some(Duration::from_millis(READ_POLL_MS)))?;
        tls.tcp()
            .set_write_timeout(Some(Duration::from_secs(HEARTBEAT_TIMEOUT_SECS)))?;
        let frame_limit = Arc::new(AtomicUsize::new(initial_frame_limit));
        let decompressed_limit = Arc::new(AtomicUsize::new(initial_decompressed_limit));

        let peer_cert: Option<Vec<u8>> = match &tls {
            TlsStream::Server(s) => s
                .conn
                .peer_certificates()
                .and_then(|certs| certs.first())
                .map(|c| c.as_ref().to_vec()),
            TlsStream::Client(s) => s
                .conn
                .peer_certificates()
                .and_then(|certs| certs.first())
                .map(|c| c.as_ref().to_vec()),
        };

        let (recv_tx, recv_rx) = bounded::<io::Result<Message>>(RECV_CHANNEL_DEPTH);
        let (send_tx, send_rx) = bounded::<Option<Frame>>(SEND_QUEUE_DEPTH);

        let now = SystemTime::now();
        let last_recv_wall = Arc::new(Mutex::new(now));
        let last_recv_wall_io = last_recv_wall.clone();
        let last_send_wall = Arc::new(Mutex::new(now));
        let last_send_wall_io = last_send_wall.clone();
        let frame_limit_io = Arc::clone(&frame_limit);
        let decompressed_limit_io = Arc::clone(&decompressed_limit);
        thread::Builder::new()
            .name("tls-io".into())
            .spawn(move || {
                io_loop(
                    tls,
                    recv_tx,
                    send_rx,
                    last_recv_wall_io,
                    last_send_wall_io,
                    frame_limit_io,
                    decompressed_limit_io,
                )
            })
            .expect("spawn tls-io thread");
        debug!(
            "tls: io-loop thread spawned (recv_channel={RECV_CHANNEL_DEPTH} send_channel={SEND_QUEUE_DEPTH})"
        );

        Ok(Self {
            recv_rx: Mutex::new(recv_rx),
            send_tx,
            last_send_wall,
            last_recv_wall,
            frame_limit,
            decompressed_limit,
            peer_cert,
        })
    }

    /// Replace the per-connection frame/decompressed limits (e.g. raise from
    /// pre-approval limits to the full post-bind limits).
    pub fn set_frame_limits(&self, max_frame: usize, max_decompressed: usize) {
        self.frame_limit.store(max_frame, Ordering::Relaxed);
        self.decompressed_limit
            .store(max_decompressed, Ordering::Relaxed);
    }

    pub fn set_pre_approval_limits(&self) {
        self.set_frame_limits(
            PRE_APPROVAL_MAX_FRAME_BYTES,
            PRE_APPROVAL_MAX_DECOMPRESSED_BYTES,
        );
    }

    pub fn set_default_limits(&self) {
        self.set_frame_limits(MAX_FRAME_BYTES, MAX_DECOMPRESSED_BYTES);
    }

    fn record_send(&self) {
        *self.last_send_wall.lock() = SystemTime::now();
    }

    pub fn send(&self, msg: &Message) -> io::Result<()> {
        let frame = Arc::new(protocol::serialise_message(msg)?);
        self.send_frame(frame)
    }

    pub fn send_frame(&self, frame: Frame) -> io::Result<()> {
        let queue_used = self.send_tx.len();
        if queue_used >= SEND_QUEUE_DEPTH - 1 {
            debug!(
                "tls-io: send queue nearly full ({}/{}) — TCP backpressure likely; frame={} B",
                queue_used,
                SEND_QUEUE_DEPTH,
                frame.len()
            );
        } else if queue_used > SEND_QUEUE_DEPTH / 2 {
            debug!(
                "tls-io: send queue at {}/{} — frame={} B",
                queue_used,
                SEND_QUEUE_DEPTH,
                frame.len()
            );
        }
        let r = self
            .send_tx
            .send(Some(frame))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "connection closed"));
        if r.is_ok() {
            self.record_send();
        }
        r
    }

    pub fn send_frame_with_heartbeat(&self, frame: Frame) -> io::Result<()> {
        self.send_frame_with_heartbeat_poll(frame, Duration::from_secs(HEARTBEAT_POLL_SECS))
    }

    fn send_frame_with_heartbeat_poll(&self, frame: Frame, poll: Duration) -> io::Result<()> {
        loop {
            match self.send_tx.send_timeout(Some(frame.clone()), poll) {
                Ok(()) => {
                    self.record_send();
                    return Ok(());
                }
                Err(SendTimeoutError::Timeout(_)) => {
                    // Queue still full after `poll`: pump liveness. Returns
                    // Err(TimedOut) only when truly dead (no recv AND no
                    // recent send progress); grace suppresses the false
                    // positive while bytes are still flowing.
                    self.heartbeat_maintenance()?;
                    // Queue may have drained while we checked — retry.
                }
                Err(SendTimeoutError::Disconnected(_)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "connection closed",
                    ));
                }
            }
        }
    }

    /// Send that stays heartbeat-alive under backpressure.
    ///
    /// Blocking `send` stalls the app thread when the bounded queue is full
    /// (slow link, io_loop blocked in `write_all`), so the app would never
    /// run `heartbeat_maintenance` and `last_recv` would go stale — the next
    /// recv then trips a *false* timeout despite transfer progress. This
    /// variant polls the queue with a 2 s timeout and runs
    /// `heartbeat_maintenance` on each timeout: with recent send progress the
    /// timeout is suppressed (see grace rule), while a truly dead peer
    /// (sends stalled too) still trips and aborts the send.
    pub fn send_with_heartbeat(&self, msg: &Message) -> io::Result<()> {
        let frame = Arc::new(protocol::serialise_message(msg)?);
        self.send_frame_with_heartbeat(frame)
    }

    pub fn try_send_frame(&self, frame: Frame) -> bool {
        match self.send_tx.try_send(Some(frame)) {
            Ok(_) => {
                self.record_send();
                true
            }
            Err(TrySendError::Full(_)) => {
                warn!(
                    "tls-io: try_send_frame dropped — send queue full ({}/{})",
                    self.send_tx.len(),
                    SEND_QUEUE_DEPTH
                );
                false
            }
            Err(TrySendError::Disconnected(_)) => {
                debug!("tls-io: try_send_frame dropped — connection closed");
                false
            }
        }
    }

    pub fn recv(&self) -> io::Result<Message> {
        match self.recv_rx.lock().recv() {
            Ok(Ok(msg)) => Ok(msg),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection closed",
            )),
        }
    }

    /// Blocking recv with a timeout. Maps channel disconnect to
    /// ConnectionAborted (same as `recv`) and channel timeout to TimedOut
    /// (== WouldBlock-family via `is_timeout`-style handling at call sites).
    pub fn recv_timeout(&self, t: Duration) -> io::Result<Message> {
        match self.recv_rx.lock().recv_timeout(t) {
            Ok(Ok(msg)) => Ok(msg),
            Ok(Err(e)) => Err(e),
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "recv timeout",
            )),
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection closed",
            )),
        }
    }

    /// Heartbeat maintenance: send Ping when this side has been idle for
    /// >= HEARTBEAT_INTERVAL_SECS, and fail with TimedOut when nothing has been
    /// received for >= HEARTBEAT_TIMEOUT_SECS (covers dead peers AND
    /// suspend/resume gaps — SystemTime keeps advancing across suspend
    /// while Instant pauses, so the gap trips the timeout on next check).
    /// Backwards clock jumps re-baseline instead of false-tripping.
    /// Only short parking_lot critical sections — never blocks on io_loop
    /// (io_loop only takes last_recv_wall briefly too).
    /// Bulk-transfer tolerance: when `since_recv >= TIMEOUT` but `since_send`
    /// is within [`SEND_PROGRESS_GRACE_SECS`], the timeout is suppressed
    /// (Ok) instead of tripping. A bulk uploader on a slow link may see no
    /// inbound frames for a while (io_loop blocked in `write_all`, queue
    /// full) even though bytes flow out; `last_send` proves recent progress
    /// the peer should receive, so we give it time to answer rather than
    /// tearing down a healthy transfer. Once sends stall too, the timeout
    /// trips normally. `last_recv` is deliberately never bumped on send.
    pub fn heartbeat_maintenance(&self) -> io::Result<()> {
        let now = SystemTime::now();
        let (since_send, since_recv) = {
            let last_send = *self.last_send_wall.lock();
            let last_recv = *self.last_recv_wall.lock();
            match (now.duration_since(last_send), now.duration_since(last_recv)) {
                (Ok(s), Ok(r)) => (Some(s), Some(r)),
                // Clock jumped backwards: re-baseline both, don't trip.
                _ => {
                    *self.last_send_wall.lock() = now;
                    *self.last_recv_wall.lock() = now;
                    return Ok(());
                }
            }
        };
        let since_send = since_send.unwrap();
        let since_recv = since_recv.unwrap();
        if since_send >= Duration::from_secs(HEARTBEAT_INTERVAL_SECS) {
            // Best-effort Ping: never block the caller. Blocking here would
            // deadlock `send_with_heartbeat` under backpressure (queue full
            // → Ping send blocks → liveness never checked). When the queue
            // is full, data is already pending so no Ping is needed.
            match protocol::serialise_message(&Message::Ping) {
                Ok(raw) => {
                    let frame = Arc::new(raw);
                    match self.send_tx.try_send(Some(frame)) {
                        Ok(_) => self.record_send(),
                        Err(TrySendError::Full(_)) => {
                            debug!(
                                "heartbeat: Ping skipped, send queue full (data pending)"
                            );
                        }
                        Err(TrySendError::Disconnected(_)) => {
                            return Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "connection closed",
                            ));
                        }
                    }
                }
                Err(e) => return Err(e),
            }
        }
        if since_recv >= Duration::from_secs(HEARTBEAT_TIMEOUT_SECS) {
            if since_send < Duration::from_secs(SEND_PROGRESS_GRACE_SECS) {
                debug!(
                    "heartbeat: suppressing timeout (no inbound for {} s but sent {} ms ago — bulk progress, giving peer time to respond)",
                    since_recv.as_secs(),
                    since_send.as_millis()
                );
                return Ok(());
            }
            warn!(
                "heartbeat timeout: no data for {} s (last send {} s ago)",
                since_recv.as_secs(),
                since_send.as_secs()
            );
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "heartbeat timeout: no data for {} s",
                    since_recv.as_secs()
                ),
            ));
        }
        Ok(())
    }

    pub fn shutdown(&self) {
        let _ = self.send_tx.send(None);
    }
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_transport_heartbeat.rs"]
mod heartbeat_tests;

#[cfg(test)]
#[path = "../tests/unit/unit_test_transport_frame_reader.rs"]
mod frame_reader_tests;
