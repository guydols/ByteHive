use crate::protocol::{self, Message, MAX_FRAME_BYTES, SEND_QUEUE_DEPTH};
use crossbeam_channel::{
    SendTimeoutError, bounded, Receiver, Sender, TryRecvError, TrySendError,
};
use log::{debug, warn};
use parking_lot::Mutex;
use rustls::{ClientConnection, ServerConnection, StreamOwned};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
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
pub const SEND_PROGRESS_GRACE_SECS: u64 = 5;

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
            if len > MAX_FRAME_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("incoming frame {len} B > MAX_FRAME_BYTES {MAX_FRAME_BYTES} B"),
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

        let raw = lz4_flex::decompress_size_prepended(&self.body)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let msg: Message = bincode::deserialize(&raw)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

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
) {
    debug!(
        "tls-io: thread started (send_depth={SEND_QUEUE_DEPTH} recv_depth={RECV_CHANNEL_DEPTH})"
    );
    let mut reader = FrameReader::new();

    loop {
        loop {
            match send_rx.try_recv() {
                Ok(Some(frame)) => {
                    if let Err(e) = tls.write_all(&frame).and_then(|_| tls.flush()) {
                        debug!("tls-io: write error (kind={:?}): {e}", e.kind());
                        let _ = recv_tx.send(Err(e));
                        return;
                    }
                }
                Ok(None) => {
                    debug!("tls-io: shutdown signal received, flushing and exiting");
                    let _ = tls.flush();
                    return;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    debug!("tls-io: send_rx disconnected, exiting");
                    return;
                }
            }
        }

        match reader.poll(&mut tls) {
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
                                    tls.write_all(&frame).and_then(|_| tls.flush())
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
    last_send_wall: Mutex<SystemTime>,
    last_recv_wall: Arc<Mutex<SystemTime>>,
    pub peer_cert: Option<Vec<u8>>,
}

impl Connection {
    pub fn new_server(
        stream: TcpStream,
        tls_config: Arc<rustls::ServerConfig>,
    ) -> io::Result<Self> {
        let tls_conn = ServerConnection::new(tls_config)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        Self::from_tls(TlsStream::Server(StreamOwned::new(tls_conn, stream)))
    }

    pub fn new_client(
        stream: TcpStream,
        tls_config: Arc<rustls::ClientConfig>,
        server_name: rustls::pki_types::ServerName<'static>,
    ) -> io::Result<Self> {
        let tls_conn = ClientConnection::new(tls_config, server_name)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        Self::from_tls(TlsStream::Client(StreamOwned::new(tls_conn, stream)))
    }

    fn from_tls(mut tls: TlsStream) -> io::Result<Self> {
        debug!("tls: completing TLS handshake (blocking)");
        tls.flush()?;
        debug!(
            "tls: TLS handshake complete, setting read poll timeout to {} ms",
            READ_POLL_MS
        );

        tls.tcp()
            .set_read_timeout(Some(Duration::from_millis(READ_POLL_MS)))?;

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
        thread::Builder::new()
            .name("tls-io".into())
            .spawn(move || io_loop(tls, recv_tx, send_rx, last_recv_wall_io))
            .expect("spawn tls-io thread");
        debug!(
            "tls: io-loop thread spawned (recv_channel={RECV_CHANNEL_DEPTH} send_channel={SEND_QUEUE_DEPTH})"
        );

        Ok(Self {
            recv_rx: Mutex::new(recv_rx),
            send_tx,
            last_send_wall: Mutex::new(now),
            last_recv_wall,
            peer_cert,
        })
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
            warn!(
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
mod heartbeat_tests {
    use super::*;
    use std::time::Duration;

    fn test_conn(send_depth: usize) -> (Connection, Receiver<Option<Frame>>) {
        let (_recv_tx, recv_rx) = bounded::<io::Result<Message>>(16);
        let (send_tx, send_rx) = bounded::<Option<Frame>>(send_depth);
        let now = SystemTime::now();
        let conn = Connection {
            recv_rx: Mutex::new(recv_rx),
            send_tx,
            last_send_wall: Mutex::new(now),
            last_recv_wall: Arc::new(Mutex::new(now)),
            peer_cert: None,
        };
        (conn, send_rx)
    }

    fn set_walls(conn: &Connection, send_age: Duration, recv_age: Duration) {
        let now = SystemTime::now();
        *conn.last_send_wall.lock() = now - send_age;
        *conn.last_recv_wall.lock() = now - recv_age;
    }

    #[test]
    fn suppresses_timeout_when_send_progress_recent() {
        let (conn, _rx) = test_conn(8);
        // No inbound for > TIMEOUT, but we sent 2 s ago (< 5 s grace):
        // bulk progress — must NOT trip.
        set_walls(
            &conn,
            Duration::from_secs(2),
            Duration::from_secs(HEARTBEAT_TIMEOUT_SECS + 1),
        );
        assert!(conn.heartbeat_maintenance().is_ok());
    }

    #[test]
    fn times_out_when_truly_idle() {
        let (conn, _rx) = test_conn(8);
        // Nothing sent or received for > TIMEOUT: dead peer — must trip.
        set_walls(
            &conn,
            Duration::from_secs(HEARTBEAT_TIMEOUT_SECS + 1),
            Duration::from_secs(HEARTBEAT_TIMEOUT_SECS + 1),
        );
        let err = conn.heartbeat_maintenance().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(is_heartbeat_timeout(&err));
    }

    #[test]
    fn ping_is_best_effort_when_queue_full() {
        let (conn, _rx) = test_conn(1);
        // Fill the queue so a blocking Ping would stall.
        let filler = Arc::new(vec![0u8; 8]);
        conn.send_tx.send(Some(filler)).unwrap();
        // Idle long enough that a Ping is due, but recv is fresh.
        set_walls(&conn, Duration::from_secs(HEARTBEAT_INTERVAL_SECS + 1), Duration::from_secs(1));
        // Must return quickly (Ping skipped) rather than block.
        let res = conn.heartbeat_maintenance();
        assert!(res.is_ok());
    }

    #[test]
    fn send_with_heartbeat_survives_backpressure_with_progress() {
        let (conn, send_rx) = test_conn(1);
        // Fill the queue; the io_loop drain is simulated by a thread that
        // frees space after 150 ms (slow link draining).
        let filler = Arc::new(vec![0u8; 8]);
        conn.send_tx.send(Some(filler)).unwrap();
        // Bulk state: no inbound for > TIMEOUT but last send recent.
        set_walls(
            &conn,
            Duration::from_secs(1),
            Duration::from_secs(HEARTBEAT_TIMEOUT_SECS + 1),
        );
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            let _ = send_rx.try_recv();
            // Hold the receiver open long enough for the queued send to land;
            // dropping it early would surface as BrokenPipe instead of success.
            std::thread::sleep(Duration::from_millis(500));
        });
        let frame: Frame = Arc::new(vec![1u8; 8]);
        // Short poll keeps the test fast; production uses 2 s.
        let res = conn.send_frame_with_heartbeat_poll(frame, Duration::from_millis(50));
        assert!(res.is_ok(), "backpressure with recent progress must not false-timeout: {res:?}");
        // Liveness was pumped but suppression kept it alive.
        assert!(conn.heartbeat_maintenance().is_ok());
    }

    #[test]
    fn send_with_heartbeat_times_out_when_truly_dead() {
        let (conn, _rx) = test_conn(1);
        // Fill the queue with nobody draining (dead peer).
        let filler = Arc::new(vec![0u8; 8]);
        conn.send_tx.send(Some(filler)).unwrap();
        // Truly idle: no send AND no recv for > TIMEOUT.
        set_walls(
            &conn,
            Duration::from_secs(HEARTBEAT_TIMEOUT_SECS + 1),
            Duration::from_secs(HEARTBEAT_TIMEOUT_SECS + 1),
        );
        let frame: Frame = Arc::new(vec![2u8; 8]);
        let res = conn.send_frame_with_heartbeat_poll(frame, Duration::from_millis(50));
        let err = res.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn heartbeat_ping_disconnected_and_clock_jump() {
        // Ping is queued when idle and the queue has room.
        let (conn, rx) = test_conn(8);
        set_walls(
            &conn,
            Duration::from_secs(HEARTBEAT_INTERVAL_SECS + 1),
            Duration::from_secs(1),
        );
        conn.heartbeat_maintenance().unwrap();
        assert!(rx.try_recv().is_ok(), "expected queued Ping frame");

        // Disconnected send queue surfaces as BrokenPipe while sending Ping.
        let (conn2, rx2) = test_conn(8);
        drop(rx2);
        set_walls(
            &conn2,
            Duration::from_secs(HEARTBEAT_INTERVAL_SECS + 1),
            Duration::from_secs(1),
        );
        let err = conn2.heartbeat_maintenance().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

        // Backwards wall-clock jump re-baselines instead of tripping.
        let (conn3, _rx3) = test_conn(8);
        let future = SystemTime::now() + Duration::from_secs(60);
        *conn3.last_send_wall.lock() = future;
        *conn3.last_recv_wall.lock() = future;
        assert!(conn3.heartbeat_maintenance().is_ok());

        // Error message mentioning heartbeat is treated as heartbeat timeout.
        let err = io::Error::new(io::ErrorKind::Other, "heartbeat timeout: no data");
        assert!(is_heartbeat_timeout(&err));
        assert!(is_heartbeat_timeout(&io::Error::new(
            io::ErrorKind::TimedOut,
            "other"
        )));
        assert!(!is_heartbeat_timeout(&io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "closed"
        )));
    }

    #[test]
    fn send_frame_paths_and_backpressure_branches() {
        let frame: Frame = Arc::new(vec![0u8; 8]);

        // Queue-depth logging branches (over half, then nearly full).
        let (conn, _rx) = test_conn(SEND_QUEUE_DEPTH);
        for _ in 0..258 {
            assert!(conn.try_send_frame(frame.clone()));
        }
        conn.send_frame(frame.clone()).unwrap();
        while conn.send_tx.len() < SEND_QUEUE_DEPTH - 1 {
            assert!(conn.try_send_frame(frame.clone()));
        }
        conn.send_frame(frame.clone()).unwrap();

        // Public send_with_heartbeat serialises and queues.
        let (conn_hb, rx_hb) = test_conn(8);
        conn_hb.send_with_heartbeat(&Message::SyncComplete).unwrap();
        assert!(rx_hb.try_recv().is_ok());

        // Disconnected queue on send_frame and heartbeat poll.
        let (conn_d, rx_d) = test_conn(4);
        drop(rx_d);
        let err = conn_d.send_frame(frame.clone()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        let err = conn_d
            .send_frame_with_heartbeat_poll(frame.clone(), Duration::from_millis(1))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

        // try_send_frame: success, full, disconnected.
        let (conn_t, _rx_t) = test_conn(1);
        assert!(conn_t.try_send_frame(frame.clone()));
        assert!(!conn_t.try_send_frame(frame.clone()));
        let (conn_td, rx_td) = test_conn(1);
        drop(rx_td);
        assert!(!conn_td.try_send_frame(frame.clone()));

        // shutdown queues None; shutdown on disconnected queue is harmless.
        let (conn_s, rx_s) = test_conn(4);
        conn_s.shutdown();
        assert!(rx_s.try_recv().unwrap().is_none());
        let (conn_sd, rx_sd) = test_conn(4);
        drop(rx_sd);
        conn_sd.shutdown();
    }

    #[test]
    fn recv_paths_timeout_error_and_disconnect() {
        let (recv_tx, recv_rx) = bounded::<io::Result<Message>>(4);
        let (send_tx, _send_rx) = bounded::<Option<Frame>>(4);
        let now = SystemTime::now();
        let conn = Connection {
            recv_rx: Mutex::new(recv_rx),
            send_tx,
            last_send_wall: Mutex::new(now),
            last_recv_wall: Arc::new(Mutex::new(now)),
            peer_cert: None,
        };
        let err = conn.recv_timeout(Duration::from_millis(10)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        recv_tx.send(Ok(Message::SyncComplete)).unwrap();
        assert!(matches!(conn.recv(), Ok(Message::SyncComplete)));

        recv_tx
            .send(Err(io::Error::new(io::ErrorKind::Other, "boom")))
            .unwrap();
        assert!(conn.recv().is_err());

        drop(recv_tx);
        assert_eq!(
            conn.recv().unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(
            conn.recv_timeout(Duration::from_millis(10))
                .unwrap_err()
                .kind(),
            io::ErrorKind::ConnectionAborted
        );
    }
}

#[cfg(test)]
mod frame_reader_tests {
    use super::*;
    use std::collections::VecDeque;

    struct ScriptReader {
        steps: VecDeque<io::Result<Vec<u8>>>,
    }

    impl ScriptReader {
        fn new(steps: Vec<io::Result<Vec<u8>>>) -> Self {
            Self {
                steps: steps.into(),
            }
        }

        fn eof() -> Self {
            Self::new(vec![Ok(Vec::new())])
        }
    }

    impl Read for ScriptReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let step = self.steps.pop_front().unwrap_or_else(|| Ok(Vec::new()));
            match step {
                Ok(data) if data.is_empty() => Ok(0),
                Ok(data) => {
                    let n = data.len().min(buf.len());
                    buf[..n].copy_from_slice(&data[..n]);
                    if n < data.len() {
                        self.steps.push_front(Ok(data[n..].to_vec()));
                    }
                    Ok(n)
                }
                Err(e) => Err(e),
            }
        }
    }

    fn frame_bytes(msg: &Message) -> Vec<u8> {
        protocol::serialise_message(msg).unwrap()
    }

    #[test]
    fn frame_reader_handles_eof_oversize_timeouts_and_errors() {
        // EOF while reading header.
        let mut reader = FrameReader::new();
        let err = reader.poll(&mut ScriptReader::eof()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

        // Header timeout and other error.
        let mut reader = FrameReader::new();
        let mut r = ScriptReader::new(vec![Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "timeout",
        ))]);
        assert!(reader.poll(&mut r).unwrap().is_none());
        let mut reader = FrameReader::new();
        let mut r = ScriptReader::new(vec![Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "nope",
        ))]);
        assert_eq!(
            reader.poll(&mut r).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );

        // Oversized header.
        let mut reader = FrameReader::new();
        let bad_len = ((MAX_FRAME_BYTES + 1) as u32).to_be_bytes().to_vec();
        let mut r = ScriptReader::new(vec![Ok(bad_len)]);
        let err = reader.poll(&mut r).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("MAX_FRAME_BYTES"));

        // Body EOF.
        let mut reader = FrameReader::new();
        let mut r = ScriptReader::new(vec![Ok(vec![0, 0, 0, 4]), Ok(Vec::new())]);
        let err = reader.poll(&mut r).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

        // Body timeout then recovery on the next poll, then a second frame.
        let full = frame_bytes(&Message::SyncComplete);
        let second = frame_bytes(&Message::Ping);
        let mut reader = FrameReader::new();
        let mut r = ScriptReader::new(vec![
            Ok(full[..4].to_vec()),
            Err(io::Error::new(io::ErrorKind::TimedOut, "slow")),
            Ok(full[4..].to_vec()),
            Ok(second),
        ]);
        assert!(reader.poll(&mut r).unwrap().is_none());
        assert!(matches!(reader.poll(&mut r).unwrap(), Some(Message::SyncComplete)));
        assert!(matches!(reader.poll(&mut r).unwrap(), Some(Message::Ping)));
        assert_eq!(
            reader.poll(&mut r).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );

        // Body intermediate error.
        let mut reader = FrameReader::new();
        let mut r = ScriptReader::new(vec![
            Ok(vec![0, 0, 0, 4]),
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "bad")),
        ]);
        assert_eq!(
            reader.poll(&mut r).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );

        // Invalid compressed body and invalid bincode payload.
        let mut reader = FrameReader::new();
        let mut r = ScriptReader::new(vec![Ok(vec![0, 0, 0, 4]), Ok(vec![0, 0, 0, 0])]);
        assert_eq!(
            reader.poll(&mut r).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let garbage = lz4_flex::compress_prepend_size(&[0xff, 0xff, 0xff, 0xff]);
        let mut hdr = (garbage.len() as u32).to_be_bytes().to_vec();
        hdr.extend_from_slice(&garbage);
        let mut reader = FrameReader::new();
        let mut r = ScriptReader::new(vec![Ok(hdr)]);
        assert_eq!(
            reader.poll(&mut r).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
