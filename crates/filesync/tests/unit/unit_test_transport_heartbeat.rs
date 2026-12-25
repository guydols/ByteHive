use super::*;
use std::time::Duration;

fn test_conn(send_depth: usize) -> (Connection, Receiver<Option<Frame>>) {
    let (_recv_tx, recv_rx) = bounded::<io::Result<Message>>(16);
    let (send_tx, send_rx) = bounded::<Option<Frame>>(send_depth);
    let now = SystemTime::now();
    let conn = Connection {
        recv_rx: Mutex::new(recv_rx),
        send_tx,
        last_send_wall: Arc::new(Mutex::new(now)),
        last_recv_wall: Arc::new(Mutex::new(now)),
        frame_limit: Arc::new(std::sync::atomic::AtomicUsize::new(MAX_FRAME_BYTES)),
        decompressed_limit: Arc::new(std::sync::atomic::AtomicUsize::new(
            crate::protocol::MAX_DECOMPRESSED_BYTES,
        )),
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
fn suppresses_timeout_during_long_backpressure_progress() {
    let (conn, _rx) = test_conn(8);
    // Queue full for an extended bulk transfer: enqueue progress is 12 s old
    // (inside the 30 s grace) while no inbound frames arrived for >30 s.
    set_walls(
        &conn,
        Duration::from_secs(12),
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
    set_walls(
        &conn,
        Duration::from_secs(HEARTBEAT_INTERVAL_SECS + 1),
        Duration::from_secs(1),
    );
    // Must return quickly (Ping skipped) rather than block.
    let res = conn.heartbeat_maintenance();
    assert!(res.is_ok());
}

#[test]
fn send_with_heartbeat_survives_backpressure_with_progress() {
    let (conn, send_rx) = test_conn(1);
    let conn = Arc::new(conn);
    // Fill the queue; the io_loop drain is simulated by a consumer that only
    // frees space once the sender has started its backpressured send.
    let filler = Arc::new(vec![0u8; 8]);
    conn.send_tx.send(Some(filler)).unwrap();
    // Bulk state: no inbound for > TIMEOUT but last send recent.
    set_walls(
        &conn,
        Duration::from_secs(1),
        Duration::from_secs(HEARTBEAT_TIMEOUT_SECS + 1),
    );

    let (started_tx, started_rx) = bounded::<()>(1);
    let (result_tx, result_rx) = bounded::<io::Result<()>>(1);
    let sender_conn = Arc::clone(&conn);
    let sender = thread::spawn(move || {
        let frame: Frame = Arc::new(vec![1u8; 8]);
        started_tx.send(()).unwrap();
        // Short poll keeps the test fast; production uses 2 s.
        let res = sender_conn.send_frame_with_heartbeat_poll(frame, Duration::from_millis(50));
        let _ = result_tx.send(res);
    });

    // Once the sender is running, drain the filler to simulate the io_loop
    // consuming the queued frame (slow link making room).
    started_rx.recv().unwrap();
    let drained = send_rx.try_recv();
    assert!(drained.is_ok(), "expected queued filler frame to be drained");

    // Keep the receiver alive (don't drop send_rx) until the send result is
    // received; dropping early would surface as BrokenPipe instead of success.
    let res = result_rx.recv().unwrap();
    sender.join().unwrap();
    assert!(
        res.is_ok(),
        "backpressure with recent progress must not false-timeout: {res:?}"
    );
    // Liveness was pumped but suppression kept it alive.
    assert!(conn.heartbeat_maintenance().is_ok());
    drop(send_rx);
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
        last_send_wall: Arc::new(Mutex::new(now)),
        last_recv_wall: Arc::new(Mutex::new(now)),
        frame_limit: Arc::new(std::sync::atomic::AtomicUsize::new(MAX_FRAME_BYTES)),
        decompressed_limit: Arc::new(std::sync::atomic::AtomicUsize::new(
            crate::protocol::MAX_DECOMPRESSED_BYTES,
        )),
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
