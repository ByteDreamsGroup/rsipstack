//! A stream write that does not finish ends its connection: when it passes the
//! time limit and when its caller drops it.

use std::time::Duration;

use tokio::{
    net::{TcpListener, TcpStream},
    time::timeout,
};

use crate::{
    platform::CancellationToken,
    sip::transport::Transport,
    transport::{
        connection::TransportReceiver, stream::StreamConnection, tcp::TcpConnection, SipAddr,
        TransportEvent, TransportLayer,
    },
};

/// More than both socket buffers can hold.
const BLOCKING: usize = 32 * 1024 * 1024;

/// A served connection to a peer that does not read.
async fn stalled_connection() -> (TransportLayer, TransportReceiver, TcpConnection, TcpStream) {
    let layer = TransportLayer::new(CancellationToken::new());
    let mut events = layer.inner.transport_rx.lock().take().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote = SipAddr::new(Transport::Tcp, listener.local_addr().unwrap().into());
    let (connection, accepted) =
        tokio::join!(TcpConnection::connect(&remote, None), listener.accept());
    let connection = connection.unwrap();
    layer.add_connection(connection.clone().into());
    assert!(matches!(events.recv().await, Some(TransportEvent::New(_))));
    (layer, events, connection, accepted.unwrap().0)
}

async fn expect_ended(
    layer: &TransportLayer,
    events: &mut TransportReceiver,
    connection: &TcpConnection,
) {
    let closed = timeout(Duration::from_secs(2), events.recv()).await;
    assert!(matches!(closed, Ok(Some(TransportEvent::Closed(_)))));
    assert_eq!(layer.connections_count(), 0);
    assert!(connection.send_raw(b"\r\n").await.is_err());
}

#[tokio::test]
async fn write_past_the_limit_ends_the_connection() {
    let (layer, mut events, connection, _peer) = stalled_connection().await;
    let writer = connection.clone();
    let blocked = tokio::spawn(async move { writer.send_raw(&vec![b'a'; BLOCKING]).await });
    let started = async {
        while connection.inner.write_half.try_lock().is_ok() {
            tokio::task::yield_now().await;
        }
    };
    timeout(Duration::from_secs(2), started).await.unwrap();

    // A second write waits for the writer. Whichever passes the limit first
    // ends both.
    let waiting = timeout(Duration::from_secs(15), connection.send_raw(b"\r\n")).await;
    let errors =
        [waiting.unwrap(), blocked.await.unwrap()].map(|sent| sent.unwrap_err().to_string());
    assert!(
        errors.iter().any(|error| error.contains("timed out")),
        "{errors:?}"
    );
    expect_ended(&layer, &mut events, &connection).await;
}

#[tokio::test]
async fn dropped_write_ends_the_connection() {
    let (layer, mut events, connection, _peer) = stalled_connection().await;
    let write = vec![b'a'; BLOCKING];
    let dropped = timeout(Duration::from_millis(100), connection.send_raw(&write)).await;
    assert!(dropped.is_err());
    expect_ended(&layer, &mut events, &connection).await;
}
